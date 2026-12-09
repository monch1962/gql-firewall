package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/monch1962/gql-firewall/internal/tenant"
)

// mtlsTestPool returns a CA pool plus a client certificate signed by it.
func mtlsTestPool(t *testing.T) (*x509.CertPool, *x509.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "acme"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool, leaf
}

func mtlsWireResolver(t *testing.T) tenant.Resolver {
	t.Helper()
	pool, _ := mtlsTestPool(t)
	r, err := tenant.ResolverFor("mtls", tenant.Options{ClientCAs: pool})
	if err != nil {
		t.Fatalf("ResolverFor(mtls): %v", err)
	}
	return r
}

// ── R110: mTLS mode must refuse a request that carries no certificate ─────
// Reaching the handler over plaintext (a misconfigured sidecar, or a proxy that
// strips TLS) must not degrade to "no tenant" — it is a 401.
func TestAttack_MTLSWithoutCertificateIs401(t *testing.T) {
	upstreamCalls := 0
	up := testUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		w.WriteHeader(http.StatusOK)
	})
	defer up.Close()

	ev := &captureEval{}
	h := MustNew(up.URL, ev)
	h.TenantResolver = mtlsWireResolver(t)

	req := httptest.NewRequest("POST", "/graphql", gql("{ hello }"))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
	if len(ev.calls) != 0 {
		t.Error("policy engine ran without a verified client certificate")
	}
	if upstreamCalls != 0 {
		t.Error("request without a client certificate reached the upstream")
	}
}
