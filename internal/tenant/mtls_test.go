package tenant

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// ── certificate helpers ───────────────────────────────────────────────────

type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

type clientOpts struct {
	cn        string
	dns       []string
	uris      []*url.URL
	notBefore time.Time
	notAfter  time.Time
}

func (ca *testCA) clientCert(t *testing.T, o clientOpts) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-time.Hour)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: o.cn},
		NotBefore:    o.notBefore,
		NotAfter:     o.notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		DNSNames:     o.dns,
		URIs:         o.uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// mtlsReq builds a request carrying the certificate as crypto/tls would after a
// successful handshake (PeerCertificates plus a verified chain).
func mtlsReq(certs ...*x509.Certificate) *http.Request {
	req := httptest.NewRequest("POST", "/graphql", nil)
	if len(certs) == 0 {
		return req
	}
	state := &tls.ConnectionState{PeerCertificates: certs}
	if len(certs) > 0 {
		state.VerifiedChains = [][]*x509.Certificate{certs}
	}
	req.TLS = state
	return req
}

func mtlsResolverFor(t *testing.T, ca *testCA, opts Options) *MTLSResolver {
	t.Helper()
	opts.ClientCAs = ca.pool
	res, err := ResolverFor("mtls", opts)
	if err != nil {
		t.Fatalf("ResolverFor(mtls): %v", err)
	}
	r, ok := res.(*MTLSResolver)
	if !ok {
		t.Fatalf("ResolverFor(mtls) returned %T", res)
	}
	return r
}

// ── R110: mTLS tenant identity ────────────────────────────────────────────
func TestMTLS_TenantFromCommonName(t *testing.T) {
	ca := newTestCA(t)
	cert := ca.clientCert(t, clientOpts{cn: "acme"})
	r := mtlsResolverFor(t, ca, Options{})

	id, err := r.Resolve(mtlsReq(cert))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if id.TenantID != "acme" || id.Source != SourceMTLS {
		t.Errorf("identity = %+v, want acme/%s", id, SourceMTLS)
	}
}

func TestMTLS_TenantFromSAN(t *testing.T) {
	ca := newTestCA(t)
	dnsCert := ca.clientCert(t, clientOpts{cn: "ignored", dns: []string{"acme", "other"}})
	spiffe, err := url.Parse("spiffe://cluster.local/ns/team/sa/acme")
	if err != nil {
		t.Fatal(err)
	}
	uriCert := ca.clientCert(t, clientOpts{cn: "ignored", uris: []*url.URL{spiffe}})

	byDNS := mtlsResolverFor(t, ca, Options{MTLSSource: "san-dns"})
	if id, err := byDNS.Resolve(mtlsReq(dnsCert)); err != nil || id.TenantID != "acme" {
		t.Errorf("san-dns: identity = %+v, err = %v, want acme", id, err)
	}

	byURI := mtlsResolverFor(t, ca, Options{MTLSSource: "san-uri"})
	if id, err := byURI.Resolve(mtlsReq(uriCert)); err != nil || id.TenantID != "acme" {
		t.Errorf("san-uri: identity = %+v, err = %v, want the last path segment", id, err)
	}

	// A SAN source that cannot produce an identity must fail, not fall back.
	plain := ca.clientCert(t, clientOpts{cn: "acme"})
	if _, err := byDNS.Resolve(mtlsReq(plain)); err == nil {
		t.Error("certificate with no DNS SAN accepted by the san-dns source")
	}
}

// mtls mode must not degrade to anonymous: no certificate means no identity.
func TestMTLS_MissingCertificateRejected(t *testing.T) {
	ca := newTestCA(t)
	r := mtlsResolverFor(t, ca, Options{})

	if _, err := r.Resolve(mtlsReq()); err == nil {
		t.Error("request without TLS accepted")
	}

	req := httptest.NewRequest("POST", "/graphql", nil)
	req.TLS = &tls.ConnectionState{}
	if _, err := r.Resolve(req); err == nil {
		t.Error("TLS connection without a peer certificate accepted")
	}
}

// Defence in depth: if the listener is misconfigured (RequireAnyClientCert, or
// no verification at all), VerifiedChains is empty and a self-signed certificate
// would otherwise be trusted.
func TestMTLS_UnverifiedChainRejected(t *testing.T) {
	ca := newTestCA(t)
	rogueCA := newTestCA(t)
	rogue := rogueCA.clientCert(t, clientOpts{cn: "acme"})

	// Simulate a listener that accepted any certificate and reported no chain.
	req := httptest.NewRequest("POST", "/graphql", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{rogue}}
	r := mtlsResolverFor(t, ca, Options{})
	if _, err := r.Resolve(req); err == nil {
		t.Error("certificate from an unknown CA accepted")
	}

	// Even with a fabricated VerifiedChains, the chain is verified against the
	// configured pool before the identity is used.
	if _, err := r.Resolve(mtlsReq(rogue)); err == nil {
		t.Error("certificate from an unknown CA accepted despite a populated VerifiedChains")
	}
}

func TestMTLS_ExpiredCertificateRejected(t *testing.T) {
	ca := newTestCA(t)
	expired := ca.clientCert(t, clientOpts{
		cn:        "acme",
		notBefore: time.Now().Add(-48 * time.Hour),
		notAfter:  time.Now().Add(-24 * time.Hour),
	})
	r := mtlsResolverFor(t, ca, Options{})
	if _, err := r.Resolve(mtlsReq(expired)); err == nil {
		t.Error("expired client certificate accepted")
	}
}

func TestMTLS_TenantNotOnCurveOfPolicy(t *testing.T) {
	ca := newTestCA(t)
	hostile := ca.clientCert(t, clientOpts{cn: "acme\ninjected"})
	r := mtlsResolverFor(t, ca, Options{})
	if _, err := r.Resolve(mtlsReq(hostile)); err == nil {
		t.Error("non-canonical tenant from a certificate accepted")
	}

	empty := ca.clientCert(t, clientOpts{cn: ""})
	if _, err := r.Resolve(mtlsReq(empty)); err == nil {
		t.Error("certificate without a usable tenant accepted")
	}
}

// Certificates are revocable by the SHA-256 of their DER encoding, using the same
// fingerprint set as keys and tokens.
func TestMTLS_RevokedCertificateRejected(t *testing.T) {
	ca := newTestCA(t)
	cert := ca.clientCert(t, clientOpts{cn: "acme"})

	set := NewRevocationSet(0, nil)
	fp := sha256.Sum256(cert.Raw)
	if err := set.Revoke(fp, time.Time{}); err != nil {
		t.Fatal(err)
	}
	r := mtlsResolverFor(t, ca, Options{Revoked: set})
	if _, err := r.Resolve(mtlsReq(cert)); !errors.Is(err, ErrRevokedKey) {
		t.Errorf("error = %v, want ErrRevokedKey", err)
	}

	// The same fingerprint is addressable through the admin API's hex form.
	if !set.RevokedFingerprint(fp) {
		t.Error("RevokedFingerprint disagrees with the revocation that was set")
	}
}

func TestMTLS_ResolverForValidation(t *testing.T) {
	ca := newTestCA(t)
	if _, err := ResolverFor("mtls", Options{}); err == nil {
		t.Error("mtls mode accepted with no client CA")
	}
	if _, err := ResolverFor("mtls", Options{ClientCAs: ca.pool, MTLSSource: "email"}); err == nil {
		t.Error("mtls mode accepted an unknown tenant source")
	}
	for _, src := range []string{"", "cn", "san-dns", "san-uri"} {
		if _, err := ResolverFor("mtls", Options{ClientCAs: ca.pool, MTLSSource: src}); err != nil {
			t.Errorf("mtls source %q rejected: %v", src, err)
		}
	}
}
