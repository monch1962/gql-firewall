package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeTestCA writes a self-signed CA to a PEM file and returns its path.
func writeTestCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// ── R110: the listener must actually verify what mTLS mode relies on ──────
func TestBuildTLSConfig_MTLSRequiresVerifiedListener(t *testing.T) {
	caPath := writeTestCA(t)

	// Tenant identity from a certificate requires TLS in the first place.
	if _, err := buildTLSConfig("", "", caPath, "none", "mtls"); err == nil {
		t.Error("mtls tenant mode accepted a plaintext listener")
	}
	// ...and a CA to verify against.
	if _, err := buildTLSConfig("cert.pem", "key.pem", "", "none", "mtls"); err == nil {
		t.Error("mtls tenant mode accepted a listener with no client CA")
	}

	cfg, err := buildTLSConfig("cert.pem", "key.pem", caPath, "none", "mtls")
	if err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Errorf("ClientAuth = %v, want RequireAndVerifyClientCert — mtls mode with an unverified certificate is not identity", cfg.ClientAuth)
	}
	if cfg.ClientCAs == nil {
		t.Error("ClientCAs is nil, so no client certificate can be verified")
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %x, want TLS 1.2", cfg.MinVersion)
	}
}

func TestBuildTLSConfig_Validation(t *testing.T) {
	caPath := writeTestCA(t)
	cases := []struct {
		name                        string
		cert, key, ca, auth, tenant string
		wantErr                     bool
	}{
		{"plain http", "", "", "", "", "", false},
		{"cert without key", "cert.pem", "", "", "", "", true},
		{"require without ca", "cert.pem", "key.pem", "", "require", "", true},
		{"ca without tls", "", "", caPath, "none", "", true},
		{"unknown mode", "cert.pem", "key.pem", caPath, "sometimes", "", true},
		{"request with ca", "cert.pem", "key.pem", caPath, "request", "", false},
		{"require with ca", "cert.pem", "key.pem", caPath, "require", "", false},
	}
	for _, c := range cases {
		_, err := buildTLSConfig(c.cert, c.key, c.ca, c.auth, c.tenant)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err = %v, wantErr = %v", c.name, err, c.wantErr)
		}
	}
}

func TestBuildTLSConfig_RequestMode(t *testing.T) {
	caPath := writeTestCA(t)
	cfg, err := buildTLSConfig("cert.pem", "key.pem", caPath, "request", "jwt")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientAuth != tls.RequestClientCert {
		t.Errorf("ClientAuth = %v, want RequestClientCert", cfg.ClientAuth)
	}
}

func TestBuildTLSConfig_RejectsUnusableCABundle(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildTLSConfig("cert.pem", "key.pem", bad, "require", "mtls"); err == nil {
		t.Error("accepted a CA bundle with no certificates")
	}
	if _, err := buildTLSConfig("cert.pem", "key.pem", filepath.Join(t.TempDir(), "missing.pem"), "require", ""); err == nil {
		t.Error("accepted a missing CA bundle")
	}
}
