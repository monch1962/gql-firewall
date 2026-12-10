package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monch1962/gql-firewall/internal/tenant"
)

// ── R111: the operator-facing JWKS source loader ──────────────────────────
// loadJWKS is where an operator names the trust anchors for every tenant
// identity, and it had no test at all — which is how a remote plaintext source
// could be accepted without anyone noticing.

func TestLoadJWKS_RejectsEmptySource(t *testing.T) {
	if _, err := loadJWKS(""); err == nil {
		t.Fatal("loadJWKS accepted an empty source")
	}
}

func TestLoadJWKS_ReadsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jwks.json")
	doc := `{"keys":[]}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	body, err := loadJWKS(path)
	if err != nil {
		t.Fatalf("loadJWKS(%q) failed: %v", path, err)
	}
	if string(body) != doc {
		t.Fatalf("unexpected body %q", body)
	}
}

func TestLoadJWKS_RejectsOversizeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(path, []byte(strings.Repeat("a", tenant.MaxJWKSBytes+1024)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadJWKS(path); err == nil {
		t.Fatal("loadJWKS accepted a JWKS file above the size bound")
	}
}

func TestLoadJWKS_RejectsRemotePlaintextURL(t *testing.T) {
	_, err := loadJWKS("http://idp.example.com/.well-known/jwks.json")
	if err == nil {
		t.Fatal("loadJWKS accepted a remote plaintext JWKS source")
	}
	if !strings.Contains(err.Error(), "https") {
		t.Fatalf("error does not name the remedy: %v", err)
	}
}

func TestLoadJWKS_RejectsNonHTTPScheme(t *testing.T) {
	if _, err := loadJWKS("file:///etc/passwd"); err == nil {
		t.Fatal("loadJWKS accepted a non-HTTP scheme")
	}
}
