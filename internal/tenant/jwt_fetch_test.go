package tenant

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// ── R111: the JWKS transport is a trust-anchor decision ───────────────────
// The JWKS names the keys that decide every tenant identity. Fetching it over
// plaintext from a remote host means an on-path attacker can substitute their
// own key set and mint tokens for any tenant the firewall knows — the signature,
// issuer, audience and expiry checks in jwt.go all pass, because the attacker
// signed with the key the firewall was told to trust.
//
// Plaintext is only tolerable when it never leaves the host (a loopback
// sidecar), so the rule is: https anywhere, http on loopback only.

// TestValidateJWKSURL asserts the policy directly. It must stay a pure function:
// an earlier version of this test only required FetchJWKS to return *an* error
// for a remote plaintext URL, which it did — because DNS for the example host
// failed. The test passed without the defense existing.
func TestValidateJWKSURL(t *testing.T) {
	allowed := []string{
		"https://idp.example.com/.well-known/jwks.json",
		"https://192.0.2.10/jwks.json",
		"https://[2001:db8::1]:8443/jwks.json",
		"http://127.0.0.1:8181/jwks.json",
		"http://127.0.0.2/jwks.json",
		"http://localhost:8080/jwks.json",
		"http://[::1]:8080/jwks.json",
	}
	for _, raw := range allowed {
		if _, err := validateJWKSURL(raw); err != nil {
			t.Errorf("validateJWKSURL(%q) rejected a legitimate source: %v", raw, err)
		}
	}

	rejected := []string{
		// Plaintext key material crossing a network is a key-substitution
		// vector: this is the finding.
		"http://idp.example.com/.well-known/jwks.json",
		"http://192.0.2.10/jwks.json",
		"http://[2001:db8::1]/jwks.json",
		// Host-parsing bypasses: the userinfo section and a deceptive suffix
		// must not make a remote host look local.
		"http://127.0.0.1@evil.example/jwks.json",
		"http://localhost.evil.example/jwks.json",
		"http://evil.example/127.0.0.1/jwks.json",
		// Non-HTTP transports.
		"file:///etc/passwd",
		"ftp://idp.example.com/jwks.json",
		"gopher://127.0.0.1/jwks.json",
		"//idp.example.com/jwks.json",
		"",
	}
	for _, raw := range rejected {
		_, err := validateJWKSURL(raw)
		if err == nil {
			t.Errorf("validateJWKSURL(%q) accepted an untrusted source", raw)
			continue
		}
		if strings.HasPrefix(raw, "http://") && !strings.Contains(err.Error(), "https") {
			t.Errorf("validateJWKSURL(%q) error does not name the remedy (https): %v", raw, err)
		}
	}
}

func TestFetchJWKS_AllowsLoopbackPlaintext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"keys":[]}`)
	}))
	defer srv.Close()

	body, err := FetchJWKS(nil, srv.URL)
	if err != nil {
		t.Fatalf("FetchJWKS over loopback plaintext failed: %v", err)
	}
	if string(body) != `{"keys":[]}` {
		t.Fatalf("unexpected body %q", body)
	}
}

func TestFetchJWKS_AcceptsHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"keys":[]}`)
	}))
	defer srv.Close()

	body, err := FetchJWKS(srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("FetchJWKS over https failed: %v", err)
	}
	if string(body) != `{"keys":[]}` {
		t.Fatalf("unexpected body %q", body)
	}
}

func TestFetchJWKS_RejectsPlaintextRemoteWithoutDialing(t *testing.T) {
	// A remote plaintext URL must be refused before any connection attempt:
	// the defense is the URL policy, not a failed dial.
	if _, err := FetchJWKS(nil, "http://idp.example.com/.well-known/jwks.json"); err == nil {
		t.Fatal("FetchJWKS accepted a remote plaintext source")
	} else if !strings.Contains(err.Error(), "https") {
		t.Fatalf("error does not name the remedy: %v", err)
	}
}

func TestFetchJWKS_DoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, `{"keys":[]}`)
	}))
	defer target.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer srv.Close()

	if _, err := FetchJWKS(nil, srv.URL); err == nil {
		t.Fatal("FetchJWKS followed a redirect instead of failing")
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("redirect target was fetched %d times", n)
	}
}

func TestFetchJWKS_RejectsOversizeResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("a", MaxJWKSBytes+1024))
	}))
	defer srv.Close()

	if _, err := FetchJWKS(nil, srv.URL); err == nil {
		t.Fatal("FetchJWKS accepted an oversize document")
	}
}

func TestFetchJWKS_RejectsNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "secret upstream detail", http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := FetchJWKS(nil, srv.URL)
	if err == nil {
		t.Fatal("FetchJWKS accepted a 500 response")
	}
	if strings.Contains(err.Error(), "secret upstream detail") {
		t.Fatalf("error echoed the upstream body: %v", err)
	}
}
