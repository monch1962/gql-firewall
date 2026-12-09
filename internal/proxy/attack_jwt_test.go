package proxy

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/monch1962/gql-firewall/internal/metrics"
	"github.com/monch1962/gql-firewall/internal/tenant"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// jwtWireJWKS is a real 2048-bit key set; a hand-written short modulus would be
// rejected by the loader's key-strength floor (as it should be).
var jwtWireJWKS = sync.OnceValue(func() []byte {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return []byte(fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"k1","n":%q,"e":%q}]}`,
		base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
		base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())))
})

// ── R108: JWT mode at the HTTP boundary ───────────────────────────────────
// The wire behaviour of tenant mode jwt: an unverifiable token is refused before
// the policy engine and the upstream, on every request shape.

func jwtTestResolver(t *testing.T, jwks []byte) tenant.Resolver {
	t.Helper()
	r, err := tenant.ResolverFor("jwt", tenant.Options{JWKS: jwks})
	if err != nil {
		t.Fatalf("ResolverFor(jwt): %v", err)
	}
	return r
}

// A token with alg=none is the cheapest forgery to attempt: no key material
// needed, so every deployment must reject it.
func TestAttack_JWTAlgNoneIs401(t *testing.T) {
	upstreamCalls := 0
	up := testUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		w.WriteHeader(http.StatusOK)
	})
	defer up.Close()

	ev := &captureEval{}
	h := MustNew(up.URL, ev)
	h.TenantResolver = jwtTestResolver(t, jwtWireJWKS())

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"tenant_id":"acme","exp":9999999999}`))
	token := header + "." + payload + "."

	req := httptest.NewRequest("POST", "/graphql", gql("{ hello }"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
	if len(ev.calls) != 0 {
		t.Errorf("policy engine ran for an unsigned token")
	}
	if upstreamCalls != 0 {
		t.Errorf("unsigned token reached the upstream")
	}
	if got := testutil.ToFloat64(metrics.TenantIdentity.WithLabelValues(string(tenant.SourceJWT), "invalid")); got < 1 {
		t.Errorf("tenant_identity_total{jwt,invalid} = %v, want >= 1", got)
	}
}

// The batch envelope must not bypass JWT verification either.
func TestAttack_JWTBatchIs401(t *testing.T) {
	up := testUpstream(t, func(w http.ResponseWriter, r *http.Request) { t.Error("upstream should not be reached") })
	defer up.Close()

	h := MustNew(up.URL, passEval)
	h.TenantResolver = jwtTestResolver(t, jwtWireJWKS())

	body, err := json.Marshal([]graphQLBody{{Query: "{ hello }"}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/graphql", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer not.a.jwt")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}
