package tenant

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/monch1962/gql-firewall/internal/metrics"
)

// ── R111 follow-on: the key gauge must not lie at startup ─────────────────
// JWKSKeys was only written inside RecordJWKSRefresh, i.e. on a refresh. A
// deployment with --jwt-jwks-refresh=0 (documented as "keep the key set fixed")
// therefore published gql_firewall_jwks_keys 0 forever while one key was loaded
// — the metric that answers "are my trust anchors loaded?" answered "no", which
// reads as a broken verifier and hides a genuinely empty key set.
func TestJWKS_KeyGaugeSetAtStartup(t *testing.T) {
	metrics.JWKSKeys.Set(999) // sentinel: proves the constructor wrote it

	key := newRS256Key(t, "gauge-1")
	res, err := ResolverFor("jwt", Options{
		JWKS: key.jwks,
		Now:  func() time.Time { return time.Unix(1_700_000_000, 0) },
	})
	if err != nil {
		t.Fatalf("ResolverFor(jwt) failed: %v", err)
	}
	jwtResolver, ok := res.(*JWTResolver)
	if !ok {
		t.Fatalf("expected *JWTResolver, got %T", res)
	}
	if got, want := testutil.ToFloat64(metrics.JWKSKeys), float64(jwtResolver.KeyCount()); got != want {
		t.Fatalf("gql_firewall_jwks_keys = %v, want %v (loaded keys)", got, want)
	}
	if testutil.ToFloat64(metrics.JWKSKeys) != 1 {
		t.Fatalf("gauge should report the single loaded key, got %v", testutil.ToFloat64(metrics.JWKSKeys))
	}
}
