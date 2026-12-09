package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/monch1962/gql-firewall/internal/metrics"
	"github.com/monch1962/gql-firewall/internal/tenant"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// ── R107: a revoked key is refused at the HTTP boundary ───────────────────
func TestAttack_RevokedKeyIs401(t *testing.T) {
	upstreamCalls := 0
	up := testUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		w.WriteHeader(http.StatusOK)
	})
	defer up.Close()

	ev := &captureEval{}
	h := MustNew(up.URL, ev)

	set := tenant.NewRevocationSet(0, nil)
	key, err := tenant.IssueKey("acme", []string{hmacTestSecret}, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Revoke(tenant.KeyFingerprint(key), time.Time{}); err != nil {
		t.Fatal(err)
	}
	res, err := tenant.ResolverFor("hmac", tenant.Options{
		Secrets: []string{hmacTestSecret},
		Revoked: set,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.TenantResolver = res

	req := httptest.NewRequest("POST", "/graphql", gql("{ hello }"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", key)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
	if len(ev.calls) != 0 {
		t.Errorf("evaluator ran for a revoked key")
	}
	if upstreamCalls != 0 {
		t.Errorf("revoked key reached the upstream")
	}
	if got := testutil.ToFloat64(metrics.TenantIdentity.WithLabelValues(string(tenant.SourceHMAC), "revoked")); got < 1 {
		t.Errorf("tenant_identity_total{hmac,revoked} = %v, want >= 1 — revocation must be observable", got)
	}
}
