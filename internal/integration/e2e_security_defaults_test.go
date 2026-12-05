package integration

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/monch1962/gql-firewall/internal/opa"
	"github.com/monch1962/gql-firewall/internal/proxy"
)

// ── R105: alias-based bypass of name-matched policy rules ────────────────
// CAPEC-676: `s:__schema` resolves the same introspection field as
// `__schema`, but the deny rule matches the string in field_paths. An alias
// therefore defeated both the introspection deny and the field blocklist.
// Proven live before the fix: aliased __schema/__type/user.password all
// forwarded 200 with the upstream called, while the unaliased forms returned 403.

func newE2EServer(t *testing.T, params map[string]interface{}) (*httptest.Server, *int) {
	t.Helper()
	calls := 0
	up := testUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":{"ok":true}}`))
	})
	t.Cleanup(up.Close)
	store := opa.NewDataStore()
	store.SetParams(params)
	eval := newEmbeddedEval(t, store.GetParams())
	h := proxy.MustNew(up.URL, &downstreamProxiedEval{eval: eval, store: store})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestAttack_AliasedIntrospectionBlockedEndToEnd(t *testing.T) {
	srv, calls := newE2EServer(t, map[string]interface{}{
		"depth_limit": 10.0, "max_field_count": 100.0, "cost_budget": 1000.0,
	})
	for _, q := range []string{
		`{ __schema { types { name } } }`,
		`{ s:__schema { types { name } } }`,
		`{ t:__type(name: "Query") { name } }`,
		`{ viewer { s:__schema { types { name } } } }`,
	} {
		resp := postGraphQL(t, srv.URL, q)
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("query %q: expected 403, got %d: %s", q, resp.StatusCode, body)
		}
	}
	if *calls != 0 {
		t.Errorf("expected upstream never called, got %d calls", *calls)
	}
}

func TestAttack_AliasedBlocklistedFieldBlockedEndToEnd(t *testing.T) {
	srv, calls := newE2EServer(t, map[string]interface{}{
		"depth_limit": 10.0, "max_field_count": 100.0, "cost_budget": 1000.0,
		"field_blocklist": []interface{}{"user.password", "user.ssn"},
	})
	resp := postGraphQL(t, srv.URL, `{ u:user { p:password } }`)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("expected 403 for aliased blocklisted field, got %d: %s", resp.StatusCode, body)
	}
	if *calls != 0 {
		t.Errorf("expected upstream never called, got %d calls", *calls)
	}
}

// TestAttack_DefaultLimitsApplyWithoutParams pins the secure-default contract:
// embedded mode with no --opa-params must still enforce the documented limits.
// Proven live before the fix: depth-500 and 200-alias queries forwarded 200
// because every shape rule read input.params.<key> and the map was empty.
func TestAttack_DefaultLimitsApplyWithoutParams(t *testing.T) {
	srv, calls := newE2EServer(t, map[string]interface{}{})

	cases := []struct {
		name string
		q    string
	}{
		{"depth-over-default", "{" + strings.Repeat("a{", 50) + "b" + strings.Repeat("}", 51)},
		{"field-count-over-default", "{" + strings.Repeat("f:hello ", 150) + "}"},
	}
	for _, c := range cases {
		resp := postGraphQL(t, srv.URL, c.q)
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: expected 403 with default limits, got %d: %s", c.name, resp.StatusCode, body)
		}
	}
	if *calls != 0 {
		t.Errorf("expected upstream never called, got %d calls", *calls)
	}

	// Mirror: the defaults must not block ordinary traffic.
	resp := postGraphQL(t, srv.URL, `{ hello }`)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected plain query forwarded, got %d: %s", resp.StatusCode, body)
	}
	if *calls != 1 {
		t.Errorf("expected exactly 1 upstream call for the control query, got %d", *calls)
	}
}
