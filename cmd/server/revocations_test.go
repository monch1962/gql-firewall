package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/monch1962/gql-firewall/internal/tenant"
)

func newTestRevocationStore(t *testing.T, max int) (*revocationStore, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "revocations.csv")
	if err := os.WriteFile(path, []byte("# empty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := newRevocationStore(max, path)
	if err != nil {
		t.Fatalf("newRevocationStore: %v", err)
	}
	return store, path
}

func revMux(store *revocationStore, token string) *http.ServeMux {
	mux := http.NewServeMux()
	store.registerRoutes(mux, token)
	return mux
}

func do(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// ── R107: per-key revocation through the admin API ────────────────────────
// Rotating a secret revokes every key signed with it. Incident response needs to
// retire a single key: revoke by fingerprint, keep the secret, and let the
// hundred other clients keep working.

func TestRevocationAPI_RevokeByFingerprint(t *testing.T) {
	store, path := newTestRevocationStore(t, 0)
	h := revMux(store, "")

	key := "v1.payload.mac"
	fp := tenant.KeyFingerprint(key)

	w := do(t, h, http.MethodPost, "/admin/revocations", `{"fingerprints":["`+hexFP(fp)+`"]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("POST status = %d, body %s", w.Code, w.Body.String())
	}
	if !store.set.Revoked(key) {
		t.Fatal("key is not revoked after the admin call")
	}

	// The revocation must reach an actual resolver, not just the store.
	res, err := tenant.ResolverFor("hmac", tenant.Options{
		Secrets: []string{"0123456789abcdef0123456789abcdef"},
		Revoked: store.set,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/graphql", nil)
	req.Header.Set("X-API-Key", key)
	if _, err := res.Resolve(req); !errors.Is(err, tenant.ErrRevokedKey) {
		t.Errorf("resolver error = %v, want ErrRevokedKey", err)
	}

	// Durable: a fresh store on the same file revokes it too.
	reloaded, err := newRevocationStore(0, path)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.set.Revoked(key) {
		t.Error("revocation did not survive a restart")
	}
}

func TestRevocationAPI_RevokeByRawKey(t *testing.T) {
	store, _ := newTestRevocationStore(t, 0)
	h := revMux(store, "")

	key := "v1.aaa.bbb"
	w := do(t, h, http.MethodPost, "/admin/revocations", `{"keys":["`+key+`"]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
	}
	if !store.set.Revoked(key) {
		t.Error("raw key was not hashed and revoked")
	}
	// The response and the file must contain the fingerprint, never the key.
	if strings.Contains(w.Body.String(), key) {
		t.Error("response echoes the raw key")
	}
	raw, err := os.ReadFile(filepath.Dir(mustPath(t, store)) + "/revocations.csv")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), key) {
		t.Error("revocation file stores the raw key")
	}
}

func mustPath(t *testing.T, s *revocationStore) string {
	t.Helper()
	return s.path
}

func hexFP(fp [32]byte) string {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range fp {
		out[i*2] = hexDigits[b>>4]
		out[i*2+1] = hexDigits[b&0x0f]
	}
	return string(out)
}

func TestRevocationAPI_TemporaryRevocation(t *testing.T) {
	store, _ := newTestRevocationStore(t, 0)
	h := revMux(store, "")

	key := "v1.aaa.ccc"
	if w := do(t, h, http.MethodPost, "/admin/revocations", `{"keys":["`+key+`"],"ttl":"1h"}`); w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
	}
	entries := store.set.Snapshot()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	d := time.Until(entries[0].ExpiresAt)
	if d <= 0 || d > time.Hour+time.Minute {
		t.Errorf("expiry in %v, want ~1h", d)
	}
	if w := do(t, h, http.MethodPost, "/admin/revocations", `{"keys":["x"],"ttl":"-5m"}`); w.Code != http.StatusBadRequest {
		t.Errorf("negative ttl status = %d, want 400", w.Code)
	}
}

func TestRevocationAPI_ListAndDelete(t *testing.T) {
	store, _ := newTestRevocationStore(t, 0)
	h := revMux(store, "")

	key := "v1.aaa.ddd"
	fpHex := hexFP(tenant.KeyFingerprint(key))
	do(t, h, http.MethodPost, "/admin/revocations", `{"keys":["`+key+`"]}`)

	w := do(t, h, http.MethodGet, "/admin/revocations", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET status = %d", w.Code)
	}
	var listed struct {
		Count   int                      `json:"count"`
		Live    int                      `json:"live"`
		Entries []map[string]interface{} `json:"entries"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decoding list: %v", err)
	}
	if listed.Count != 1 || listed.Live != 1 || len(listed.Entries) != 1 {
		t.Fatalf("list = %+v, want one entry", listed)
	}
	if _, ok := listed.Entries[0]["fingerprint"]; !ok {
		t.Errorf("entry = %v, want a snake_case fingerprint key", listed.Entries[0])
	}
	if _, leaked := listed.Entries[0]["Fingerprint"]; leaked {
		t.Error("response exposes the Go field name instead of the JSON contract")
	}

	if w := do(t, h, http.MethodDelete, "/admin/revocations/"+fpHex, ""); w.Code != http.StatusOK {
		t.Fatalf("DELETE status = %d, body %s", w.Code, w.Body.String())
	}
	if store.set.Revoked(key) {
		t.Error("key still revoked after DELETE")
	}
	if w := do(t, h, http.MethodDelete, "/admin/revocations/"+fpHex, ""); w.Code != http.StatusNotFound {
		t.Errorf("second DELETE status = %d, want 404", w.Code)
	}

	reloaded, err := newRevocationStore(0, store.path)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.set.Revoked(key) {
		t.Error("delete was not persisted")
	}
}

func TestRevocationAPI_ReloadPicksUpFileEdits(t *testing.T) {
	store, path := newTestRevocationStore(t, 0)
	h := revMux(store, "")

	do(t, h, http.MethodPost, "/admin/revocations", `{"keys":["v1.aaa.eee"]}`)
	if store.set.Len() != 1 {
		t.Fatalf("expected 1 entry, got %d", store.set.Len())
	}
	if err := os.WriteFile(path, []byte("# emptied by hand\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := do(t, h, http.MethodPost, "/admin/revocations/reload", ""); w.Code != http.StatusOK {
		t.Fatalf("reload status = %d, body %s", w.Code, w.Body.String())
	}
	if store.set.Len() != 0 {
		t.Errorf("reload left %d entries, want 0", store.set.Len())
	}
}

func TestRevocationAPI_RejectsBadInput(t *testing.T) {
	store, _ := newTestRevocationStore(t, 2)
	h := revMux(store, "")

	cases := []struct {
		name string
		body string
		want int
	}{
		{"empty payload", `{}`, http.StatusBadRequest},
		{"bad fingerprint", `{"fingerprints":["nothex"]}`, http.StatusBadRequest},
		{"bad json", `{"fingerprints":`, http.StatusBadRequest},
		{"empty key", `{"keys":[""]}`, http.StatusBadRequest},
		{"bad ttl", `{"keys":["a"],"ttl":"soon"}`, http.StatusBadRequest},
	}
	for _, c := range cases {
		if w := do(t, h, http.MethodPost, "/admin/revocations", c.body); w.Code != c.want {
			t.Errorf("%s: status = %d, want %d", c.name, w.Code, c.want)
		}
	}

	// Capacity: the third distinct fingerprint exceeds a max of 2.
	if w := do(t, h, http.MethodPost, "/admin/revocations", `{"keys":["a","b"]}`); w.Code != http.StatusOK {
		t.Fatalf("filling the set: status = %d, body %s", w.Code, w.Body.String())
	}
	if w := do(t, h, http.MethodPost, "/admin/revocations", `{"keys":["c"]}`); w.Code != http.StatusConflict {
		t.Errorf("over capacity: status = %d, want 409", w.Code)
	}
}

func TestRevocationAPI_RequiresAdminToken(t *testing.T) {
	store, _ := newTestRevocationStore(t, 0)
	h := revMux(store, "s3cret")

	if w := do(t, h, http.MethodPost, "/admin/revocations", `{"keys":["v1.x.y"]}`); w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated status = %d, want 401", w.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/admin/revocations", strings.NewReader(`{"keys":["v1.x.y"]}`))
	req.Header.Set("Authorization", "Bearer s3cret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("authenticated status = %d, want 200 (body %s)", w.Code, w.Body.String())
	}
}

// A configured revocation file that does not exist must fail startup: an
// operator who believes revocations are loaded must not be silently wrong.
func TestRevocationStore_MissingFileFailsClosed(t *testing.T) {
	_, err := newRevocationStore(0, filepath.Join(t.TempDir(), "absent.csv"))
	if err == nil {
		t.Fatal("missing revocation file accepted")
	}
	if !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("error = %v, want an existence error", err)
	}
}
