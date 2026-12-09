package tenant

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ── R109: JWKS rotation without a restart ─────────────────────────────────
// A JWKS loaded once at startup means every IdP key rotation needs a sidecar
// restart. Refreshing in the background makes rotation seamless — but a refresh
// must never be able to weaken the verifier: a failed fetch, or a document that
// parses into an unusable set, has to leave the previous keys in force.

func countingSource(docs ...[]byte) (func() ([]byte, error), *atomic.Int64) {
	var calls atomic.Int64
	var mu sync.Mutex
	return func() ([]byte, error) {
		n := calls.Add(1)
		mu.Lock()
		defer mu.Unlock()
		if int(n) > len(docs) {
			return docs[len(docs)-1], nil
		}
		return docs[n-1], nil
	}, &calls
}

func TestJWKS_RefreshSwapsKeys(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	oldKey := newRS256Key(t, "old-1")
	newKey := newRS256Key(t, "new-1")

	src, calls := countingSource(newKey.jwks)
	res, err := ResolverFor("jwt", Options{JWKS: oldKey.jwks, JWKSSource: src, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	r := res.(*JWTResolver)

	oldToken := signJWT(t, oldKey.priv, oldKey.alg, oldKey.kid, jwtClaims(now, "acme"))
	newToken := signJWT(t, newKey.priv, newKey.alg, newKey.kid, jwtClaims(now, "acme"))

	if _, err := r.Resolve(bearerReq(oldToken)); err != nil {
		t.Fatalf("initial key rejected: %v", err)
	}
	if _, err := r.Resolve(bearerReq(newToken)); err == nil {
		t.Fatal("unpublished key accepted before the refresh")
	}

	if err := r.Refresh(); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if calls.Load() != 1 {
		t.Errorf("source called %d times, want 1", calls.Load())
	}

	// After the swap the retired key must stop working: that is the point of
	// rotation, and the reason a stale key set is a security problem.
	if _, err := r.Resolve(bearerReq(oldToken)); err == nil {
		t.Error("retired key still accepted after refresh")
	}
	if _, err := r.Resolve(bearerReq(newToken)); err != nil {
		t.Errorf("new key rejected after refresh: %v", err)
	}
}

func TestJWKS_RefreshFailureKeepsPreviousKeys(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	token := signJWT(t, key.priv, key.alg, key.kid, jwtClaims(now, "acme"))

	failures := []func() ([]byte, error){
		func() ([]byte, error) { return nil, errors.New("issuer unreachable") },
		func() ([]byte, error) { return []byte(`{"keys":[]}`), nil },              // empty set
		func() ([]byte, error) { return []byte(`{"keys":[{"kty":"oct"}]}`), nil }, // unusable
		func() ([]byte, error) { return []byte(`{`), nil },                        // malformed
	}
	for i, src := range failures {
		res, err := ResolverFor("jwt", Options{JWKS: key.jwks, JWKSSource: src, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		r := res.(*JWTResolver)
		if err := r.Refresh(); err == nil {
			t.Errorf("case %d: refresh reported success for an unusable document", i)
		}
		if _, err := r.Resolve(bearerReq(token)); err != nil {
			t.Errorf("case %d: valid token rejected after a failed refresh: %v", i, err)
		}
		if r.KeyCount() != 1 {
			t.Errorf("case %d: key count = %d, want the previous 1", i, r.KeyCount())
		}
	}
}

func TestJWKS_RefreshWithoutSource(t *testing.T) {
	key := newRS256Key(t, "rsa-1")
	res, err := ResolverFor("jwt", Options{JWKS: key.jwks})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.(*JWTResolver).Refresh(); err == nil {
		t.Error("refresh succeeded with no configured source")
	}
}

// The hot path reads the key set through an atomic pointer: a swap during
// verification must never produce a torn read or a data race.
func TestJWKS_ConcurrentRefreshAndVerify(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	src, _ := countingSource(key.jwks)
	res, err := ResolverFor("jwt", Options{JWKS: key.jwks, JWKSSource: src, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	r := res.(*JWTResolver)
	token := signJWT(t, key.priv, key.alg, key.kid, jwtClaims(now, "acme"))

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if _, err := r.Resolve(bearerReq(token)); err != nil {
						t.Errorf("valid token rejected during refresh: %v", err)
						return
					}
				}
			}
		}()
	}
	for range 20 {
		if err := r.Refresh(); err != nil {
			t.Fatalf("Refresh: %v", err)
		}
	}
	close(stop)
	wg.Wait()
}

func TestJWKS_AutoRefreshLoop(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	src, calls := countingSource(key.jwks)
	res, err := ResolverFor("jwt", Options{JWKS: key.jwks, JWKSSource: src, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	r := res.(*JWTResolver)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.StartAutoRefresh(ctx, 20*time.Millisecond)
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("auto-refresh loop did not stop when its context was cancelled")
	}
	if got := calls.Load(); got < 3 {
		t.Errorf("source called %d times, want at least 3", got)
	}
	// A zero or negative interval disables the loop instead of spinning.
	r.StartAutoRefresh(context.Background(), 0)
}

// A JWKS refresh endpoint must not be able to swap in a set for a different
// key type and leave the resolver accepting nothing: LoadJWKS enforces the same
// rules on refresh as at startup.
func TestJWKS_RefreshEnforcesStartupRules(t *testing.T) {
	key := newRS256Key(t, "rsa-1")
	weak := []byte(fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"weak","n":%q,"e":"AQAB"}]}`,
		b64([]byte{0x01, 0x02, 0x03})))
	src, _ := countingSource(weak)
	res, err := ResolverFor("jwt", Options{JWKS: key.jwks, JWKSSource: src})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.(*JWTResolver).Refresh(); err == nil {
		t.Error("refresh accepted a 24-bit RSA key")
	}
}
