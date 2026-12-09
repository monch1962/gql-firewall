package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJWKSReloadHandler(t *testing.T) {
	var called int
	ok := func() error { called++; return nil }
	h := jwksReloadHandler("", ok)

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/admin/jwks/reload", nil))
	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (body %s)", w.Code, w.Body.String())
	}
	if called != 1 {
		t.Errorf("refresh called %d times, want 1", called)
	}

	if w := httptest.NewRecorder(); true {
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/jwks/reload", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET status = %d, want 405", w.Code)
		}
	}
}

// A failed reload must report the problem without implying that verification is
// broken: the previous key set is still in force.
func TestJWKSReloadHandler_FailureIs502(t *testing.T) {
	h := jwksReloadHandler("", func() error { return errors.New("issuer unreachable") })
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/admin/jwks/reload", nil))
	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", w.Code)
	}
	if !strings.Contains(w.Body.String(), "issuer unreachable") {
		t.Errorf("body = %q, want the underlying error", w.Body.String())
	}
}

func TestJWKSReloadHandler_RequiresToken(t *testing.T) {
	h := jwksReloadHandler("s3cret", func() error { return nil })

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/admin/jwks/reload", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated status = %d, want 401", w.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/admin/jwks/reload", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("authenticated status = %d, want 200", w.Code)
	}
}
