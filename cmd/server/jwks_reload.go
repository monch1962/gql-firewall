package main

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// jwksReloadHandler forces an immediate JWKS refresh, so an IdP rotation can be
// picked up without waiting for the next interval (or without a restart).
func jwksReloadHandler(token string, refresh func() error) http.HandlerFunc {
	return requireAdminAuth(token, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error": "method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if err := refresh(); err != nil {
			// The previous key set is still in force, so this is a fetch/parse
			// problem rather than a verification outage.
			http.Error(w, fmt.Sprintf(`{"error": %q}`, err.Error()), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
}
