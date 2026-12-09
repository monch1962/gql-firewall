package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"time"

	"github.com/monch1962/gql-firewall/internal/tenant"
)

// maxRevocationRequestBytes bounds an admin revocation payload. 10k fingerprints
// occupy ~640 KB; anything larger is a mistake or an attack on the admin API.
const maxRevocationRequestBytes = 1 << 20

// maxRevocationsPerRequest bounds one call so a single request cannot fill the
// set and evict operational headroom for an incident later.
const maxRevocationsPerRequest = 10_000

// revocationStore couples the in-memory revocation set with the file it
// persists to, so revocations survive a restart.
type revocationStore struct {
	set  *tenant.RevocationSet
	path string
}

// newRevocationStore loads revocations from path (empty means in-memory only).
// A configured path that does not exist is a startup error rather than a silent
// no-op: an operator who thinks revocations are loaded must not be wrong.
func newRevocationStore(max int, path string) (*revocationStore, error) {
	set := tenant.NewRevocationSet(max, nil)
	store := &revocationStore{set: set, path: path}
	if path == "" {
		return store, nil
	}

	entries, err := tenant.LoadRevocationFile(path)
	switch {
	case err == nil:
		if err := set.Replace(entries); err != nil {
			return nil, fmt.Errorf("loading revocations from %s: %w", path, err)
		}
		log.Printf("loaded %d revoked key fingerprint(s) from %s", len(entries), path)
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("revocation file %s does not exist: create it (it may be empty) or unset --tenant-key-revocations", path)
	default:
		return nil, fmt.Errorf("loading revocations from %s: %w", path, err)
	}
	return store, nil
}

// persist writes the current set to disk; a no-op without a configured path.
func (s *revocationStore) persist() error {
	if s.path == "" {
		return nil
	}
	return tenant.SaveRevocationFile(s.path, s.set.Snapshot())
}

type revocationPayload struct {
	// Fingerprints are hex SHA-256 digests of the full key string — preferred,
	// because the raw key never crosses the admin channel.
	Fingerprints []string `json:"fingerprints"`
	// Keys are raw key strings, hashed server-side for convenience.
	Keys []string `json:"keys"`
	// TTL makes the revocation temporary (e.g. "24h"). Empty means permanent.
	TTL string `json:"ttl"`
}

func (s *revocationStore) registerRoutes(mux *http.ServeMux, token string) {
	mux.HandleFunc("/admin/revocations", requireAdminAuth(token, s.handleCollection))
	mux.HandleFunc("/admin/revocations/", requireAdminAuth(token, s.handleEntry))
}

func (s *revocationStore) handleCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		// Explicit view type: RevocationEntry has no JSON tags, and exposing Go
		// field names in an API is a leaky abstraction.
		type entryView struct {
			Fingerprint string `json:"fingerprint"`
			ExpiresAt   string `json:"expires_at,omitempty"`
		}
		entries := s.set.Snapshot()
		view := make([]entryView, 0, len(entries))
		for _, e := range entries {
			v := entryView{Fingerprint: e.Fingerprint}
			if !e.ExpiresAt.IsZero() {
				v.ExpiresAt = e.ExpiresAt.Format(time.RFC3339)
			}
			view = append(view, v)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"count":   s.set.Len(),
			"live":    s.set.Live(),
			"max":     s.set.Cap(),
			"file":    s.path,
			"entries": view,
		})
	case http.MethodPost, http.MethodPut:
		s.revoke(w, r)
	default:
		http.Error(w, `{"error": "method not allowed"}`, http.StatusMethodNotAllowed)
	}
}

func (s *revocationStore) revoke(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRevocationRequestBytes)
	var payload revocationPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, fmt.Sprintf(`{"error": "invalid JSON: %s"}`, err), http.StatusBadRequest)
		return
	}
	total := len(payload.Fingerprints) + len(payload.Keys)
	if total == 0 {
		http.Error(w, `{"error": "no fingerprints or keys supplied"}`, http.StatusBadRequest)
		return
	}
	if total > maxRevocationsPerRequest {
		http.Error(w, fmt.Sprintf(`{"error": "at most %d revocations per request"}`, maxRevocationsPerRequest), http.StatusBadRequest)
		return
	}

	var expires time.Time
	if payload.TTL != "" {
		ttl, err := time.ParseDuration(payload.TTL)
		if err != nil || ttl <= 0 {
			http.Error(w, `{"error": "ttl must be a positive duration such as \"24h\""}`, http.StatusBadRequest)
			return
		}
		expires = time.Now().Add(ttl)
	}

	fps := make([][32]byte, 0, total)
	for _, raw := range payload.Fingerprints {
		fp, err := tenant.ParseFingerprint(raw)
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error": %q}`, err.Error()), http.StatusBadRequest)
			return
		}
		fps = append(fps, fp)
	}
	for _, key := range payload.Keys {
		if key == "" {
			http.Error(w, `{"error": "empty key"}`, http.StatusBadRequest)
			return
		}
		fps = append(fps, tenant.KeyFingerprint(key))
	}

	// Validate everything before mutating anything, so a bad entry cannot leave
	// a half-applied revocation list behind.
	for _, fp := range fps {
		if err := s.set.Revoke(fp, expires); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, tenant.ErrRevocationFull) {
				status = http.StatusConflict
			}
			http.Error(w, fmt.Sprintf(`{"error": %q}`, err.Error()), status)
			return
		}
	}
	if err := s.persist(); err != nil {
		log.Printf("admin API: failed to persist revocations: %v", err)
		http.Error(w, `{"error": "revocation applied but not persisted; check server logs"}`, http.StatusInternalServerError)
		return
	}

	log.Printf("admin API: %d key fingerprint(s) revoked", len(fps))
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":  "ok",
		"revoked": len(fps),
		"count":   s.set.Len(),
		"live":    s.set.Live(),
	})
}

func (s *revocationStore) handleEntry(w http.ResponseWriter, r *http.Request) {
	fpHex := r.URL.Path[len("/admin/revocations/"):]
	if fpHex == "" {
		http.Error(w, `{"error": "fingerprint required"}`, http.StatusBadRequest)
		return
	}

	// POST /admin/revocations/reload re-reads the file, which is how removals
	// made by editing it take effect.
	if fpHex == "reload" {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error": "method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if s.path == "" {
			http.Error(w, `{"error": "no revocation file configured"}`, http.StatusBadRequest)
			return
		}
		entries, err := tenant.LoadRevocationFile(s.path)
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error": %q}`, err.Error()), http.StatusInternalServerError)
			return
		}
		if err := s.set.Replace(entries); err != nil {
			http.Error(w, fmt.Sprintf(`{"error": %q}`, err.Error()), http.StatusInternalServerError)
			return
		}
		log.Printf("admin API: revocations reloaded from %s (%d entries)", s.path, len(entries))
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{"status": "ok", "count": s.set.Len()})
		return
	}

	if r.Method != http.MethodDelete {
		http.Error(w, `{"error": "method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	fp, err := tenant.ParseFingerprint(fpHex)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error": %q}`, err.Error()), http.StatusBadRequest)
		return
	}
	if !s.set.Delete(fp) {
		http.Error(w, `{"error": "fingerprint is not revoked"}`, http.StatusNotFound)
		return
	}
	if err := s.persist(); err != nil {
		log.Printf("admin API: failed to persist revocations: %v", err)
		http.Error(w, `{"error": "revocation removed but not persisted; check server logs"}`, http.StatusInternalServerError)
		return
	}
	log.Printf("admin API: revocation removed")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"status": "ok", "count": s.set.Len()})
}
