package tenant

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxRevocations bounds the set so a misbehaving admin client cannot
	// grow it without limit.
	DefaultMaxRevocations = 100_000
	// MaxRevocationFileBytes bounds what is read from disk at startup: the file
	// is operator-controlled, but a truncated or runaway file must not OOM the
	// process before it starts serving.
	MaxRevocationFileBytes = 8 << 20
)

// ErrRevocationFull is returned when the set is at capacity.
var ErrRevocationFull = errors.New("revocation set is full")

// RevocationEntry is one revoked key fingerprint. Fingerprint is the hex-encoded
// SHA-256 of the key string as presented in the X-API-Key header.
type RevocationEntry struct {
	Fingerprint string
	ExpiresAt   time.Time // zero means permanent
}

// RevocationSet holds revoked key fingerprints.
//
// Only fingerprints are stored, never keys: the set is readable through the
// admin API and must not become a credential store itself.
type RevocationSet struct {
	mu      sync.RWMutex
	now     func() time.Time
	max     int
	entries map[[sha256.Size]byte]int64 // fingerprint -> expiry unix (0 = permanent)
}

// NewRevocationSet returns an empty set holding at most max entries (<=0 uses
// DefaultMaxRevocations). now overrides the clock for tests.
func NewRevocationSet(max int, now func() time.Time) *RevocationSet {
	if max <= 0 {
		max = DefaultMaxRevocations
	}
	if now == nil {
		now = time.Now
	}
	return &RevocationSet{
		now:     now,
		max:     max,
		entries: make(map[[sha256.Size]byte]int64),
	}
}

// KeyFingerprint returns the SHA-256 of a key exactly as presented.
func KeyFingerprint(key string) [sha256.Size]byte {
	return sha256.Sum256([]byte(key))
}

// Revoked reports whether key is currently revoked. A nil set revokes nothing,
// so callers need not branch on configuration.
func (s *RevocationSet) Revoked(key string) bool {
	return s.RevokedFingerprint(KeyFingerprint(key))
}

// RevokedFingerprint reports whether a raw fingerprint is currently revoked. It
// lets callers that already hold a digest (a TLS certificate's DER hash, say)
// use the same set as keys and tokens.
func (s *RevocationSet) RevokedFingerprint(fp [sha256.Size]byte) bool {
	if s == nil || s.max == 0 {
		return false
	}
	s.mu.RLock()
	exp, ok := s.entries[fp]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	return exp == 0 || s.now().Unix() < exp
}

// Revoke adds or updates a fingerprint. An empty expiresAt revokes permanently.
func (s *RevocationSet) Revoke(fp [sha256.Size]byte, expiresAt time.Time) error {
	if s == nil {
		return errors.New("revocation set is not configured")
	}
	var exp int64
	if !expiresAt.IsZero() {
		exp = expiresAt.Unix()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.entries[fp]; !exists {
		if len(s.entries) >= s.max {
			s.sweepLocked()
			if len(s.entries) >= s.max {
				return ErrRevocationFull
			}
		}
	}
	s.entries[fp] = exp
	return nil
}

// Delete removes a fingerprint, reporting whether it was present.
func (s *RevocationSet) Delete(fp [sha256.Size]byte) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[fp]; !ok {
		return false
	}
	delete(s.entries, fp)
	return true
}

// Len returns the number of stored fingerprints (including lapsed ones, which
// are reclaimed when the set fills).
func (s *RevocationSet) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}

// Cap returns the configured maximum.
func (s *RevocationSet) Cap() int {
	if s == nil {
		return 0
	}
	return s.max
}

// Snapshot returns the entries sorted by fingerprint, for display and saving.
func (s *RevocationSet) Snapshot() []RevocationEntry {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]RevocationEntry, 0, len(s.entries))
	for fp, exp := range s.entries {
		e := RevocationEntry{Fingerprint: hex.EncodeToString(fp[:])}
		if exp != 0 {
			e.ExpiresAt = time.Unix(exp, 0).UTC()
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Fingerprint < out[j].Fingerprint })
	return out
}

// Replace swaps the whole set for entries, which is how a file reload takes
// effect (removals included).
func (s *RevocationSet) Replace(entries []RevocationEntry) error {
	if s == nil {
		return errors.New("revocation set is not configured")
	}
	if len(entries) > s.max {
		return ErrRevocationFull
	}
	next := make(map[[sha256.Size]byte]int64, len(entries))
	for _, e := range entries {
		fp, err := ParseFingerprint(e.Fingerprint)
		if err != nil {
			return err
		}
		var exp int64
		if !e.ExpiresAt.IsZero() {
			exp = e.ExpiresAt.Unix()
		}
		next[fp] = exp
	}
	s.mu.Lock()
	s.entries = next
	s.mu.Unlock()
	return nil
}

// Read returns the number of live (unexpired) entries. Used by the admin API.
func (s *RevocationSet) Live() int {
	if s == nil {
		return 0
	}
	now := s.now().Unix()
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, exp := range s.entries {
		if exp == 0 || now < exp {
			n++
		}
	}
	return n
}

// sweepLocked drops lapsed entries. Called with the write lock held.
func (s *RevocationSet) sweepLocked() {
	now := s.now().Unix()
	for fp, exp := range s.entries {
		if exp != 0 && now >= exp {
			delete(s.entries, fp)
		}
	}
}

func ParseFingerprint(s string) ([sha256.Size]byte, error) {
	var fp [sha256.Size]byte
	if len(s) != hex.EncodedLen(sha256.Size) {
		return fp, fmt.Errorf("fingerprint %q must be %d hex characters", s, hex.EncodedLen(sha256.Size))
	}
	if _, err := hex.Decode(fp[:], []byte(s)); err != nil {
		return fp, fmt.Errorf("fingerprint %q is not hex: %w", s, err)
	}
	return fp, nil
}

// ParseRevocations reads "<hex-fingerprint>[,<unix-expiry>]" lines. Blank lines
// and lines starting with '#' are ignored.
func ParseRevocations(r io.Reader) ([]RevocationEntry, error) {
	var (
		out    []RevocationEntry
		lineNo int
	)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4096)
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ",")
		if len(fields) > 2 {
			return nil, fmt.Errorf("line %d: expected at most 2 fields, got %d", lineNo, len(fields))
		}
		fpHex := strings.ToLower(strings.TrimSpace(fields[0]))
		if _, err := ParseFingerprint(fpHex); err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		e := RevocationEntry{Fingerprint: fpHex}
		if len(fields) == 2 {
			raw := strings.TrimSpace(fields[1])
			if raw == "" {
				return nil, fmt.Errorf("line %d: empty expiry", lineNo)
			}
			unix, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("line %d: expiry %q is not a unix timestamp", lineNo, raw)
			}
			e.ExpiresAt = time.Unix(unix, 0).UTC()
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading revocations: %w", err)
	}
	return out, nil
}

// LoadRevocationFile reads a revocation file. A missing file is an error: a
// typo must not silently leave the firewall with no revocations.
func LoadRevocationFile(path string) ([]RevocationEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseRevocations(io.LimitReader(f, MaxRevocationFileBytes))
}

// SaveRevocationFile writes entries atomically (temp file + rename) with mode
// 0600 so the list is not world-readable.
func SaveRevocationFile(path string, entries []RevocationEntry) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".revocations-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}

	w := bufio.NewWriter(tmp)
	fmt.Fprintln(w, "# Revoked tenant key fingerprints (SHA-256 of the X-API-Key value).")
	fmt.Fprintln(w, "# Format: <hex-fingerprint>[,<unix-expiry>] — no expiry means permanent.")
	sorted := append([]RevocationEntry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Fingerprint < sorted[j].Fingerprint })
	for _, e := range sorted {
		if e.Fingerprint == "" {
			continue
		}
		if e.ExpiresAt.IsZero() {
			fmt.Fprintln(w, e.Fingerprint)
			continue
		}
		fmt.Fprintf(w, "%s,%d\n", e.Fingerprint, e.ExpiresAt.Unix())
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
