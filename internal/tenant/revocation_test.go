package tenant

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const revSecret = "0123456789abcdef0123456789abcdef"

func revSet(t *testing.T, max int, now time.Time) *RevocationSet {
	t.Helper()
	return NewRevocationSet(max, func() time.Time { return now })
}

func hmacResolverWithRevocations(t *testing.T, set *RevocationSet, opts Options) *HMACResolver {
	t.Helper()
	opts.Secrets = []string{revSecret}
	opts.Revoked = set
	r, err := ResolverFor("hmac", opts)
	if err != nil {
		t.Fatalf("ResolverFor(hmac): %v", err)
	}
	return r.(*HMACResolver)
}

// ── R107: per-key revocation ──────────────────────────────────────────────
// Rotating a secret revokes every key signed with it. Incident response needs
// the narrower tool: retire one key while its siblings keep working.

func TestRevocation_RevokedKeyRejected(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key, err := IssueKey("acme", []string{revSecret}, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	sibling, _ := IssueKey("acme", []string{revSecret}, time.Hour, now)

	set := revSet(t, 0, now)
	if err := set.Revoke(KeyFingerprint(key), time.Time{}); err != nil {
		t.Fatalf("Revoke: %v", err)
	}

	h := hmacResolverWithRevocations(t, set, Options{Now: func() time.Time { return now }})
	_, err = h.Resolve(hmacReq(key))
	if !errors.Is(err, ErrRevokedKey) {
		t.Fatalf("error = %v, want ErrRevokedKey — a revoked key must not authenticate", err)
	}

	// The sibling key signed with the same secret must still work.
	id, err := h.Resolve(hmacReq(sibling))
	if err != nil {
		t.Fatalf("sibling key rejected: %v", err)
	}
	if id.TenantID != "acme" || id.Source != SourceHMAC {
		t.Errorf("identity = %+v, want acme/hmac", id)
	}
}

// A revocation is checked before the MAC: a key is refused even while its
// secret is still configured, so emergency revocation does not need a rotation.
func TestRevocation_CheckedBeforeSignature(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key, _ := IssueKey("acme", []string{revSecret}, time.Hour, now)

	set := revSet(t, 0, now)
	_ = set.Revoke(KeyFingerprint(key), time.Time{})

	h := hmacResolverWithRevocations(t, set, Options{Now: func() time.Time { return now }})
	// Corrupt the MAC too: revocation must be the reported reason.
	corrupt := key[:len(key)-4] + "AAAA"
	if _, err := h.Resolve(hmacReq(corrupt)); err == nil {
		t.Fatal("corrupt key accepted")
	}
	if _, err := h.Resolve(hmacReq(key)); !errors.Is(err, ErrRevokedKey) {
		t.Errorf("error = %v, want ErrRevokedKey", err)
	}
}

func TestRevocation_TemporaryRevocationLapses(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	clock := now
	key, _ := IssueKey("acme", []string{revSecret}, 24*time.Hour, now)

	set := NewRevocationSet(0, func() time.Time { return clock })
	if err := set.Revoke(KeyFingerprint(key), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	during := hmacResolverWithRevocations(t, set, Options{Now: func() time.Time { return clock }})
	if _, err := during.Resolve(hmacReq(key)); !errors.Is(err, ErrRevokedKey) {
		t.Fatalf("key not revoked inside the window: %v", err)
	}

	// Move the shared clock one second past the revocation window.
	clock = now.Add(time.Hour + time.Second)
	after := hmacResolverWithRevocations(t, set, Options{Now: func() time.Time { return clock }})
	if _, err := after.Resolve(hmacReq(key)); err != nil {
		t.Errorf("revocation did not lapse: %v", err)
	}
}

// Every issued key must be unique, otherwise revoking "one key" silently
// revokes every key issued for that tenant in the same second.
func TestIssueKey_UniquePerIssue(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	a, err := IssueKey("acme", []string{revSecret}, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := IssueKey("acme", []string{revSecret}, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two keys issued for the same tenant in the same second are identical — they cannot be revoked independently")
	}

	set := revSet(t, 0, now)
	_ = set.Revoke(KeyFingerprint(a), time.Time{})
	h := hmacResolverWithRevocations(t, set, Options{Now: func() time.Time { return now }})
	if _, err := h.Resolve(hmacReq(a)); !errors.Is(err, ErrRevokedKey) {
		t.Errorf("revoked key accepted: %v", err)
	}
	if id, err := h.Resolve(hmacReq(b)); err != nil || id.TenantID != "acme" {
		t.Errorf("second key rejected when only the first was revoked: %v", err)
	}
}

func TestRevocation_UnsignedKeyAlsoRevocable(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	set := revSet(t, 0, now)
	_ = set.Revoke(KeyFingerprint("acme_secret"), time.Time{})

	h := hmacResolverWithRevocations(t, set, Options{AllowUnsigned: true, Now: func() time.Time { return now }})
	_, err := h.Resolve(hmacReq("acme_secret"))
	if !errors.Is(err, ErrRevokedKey) {
		t.Fatalf("error = %v, want ErrRevokedKey for a revoked unsigned key", err)
	}
	if id, _ := h.Resolve(hmacReq("acme_secret")); id.Source != SourceHeader {
		t.Errorf("source = %q, want header so telemetry attributes it", id.Source)
	}
}

func TestRevocation_Bounded(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	set := revSet(t, 2, now)
	for i := range 2 {
		if err := set.Revoke(KeyFingerprint(string(rune('a'+i))), time.Time{}); err != nil {
			t.Fatalf("Revoke %d: %v", i, err)
		}
	}
	if err := set.Revoke(KeyFingerprint("third"), time.Time{}); !errors.Is(err, ErrRevocationFull) {
		t.Errorf("error = %v, want ErrRevocationFull — the set must stay bounded", err)
	}
	// Re-revoking an existing fingerprint updates it rather than consuming a slot.
	if err := set.Revoke(KeyFingerprint("a"), time.Time{}); err != nil {
		t.Errorf("re-revoking an existing key failed: %v", err)
	}
}

func TestRevocation_Delete(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	set := revSet(t, 0, now)
	fp := KeyFingerprint("k")
	_ = set.Revoke(fp, time.Time{})
	if !set.Delete(fp) {
		t.Fatal("Delete reported no such entry")
	}
	if set.Revoked("k") {
		t.Error("key still revoked after Delete")
	}
	if set.Delete(fp) {
		t.Error("second Delete reported success")
	}
}

// ── revocation file: durable across restarts ──────────────────────────────
func TestParseRevocations(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	in := "# comment\n\n" + fp + "\n" + strings.Repeat("cd", 32) + ",1800000000\n  \n"
	entries, err := ParseRevocations(bytes.NewReader([]byte(in)))
	if err != nil {
		t.Fatalf("ParseRevocations: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("parsed %d entries, want 2", len(entries))
	}
	if entries[0].Fingerprint != fp || !entries[0].ExpiresAt.IsZero() {
		t.Errorf("entry 0 = %+v, want permanent %s", entries[0], fp)
	}
	if entries[1].ExpiresAt.Unix() != 1_800_000_000 {
		t.Errorf("entry 1 expiry = %v, want 1800000000", entries[1].ExpiresAt.Unix())
	}
}

func TestParseRevocations_RejectsGarbage(t *testing.T) {
	cases := map[string]string{
		"short hash":     "abc\n",
		"non-hex":        strings.Repeat("zz", 32) + "\n",
		"bad expiry":     strings.Repeat("ab", 32) + ",later\n",
		"extra field":    strings.Repeat("ab", 32) + ",1800000000,extra\n",
		"trailing comma": strings.Repeat("ab", 32) + ",\n",
	}
	for name, in := range cases {
		if _, err := ParseRevocations(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted %q", name, in)
		}
	}
}

func TestRevocationFile_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "revocations.csv")
	now := time.Unix(1_700_000_000, 0)

	set := revSet(t, 0, now)
	_ = set.Revoke(KeyFingerprint("permanent"), time.Time{})
	_ = set.Revoke(KeyFingerprint("temporary"), now.Add(time.Hour))

	if err := SaveRevocationFile(path, set.Snapshot()); err != nil {
		t.Fatalf("SaveRevocationFile: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("file mode = %o, want 600 — a revocation list should not be world-readable", perm)
	}

	entries, err := LoadRevocationFile(path)
	if err != nil {
		t.Fatalf("LoadRevocationFile: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("loaded %d entries, want 2", len(entries))
	}

	reloaded := revSet(t, 0, now)
	if err := reloaded.Replace(entries); err != nil {
		t.Fatal(err)
	}
	if !reloaded.Revoked("permanent") || !reloaded.Revoked("temporary") {
		t.Error("revocations did not survive a save/load round trip")
	}
}

func TestRevocationFile_ReplaceRemovesStaleEntries(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	set := revSet(t, 0, now)
	_ = set.Revoke(KeyFingerprint("old"), time.Time{})

	keep := KeyFingerprint("keep")
	if err := set.Replace([]RevocationEntry{{Fingerprint: hex.EncodeToString(keep[:])}}); err != nil {
		t.Fatal(err)
	}
	if set.Revoked("old") {
		t.Error("Replace did not drop the entry that was removed from the file")
	}
	if !set.Revoked("keep") {
		t.Error("Replace dropped a current entry")
	}
}

func TestKeyFingerprint_StableAndDistinct(t *testing.T) {
	a := KeyFingerprint("v1.aaa.bbb")
	if a != KeyFingerprint("v1.aaa.bbb") {
		t.Error("fingerprint is not stable")
	}
	if a == KeyFingerprint("v1.aaa.bbz") {
		t.Error("different keys share a fingerprint")
	}
	if a != sha256.Sum256([]byte("v1.aaa.bbb")) {
		t.Error("fingerprint is not SHA-256 of the key string")
	}
}

func TestRevocation_EmptySetIsNilSafe(t *testing.T) {
	var set *RevocationSet
	if set.Revoked("anything") {
		t.Error("nil set reported a revocation")
	}
}
