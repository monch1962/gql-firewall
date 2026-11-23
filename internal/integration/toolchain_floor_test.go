package integration

import (
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// Not in CAPEC: toolchain/dependency downgrade that silently reintroduces
// fixed standard-library denial-of-service vectors (GO-2026-6603 … GO-2026-6859).
//
// The sidecar terminates HTTP/1.1 and HTTP/2 and proxies to the upstream, so a
// stdlib net/http regression is a first-class attack surface for this project:
// the go1.25 line is out of support and carries 10 reachable advisories
// (HPACK encoder race crash, HTTP/2 trailer memory exhaustion, MIME header
// memory-limit bypass, CONNECT desynchronization, and related flow-control
// abuse). GO-2026-6859 (go1.26.11) adds another: a data race in the
// MaxBytesReader header path lets a client crash the HTTP/1 server — the exact
// primitive this proxy relies on to bound request bodies. Pinning the build
// back to a vulnerable toolchain would silently reopen all of them, so the
// floor is asserted in CI rather than left to code review.
func TestBuild_ToolchainAtLeastNetHTTPSecurityFloor(t *testing.T) {
	// Lowest release that fixes every stdlib advisory govulncheck reported:
	// go1.26.11 (net/http MaxBytesReader header race, GO-2026-6859).
	const (
		floorMajor = 1
		floorMinor = 26
		floorPatch = 11
	)

	got := runtime.Version()
	major, minor, patch, ok := parseGoVersion(got)
	if !ok {
		t.Fatalf("cannot parse toolchain version %q", got)
	}
	if major != floorMajor {
		if major < floorMajor {
			t.Fatalf("toolchain %q predates the security floor go%d.%d.%d", got, floorMajor, floorMinor, floorPatch)
		}
		return // newer major line is acceptable
	}
	if minor < floorMinor || (minor == floorMinor && patch < floorPatch) {
		t.Fatalf("toolchain %q is below the security floor go%d.%d.%d: "+
			"stdlib advisories GO-2026-6603..6809 (net/http DoS, x509 trust) are reachable",
			got, floorMajor, floorMinor, floorPatch)
	}
}

// TestBuild_GoModToolchainPinnedToSecurityFloor guards the other half of the
// contract: the local runtime can be modern while go.mod still pins a
// vulnerable toolchain, which would downgrade CI and container builds.
func TestBuild_GoModToolchainPinnedToSecurityFloor(t *testing.T) {
	const floor = "go1.26.11"

	raw, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	m := regexp.MustCompile(`(?m)^toolchain\s+(\S+)\s*$`).FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatalf("go.mod has no toolchain directive; the vulnerable-toolchain floor is unenforced")
	}
	pinned := m[1]
	pm, pn, pp, ok := parseGoVersion(pinned)
	fm, fn, fp, okFloor := parseGoVersion(floor)
	if !ok || !okFloor {
		t.Fatalf("cannot parse toolchain directive %q", pinned)
	}
	if pm < fm || (pm == fm && (pn < fn || (pn == fn && pp < fp))) {
		t.Fatalf("go.mod pins toolchain %q, below security floor %q", pinned, floor)
	}
}

// Not in CAPEC: documentation drift from the asserted toolchain security floor.
// The README states the minimum Go version a builder must use; if that drifts
// below the go.mod pin it invites a build with GO-2026-6859 (net/http
// MaxBytesReader header race) — the exact primitive this proxy relies on to
// bound request bodies. A pin nobody re-reads is how the downgrade returns.
func TestBuild_ReadmeToolchainFloorIsNotBelowPin(t *testing.T) {
	modRaw, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	m := regexp.MustCompile(`(?m)^toolchain\s+(\S+)\s*$`).FindStringSubmatch(string(modRaw))
	if m == nil {
		t.Fatalf("go.mod has no toolchain directive; the vulnerable-toolchain floor is unenforced")
	}
	pinned := m[1]
	pm, pn, pp, ok := parseGoVersion(pinned)
	if !ok {
		t.Fatalf("cannot parse toolchain directive %q", pinned)
	}

	readmeRaw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	rm := regexp.MustCompile(`(?m)^-\s*Go\s+(\d+\.\d+\.\d+)\+`).FindStringSubmatch(string(readmeRaw))
	if rm == nil {
		t.Fatalf("README prerequisites state no minimum Go version (- Go X.Y.Z+)")
	}
	advertised := rm[1]
	am, an, ap, okA := parseGoVersion(advertised)
	if !okA {
		t.Fatalf("cannot parse README Go version %q", advertised)
	}
	if am < pm || (am == pm && (an < pn || (an == pn && ap < pp))) {
		t.Fatalf("README advertises Go %s+ but go.mod pins %s: a build at the advertised floor "+
			"reintroduces the stdlib advisories the pin exists to exclude", advertised, pinned)
	}
}

func parseGoVersion(v string) (major, minor, patch int, ok bool) {
	v = strings.TrimPrefix(v, "go")
	if i := strings.IndexFunc(v, func(r rune) bool {
		return !(r >= '0' && r <= '9') && r != '.'
	}); i >= 0 { // drop suffixes like "rc1", "X:y" (gccgo)
		v = v[:i]
	}
	parts := strings.Split(strings.Trim(v, "."), ".")
	if len(parts) < 2 {
		return 0, 0, 0, false
	}
	nums := make([]int, 3)
	for i := 0; i < len(parts) && i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return 0, 0, 0, false
		}
		nums[i] = n
	}
	return nums[0], nums[1], nums[2], true
}
