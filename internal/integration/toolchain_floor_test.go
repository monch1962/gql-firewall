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
	const floor = "go1.26.11"

	got := runtime.Version()
	major, minor, patch, ok := parseGoVersion(got)
	if !ok {
		t.Fatalf("cannot parse toolchain version %q", got)
	}
	fm, fn, fp, _ := parseGoVersion(floor)
	if major != fm {
		if major < fm {
			t.Fatalf("toolchain %q predates the security floor %s", got, floor)
		}
		return // newer major line is acceptable
	}
	if minor < fn || (minor == fn && patch < fp) {
		t.Fatalf("toolchain %q is below the security floor %s: "+
			"stdlib advisories GO-2026-6603..6809 (net/http DoS, x509 trust) are reachable",
			got, floor)
	}
}

// TestBuild_GoModToolchainPinnedToSecurityFloor guards the other half of the
// contract: the local runtime can be modern while go.mod still pins a
// vulnerable toolchain, which would downgrade CI and container builds.
func TestBuild_GoModToolchainPinnedToSecurityFloor(t *testing.T) {
	requireVersionAtLeast(t, pinnedToolchain(t), "go1.26.11", "go.mod toolchain pin",
		"CI and container builds would compile with a toolchain carrying the advisories the pin exists to exclude")
}

// Not in CAPEC: documentation drift from the asserted toolchain security floor.
// The README states the minimum Go version a builder must use; if that drifts
// below the go.mod pin it invites a build with GO-2026-6859 (net/http
// MaxBytesReader header race) — the exact primitive this proxy relies on to
// bound request bodies. A pin nobody re-reads is how the downgrade returns.
func TestBuild_ReadmeToolchainFloorIsNotBelowPin(t *testing.T) {
	pinned := pinnedToolchain(t)

	readmeRaw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	rm := regexp.MustCompile(`(?m)^-\s*Go\s+(\d+\.\d+\.\d+)\+`).FindStringSubmatch(string(readmeRaw))
	if rm == nil {
		t.Fatalf("README prerequisites state no minimum Go version (- Go X.Y.Z+)")
	}
	requireVersionAtLeast(t, rm[1], pinned, "README advertised floor",
		"a build at the advertised floor reintroduces the stdlib advisories the pin exists to exclude")
}

// Not in CAPEC: build-artefact drift from the asserted toolchain security floor.
//
// The README states what a builder *should* use; the Dockerfile builder stage
// decides what the shipped image *is* compiled with. Its `FROM golang:X.Y.Z`
// tag, not the local runtime and not go.mod prose, bakes the stdlib into the
// released container. A go.mod bump that leaves the builder tag behind yields
// an image carrying GO-2026-6859 (net/http MaxBytesReader header race) while
// every other floor assertion stays green — the container is deployed, so this
// is the most consequential of the drift paths.
func TestBuild_DockerfileBuilderImageAtLeastPin(t *testing.T) {
	pinned := pinnedToolchain(t)

	raw, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	m := regexp.MustCompile(`(?m)^FROM\s+golang:(\d+\.\d+\.\d+)`).FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatalf("Dockerfile has no pinned golang builder image (FROM golang:X.Y.Z); the image floor is unenforced")
	}
	requireVersionAtLeast(t, m[1], pinned, "Dockerfile builder image",
		"the released container would be compiled with a toolchain carrying the advisories the pin exists to exclude")
}

// Not in CAPEC: CI toolchain drift. `GO_VERSION` is a minor-level float
// ("1.26") that setup-go resolves to the newest patch of that line, so it stays
// current within a minor release — but nothing stops it being dialled back to
// an end-of-life minor, which would make every CI gate run on a vulnerable
// stdlib. Require the line to be at least the pin's major.minor.
func TestBuild_CIGoVersionLineAtLeastPin(t *testing.T) {
	pinned := pinnedToolchain(t)
	pm, pn, _, ok := parseGoVersion(pinned)
	if !ok {
		t.Fatalf("cannot parse go.mod toolchain %q", pinned)
	}

	raw, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	m := regexp.MustCompile(`(?m)^\s*GO_VERSION:\s*"([0-9.]+)"`).FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatalf("ci.yml declares no GO_VERSION; the CI toolchain floor is unenforced")
	}
	parts := strings.Split(strings.Trim(m[1], "."), ".")
	if len(parts) < 2 {
		t.Fatalf("cannot parse GO_VERSION %q", m[1])
	}
	cm, err1 := strconv.Atoi(parts[0])
	cn, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		t.Fatalf("cannot parse GO_VERSION %q", m[1])
	}
	if cm < pm || (cm == pm && cn < pn) {
		t.Fatalf("CI GO_VERSION is %q, below the go.mod toolchain line go%d.%d: "+
			"every CI gate would run on a stdlib carrying the advisories the pin exists to exclude",
			m[1], pm, pn)
	}
}

// pinnedToolchain returns the go.mod toolchain directive. Every floor assertion
// is meaningless without a pin, so its absence is a failure, not a skip.
func pinnedToolchain(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	m := regexp.MustCompile(`(?m)^toolchain\s+(\S+)\s*$`).FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatalf("go.mod has no toolchain directive; the vulnerable-toolchain floor is unenforced")
	}
	return m[1]
}

// requireVersionAtLeast fails when got is older than want, with the caller
// explaining which artefact drifted and why that matters.
func requireVersionAtLeast(t *testing.T, got, want, what, consequence string) {
	t.Helper()
	gm, gn, gp, okG := parseGoVersion(got)
	wm, wn, wp, okW := parseGoVersion(want)
	if !okG || !okW {
		t.Fatalf("cannot parse %s version %q or floor %q", what, got, want)
	}
	if gm < wm || (gm == wm && (gn < wn || (gn == wn && gp < wp))) {
		t.Fatalf("%s is %s, below the security floor %s: %s", what, got, want, consequence)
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
