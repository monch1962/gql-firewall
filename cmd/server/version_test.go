package main

import (
	"regexp"
	"strings"
	"testing"
)

// ── Release hygiene: the binary must report its own version ──────────────
// Before --version existed, the only way to learn the running build was binary
// metadata or the admin API (which may be disabled). Released features therefore
// drifted ahead of the reported version: R97-R106 shipped under 0.6.0.

func TestVersion_IsSemver(t *testing.T) {
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(version) {
		t.Errorf("version %q is not a semantic version", version)
	}
	if version == "0.0.0" {
		t.Error("version is still the placeholder")
	}
}

func TestVersion_StringFormat(t *testing.T) {
	got := versionString()
	if !strings.HasPrefix(got, "gql-firewall ") {
		t.Errorf("versionString() = %q, want a 'gql-firewall ' prefix", got)
	}
	if strings.TrimSpace(strings.TrimPrefix(got, "gql-firewall ")) != version {
		t.Errorf("versionString() = %q, want it to carry %q", got, version)
	}
}
