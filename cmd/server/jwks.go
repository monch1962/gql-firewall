package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/monch1962/gql-firewall/internal/tenant"
)

// loadJWKS reads a JWK Set from a file path or an http(s) URL.
//
// Both are operator configuration, but the loading rules are strict because a
// mistake here fails in the worst direction: an empty or unparsed key set would
// reject every request, and a silently wrong one would trust the wrong issuer.
func loadJWKS(source string) ([]byte, error) {
	if source == "" {
		return nil, fmt.Errorf("no JWKS source configured")
	}

	if strings.Contains(source, "://") {
		body, err := tenant.FetchJWKS(nil, source)
		if err != nil {
			return nil, err
		}
		return body, nil
	}

	f, err := os.Open(source)
	if err != nil {
		return nil, fmt.Errorf("opening JWKS file: %w", err)
	}
	defer f.Close()

	body, err := io.ReadAll(io.LimitReader(f, tenant.MaxJWKSBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading JWKS file: %w", err)
	}
	if len(body) > tenant.MaxJWKSBytes {
		return nil, fmt.Errorf("JWKS file %s exceeds %d bytes", source, tenant.MaxJWKSBytes)
	}
	return body, nil
}
