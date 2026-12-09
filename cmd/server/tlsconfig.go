package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
)

// Client certificate modes for the TLS listener.
const (
	clientAuthNone    = "none"    // certificates ignored
	clientAuthRequest = "request" // ask for one, verify if presented
	clientAuthRequire = "require" // require and verify a client certificate
)

// buildTLSConfig builds the listener's TLS configuration.
//
// In tenant mode mtls the tenant comes from the client certificate, so a
// plaintext listener or one that does not verify client certificates would leave
// identity unverified — both are startup errors rather than warnings.
func buildTLSConfig(tlsCert, tlsKey, clientCA, clientAuth, tenantMode string) (*tls.Config, error) {
	if (tlsCert == "") != (tlsKey == "") {
		return nil, errors.New("--tls-cert and --tls-key must be set together")
	}
	mtlsTenant := tenantMode == "mtls" || tenantMode == "mTLS"

	mode := clientAuth
	if mode == "" {
		mode = clientAuthNone
	}
	switch mode {
	case clientAuthNone, clientAuthRequest, clientAuthRequire:
	default:
		return nil, fmt.Errorf("--tls-client-auth must be none, request or require, got %q", clientAuth)
	}
	if mtlsTenant {
		// Identity from a certificate that was not verified is not identity.
		mode = clientAuthRequire
	}

	if mtlsTenant && tlsCert == "" {
		return nil, errors.New("--tenant-mode=mtls requires --tls-cert and --tls-key: tenant identity comes from the client certificate, so the listener must terminate TLS")
	}
	if clientCA == "" && mode != clientAuthNone {
		return nil, errors.New("--tls-client-auth requires --tls-client-ca (a PEM bundle of trusted client CAs)")
	}
	if tlsCert == "" {
		if clientCA != "" {
			return nil, errors.New("--tls-client-ca requires --tls-cert and --tls-key")
		}
		return nil, nil // plain HTTP listener, no TLS configuration
	}

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if clientCA != "" {
		pem, err := os.ReadFile(clientCA)
		if err != nil {
			return nil, fmt.Errorf("reading client CA bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("client CA bundle %s contains no usable certificates", clientCA)
		}
		cfg.ClientCAs = pool
	}
	switch mode {
	case clientAuthRequest:
		cfg.ClientAuth = tls.RequestClientCert
	case clientAuthRequire:
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	default:
		cfg.ClientAuth = tls.NoClientCert
	}
	return cfg, nil
}
