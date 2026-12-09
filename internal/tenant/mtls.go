package tenant

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Supported sources for the tenant ID in a client certificate.
const (
	MTLSSourceCN     = "cn"
	MTLSSourceSANDNS = "san-dns"
	MTLSSourceSANURI = "san-uri"
)

// MTLSResolver derives tenant identity from a verified TLS client certificate.
//
// The TLS listener is expected to request and verify client certificates. The
// resolver re-verifies the chain against the configured CA pool anyway: a
// listener configured with RequireAnyClientCert (or with verification disabled)
// would otherwise let any certificate choose a tenant, which is the same trust
// bug as an unsigned header.
type MTLSResolver struct {
	roots   *x509.CertPool
	source  string
	revoked *RevocationSet
}

func newMTLSResolver(opts Options) (Resolver, error) {
	if opts.ClientCAs == nil {
		return nil, errors.New("tenant mode mtls requires --tls-client-ca (a PEM bundle of trusted client CAs)")
	}
	source := opts.MTLSSource
	switch source {
	case "":
		source = MTLSSourceCN
	case MTLSSourceCN, MTLSSourceSANDNS, MTLSSourceSANURI:
	default:
		return nil, fmt.Errorf("unknown mTLS tenant source %q (available: %s, %s, %s)",
			opts.MTLSSource, MTLSSourceCN, MTLSSourceSANDNS, MTLSSourceSANURI)
	}
	return &MTLSResolver{roots: opts.ClientCAs, source: source, revoked: opts.Revoked}, nil
}

// Resolve implements Resolver. There is no anonymous path in this mode: a
// request without a trusted client certificate is refused rather than treated as
// having no tenant.
func (m *MTLSResolver) Resolve(r *http.Request) (Identity, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return Identity{Source: SourceMTLS}, fmt.Errorf("%w: mTLS mode requires a client certificate", ErrInvalidKey)
	}
	leaf := r.TLS.PeerCertificates[0]

	intermediates := x509.NewCertPool()
	for _, cert := range r.TLS.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         m.roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return Identity{Source: SourceMTLS}, fmt.Errorf("%w: client certificate is not trusted", ErrInvalidKey)
	}

	// Certificates are revocable exactly like keys and tokens: the fingerprint is
	// the SHA-256 of the DER encoding.
	if m.revoked.RevokedFingerprint(sha256.Sum256(leaf.Raw)) {
		return Identity{Source: SourceMTLS}, fmt.Errorf("%w: certificate fingerprint is revoked", ErrRevokedKey)
	}

	id, err := m.tenantFrom(leaf)
	if err != nil {
		return Identity{Source: SourceMTLS}, err
	}
	return Identity{TenantID: id, Source: SourceMTLS}, nil
}

func (m *MTLSResolver) tenantFrom(cert *x509.Certificate) (string, error) {
	var id string
	switch m.source {
	case MTLSSourceSANDNS:
		if len(cert.DNSNames) == 0 {
			return "", fmt.Errorf("%w: client certificate has no DNS SAN", ErrInvalidKey)
		}
		id = cert.DNSNames[0]
	case MTLSSourceSANURI:
		if len(cert.URIs) == 0 {
			return "", fmt.Errorf("%w: client certificate has no URI SAN", ErrInvalidKey)
		}
		id = tenantFromURI(cert.URIs[0])
		if id == "" {
			return "", fmt.Errorf("%w: URI SAN %q has no usable tenant", ErrInvalidKey, cert.URIs[0].String())
		}
	default:
		id = cert.Subject.CommonName
		if id == "" {
			return "", fmt.Errorf("%w: client certificate has no common name", ErrInvalidKey)
		}
	}

	// The value ends up in logs, metrics and policy input, and only canonical
	// identifiers can be registered — a certificate must not smuggle anything
	// else past the header rules.
	if !canonicalTenantID(id) {
		return "", fmt.Errorf("%w: tenant %q from the certificate is not a valid identifier", ErrInvalidKey, id)
	}
	return id, nil
}

// tenantFromURI takes the last path segment (spiffe://host/ns/team/sa/acme →
// acme), falling back to the host when the URI has no path.
func tenantFromURI(u *url.URL) string {
	path := strings.Trim(u.Path, "/")
	if path == "" {
		return u.Host
	}
	parts := strings.Split(path, "/")
	return parts[len(parts)-1]
}
