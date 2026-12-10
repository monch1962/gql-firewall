package tenant

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/monch1962/gql-firewall/internal/metrics"
)

const (
	// maxJWKKeys bounds a JWKS document so a hostile or broken issuer endpoint
	// cannot make the firewall hold an unbounded key set.
	maxJWKKeys = 100
	// MaxJWKSBytes bounds the JWKS document itself.
	MaxJWKSBytes = 1 << 20
	// maxJWTHeaderBytes bounds the decoded JOSE header before parsing.
	maxJWTHeaderBytes = 4096
	// defaultTenantClaim is the claim read when none is configured.
	defaultTenantClaim = "tenant_id"
)

// jwtAlgSpec describes an accepted JWS algorithm and the key type it needs.
type jwtAlgSpec struct {
	hash crypto.Hash // 0 means the algorithm hashes internally (EdDSA)
	kty  string
}

// jwtAlgs is an allowlist. Symmetric algorithms are deliberately absent: with
// asymmetric keys configured, accepting HS256 is the classic key-confusion
// attack (HMAC keyed with the public key).
var jwtAlgs = map[string]jwtAlgSpec{
	"RS256": {crypto.SHA256, "RSA"},
	"RS384": {crypto.SHA384, "RSA"},
	"RS512": {crypto.SHA512, "RSA"},
	"PS256": {crypto.SHA256, "RSA"},
	"PS384": {crypto.SHA384, "RSA"},
	"PS512": {crypto.SHA512, "RSA"},
	"ES256": {crypto.SHA256, "EC"},
	"ES384": {crypto.SHA384, "EC"},
	"ES512": {crypto.SHA512, "EC"},
	"EdDSA": {0, "OKP"},
}

// jwk is one verification key from a JWKS document.
type jwk struct {
	kid string
	alg string // optional: when present the token alg must match it
	kty string
	pub crypto.PublicKey
}

// jwkSet is an immutable key set.
type jwkSet struct {
	byKid map[string]*jwk
	keys  []*jwk
}

type rawJWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type rawJWKS struct {
	Keys []rawJWK `json:"keys"`
}

// LoadJWKS parses a JWKS document. Malformed or ambiguous sets are errors:
// starting with a key set that cannot verify anything would silently reject all
// traffic, and silently accepting a duplicate kid is an ambiguity an attacker
// can exploit if a key is ever replaced.
func LoadJWKS(r io.Reader) (*jwkSet, error) {
	body, err := io.ReadAll(io.LimitReader(r, MaxJWKSBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading JWKS: %w", err)
	}
	if len(body) > MaxJWKSBytes {
		return nil, fmt.Errorf("JWKS document exceeds %d bytes", MaxJWKSBytes)
	}
	var doc rawJWKS
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parsing JWKS: %w", err)
	}
	if len(doc.Keys) == 0 {
		return nil, errors.New("JWKS contains no keys")
	}
	if len(doc.Keys) > maxJWKKeys {
		return nil, fmt.Errorf("JWKS contains %d keys, more than the %d allowed", len(doc.Keys), maxJWKKeys)
	}

	set := &jwkSet{byKid: make(map[string]*jwk, len(doc.Keys)), keys: make([]*jwk, 0, len(doc.Keys))}
	for i, raw := range doc.Keys {
		k, err := buildJWK(raw)
		if err != nil {
			return nil, fmt.Errorf("key %d: %w", i, err)
		}
		if k.kid != "" {
			if _, dup := set.byKid[k.kid]; dup {
				return nil, fmt.Errorf("key %d: duplicate kid %q", i, k.kid)
			}
			set.byKid[k.kid] = k
		}
		set.keys = append(set.keys, k)
	}
	if len(set.keys) > 1 {
		for _, k := range set.keys {
			if k.kid == "" {
				return nil, errors.New("JWKS with multiple keys must identify each one with a kid")
			}
		}
	}
	return set, nil
}

func buildJWK(raw rawJWK) (*jwk, error) {
	switch raw.Kty {
	case "RSA":
		n, err := decodeBigInt(raw.N)
		if err != nil {
			return nil, fmt.Errorf("bad modulus: %w", err)
		}
		e, err := decodeBigInt(raw.E)
		if err != nil {
			return nil, fmt.Errorf("bad exponent: %w", err)
		}
		if n.BitLen() < 2048 {
			return nil, fmt.Errorf("RSA modulus is %d bits, need at least 2048", n.BitLen())
		}
		if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return nil, errors.New("RSA exponent out of range")
		}
		return &jwk{kid: raw.Kid, alg: raw.Alg, kty: "RSA", pub: &rsa.PublicKey{N: n, E: int(e.Int64())}}, nil

	case "EC":
		curve, err := curveFor(raw.Crv)
		if err != nil {
			return nil, err
		}
		x, err := decodeBigInt(raw.X)
		if err != nil {
			return nil, fmt.Errorf("bad x: %w", err)
		}
		y, err := decodeBigInt(raw.Y)
		if err != nil {
			return nil, fmt.Errorf("bad y: %w", err)
		}
		// A point that is not on the curve is not a valid public key; accepting
		// one enables invalid-curve attacks against the verifier.
		if !curve.IsOnCurve(x, y) {
			return nil, fmt.Errorf("EC point is not on %s", raw.Crv)
		}
		return &jwk{kid: raw.Kid, alg: raw.Alg, kty: "EC", pub: &ecdsa.PublicKey{Curve: curve, X: x, Y: y}}, nil

	case "OKP":
		if raw.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", raw.Crv)
		}
		x, err := base64.RawURLEncoding.DecodeString(raw.X)
		if err != nil {
			return nil, fmt.Errorf("bad x: %w", err)
		}
		if len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("Ed25519 key is %d bytes, want %d", len(x), ed25519.PublicKeySize)
		}
		return &jwk{kid: raw.Kid, alg: raw.Alg, kty: "OKP", pub: ed25519.PublicKey(x)}, nil

	default:
		return nil, fmt.Errorf("unsupported key type %q", raw.Kty)
	}
}

func curveFor(name string) (elliptic.Curve, error) {
	switch name {
	case "P-256":
		return elliptic.P256(), nil
	case "P-384":
		return elliptic.P384(), nil
	case "P-521":
		return elliptic.P521(), nil
	default:
		return nil, fmt.Errorf("unsupported EC curve %q", name)
	}
}

func decodeBigInt(s string) (*big.Int, error) {
	if s == "" {
		return nil, errors.New("missing value")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, errors.New("empty value")
	}
	return new(big.Int).SetBytes(b), nil
}

func (s *jwkSet) pick(kid string) (*jwk, error) {
	if kid != "" {
		k, ok := s.byKid[kid]
		if !ok {
			return nil, fmt.Errorf("%w: unknown kid %q", ErrInvalidKey, kid)
		}
		return k, nil
	}
	if len(s.keys) == 1 {
		return s.keys[0], nil
	}
	return nil, fmt.Errorf("%w: token has no kid and the JWKS holds %d keys", ErrInvalidKey, len(s.keys))
}

// validateJWKSURL parses and authorises a JWKS source URL.
//
// The key set is the trust anchor for every tenant identity, so the transport
// that delivers it is a security decision rather than a convenience: https
// anywhere, plaintext only where it cannot leave the host (loopback). A remote
// plaintext fetch lets an on-path attacker substitute their own key set, after
// which every signature, issuer, audience and expiry check in this file passes
// for tokens they minted themselves.
func validateJWKSURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parsing JWKS URL: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("JWKS URL scheme %q is not http or https", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("JWKS URL %q has no host", rawURL)
	}
	// Hostname() strips the port and any userinfo section, so neither
	// "http://127.0.0.1@evil.example/" nor "http://localhost.evil.example/"
	// can masquerade as a local source.
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("JWKS URL %q uses plaintext http to a non-loopback host; use https (or a loopback address) so the key set cannot be substituted in transit", rawURL)
	}
	return u, nil
}

// isLoopbackHost reports whether host names this machine.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// FetchJWKS retrieves a JWKS document over HTTP(S). The response is size-bounded
// and redirects are not followed: the URL is operator-configured, but a
// redirect is an easy way to turn a trusted endpoint into an arbitrary fetch.
// Plaintext is accepted only from a loopback host — see validateJWKSURL.
func FetchJWKS(client *http.Client, rawURL string) ([]byte, error) {
	if _, err := validateJWKSURL(rawURL); err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := client.Get(rawURL)
	if err != nil {
		return nil, fmt.Errorf("fetching JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching JWKS: %s returned %s", rawURL, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxJWKSBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading JWKS response: %w", err)
	}
	if len(body) > MaxJWKSBytes {
		return nil, fmt.Errorf("JWKS response exceeds %d bytes", MaxJWKSBytes)
	}
	return body, nil
}

// KeyCount reports how many verification keys are currently trusted.
func (j *JWTResolver) KeyCount() int {
	set := j.keys.Load()
	if set == nil {
		return 0
	}
	return len(set.keys)
}

// Refresh re-reads the JWKS from the configured source and swaps the key set.
//
// A failed fetch, or a document that does not parse into a usable set, leaves
// the previous keys in force: rotation must not be able to disable verification,
// and an issuer outage must not break authentication.
func (j *JWTResolver) Refresh() error {
	if j.source == nil {
		return errors.New("no JWKS source configured for refresh")
	}
	doc, err := j.source()
	if err != nil {
		metrics.RecordJWKSRefresh(false, j.KeyCount())
		return fmt.Errorf("fetching JWKS: %w", err)
	}
	set, err := LoadJWKS(bytes.NewReader(doc))
	if err != nil {
		metrics.RecordJWKSRefresh(false, j.KeyCount())
		return err
	}
	j.keys.Store(set)
	metrics.RecordJWKSRefresh(true, len(set.keys))
	return nil
}

// StartAutoRefresh refreshes the key set on an interval until ctx is cancelled.
// A non-positive interval disables the loop. Failures are logged and counted, and
// deliberately do not stop the loop: the issuer coming back must heal the
// verifier without a restart.
func (j *JWTResolver) StartAutoRefresh(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := j.Refresh(); err != nil {
				log.Printf("[JWKS] refresh failed, keeping the previous %d key(s): %v", j.KeyCount(), err)
			}
		}
	}
}

// JWTResolver establishes tenant identity from a signed JWT in the
// Authorization header.
type JWTResolver struct {
	// keys is swapped atomically on refresh, so verification never takes a lock
	// and never observes a half-loaded set.
	keys       atomic.Pointer[jwkSet]
	source     func() ([]byte, error)
	issuer     string
	audience   string
	claim      string
	allowNoExp bool
	skew       time.Duration
	revoked    *RevocationSet
	now        func() time.Time
}

func newJWTResolver(opts Options) (Resolver, error) {
	if len(opts.JWKS) == 0 {
		return nil, errors.New("tenant mode jwt requires a JWKS (--jwt-jwks)")
	}
	keys, err := LoadJWKS(strings.NewReader(string(opts.JWKS)))
	if err != nil {
		return nil, err
	}
	claim := opts.TenantClaim
	if claim == "" {
		claim = defaultTenantClaim
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	r := &JWTResolver{
		source:     opts.JWKSSource,
		issuer:     opts.Issuer,
		audience:   opts.Audience,
		claim:      claim,
		allowNoExp: opts.AllowNoExpiry,
		skew:       opts.ClockSkew,
		revoked:    opts.Revoked,
		now:        now,
	}
	r.keys.Store(keys)
	// Publish the starting key count: without this the gauge only updates on a
	// refresh, so a deployment with rotation disabled reports zero trusted keys
	// while the verifier is fully populated.
	metrics.SetJWKSKeys(len(keys.keys))
	return r, nil
}

// Resolve implements Resolver.
func (j *JWTResolver) Resolve(r *http.Request) (Identity, error) {
	token, err := bearerCredential(r)
	if err != nil {
		return Identity{Source: SourceJWT}, err
	}
	if token == "" {
		return Identity{Source: SourceNone}, nil
	}
	if j.revoked.Revoked(token) {
		return Identity{Source: SourceJWT}, fmt.Errorf("%w: token fingerprint is revoked", ErrRevokedKey)
	}
	tenantID, err := j.verify(token)
	if err != nil {
		return Identity{Source: SourceJWT}, err
	}
	return Identity{TenantID: tenantID, Source: SourceJWT}, nil
}

func (j *JWTResolver) verify(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", fmt.Errorf("%w: malformed JWT", ErrInvalidKey)
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(headerBytes) > maxJWTHeaderBytes {
		return "", fmt.Errorf("%w: malformed JWT header", ErrInvalidKey)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return "", fmt.Errorf("%w: malformed JWT header", ErrInvalidKey)
	}
	spec, ok := jwtAlgs[header.Alg]
	if !ok {
		return "", fmt.Errorf("%w: algorithm %q is not accepted", ErrInvalidKey, header.Alg)
	}

	key, err := j.keys.Load().pick(header.Kid)
	if err != nil {
		return "", err
	}
	if key.alg != "" && key.alg != header.Alg {
		return "", fmt.Errorf("%w: token alg %q does not match key alg %q", ErrInvalidKey, header.Alg, key.alg)
	}
	if key.kty != spec.kty {
		return "", fmt.Errorf("%w: algorithm %q needs an %s key", ErrInvalidKey, header.Alg, spec.kty)
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", fmt.Errorf("%w: malformed signature", ErrInvalidKey)
	}
	signingInput := parts[0] + "." + parts[1]
	if err := verifySignature(key, header.Alg, spec, signingInput, sig); err != nil {
		return "", fmt.Errorf("%w: signature is not valid", ErrInvalidKey)
	}

	// Only now is the payload trustworthy enough to parse.
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("%w: malformed JWT payload", ErrInvalidKey)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("%w: malformed JWT payload", ErrInvalidKey)
	}
	return j.validateClaims(claims)
}

func verifySignature(key *jwk, alg string, spec jwtAlgSpec, signingInput string, sig []byte) error {
	switch pub := key.pub.(type) {
	case *rsa.PublicKey:
		if len(sig) != pub.Size() {
			return errors.New("signature length does not match the RSA modulus")
		}
		var digest []byte
		if spec.hash != 0 {
			h := spec.hash.New()
			h.Write([]byte(signingInput))
			digest = h.Sum(nil)
		}
		// PSS is chosen by the token's algorithm, not by an optional key hint:
		// a key without "alg" must still verify PS* tokens as PSS.
		if strings.HasPrefix(alg, "PS") {
			return rsa.VerifyPSS(pub, spec.hash, digest, sig, &rsa.PSSOptions{
				SaltLength: rsa.PSSSaltLengthEqualsHash,
				Hash:       spec.hash,
			})
		}
		return rsa.VerifyPKCS1v15(pub, spec.hash, digest, sig)

	case *ecdsa.PublicKey:
		byteLen := (pub.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*byteLen {
			return fmt.Errorf("ECDSA signature is %d bytes, want %d", len(sig), 2*byteLen)
		}
		h := spec.hash.New()
		h.Write([]byte(signingInput))
		rInt := new(big.Int).SetBytes(sig[:byteLen])
		sInt := new(big.Int).SetBytes(sig[byteLen:])
		if !ecdsa.Verify(pub, h.Sum(nil), rInt, sInt) {
			return errors.New("invalid ECDSA signature")
		}
		return nil

	case ed25519.PublicKey:
		if len(sig) != ed25519.SignatureSize {
			return fmt.Errorf("Ed25519 signature is %d bytes, want %d", len(sig), ed25519.SignatureSize)
		}
		if !ed25519.Verify(pub, []byte(signingInput), sig) {
			return errors.New("invalid Ed25519 signature")
		}
		return nil

	default:
		return errors.New("unsupported key type")
	}
}

func (j *JWTResolver) validateClaims(claims map[string]any) (string, error) {
	if j.issuer != "" {
		iss, _ := claims["iss"].(string)
		if iss != j.issuer {
			return "", fmt.Errorf("%w: issuer %q is not accepted", ErrInvalidKey, iss)
		}
	}
	if j.audience != "" && !audienceContains(claims["aud"], j.audience) {
		return "", fmt.Errorf("%w: audience does not include %q", ErrInvalidKey, j.audience)
	}

	now := j.now()
	exp, hasExp := claimInt(claims, "exp")
	if !hasExp {
		if !j.allowNoExp {
			return "", fmt.Errorf("%w: token has no exp", ErrInvalidKey)
		}
	} else if now.After(time.Unix(exp, 0).Add(j.skew)) {
		return "", fmt.Errorf("%w: expired at %s", ErrExpiredKey, time.Unix(exp, 0).UTC().Format(time.RFC3339))
	}
	if nbf, ok := claimInt(claims, "nbf"); ok {
		if now.Add(j.skew).Before(time.Unix(nbf, 0)) {
			return "", fmt.Errorf("%w: token is not valid yet", ErrInvalidKey)
		}
	}

	raw, ok := claims[j.claim]
	if !ok {
		return "", fmt.Errorf("%w: claim %q is missing", ErrInvalidKey, j.claim)
	}
	tenantID, ok := raw.(string)
	if !ok || tenantID == "" {
		return "", fmt.Errorf("%w: claim %q is not a non-empty string", ErrInvalidKey, j.claim)
	}
	// The claimed tenant reaches logs, metrics and policy input; only canonical
	// identifiers can be registered, so anything else is a smuggling attempt.
	if !canonicalTenantID(tenantID) {
		return "", fmt.Errorf("%w: tenant claim is not a valid identifier", ErrInvalidKey)
	}
	return tenantID, nil
}

// audienceContains handles both spellings allowed by RFC 7519: a string or an
// array of strings.
func audienceContains(raw any, want string) bool {
	switch v := raw.(type) {
	case string:
		return v == want
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// claimInt reads a numeric claim, tolerating the float64 representation
// encoding/json uses for numbers.
func claimInt(claims map[string]any, name string) (int64, bool) {
	switch v := claims[name].(type) {
	case float64:
		if v != float64(int64(v)) {
			return 0, false
		}
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

// bearerCredential returns the JWT from the Authorization header, or "" when the
// header is absent. Repeating the header is refused for the same reason as with
// X-API-Key: the firewall and the upstream must not disagree about which
// credential is authoritative.
func bearerCredential(r *http.Request) (string, error) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", nil
	}
	if len(values) > 1 {
		return "", fmt.Errorf("%w: multiple Authorization headers are ambiguous", ErrInvalidKey)
	}
	value := values[0]
	const prefix = "Bearer "
	if len(value) <= len(prefix) || !strings.EqualFold(value[:len(prefix)], prefix) {
		return "", fmt.Errorf("%w: authorization scheme must be Bearer", ErrInvalidKey)
	}
	token := strings.TrimSpace(value[len(prefix):])
	if token == "" {
		return "", fmt.Errorf("%w: empty bearer token", ErrInvalidKey)
	}
	if len(token) > MaxCredentialLen {
		return "", fmt.Errorf("%w: token exceeds %d bytes", ErrInvalidKey, MaxCredentialLen)
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if c <= ' ' || c > '~' {
			return "", fmt.Errorf("%w: token contains invalid characters", ErrInvalidKey)
		}
	}
	return token, nil
}
