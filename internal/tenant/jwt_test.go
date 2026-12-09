package tenant

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ── token minting helpers (no external dependencies) ──────────────────────

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

type testKey struct {
	kid  string
	alg  string
	priv crypto.Signer
	jwks []byte
}

func newRS256Key(t *testing.T, kid string) *testKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n := b64(priv.PublicKey.N.Bytes())
	e := b64(big.NewInt(int64(priv.PublicKey.E)).Bytes())
	doc := fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":%q,"alg":"RS256","use":"sig","n":%q,"e":%q}]}`, kid, n, e)
	return &testKey{kid: kid, alg: "RS256", priv: priv, jwks: []byte(doc)}
}

func newES256Key(t *testing.T, kid string) *testKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf(`{"keys":[{"kty":"EC","kid":%q,"alg":"ES256","crv":"P-256","x":%q,"y":%q}]}`,
		kid, b64(priv.PublicKey.X.Bytes()), b64(priv.PublicKey.Y.Bytes()))
	return &testKey{kid: kid, alg: "ES256", priv: priv, jwks: []byte(doc)}
}

func newEdDSAKey(t *testing.T, kid string) *testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf(`{"keys":[{"kty":"OKP","kid":%q,"alg":"EdDSA","crv":"Ed25519","x":%q}]}`, kid, b64(pub))
	return &testKey{kid: kid, alg: "EdDSA", priv: priv, jwks: []byte(doc)}
}

// signJWT mints a token. alg/kid are overridable so tests can forge headers.
func signJWT(t *testing.T, priv crypto.Signer, alg, kid string, claims map[string]any) string {
	t.Helper()
	header := map[string]any{"typ": "JWT", "alg": alg}
	if kid != "" {
		header["kid"] = kid
	}
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := b64(h) + "." + b64(c)

	var sig []byte
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		switch alg {
		case "RS256", "RS384", "RS512":
			hf, digest := jwHash(alg, signingInput)
			sig, err = rsa.SignPKCS1v15(rand.Reader, k, hf, digest)
		case "PS256":
			hf, digest := jwHash(alg, signingInput)
			sig, err = rsa.SignPSS(rand.Reader, k, hf, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		default:
			t.Fatalf("unsupported RSA alg %q in test", alg)
		}
	case *ecdsa.PrivateKey:
		_, digest := jwHash(alg, signingInput)
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			t.Fatal(err)
		}
		byteLen := (k.Curve.Params().BitSize + 7) / 8
		sig = make([]byte, 2*byteLen)
		r.FillBytes(sig[:byteLen])
		s.FillBytes(sig[byteLen:])
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, []byte(signingInput))
	default:
		t.Fatalf("unsupported key type %T", priv)
	}
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + b64(sig)
}

func jwHash(alg, input string) (crypto.Hash, []byte) {
	switch alg {
	case "RS384", "PS384", "ES384":
		d := sha512.Sum384([]byte(input))
		return crypto.SHA384, d[:]
	case "RS512", "PS512", "ES512":
		d := sha512.Sum512([]byte(input))
		return crypto.SHA512, d[:]
	default:
		d := sha256.Sum256([]byte(input))
		return crypto.SHA256, d[:]
	}
}

func jwtClaims(now time.Time, tenant string) map[string]any {
	return map[string]any{
		"iss":       "https://idp.example.com",
		"aud":       "gql-firewall",
		"sub":       "user-123",
		"tenant_id": tenant,
		"iat":       now.Unix(),
		"exp":       now.Add(time.Hour).Unix(),
	}
}

func jwtResolverFor(t *testing.T, keys *testKey, opts Options) *JWTResolver {
	t.Helper()
	opts.JWKS = keys.jwks
	if opts.Issuer == "" {
		opts.Issuer = "https://idp.example.com"
	}
	if opts.Audience == "" {
		opts.Audience = "gql-firewall"
	}
	if opts.TenantClaim == "" {
		opts.TenantClaim = "tenant_id"
	}
	res, err := ResolverFor("jwt", opts)
	if err != nil {
		t.Fatalf("ResolverFor(jwt): %v", err)
	}
	r, ok := res.(*JWTResolver)
	if !ok {
		t.Fatalf("ResolverFor(jwt) returned %T", res)
	}
	return r
}

func bearerReq(token string) *http.Request {
	req := httptest.NewRequest("POST", "/graphql", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

// ── R108: JWT tenant identity ─────────────────────────────────────────────
func TestJWT_ValidTokensAcrossAlgorithms(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for _, tc := range []struct {
		name string
		key  *testKey
	}{
		{"RS256", newRS256Key(t, "rsa-1")},
		{"ES256", newES256Key(t, "ec-1")},
		{"EdDSA", newEdDSAKey(t, "ed-1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := signJWT(t, tc.key.priv, tc.key.alg, tc.key.kid, jwtClaims(now, "acme"))
			r := jwtResolverFor(t, tc.key, Options{Now: func() time.Time { return now }})
			id, err := r.Resolve(bearerReq(token))
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if id.TenantID != "acme" || id.Source != SourceJWT {
				t.Errorf("identity = %+v, want acme/%s", id, SourceJWT)
			}
		})
	}
}

func TestJWT_TamperedPayload(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	token := signJWT(t, key.priv, key.alg, key.kid, jwtClaims(now, "acme"))
	parts := strings.Split(token, ".")
	parts[1] = b64(mustJSON(t, jwtClaims(now, "victim")))

	r := jwtResolverFor(t, key, Options{Now: func() time.Time { return now }})
	if _, err := r.Resolve(bearerReq(strings.Join(parts, "."))); err == nil {
		t.Fatal("tampered payload accepted")
	}
}

func TestJWT_TamperedSignature(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	token := signJWT(t, key.priv, key.alg, key.kid, jwtClaims(now, "acme"))
	parts := strings.Split(token, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sig[10] ^= 0xff
	parts[2] = b64(sig)

	r := jwtResolverFor(t, key, Options{Now: func() time.Time { return now }})
	if _, err := r.Resolve(bearerReq(strings.Join(parts, "."))); err == nil {
		t.Fatal("tampered signature accepted")
	}
}

func TestJWT_AlgNoneRejected(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	// alg=none, empty signature — the classic "unsigned token" attack.
	h, _ := json.Marshal(map[string]any{"typ": "JWT", "alg": "none"})
	token := b64(h) + "." + b64(mustJSON(t, jwtClaims(now, "acme"))) + "."

	r := jwtResolverFor(t, key, Options{Now: func() time.Time { return now }})
	if _, err := r.Resolve(bearerReq(token)); err == nil {
		t.Fatal("alg=none token accepted")
	}
}

// Algorithm confusion: a valid-looking HS256 token whose "signature" is an HMAC
// keyed with the public key material must never be accepted by a resolver that
// holds asymmetric keys.
func TestJWT_SymmetricAlgRejected(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	h, _ := json.Marshal(map[string]any{"typ": "JWT", "alg": "HS256", "kid": key.kid})
	token := b64(h) + "." + b64(mustJSON(t, jwtClaims(now, "acme"))) + "." + b64([]byte("forged-mac"))

	r := jwtResolverFor(t, key, Options{Now: func() time.Time { return now }})
	if _, err := r.Resolve(bearerReq(token)); err == nil {
		t.Fatal("HS256 token accepted by an asymmetric resolver")
	}
}

// The header must not be able to pick a different algorithm for the same key.
func TestJWT_AlgSubstitutionRejected(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newES256Key(t, "ec-1")
	claims := jwtClaims(now, "acme")
	// Header claims RS256 while the signature is made with the EC key.
	token := signJWT(t, key.priv, "ES256", key.kid, claims)
	parts := strings.Split(token, ".")
	h, _ := json.Marshal(map[string]any{"typ": "JWT", "alg": "RS256", "kid": key.kid})
	parts[0] = b64(h)

	r := jwtResolverFor(t, key, Options{Now: func() time.Time { return now }})
	if _, err := r.Resolve(bearerReq(strings.Join(parts, "."))); err == nil {
		t.Fatal("token accepted after algorithm substitution")
	}
}

func TestJWT_UnknownKidRejected(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	token := signJWT(t, key.priv, key.alg, "not-in-jwks", jwtClaims(now, "acme"))

	r := jwtResolverFor(t, key, Options{Now: func() time.Time { return now }})
	if _, err := r.Resolve(bearerReq(token)); err == nil {
		t.Fatal("token with an unknown kid accepted")
	}
}

func TestJWT_KidOptionalWhenSingleKey(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	token := signJWT(t, key.priv, key.alg, "", jwtClaims(now, "acme"))

	r := jwtResolverFor(t, key, Options{Now: func() time.Time { return now }})
	if _, err := r.Resolve(bearerReq(token)); err != nil {
		t.Errorf("kid-less token rejected with a single-key JWKS: %v", err)
	}
}

func TestJWT_ExpiryAndNotBefore(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	r := jwtResolverFor(t, key, Options{Now: func() time.Time { return now }})

	expired := jwtClaims(now, "acme")
	expired["exp"] = now.Add(-time.Minute).Unix()
	if _, err := r.Resolve(bearerReq(signJWT(t, key.priv, key.alg, key.kid, expired))); !errors.Is(err, ErrExpiredKey) {
		t.Errorf("expired token error = %v, want ErrExpiredKey", err)
	}

	future := jwtClaims(now, "acme")
	future["nbf"] = now.Add(time.Hour).Unix()
	if _, err := r.Resolve(bearerReq(signJWT(t, key.priv, key.alg, key.kid, future))); err == nil {
		t.Error("token used before nbf accepted")
	}

	noExp := jwtClaims(now, "acme")
	delete(noExp, "exp")
	if _, err := r.Resolve(bearerReq(signJWT(t, key.priv, key.alg, key.kid, noExp))); err == nil {
		t.Error("token without exp accepted while requireExp is on")
	}
}

func TestJWT_IssuerAndAudience(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	r := jwtResolverFor(t, key, Options{Now: func() time.Time { return now }})

	wrongIss := jwtClaims(now, "acme")
	wrongIss["iss"] = "https://evil.example.com"
	if _, err := r.Resolve(bearerReq(signJWT(t, key.priv, key.alg, key.kid, wrongIss))); err == nil {
		t.Error("token from a different issuer accepted")
	}

	wrongAud := jwtClaims(now, "acme")
	wrongAud["aud"] = "another-service"
	if _, err := r.Resolve(bearerReq(signJWT(t, key.priv, key.alg, key.kid, wrongAud))); err == nil {
		t.Error("token for a different audience accepted")
	}

	audList := jwtClaims(now, "acme")
	audList["aud"] = []string{"another-service", "gql-firewall"}
	if _, err := r.Resolve(bearerReq(signJWT(t, key.priv, key.alg, key.kid, audList))); err != nil {
		t.Errorf("audience array containing the configured audience rejected: %v", err)
	}
}

func TestJWT_TenantClaim(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	r := jwtResolverFor(t, key, Options{Now: func() time.Time { return now }})

	missing := jwtClaims(now, "acme")
	delete(missing, "tenant_id")
	if _, err := r.Resolve(bearerReq(signJWT(t, key.priv, key.alg, key.kid, missing))); err == nil {
		t.Error("token without the tenant claim accepted")
	}

	nonString := jwtClaims(now, "acme")
	nonString["tenant_id"] = 42
	if _, err := r.Resolve(bearerReq(signJWT(t, key.priv, key.alg, key.kid, nonString))); err == nil {
		t.Error("non-string tenant claim accepted")
	}

	hostile := jwtClaims(now, "acme\ninjected")
	if _, err := r.Resolve(bearerReq(signJWT(t, key.priv, key.alg, key.kid, hostile))); err == nil {
		t.Error("non-canonical tenant claim accepted")
	}
}

// A custom claim name is honoured instead of the default.
func TestJWT_CustomTenantClaim(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	claims := jwtClaims(now, "ignored")
	claims["org"] = "acme"
	delete(claims, "tenant_id")

	r := jwtResolverFor(t, key, Options{TenantClaim: "org", Now: func() time.Time { return now }})
	id, err := r.Resolve(bearerReq(signJWT(t, key.priv, key.alg, key.kid, claims)))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if id.TenantID != "acme" {
		t.Errorf("tenant = %q, want acme from the configured claim", id.TenantID)
	}
}

func TestJWT_RevokedTokenRejected(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	key := newRS256Key(t, "rsa-1")
	token := signJWT(t, key.priv, key.alg, key.kid, jwtClaims(now, "acme"))

	set := NewRevocationSet(0, func() time.Time { return now })
	if err := set.Revoke(KeyFingerprint(token), time.Time{}); err != nil {
		t.Fatal(err)
	}
	r := jwtResolverFor(t, key, Options{Revoked: set, Now: func() time.Time { return now }})
	if _, err := r.Resolve(bearerReq(token)); !errors.Is(err, ErrRevokedKey) {
		t.Errorf("error = %v, want ErrRevokedKey", err)
	}
}

func TestJWT_NoCredentialIsAnonymous(t *testing.T) {
	key := newRS256Key(t, "rsa-1")
	r := jwtResolverFor(t, key, Options{})
	id, err := r.Resolve(bearerReq(""))
	if err != nil {
		t.Fatalf("absent credential error: %v", err)
	}
	if id.Source != SourceNone || id.TenantID != "" {
		t.Errorf("identity = %+v, want anonymous", id)
	}
}

func TestJWT_NonBearerSchemeRejected(t *testing.T) {
	key := newRS256Key(t, "rsa-1")
	r := jwtResolverFor(t, key, Options{})
	req := httptest.NewRequest("POST", "/graphql", nil)
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	if _, err := r.Resolve(req); err == nil {
		t.Error("non-Bearer Authorization accepted")
	}

	// Bearer is case-insensitive per RFC 6750.
	now := time.Unix(1_700_000_000, 0)
	token := signJWT(t, key.priv, key.alg, key.kid, jwtClaims(now, "acme"))
	req2 := httptest.NewRequest("POST", "/graphql", nil)
	req2.Header.Set("Authorization", "bearer "+token)
	r2 := jwtResolverFor(t, key, Options{Now: func() time.Time { return now }})
	if _, err := r2.Resolve(req2); err != nil {
		t.Errorf("lowercase bearer rejected: %v", err)
	}
}

// ── JWKS loading must fail closed ─────────────────────────────────────────
func TestLoadJWKS_RejectsBadDocuments(t *testing.T) {
	rsa1 := newRS256Key(t, "dup")

	cases := map[string]string{
		"not json":                 `{`,
		"no keys":                  `{"keys":[]}`,
		"unsupported kty":          `{"keys":[{"kty":"oct","kid":"a","k":"AAAA"}]}`,
		"bad modulus":              `{"keys":[{"kty":"RSA","kid":"a","n":"!!!","e":"AQAB"}]}`,
		"duplicate kid":            `{"keys":[` + strings.TrimSuffix(strings.TrimPrefix(string(rsa1.jwks), `{"keys":[`), `]}`) + `,` + strings.TrimSuffix(strings.TrimPrefix(string(rsa1.jwks), `{"keys":[`), `]}`) + `]}`,
		"missing kid on multi-key": `{"keys":[{"kty":"RSA","n":"` + b64(rsa1.priv.Public().(*rsa.PublicKey).N.Bytes()) + `","e":"AQAB"},{"kty":"RSA","n":"` + b64(rsa1.priv.Public().(*rsa.PublicKey).N.Bytes()) + `","e":"AQAB"}]}`,
	}
	for name, doc := range cases {
		if _, err := LoadJWKS(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: JWKS document accepted", name)
		}
	}
}

func TestResolverFor_JWTRequiresJWKS(t *testing.T) {
	if _, err := ResolverFor("jwt", Options{}); err == nil {
		t.Error("jwt mode accepted with no JWKS")
	}
	key := newRS256Key(t, "rsa-1")
	if _, err := ResolverFor("jwt", Options{JWKS: key.jwks}); err != nil {
		t.Errorf("valid JWKS rejected: %v", err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
