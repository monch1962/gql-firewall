# Tenant identity: trust model and operations

A tenant ID selects which policy configuration (`tenant_config`) applies, so
the firewall is explicit about whether that identity is **proven** or merely
**asserted**. This document covers the modes, key issuance and rotation, and the
three-stage migration from header mode to verified keys.

## Modes

| `--tenant-mode` | Identity source | Trust | Notes |
|---|---|---|---|
| `header` (default) | `X-API-Key` prefix | Asserted, not verified | Only for deployments behind a trusted gateway that authenticates the caller and strips inbound `X-API-Key` |
| `hmac` | Signed key, verified against `--tenant-key-secret` | Verified | Key format below; expired or forged keys get `401` |
| `jwt` | JWT in `Authorization: Bearer`, verified against a JWKS | Verified | RS/PS/ES/EdDSA only; issuer, audience and expiry checked |
| `mtls` | TLS client certificate, chain verified against `--tls-client-ca` | Verified | `--mtls-tenant-source` picks CN, DNS SAN or URI SAN |

Whichever mode is active, the OPA input carries `tenant_identity_source`
(`header` / `hmac` / `jwt` / `none`) and `tenant_known`, so policy can refuse asserted
identities today:

```rego
deny contains msg if {
    input.params.require_verified_tenant == true
    input.tenant_id != ""
    input.tenant_identity_source != "hmac"
    msg := sprintf("tenant identity source %q is unverified", [input.tenant_identity_source])
}
```

## Key format

```
v1.<base64url(payload)>.<base64url(HMAC-SHA256(secret, "v1." + payload))>
```

`payload` is `{"tid":"acme","exp":1730000000,"iat":1729996400,"jti":"9f2c…"}`.
`exp` is Unix seconds and is omitted for non-expiring keys; `jti` is a random
128-bit key ID that makes every issued key distinct — including two keys minted
for the same tenant in the same second — which is what allows one key to be
revoked without touching its siblings. Properties:

- The MAC covers the version prefix, so a future `v2` cannot be downgraded to
  `v1`.
- Verification happens **before** the payload is decoded, so no attacker JSON is
  parsed for an unauthenticated caller.
- MAC comparison uses `hmac.Equal` (constant time) and every configured secret
  is tried without early exit.
- Secrets shorter than 16 bytes are refused at startup.

### Credential header rules

`X-API-Key` must appear **exactly once** with a canonical value. The firewall
reads the header's first value; a folding proxy or the upstream may read the
last, so accepting ambiguity would let a client have the firewall police tenant
A while the backend authenticates tenant B. These are refused with `401`:

- more than one `X-API-Key` header line;
- a comma-joined value (`acme_secret,bob_secret`), the shape a folding proxy
  produces;
- any value longer than 4096 bytes, checked *before* base64 decoding and MAC
  work so an attacker cannot make the firewall hash megabytes per request;
- whitespace, control characters or non-ASCII bytes;
- an extracted tenant ID that does not match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
  This applies to signed claims too: a valid MAC only proves the issuer signed
  the payload, not that the payload carries a registrable tenant ID.

## Issuing keys

```bash
export GQL_TENANT_KEY_SECRET=$(openssl rand -hex 32)   # avoid the process list
./gql-firewall --tenant-key-issue acme --tenant-key-ttl 720h
# v1.eyJ0aWQiOiJhY21lIiwiZXhwIjoxNzMw...
```

`--tenant-key-issue` prints the key to stdout and exits; it does not start a
server. The secret may also be passed with `--tenant-key-secret` (comma
separated, newest first) instead of the environment variable.

## Deploying verified mode

```bash
GQL_TENANT_KEY_SECRET_PREV=... \
GQL_TENANT_KEY_SECRET=$(openssl rand -hex 32) \
./gql-firewall \
  --tenant-mode=hmac \
  --tenant-key-secret "$NEW,$OLD" \
  --opa-embed opa-policies/graphql.rego
```

Requests without any key remain anonymous and are evaluated against the global
parameters. To require credentials for every request, pair verified mode with a
policy rule that denies anonymous traffic.

## Migration from header mode (three stages)

Header mode is often already behind an authenticating gateway. Move to signed
keys without a flag day:

1. **Dual accept.** Run `--tenant-mode=hmac --tenant-allow-unsigned`. Signed
   keys are verified; unsigned keys are still accepted but labelled
   `source="header"`. Signed traffic starts flowing as clients migrate.
2. **Observe and enforce.** Watch
   `gql_firewall_tenant_identity_total{source="header"}` until it reaches zero,
   then set `require_verified_tenant: true` in the policy parameters. Unsigned
   traffic now returns `403` from policy while still being counted separately
   from `401`s.
3. **Close the door.** Drop `--tenant-allow-unsigned`. Unsigned keys now get
   `401` before reaching policy.

## Rotation

Add the new secret first, keep the old one until every client has reissued:

```bash
--tenant-key-secret "$NEW,$OLD"    # both verify; new keys sign with $NEW
```

Then remove `$OLD`. Rotation never requires downtime, and `hmac.Equal` compares
every secret so timing does not reveal which one matched.

## Revoking a single key

Rotation retires *every* key signed with a secret. When one key leaks, that is
too blunt: you want that key refused while the other clients of the same tenant
keep working. Revoke it by fingerprint instead.

```bash
# Fingerprint = SHA-256 of the key string exactly as sent in X-API-Key
FP=$(printf '%s' "$LEAKED_KEY" | sha256sum | cut -d' ' -f1)

curl -X POST https://127.0.0.1:8082/admin/revocations \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d "{\"fingerprints\":[\"$FP\"]}"          # or {"keys":["$LEAKED_KEY"]}, hashed server-side

curl -X DELETE "https://127.0.0.1:8082/admin/revocations/$FP"   # undo
curl https://127.0.0.1:8082/admin/revocations                    # count + fingerprints
```

Add `"ttl":"24h"` to make the revocation temporary — useful when the leaked key
expires sooner than you can rotate. Behaviour:

- Only **fingerprints** are stored, never raw keys, so the set cannot become a
  credential store; the admin API and the file expose hashes only.
- The check runs *before* the MAC, so a revoked key is refused while its secret
  is still configured; sibling keys signed with that secret are unaffected.
- A revoked key is `401`, counted as `tenant_identity_total{...,result="revoked"}`,
  and logged server-side.
- The set is bounded (`--tenant-key-revocations-max`, default 100 000) and
  lapsed entries are reclaimed when it fills; exceeding capacity returns `409`.

Durability: point `--tenant-key-revocations` at a file (create it empty first —
a missing file is a startup error rather than a silent no-op). Every change is
written atomically with mode `0600`, so revocations survive a restart. Editing
the file by hand and calling `POST /admin/revocations/reload` also works, which
is the supported way to bulk-import or purge.

File format, one entry per line:

```
# lines starting with '#' are comments
<64 hex chars>                    # permanent revocation
<64 hex chars>,<unix timestamp>   # temporary revocation
```

Revocation applies only in verified modes (`hmac` and `jwt`): an identity you
cannot verify cannot meaningfully be revoked. In `header` mode the flag is
ignored and startup warns.

## JWT mode

When the identity provider already issues tokens, point the firewall at its key
set instead of minting keys of its own:

```bash
./gql-firewall \
  --tenant-mode=jwt \
  --jwt-jwks https://idp.example.com/.well-known/jwks.json \
  --jwt-issuer https://idp.example.com \
  --jwt-audience gql-firewall \
  --jwt-tenant-claim tenant_id
```

- **Algorithms** are an allowlist: `RS256/384/512`, `PS256/384/512`,
  `ES256/384/512`, `EdDSA`. Symmetric algorithms (`HS*`) are refused even when a
  key exists, because accepting them alongside asymmetric keys is the classic
  key-confusion attack (`alg: none` is refused for the same reason). The token's
  `alg` must also match the key type, so an EC key cannot be used to verify an
  `RS256` header.
- **Keys** come from a JWKS document, either a local file or an **`https`** URL
  fetched at startup (5 s timeout, 1 MB cap, redirects not followed). Plaintext
  `http` is accepted only from a loopback host: the key set *is* the trust anchor
  for every tenant identity, so a remote plaintext fetch lets an on-path attacker
  substitute their own public key and mint tokens for any tenant — after which
  every signature, `alg`, issuer, audience and expiry check passes. RSA moduli
  under 2048 bits, EC points that are not on the configured curve, duplicate
  `kid`s, and multi-key sets with an unlabelled key are all startup errors.
- **Claims**: `exp` is required unless `--jwt-allow-no-expiry` is set, `nbf` is
  honoured, `iss`/`aud` must match when configured (`aud` may be a string or an
  array). The tenant claim defaults to `tenant_id` and must be a canonical tenant
  identifier — a JWT signed by a trusted IdP still cannot smuggle
  `acme\ninjected` into logs and policy input.
- **Rotation** is automatic. The key set is re-read on an interval
  (`--jwt-jwks-refresh`, default `15m`; `0` disables it) and swapped in
  atomically, so a new `kid` starts verifying — and a retired one stops — without
  a restart. A failed fetch, an empty document or one that breaks the load rules
  leaves the previous keys in force: rotation can never disable verification, and
  an IdP outage does not take authentication down with it. `POST
  /admin/jwks/reload` forces an immediate refresh for a just-published key set.
  Watch `gql_firewall_jwks_refresh_total{result}` and `gql_firewall_jwks_keys`:
  a sustained `failure` rate means the verifier is trusting keys the issuer may
  already have withdrawn. `gql_firewall_jwks_keys` is published from the loaded
  set at startup as well as on every refresh, so it stays truthful with
  `--jwt-jwks-refresh=0`.
- **Revocation** works on the token string exactly as it does for HMAC keys
  (`POST /admin/revocations {"keys":["<token>"]}`), which is the only way to
  retire a JWT before its `exp`.
- `--tenant-mode=jwt` ignores `--tenant-key-secret` (a warning is logged).

Choose `jwt` when an IdP is already in place and the tenant maps to a claim;
choose `hmac` when you need keys this firewall can mint and revoke itself.

## mTLS mode

Where a service mesh or gateway already issues client certificates, the tenant
can come from the certificate itself — no token, no key:

```bash
./gql-firewall \
  --tenant-mode=mtls \
  --tls-cert /etc/gql/server.crt --tls-key /etc/gql/server.key \
  --tls-client-ca /etc/gql/client-ca.pem \
  --mtls-tenant-source cn          # cn | san-dns | san-uri
```

- The listener is forced to `RequireAndVerifyClientCert`, and the resolver
  **re-verifies** the presented chain against the same CA pool with
  `ExtKeyUsageClientAuth`. Without that second check, a listener configured with
  `RequireAnyClientCert` (or with verification disabled) would let any
  certificate name any tenant — the R95 bug at the transport layer. Certificates
  from an unknown CA are refused even when the CN matches a real tenant.
- The tenant is read from the common name, the first DNS SAN, or the **last path
  segment** of the first URI SAN (`spiffe://cluster.local/ns/team/sa/acme` →
  `acme`; a URI with no path falls back to the host). The result must be a
  canonical tenant identifier: a certificate cannot carry `acme\ninjected` into
  logs or policy input.
- There is no anonymous path in this mode: a TLS connection without a client
  certificate is `401`. Reaching the handler over plaintext is a configuration
  error, not an unauthenticated request.
- **Revocation** uses the R107 fingerprint set: revoke the SHA-256 of the
  certificate DER (`openssl x509 -in client.crt -outform DER | sha256sum`).
  Revoked certificates are counted as `tenant_identity_total{source="mtls",result="revoked"}`.
- Client certificates are optional (ignored) in other modes unless
  `--tls-client-auth=request|require` is set, in which case they authenticate the
  connection but do not name the tenant.

## Responses

| Situation | Status | Body |
|---|---|---|
| Key present but forged, malformed or expired | `401` | `{"error": "invalid tenant credentials"}` |
| Key present but revoked | `401` | `{"error": "invalid tenant credentials"}` |
| Key valid, tenant not registered (and tenants exist) | `403` | `reason: unknown tenant is not registered` |
| Key valid, tenant registered | forwarded | — |
| No key | forwarded as anonymous | — |

The `401` never echoes the presented value: a client that sent a raw secret in
the `X-API-Key` header will not see it reflected. The reason is logged
server-side.

## Telemetry

- `gql_firewall_tenant_identity_total{source,result}` — `result` is `present`,
  `absent`, `invalid` or `revoked`. Alert on a sustained `invalid` rate
  (probing, or a client with a retired secret), on any `revoked` (a key you
  retired is still in use — the leak is live), and on `source="header"` after
  stage 3.
- `gql_firewall_requests_blocked_total{reason="unknown_tenant"}` — valid
  signature for a tenant this firewall has no configuration for.

## See also

- `--unknown-tenant` (default `deny`) in the README: unregistered tenants are
  refused once any tenant is registered; single-tenant deployments are
  unaffected.
- `--opa-cache-max-entries`: the decision cache is bounded and keyed on tenant
  **and** identity source, so a verdict cannot be replayed across assurance
  levels.
