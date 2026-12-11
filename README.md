# gql-firewall

A **GraphQL firewall sidecar** that intercepts, inspects, and secures GraphQL requests before they reach your upstream server. Built entirely in Go with OPA/Rego integration for policy-as-code — covering the [OWASP GraphQL Top 10](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html) and common attack vectors.

```
        ┌───────────┐    GraphQL     ┌──────────────┐  rules  ┌─────────┐
 Client ─▶  gql-    │  query/block   │   Upstream   │◀───────▶│  OPA    │
        │  firewall │───────────────▶│   GraphQL    │  eval   │ Sidecar │
        │ sidecar   │    response    │   Server     │         │(optional)│
        └───────────┘               └──────────────┘         └─────────┘
```

## Attack Coverage

gql-firewall's OPA Rego policies (49 tests) cover 13 attack categories, with 127 additional red-team attack simulation tests at the HTTP transport layer:

### OPA Policy Coverage (13 categories)

| # | Attack Vector | Detection | Status |
|---|---|---|---|
| 1 | **Introspection Abuse** — `__schema` / `__type` / `__typename` discovery | Blocks exact and nested paths | ✅ |
| 2 | **Depth-based DoS** — Nested query bombs `{a{b{c{...}}}}` | `depth_limit: 10` | ✅ |
| 3 | **Alias-based DoS** — Same field × 500 aliases | `field_count > 100` threshold | ✅ |
| 4 | **Directive-based DoS** — Expensive custom directives | `max_directives: 5` | ✅ |
| 5 | **Batching Attack** — Multiple ops in one request | `max_batch_size: 1` | ✅ |
| 6 | **Unauthorized Field Access** — PII, secrets, admin fields | 12-field blocklist + allowlist | ✅ |
| 7 | **Mutation Abuse** — Subscriptions in prod, unexpected state changes | Operation type restrictions | ✅ |
| 8 | **Argument Injection** — Deeply nested argument objects | `max_argument_depth: 5` | ✅ |
| 9 | **N+1 Abuse** — Excessive list field requests | `max_lists_requested: 5` | ✅ |
| 10 | **Fragment Explosion** — `... on Type` across many unions | `max_fragment_spreads: 15` | ✅ |
| 11 | **Query Cost** — Cheap-to-parse, expensive-to-execute queries | `depth × field_count ≤ 50` budget | ✅ |
| 12 | **Persisted Query Bypass** — Dynamic queries in PQ-only mode | `require_persisted_queries` + hash validation | ✅ |
| 13 | **Tenant Identity Spoofing** — forged tenant ID selects a policy set | HMAC-signed keys, IdP JWTs or mTLS client certificates; unregistered tenants refused; `require_verified_tenant` gate | ✅ |

### Red-Team Verified Transport Protection (202 attack simulation tests)

All verified with TDD — tests written first, then defenses implemented.

| # | Attack Vector | Defense | Status |
|---|---|---|---|
| R1 | Missing `Content-Type` header | Reject with 415 unless JSON Content-Type present | ✅ |
| R2 | Wrong `Content-Type` (`text/plain`) | Same R1 fix | ✅ |
| R3 | Case-sensitive path bypass (`/GRAPHQL`) | `strings.ToLower` before suffix check | ✅ |
| R4 | Path traversal (`/graphql/../admin`) | 🟡 Go normalizes before handler sees it | ✅ |
| R5 | Query string injection | Body `query` field validated | ✅ |
| R6 | OPA reason injection | `sanitizeReason()` filters non-printable ASCII | ✅ |
| R7 | Double `Content-Type` header | Go's `Header.Get()` returns first value | ✅ |
| R8a | GET without `?query=` param | Returns 400 | ✅ |
| R8b | GET with blocked query | Intercepted and returns 403 | ✅ |
| R8c | GET with allowed query | Intercepted and forwarded | ✅ |
| R9 | Empty body | Returns 400 | ✅ |
| R10 | Whitespace-only body | Returns 400 | ✅ |
| R11 | Valid JSON, no `query` field | Returns 400 | ✅ |
| R12 | OPA cache memory exhaustion | Mitigated by hash-keyed cache | ✅ |
| R13 | Log injection via tenant ID | `%q` escaping | ✅ |
| R14 | Duplicate Content-Type (first valid) | Go header behavior | ✅ |
| R15 | Tenant ID edge case (`__double`) | `hasLeadingContent()` guard | ✅ |
| R17 | Cache key collision | FNV-hashed field paths | ✅ |
| R18 | Invalid JSON in blocked responses | `sanitizeReason()` ensures valid JSON | ✅ |
| R24 | Upstream URL validation | `proxy.New()` returns error on invalid URLs | ✅ |
| **R27** | **HTTP Method Override** (X-HTTP-Method-Override) | Still inspected as POST (same path) | ✅ |
| **R28** | **Content-Type: application/graphql** | Rejected — only JSON accepted | ✅ |
| **R29** | **JSON with UTF-8 BOM** | Go's JSON decoder strips BOM automatically | ✅ |
| **R30** | **URL-encoded form body** | Rejected — 415 Unsupported Media Type | ✅ |
| **R31** | **Anonymous inline fragment** `{ ... { } }` | Parser handles correctly | ✅ |
| **R32** | **Variable as directive arg** `@skip(if: $s)` | Parser extracts variables and operation directives | ✅ |
| **R33** | **Negative body limit** | Treated as unlimited, flag validated at startup | ✅ |
| **R34** | **Zero body limit** | Treated as unlimited (skips MaxBytesReader) | ✅ |
| **R35** | **Deep fragment chain (300+)** | No stack overflow — visited set prevents re-entry | ✅ |
| **R36** | **Batch item with empty query** | Returns 400 | ✅ |
| **R37** | **Duplicate JSON keys in body** | Go uses last value, no crash | ✅ |
| **R38** | **Unicode escapes in JSON body** | Decoded by JSON stdlib, parsed correctly | ✅ |
| **R39** | **Upstream URL without host** | `New()` returns error | ✅ |
| **R40** | **Upstream file:// scheme** | `New()` returns error | ✅ |
| **R41** | **Very long operation name** (10K chars) | Parses without memory issues | ✅ |
| **R42** | **Comment with special chars** (emoji, unicode) | Parser handles correctly | ✅ |
| **R43** | **Batch with mixed query/mutation** | Each item inspected independently | ✅ |
| **R44** | **Colliding query hashes** (same depth, different paths) | Hash includes full query text | ✅ |
| **R45** | **Deep argument nesting** (7 levels) | `argument_depth` measured correctly | ✅ |
| **R46** | **Complex variable types** `[[[String!]!]!]!` | Parser extracts variable count | ✅ |
| **R47** | **Very long field argument string** (50K chars) | Parses without OOM | ✅ |
| **R48** | **Deeply nested JSON body** (10k levels) | Rejected — `json.Decoder` has depth limits | ✅ |
| **R49** | **Trailing garbage after JSON** `{...}extra` | `dec.More()` check rejects trailing data | ✅ |
| **R50** | **Rate limiter memory exhaustion** (10k keys) | Bucket cleanup removes stale keys every minute | ✅ |
| **R51** | **Admin API body limit** | `10MB MaxBytesReader` on PUSH handlers | ✅ |
| **R52** | **POST with query in URL params only** | Body takes precedence; empty body → 400 | ✅ |
| **R53** | **Very many arguments on field** (500) | Parser handles correctly | ✅ |
| **R54** | **Non-standard methods** (OPTIONS/PUT/DELETE) | Pass through without inspection (correct) | ✅ |
| **R55** | **Null bytes in JSON strings** | Go's JSON decoder rejects null bytes | ✅ |
| **R56** | **Rate limiter concurrent race** (50 goroutines) | Mutex-guarded bucket map, no race | ✅ |
| **R57** | **Very many fields in query** (10k) | Parser extracts all field paths correctly | ✅ |
| **R58** | **Batch with 1000+ items** | Each item inspected independently | ✅ |
| **R59** | **Very large number in variables JSON** | Stored as `json.RawMessage`, no overflow | ✅ |
| **R60** | **Multiple Content-Type values** | Go uses first value (`application/json` accepted) | ✅ |
| **R61** | **GET with invalid variables JSON** | Variables error is non-fatal, query still forwarded | ✅ |
| **R62** | **Field names matching directive names** | `skip`, `include`, `deprecated` as field names | ✅ |
| **R63** | **Admin API enormous payload** (10MB config) | `MaxBytesReader` limits body, returns error | ✅ |
| **R64** | **Multiple GraphQL queries in one body field** | Parser fails on combined syntax → 400 | ✅ |
| **R65** | **CRLF injection in OPA reason** (response splitting) | `sanitizeReason()` strips chars < 32 and > 126 | ✅ |
| **R66** | **Admin API empty token** (no auth) | Non-loopback binds require `--admin-token`; default bind is loopback | ✅ |
| **R67** | **Rate limiter X-Forwarded-For** | Buckets keyed on peer IP; XFF honoured only with `--trust-proxy-headers` | ✅ |
| **R68** | **Mutation fields bypass schema validation** | `Validate()` now checks Mutation/Subscription root types | ✅ |
| **R69** | **Conjunctive query (many fields + args + depth)** | Parser handles complex combinations correctly | ✅ |
| **R70** | **Admin API GET to /admin/rules/update** | Returns 405 Method Not Allowed | ✅ |
| **R71** | **Very large integer in argument** (`999...`) | Stored as string in AST, no overflow | ✅ |
| **R72** | **Batch item with empty query string** | Returns 400 Bad Request | ✅ |
| **R73** | **Content-Type charset variations** | Accepted (charset/encoding variations don't bypass) | ✅ |
| **R74** | **Multi-value X-Forwarded-For header** | No crash; first value used by rate limiter | ✅ |
| **R75** | **Admin API missing rate limiting** | Not wrapped (separate port; documented) | ✅ |
| **R76** | **OPA sidecar HTTP conn exhaustion** | Transport configured: MaxIdleConns=10, IdleConnTimeout=30s | ✅ |
| **R77** | **Path encoding: trailing slash / case** | `isGraphQLPath` verified against normalized path | ✅ |
| **R78** | **Host header injection** | Upstream receives attacker Host; documented | ✅ |
| **R79** | **Rate limiter zero burst blocks first** | Burst=0 means first request blocked (by design) | ✅ |
| **R80** | **Empty OPA endpoint allows all** | Guarded by CLI validation on startup | ✅ |
| **R81** | **Very long valid field path** | Schema validates without overflow | ✅ |
| **R82** | **Self-referencing schema types** | No infinite loop in Validate() | ✅ |
| **R83** | **Batch envelope drops tenant identity** | `X-API-Key` tenant applied to every batch item | ✅ |
| **R84** | **Decision cache bleeds across tenants** | Cache key includes `tenant_id` | ✅ |
| **R84b** | **Decision cache bleeds across variables** | Cache key includes request variables | ✅ |
| **R85** | **Path-encoding collision poisons cache** (`[x.y z]` vs `[x.yz]`) | Length-prefixed path encoding + SHA-256 | ✅ |
| **R86** | **Block-reason metric cardinality bomb** | Reasons normalised to bounded label categories | ✅ |
| **R87** | **Admin API exposed without a token** | Non-loopback bind requires `--admin-token` | ✅ |
| **R88** | **Rate-limit bypass via header rotation** (`X-API-Key`, `X-Forwarded-For`) | Buckets keyed on peer IP; XFF opt-in | ✅ |
| **R89** | **Rate-limiter bucket-map exhaustion** | `MaxKeys` cap with shared overflow bucket | ✅ |
| **R90** | **Fragment dedup undercounts depth** | Per-spread fragment metrics (memoised, cycle-safe) | ✅ |
| **R91** | **Trailing-slash path bypass** (`/graphql/`, `/graphql//`) | Path normalised before inspection | ✅ |
| **R92** | **Unbounded batch size** | `--max-batch-size` (default 100) | ✅ |
| **R93** | **Unbounded parse concurrency** | Bounded parse pool, `503` when saturated | ✅ |
| **R94** | **OPA outage disables every rule** | `--opa-fail-closed` now defaults to `true` | ✅ |
| **R95** | **Unverified tenant identity** (`X-API-Key` prefix) | Identity source labelled; unregistered tenants refused; `require_verified_tenant` policy knob | ✅ |
| **R96** | **Forged, unsigned or expired tenant key** | HMAC-signed keys verified before use; `401` on failure; rotation without downtime | ✅ |
| **R97** | **Ambiguous `X-API-Key` headers split identity** (duplicate/folded values, oversized keys, signed claims with hostile tenant IDs) | Exactly one canonical credential accepted; length-capped before MAC work; verified claims pattern-validated | ✅ |
| **R98** | **Parser nesting bomb runs before policy** (300KB of `{a{a{…` burned 2.4s of CPU; ~900KB got the sidecar OOM-killed before any Rego rule saw the operation) | Pre-parse linear nesting scan (`parser.MaxQueryNestingDepth`, 1024 levels) that mirrors gqlparser's lexer; `400` without touching the upstream or OPA | ✅ |
| **R99** | **Nesting-limit bypass via lexer desync** (`#` comment terminated by a lone `\r` and block strings closed by a 4+ quote run both made the R98 scan swallow text the lexer still parses, so the bomb reached the recursive descent) | Scan ends literals exactly where `readComment`/`readBlockString` do — control bytes end comments, whole quote runs are consumed; differential test pinned to the lexer's next token, not `Pos.End` | ✅ |
| **R100** | **Parse concurrency cap refunded its slot on timeout** (a timeout abandons the wait, not the work: the goroutine kept allocating while the freed slot admitted the next slow query, so `--max-concurrent-parses` bounded nothing once one body outlived `--parse-timeout`; reachable because `--max-body-mb` is tunable and `0` = unlimited) | Slot is now released **by the parse goroutine when the work finishes**, making N a true bound on live parses; a recovery test proves the slot is not leaked. Nesting-scan guard upgraded from a fixed table to a seeded structural fuzz + resync cross-product checked against the real lexer | ✅ |
| **R101** | **AST amplification — depth-capped but wide documents** (a 1MB body of `{a a a …}` is 524,287 field nodes, **147.7MB allocated / 123.6MB retained / 177ms** at depth 1, so every depth and cost rule passes it; the 64-slot parse pool reaches ~7.9GB and the sidecar is OOM-killed. The body limit bounds input bytes, not expansion) | Node budget counted in the same linear pre-parse scan as the nesting check (`parser.MaxQueryNodes`, 10,000 name/number tokens ≈ 2.8MB of AST); aliases and argument values count, inert text in strings/comments does not. Measured after: same payload rejected in **138µs with 0MB allocated**, live `400` in 8.8ms with no RSS growth | ✅ |
| **R102** | **Value-node bomb — string literals were free** (R101 charged name/number tokens and skipped string literals because their *content* is inert; but each literal still materialises an `ast.Value`, so `{a(x:["s" "s" …])}` with 100,000 literals is a 390KB body the scan scored as **2 nodes**. It parsed and allocated **24.5MB** — 10.7× the 10,000-node ceiling, ~63MB per parse at the 1MB body limit, ~4GB across the 64-slot pool) | Every string and block-string literal is charged as one AST node in the same linear pre-parse scan; bytes *inside* the literal stay free, so a single 400KB string argument is still one node and still forwarded. Measured after: a 900KB / 150,000-literal bomb is rejected in **19ms with +5.7MB RSS** (the body copy only), live `400`, batch of 8 rejected at item 0 | ✅ |
| **R103** | **Empty-container value bomb — `[]` and `{}` were free** (R101/R102 charged names, numbers and literals but left `{` and `[` uncounted, reasoning that only the leaves inside a container cost anything. An *empty* container is still an AST node: `[]` and `{}` are valid GraphQL values, each materialises an `ast.ListValue`/`ast.ObjectValue`, and the scan charged nothing. `{a(x:[[] [] …])}` with 100,000 empty lists is a 300KB depth-1 body scored as **2 nodes** — 3 bytes of payload per AST node, *cheaper* than R102's literal bomb — and it parsed and allocated **31.3MB**, 11× the ceiling; the `{}` spelling gave 15.6MB for 150KB. At the 1MB body limit that is ~100MB per parse, ~6GB across the 64-slot pool) | Container tokens are charged to the same node budget as leaves — one node per `{` or `[` — in the same linear, allocation-free pre-parse scan. Accounting is now exact rather than conservative: `f(x:[1])` is four real AST nodes (field, argument, ListValue, int) and costs four. Measured after: a 300KB / 100,000-container bomb is rejected by the scan with **no parse and no allocation**, live `400` in 4.7ms with the upstream never reached and RSS flat at 29MB; the batch envelope is rejected whole; large-but-admissible documents (2,500 fields, 400KB single string argument) still forward | ✅ |
| **R104** | **Node budget bound only the paths that had a test** (R101-R103 pinned the budget on the POST body and the batch envelope. The GraphQL-over-HTTP GET branch (`?query=`) reaches the parser by a separate route; with an allowing policy an over-budget GET document would forward to the upstream and expand into a full AST there. Correct today, but unpinned — a refactor dropping the scan on that branch broke nothing in the suite) | The GET branch is pinned to the same budgeted parse by two wire tests: an over-budget GET is rejected `400` with the upstream never reached, and a large-but-admissible GET still forwards. Proven with a build-time overlay that removes the GET parse — the test flips to `200` with the upstream called, so the pin has teeth rather than describing itself | ✅ |
| **R105** | **Alias hid the field from every name-based rule** (`s:__schema`, `t:__type(name:"Query")` and `u:user { p:password }` all forwarded `200` with the upstream called while the unaliased forms returned `403`: the parser recorded the *response key* in `field_paths`, so the introspection deny, the field blocklist and the schema validator never saw the real field — a one-character rename defeated them) | `field_paths` is built from the field the server resolves, not the alias, so introspection/blocklist/allowlist/schema rules match regardless of aliasing; aliases still count toward `field_count` and the AST node budget, so alias bombs stay bounded. Verified live: every aliased form now returns `403` with the upstream never reached | ✅ |
| **R106** | **Empty parameter set meant "no limits"** (embedded mode started with `--opa-embed` but no `--opa-params` left `input.params` empty, so every shape rule — depth, field count, cost, directives, batch, lists, fragment spreads, persisted queries — was inert. A depth-500 query and a 200-alias query forwarded `200` unexamined while the README advertised depth 10 / 100 fields. Tests asserting "allowed when param not set" encoded the bug) | The policy resolves each parameter through a `param()` helper with the documented secure defaults, so an absent key falls back to the documented limit while an explicit `false`/`0`/`[]` still overrides. Works for both embedded mode and a data-less OPA sidecar; the tests that asserted fail-open behaviour were flipped, and live probes confirm depth-50 to depth-500, 200 aliases and oversized cost are all rejected `400`/`403` with realistic traffic still forwarding | ✅ |
| **R107** | **Retiring one leaked key meant rotating the secret for everyone** (revocation did not exist: a leaked signed key could only be retired by rotating the shared secret and reissuing keys to *every* client of that tenant, or by waiting for its `exp`. Worse, two keys minted for the same tenant in the same second were byte-identical, so "revoke this one" could not even be expressed) | Every issued key carries a random 128-bit `jti`, so keys are distinct and individually addressable. The firewall keeps a bounded set of SHA-256 key **fingerprints** (never raw keys), checked *before* the MAC so a revoked key is refused while its secret stays valid and sibling keys keep working. Admin API revokes by fingerprint (preferred) or raw key with an optional TTL, `DELETE` restores, edits on disk take effect via reload, and the set persists to a `0600` file that must exist at startup; lapsed revocations are reclaimed when the set fills | ✅ |
| **R108** | **JWT mode (tenant identity from an IdP)** (not implemented: a JWT-shaped credential in `Authorization` was simply an unparseable `X-API-Key`, so deployments with an existing IdP had no way to use it, and the obvious hand-rolled workaround — trusting an unverified claim — reinstates R95) | `--tenant-mode=jwt` verifies the token against a JWKS (file, or https; plaintext http only from a loopback host — R111 — with a 5 s timeout, 1 MB cap and no redirects) with an algorithm allowlist that excludes `HS*` and `none`, requires the header `alg` to match the key type and any `kid`-declared `alg`, and checks `exp` (required unless explicitly waived), `nbf`, `iss` and `aud` (string or array) before reading the tenant claim. Keys are strength-checked (RSA ≥ 2048 bits, EC points on-curve, Ed25519 32 bytes), duplicate `kid`s and unlabelled multi-key sets fail at startup, and the claim must be a canonical tenant ID. Tokens are revocable through the R107 fingerprint set | ✅ |
| **R109** | **Retired signing keys stayed trusted until a restart** (the JWKS was read once at startup, so every IdP key rotation — and every emergency key retirement — needed a sidecar restart; a process that had been up for weeks kept accepting tokens signed by a key the IdP had already withdrawn) | The key set is re-read on an interval (`--jwt-jwks-refresh`, default 15m) and swapped in atomically, so verification never locks or observes a half-loaded set; a failed fetch or a document that parses into an unusable set (empty, malformed, weak key) leaves the previous keys in force rather than disabling verification. `POST /admin/jwks/reload` forces an immediate refresh, and `jwks_refresh_total{result}` plus `jwks_keys` make staleness observable | ✅ |
| **R110** | **mTLS tenant identity** (unimplemented, so service-to-service deployments that already hold client certificates had no way to name a tenant; deriving it from a certificate without pinning a CA would repeat R95 at the transport layer) | `--tenant-mode=mtls` with `--tls-client-ca` forces the listener to `RequireAndVerifyClientCert` **and** re-verifies each chain in the resolver against the CA pool with `ExtKeyUsageClientAuth`, so a listener configured to accept any certificate cannot mint an identity (a rogue CA presenting the *same* CN is refused at handshake). The tenant comes from CN, DNS SAN or the last segment of a URI SAN, must be canonical, and is revocable by the SHA-256 of the certificate DER. Plaintext or certificate-less requests are `401`, never anonymous | ✅ |
| **R111** | **The key set could be substituted in transit** (the JWKS names the trust anchors for *every* tenant identity, and `--jwt-jwks` accepted any `http://` URL. An on-path attacker answering that fetch substitutes a JWKS containing their own public key — after which tokens they minted pass the signature, `alg`/`kid`, issuer, audience, expiry and tenant-claim checks, giving them any tenant. Nothing warned; the loader itself had no test at all, so no test could have caught it) | The JWKS URL is authorisation-checked before any connection: https anywhere, plaintext only where it cannot leave the host (`127.0.0.0/8`, `::1`, `localhost` — a loopback sidecar). The check runs on the parsed `Hostname()`, so `http://127.0.0.1@evil.example/` and `http://localhost.evil.example/` are rejected rather than treated as local, and the error names the remedy. Non-http(s) schemes are refused, redirects are still not followed, and the loader is now covered by tests at both the policy and operator-entry-point levels | ✅ |

## CLI Flags

| Flag | Default | Description |
|---|---|---|
| `--listen` | `:8081` | Firewall proxy listen address |
| `--upstream` | `http://localhost:8080` | Upstream GraphQL server |
| `--schema` | `""` | Path to GraphQL SDL schema (optional) |
| `--opa` | `""` | OPA sidecar endpoint (e.g. http://localhost:8181/v1/data/graphql) |
| `--opa-embed` | `""` | Path to Rego policy file for embedded OPA evaluation |
| `--opa-params` | `""` | Path to parameters JSON file for embedded OPA |
| `--opa-cache-ttl` | `60s` | TTL for cached OPA decisions |
| `--opa-fail-closed` | `true` | Block when OPA is unreachable (set `false` to fail open) |
| `--opa-audit-only` | `false` | Log OPA would-be blocks without enforcing |
| `--log-format` | `text` | Log format: text or json |
| `--rate-limit` | `0` | Per-tenant/IP rate limit (req/sec, 0 = disabled) |
| `--rate-burst` | `0` | Rate limit burst size (0 = 2x rate-limit) |
| `--trust-proxy-headers` | `false` | Honour `X-Forwarded-For` for rate limiting (trusted proxy only) |
| `--admin` | `127.0.0.1:8082` | Admin API listen address (empty = disable) |
| `--admin-token` | `""` | Bearer token for admin API auth (required for non-loopback binds) |
| `--metrics-listen` | `""` | Separate metrics port (empty = serve on main port) |
| `--tls-cert` | `""` | TLS certificate file path |
| `--tls-key` | `""` | TLS private key file path |
| `--max-body-mb` | `1` | Maximum request body size in MB (0 = unlimited, must be ≥ 0) |
| `--max-batch-size` | `100` | Maximum queries accepted in one batch request |
| `--max-concurrent-parses` | `64` | Maximum concurrent query parses (≤ 0 disables the cap) |
| `--allowed-operation-names` | `""` | Comma-separated list of allowed operation names<br>(blocks unnamed + unlisted when non-empty) |
| `--tenant-mode` | `header` | Tenant identity mode: `header` (unverified) or `hmac` (signed keys) |
| `--unknown-tenant` | `deny` | Reject unregistered tenant IDs (`deny` applies only when tenants are registered) |
| `--tenant-key-secret` | `""` | HMAC secret(s), comma-separated newest first (or env `GQL_TENANT_KEY_SECRET`) |
| `--tenant-allow-unsigned` | `false` | Accept unsigned keys in hmac mode during migration (still labelled unverified) |
| `--tenant-key-issue` | `""` | Issue a signed key for this tenant ID, print it and exit |
| `--tenant-key-ttl` | `720h` | Lifetime for `--tenant-key-issue` (0 = no expiry) |
| `--tenant-key-revocations` | `""` | Revoked-key fingerprint file; must exist (may be empty) |
| `--tenant-key-revocations-max` | `100000` | Maximum revoked key fingerprints held in memory |
| `--jwt-jwks` | `""` | JWKS document for `--tenant-mode=jwt`: file path, or an `https` URL (plaintext `http` only from a loopback host) |
| `--jwt-issuer` | `""` | Required `iss` claim (empty = any issuer) |
| `--jwt-audience` | `""` | Required `aud` value (empty = any audience) |
| `--jwt-tenant-claim` | `tenant_id` | Claim carrying the tenant ID |
| `--jwt-allow-no-expiry` | `false` | Accept JWTs without `exp` (not recommended) |
| `--jwt-jwks-refresh` | `15m` | How often to re-read the JWKS (0 disables background refresh) |
| `--tls-client-ca` | `""` | PEM bundle of trusted client CAs (enables client certificate checks) |
| `--tls-client-auth` | `none` | Client certificate mode: `none`, `request` or `require` (`mtls` mode forces `require`) |
| `--mtls-tenant-source` | `cn` | Where the tenant ID lives in the client certificate: `cn`, `san-dns`, `san-uri` |
| `--version` | — | Print the version and exit |
| `--opa-cache-max-entries` | `10000` | Maximum cached OPA decisions (0 = default, negative = unlimited) |

### Upgrade notes (0.5.0)

Round 8 changes four defaults for fail-safe operation. Each is a deliberate
behaviour change; the previous behaviour remains available via the noted flag.

- **`--opa-fail-closed` now defaults to `true`.** If OPA is unreachable,
  requests are blocked instead of allowed. Pass `--opa-fail-closed=false` to
  restore fail-open.
- **`--admin` now defaults to `127.0.0.1:8082`.** Binding the admin API to a
  non-loopback address without `--admin-token` is refused at startup, because
  unauthenticated rule management is equivalent to disabling the firewall.
- **`X-Forwarded-For` is ignored for rate limiting** unless
  `--trust-proxy-headers` is set, so clients can no longer mint fresh buckets.
- **Batches above `--max-batch-size` (100) are rejected**, and more than
  `--max-concurrent-parses` (64) simultaneous parses return `503`.

### Upgrade notes (0.5.1)

- **Unregistered tenants are now rejected** whenever at least one tenant is
  registered (`--unknown-tenant=deny`, the default). A request presenting an
  unknown `X-API-Key` tenant previously fell through to the global parameter
  set; it now returns `403`. Set `--unknown-tenant=allow` to restore the old
  behaviour. Deployments that register no tenants are unaffected.
- **Tenant identity source reaches policy.** OPA input now carries
  `tenant_identity_source` and `tenant_known`. Existing policies are unaffected
  unless they set `require_verified_tenant`.
- **The decision cache is bounded** by `--opa-cache-max-entries` (default
  10 000). Use a negative value for the previous unbounded behaviour.
- **This release does not yet verify tenant identity.** `header` mode is an
  assertion for deployments behind an authenticating gateway; requesting an
  unimplemented verified mode fails at startup. `hmac` arrived in 0.6.0;
  `mtls` arrived in 0.8.0.

### Upgrade notes (0.6.0)

- **Verified tenant identity is available** with `--tenant-mode=hmac` and
  `--tenant-key-secret` (or `GQL_TENANT_KEY_SECRET`). Keys are minted with
  `--tenant-key-issue`; see [docs/tenant-identity.md](docs/tenant-identity.md)
  for the format and the three-stage migration from header mode.
- **Unverifiable credentials now return `401`** before policy evaluation.
  Unsigned keys in hmac mode are rejected unless `--tenant-allow-unsigned` is
  set for migration (they stay labelled `source="header"`, so
  `require_verified_tenant` still refuses them).
- **`--tenant-key-issue` exits after printing a key.** It does not start the
  server; combine it with `--tenant-key-ttl` to control lifetime.
- No change for header mode or for deployments with no tenants registered.

### Upgrade notes (0.7.0)

- **Keys are individually revocable (R107).** Issued keys now carry a random
  `jti`, so two keys minted for the same tenant are distinct — previously they
  were byte-identical within the same second. Existing keys keep verifying.
  Point `--tenant-key-revocations` at a file (create it empty: a missing file is
  a startup error) to make revocations survive restarts, and use
  `POST /admin/revocations` / `DELETE /admin/revocations/<fingerprint>` to retire
  one key without rotating the secret for every client.
- **New metric label value.** Revoked credentials are counted as
  `tenant_identity_total{result="revoked"}`. Any alert that enumerates `result`
  values should include it; a non-zero rate means a retired key is still in use.
- **JWT tenant identity is available (R108).** `--tenant-mode=jwt` with
  `--jwt-jwks` (file or URL) verifies IdP tokens — asymmetric algorithms only,
  with `iss`/`aud`/`exp` checks enabled when configured. The JWKS is read at
  startup, so key rotation is a restart.
- **mTLS tenant identity is available (R110).** `--tenant-mode=mtls` with
  `--tls-cert`/`--tls-key` and `--tls-client-ca` derives the tenant from the
  client certificate (`--mtls-tenant-source`: `cn`, `san-dns`, `san-uri`). The
  listener is forced to `RequireAndVerifyClientCert`, and the resolver
  additionally verifies each chain against the CA pool, so a misconfigured
  listener cannot turn a client certificate into an unverified claim. Client
  certificates are revocable through the same fingerprint set as keys and tokens
  (SHA-256 of the DER).
- **JWKS keys now rotate in the background (R109).** Existing `--tenant-mode=jwt`
  deployments start re-reading their JWKS every 15 minutes; a failed refresh
  keeps the previous keys, so the only visible change is a log line and the new
  `jwks_refresh_total`/`jwks_keys` metrics. Set `--jwt-jwks-refresh=0` to keep the
  previous load-once behaviour, or drive `POST /admin/jwks/reload` from your
  IdP's rotation hook.
- **mTLS tenant identity is available (R110).** `--tenant-mode=mtls` requires
  `--tls-cert`, `--tls-key` and `--tls-client-ca`, and forces
  `RequireAndVerifyClientCert`. Tenant comes from `--mtls-tenant-source`
  (`cn`/`san-dns`/`san-uri`). Certificates are revocable by DER fingerprint.
- **The binary reports its own version.** `gql-firewall --version` prints
  `gql-firewall <version>`; builds before 0.7.0 shipped R97–R106 without
  bumping the constant, so they under-reported their contents.

### Security Features

| Feature | Flag / Config | What it prevents |
|---|---|---|
| **Admin API auth** | `--admin-token` | Unauthorized admin API access (C-1) |
| **OPA fail-closed** | `--opa-fail-closed` (default on) | Bypass via OPA DoS (C-2) |
| **Config validation** | Built-in | Disabled protections via empty config (C-3) |
| **TLS encryption** | `--tls-cert` + `--tls-key` | Cleartext interception (H-5) |
| **Body size limit** | `--max-body-mb` | OOM via oversized requests (H-6) |
| **Batch size limit** | `--max-batch-size` | Amplification via batch arrays |
| **Bounded parse pool** | `--max-concurrent-parses` | Goroutine / CPU exhaustion |
| **Parser nesting cap** | Built-in (`parser.MaxQueryNestingDepth` = 1024) | CPU / OOM exhaustion from nesting bombs that never reach policy |
| **Rate-limit key integrity** | `--trust-proxy-headers` (off) | Throttling bypass via forged headers |
| **Rate-limiter memory cap** | Built-in (`MaxKeys`) | Bucket-map exhaustion |
| **Admin bind guard** | `--admin` (loopback) / `--admin-token` | Unauthenticated rule rewrite |
| **Server timeouts** | Built-in | Slow loris / connection exhaustion (H-7) |
| **Tenant identity source** | `--tenant-mode`, `--unknown-tenant` | Unverified identity is labelled; unregistered tenants are refused |
| **Sanitized errors** | Built-in | Information disclosure (H-4) |
| **Improved cache key** | Built-in | OPA cache poisoning (H-3) |
| **Metrics isolation** | `--metrics-listen` | Traffic pattern leakage (M-4) |
| **Graceful shutdown** | Built-in | Dropped requests on deploy (M-3) |
| **Panic recovery** | Built-in | Process crash on handler panic (H1) |
|| **Security headers** | Built-in | MIME sniffing / clickjacking (H2) |
|| **Query parse timeout** | Built-in | CPU exhaustion via crafted queries (H3) |
|| **Upstream URL validation** | Built-in | Scheme injection / SSRF (H4) |
|| **Operation name allowlist** | `--allowed-operation-names` | Anonymous/unlisted operation probing |

### Tenant identity model

A tenant ID selects which policy configuration (`tenant_config`) applies, so the
firewall is explicit about whether that identity is **proven** or merely
**asserted**.

| Mode | Trust | Use when |
|---|---|---|
| `header` (default) | Asserted — parsed from `X-API-Key`, not verified | A trusted gateway authenticates the caller and strips inbound `X-API-Key` |
| `hmac` | Verified — HMAC-SHA256 signature checked against a configured secret | Any deployment with tenant-specific policy and no mTLS/JWT infrastructure |
| `jwt` | Verified — JWT signature checked against a JWKS, plus `iss`/`aud`/`exp` | An IdP already issues tokens that carry the tenant as a claim; keys rotate without a restart |
| `mtls` | Verified — TLS client certificate chain checked against `--tls-client-ca` | Service-to-service traffic where the mesh or gateway already issues client certificates |

Issue and rotate keys with the binary itself:

```bash
export GQL_TENANT_KEY_SECRET=$(openssl rand -hex 32)
./gql-firewall --tenant-key-issue acme --tenant-key-ttl 720h
./gql-firewall --tenant-mode=hmac --tenant-key-secret "$NEW,$OLD" ...
```

For the key format, the three-stage migration from header mode, rotation and
response semantics, see [docs/tenant-identity.md](docs/tenant-identity.md).

Rules of the model:

- **Unregistered tenants are refused** (`--unknown-tenant=deny`, the default)
  once any tenant is registered. Previously a typo or a forged ID silently fell
  through to the global parameter set, letting a client choose which
  configuration set measured its request. Deployments with no registered
  tenants are unaffected; `--unknown-tenant=allow` restores the old behaviour.
- **Anonymous is not "unknown".** A request that presents no tenant identity is
  evaluated against the global parameters.
- **Policies can gate on assurance level.** OPA input carries
  `tenant_identity_source` (`header`/`hmac`/`jwt`/`mtls`) and `tenant_known`, so
  a deployment can refuse asserted identities:

  ```rego
  deny contains msg if {
      input.params.require_verified_tenant == true
      input.tenant_id != ""
      input.tenant_identity_source != "hmac"
      msg := sprintf("tenant identity source %q is unverified", [input.tenant_identity_source])
  }
  ```

- **Provenance is observable.** `gql_firewall_tenant_identity_total{source,result}`
  counts resolutions and `gql_firewall_requests_blocked_total{reason="unknown_tenant"}`
  counts refused claims — alert on a spike to catch probing or misconfiguration.
- **Decisions are cached per identity.** The decision cache is bounded
  (`--opa-cache-max-entries`) and keyed on tenant *and* identity source, so a
  verdict can never be replayed for a different caller or assurance level.

### Core
- **GraphQL query parsing** — Parses queries, mutations, and subscriptions using `gqlparser/v2`. Extracts operation type, name, depth, field count, and full field paths.
- **OPA/Rego policy engine** — All firewall rules are expressed as Rego policies. Supports two deployment modes:
  - **Sidecar mode** (`--opa`): Evaluate policies via an OPA sidecar HTTP endpoint. Best for scale-out deployments.
  - **Embedded mode** (`--opa-embed`): Evaluate policies in-process using the OPA Go library. Zero external dependencies, ~10µs evaluation time.
- **13 attack categories covered** — See table above. All OWASP GraphQL Top 10 + 3 additional vectors.
- **Configurable via OPA data injection** — Parameters (depth_limit, max_field_count, field_blocklist, etc.) are injected as OPA data. Update at runtime via admin API.
- **SDL schema-aware validation** — Accept a GraphQL schema file (`--schema`). Validates requested fields exist on Query type before forwarding.
- **Live admin API** — View and update rules at runtime via REST API on `:8082`.
- **Prometheus metrics** — `/metrics` endpoint with counters for requests, blocks, latency, rule evaluations, and OPA calls.
- **Per-tenant policy isolation** — Each tenant (identified via `X-API-Key` header) can have its own rules configuration. Managed via admin API.

### Performance
- **Pure Go binary** — Single static binary, no runtime dependencies. P99 <5ms with embedded OPA.
- **OPA decision caching** — Avoids redundant OPA calls for repeated query patterns. ~200µs vs ~2ms RPC on cache hit.

### Security
- **160 attack vectors covered** (47 OPA Rego + 113 red-team HTTP transport)
- **Red-team verified** — 277 `TestAttack_*` simulation tests across the Go packages (parser 54, proxy 153, tenant 21, server 15, ratelimit 16, integration 18) plus 55 Rego policy tests. Real vulnerabilities found and patched across 19 rounds.
- **Deny-override model** — requests pass by default, blocked only by matching deny rules (safe for phased rollout)
- **Sensitive field blocking** — SSN, passwords, credit cards, API keys, secrets
- **Introspection blocking** — direct + nested paths
- **Operation restrictions** — per-environment operation type control
- **Query cost budgeting** — Depth × field_count complexity budgets
- **Persisted query mode** — block dynamic queries in production
- **Rate limiting** — Via OPA policies with external data integration
- **Audit-only mode** — `--opa-audit-only` runs OPA in log-only mode for safe data collection before enforcement

### Observability
- **Prometheus `/metrics`** — Exposes request counts (by outcome + operation type), blocked request counters (by rule reason), latency histograms (by outcome), rule evaluation counters, OPA call counters, config reload counters, and active tenant gauge.
- **Structured deny reasons** — Every blocked query returns a machine-readable `"reason"` field.
- **Admin health endpoint** — `GET /admin/health` returns `{"status": "ok"}`, suitable for liveness probes.
- **Admin stats endpoint** — `GET /admin/stats` returns cache size and tenant counts.

## Quick Start

### Prerequisites
- Go 1.26.12+ (for building — the toolchain is pinned in `go.mod`; the go1.25 line is end-of-life and carries reachable `net/http` DoS advisories, as do go1.26.11 and earlier via GO-2026-7037/7049/7051/7052)
- OPA 1.0+ (optional, for policy evaluation — `opa test opa-policies/` validates)

### Install & Run

```bash
# Clone and build
git clone ... && cd gql-firewall
go build -o gql-firewall ./cmd/server/

# Start with embedded OPA (zero external dependencies)
./gql-firewall \
  --upstream http://localhost:8080 \
  --opa-embed ./opa-policies/graphql.rego \
  --opa-params ./config/params.json \
  --listen :8081

# Start with OPA sidecar
./gql-firewall \
  --upstream http://localhost:8080 \
  --opa http://localhost:8181/v1/data/graphql \
  --listen :8081 \
  --admin :8082

# Start with all optional features
./gql-firewall \
  --upstream http://localhost:8080 \
  --opa-embed ./opa-policies/graphql.rego \
  --opa-params ./config/params.json \
  --schema ./schema.graphql \
  --listen :8081 \
  --admin :8082 \
  --opa-cache-ttl 60s
```

### Test It

```bash
# Valid query (should pass)
curl -X POST http://localhost:8081/graphql \
  -H "Content-Type: application/json" \
  -d '{"query": "{ hello }"}'

# Deep query (blocked by depth limit = 10)
curl -X POST http://localhost:8081/graphql \
  -H "Content-Type: application/json" \
  -d '{"query": "{ a { b { c { d { e { f } } } } } }"}'

# Sensitive field (blocked by field blocklist)
curl -X POST http://localhost:8081/graphql \
  -H "Content-Type: application/json" \
  -d '{"query": "{ user { name ssn } }"}'

# Introspection (blocked by OPA policy if deployed)
curl -X POST http://localhost:8081/graphql \
  -H "Content-Type: application/json" \
  -d '{"query": "{ __schema { types { name } } }"}'

# Blocked operation type
curl -X POST http://localhost:8081/graphql \
  -H "Content-Type: application/json" \
  -d '{"query": "subscription OnMsg { messageAdded { id } }"}'
```

## Configuration

### Parameters JSON

All firewall parameters are injected as OPA data. Create a JSON file that mirrors the Rego policy parameters:

```json
{
  "depth_limit": 10,
  "max_field_count": 100,
  "blocked_operations": ["subscription"],
  "field_blocklist": ["__schema", "__type", "user.ssn", "user.password"]
}
```

| Field | Type | Default | Description |
|---|---|---|---|
| `depth_limit` | number | 10 | Max query nesting depth |
| `max_field_count` | number | 100 | Max fields per query |
| `blocked_operations` | array | `["subscription"]` | Operation types to block |
| `allowed_operations` | array | `[]` | Only allow these operation types |
| `field_allowlist` | array | `[]` | Only allow these field paths |
| `field_blocklist` | array | `[]` | Block these field paths (overrides allowlist) |
| `max_directives` | number | 5 | Max directives per query |
| `max_batch_size` | number | 1 | Max operations per batch |
| `max_argument_depth` | number | 5 | Max argument nesting depth |
| `max_lists_requested` | number | 5 | Max list fields per query |
| `max_fragment_spreads` | number | 15 | Max fragment spreads per query |
| `cost_budget` | number | 50 | Complexity budget (depth × field_count) |
| `require_persisted_queries` | bool | false | Block dynamic (non-persisted) queries |
| `allowed_operation_names` | array | `[]` | Only allow these operation names (blocks unnamed + unlisted) |

**Secure by default.** Every parameter above has the default shown even when no
params file is supplied: the policy resolves absent keys through `param()` to
the documented value, so `--opa-embed` alone (or a data-less OPA sidecar) still
enforces depth 10 / 100 fields / cost 50 and blocks subscriptions. An explicit
`false`, `0` or `[]` still overrides a limit for an operator who wants it off.

### OPA Policies

The `opa-policies/` directory contains production-ready Rego policy templates:

```bash
# Deploy to OPA sidecar
curl -X PUT --data-binary @opa-policies/graphql.rego \
  http://localhost:8181/v1/policies/graphql

# Debug: evaluate a specific query
echo '{"input": {"depth": 5, "field_count": 3, "operation_type": "query", "field_paths": ["user", "user.name"]}}' | \
  opa eval --data opa-policies/graphql.rego --input-file - "data.graphql"

# Run all policy tests
opa test opa-policies/ -v
```

The OPA input schema matches the parser's `QueryInfo` structure:

```json
{
  "input": {
    "operation_type": "query",
    "operation_name": "GetUser",
    "depth": 3,
    "field_count": 5,
    "field_paths": ["user", "user.name", "user.email"],
    "tenant_id": "acmecorp",
    "params": {
      "depth_limit": 10,
      "max_field_count": 100
    }
  }
}
```

## Admin API

| Endpoint | Method | Description |
|---|---|---|
| `GET /admin/health` | GET | Health check — returns `{"status": "ok"}` |
| `GET /admin/rules` | GET | Returns current rules configuration |
| `PUT /admin/rules/update` | POST/PUT | Update rules at runtime (accepts parameter JSON, pushed to OPA data store) |
| `GET /admin/stats` | GET | Returns runtime statistics (cache size, tenant count) |
| `GET /admin/tenants` | GET | List all configured tenant IDs |
| `GET /admin/tenants/{id}` | GET | Get a specific tenant's rules config |
| `POST /admin/tenants/{id}` | POST/PUT | Create or update a tenant's rules |
| `DELETE /admin/tenants/{id}` | DELETE | Remove a tenant's rules (falls back to default) |

```bash
# View current rules
curl http://localhost:8082/admin/rules

# Update rules at runtime
curl -X POST http://localhost:8082/admin/rules/update \
  -H "Content-Type: application/json" \
  -d '{"depth_limit": 5, "max_field_count": 50}'

# Create tenant-specific rules (tenant ID extracted from "myapp_..." API key)
curl -X PUT http://localhost:8082/admin/tenants/myapp \
  -H "Content-Type: application/json" \
  -d '{"depth_limit": 3}'

# List tenants
curl http://localhost:8082/admin/tenants

# Delete tenant
curl -X DELETE http://localhost:8082/admin/tenants/myapp

# Health check
curl http://localhost:8082/admin/health

# Stats
curl http://localhost:8082/admin/stats
```

## Metrics

Prometheus metrics are exposed at `/metrics` on the main listen port:

| Metric | Type | Labels | Description |
|---|---|---|---|
| `gql_firewall_requests_total` | Counter | `outcome`, `operation_type` | Total GraphQL requests |
| `gql_firewall_requests_blocked_total` | Counter | `reason` | Blocked requests by rule reason |
| `gql_firewall_request_duration_seconds` | Histogram | `outcome` | Pipeline latency |
| `gql_firewall_active_tenants` | Gauge | — | Active tenant count |
| `gql_firewall_rule_evaluations_total` | Counter | `rule` | Rule evaluation count |
| `gql_firewall_config_reloads_total` | Counter | — | Config hot-reload count |
| `gql_firewall_opa_requests_total` | Counter | `outcome` | OPA sidecar call count |
| `gql_firewall_opa_audit_blocks_total` | Counter | `reason` | Would-be OPA blocks in audit-only mode |

```bash
# Scrape metrics
curl http://localhost:8081/metrics
```

## Architecture

```
Request Flow
════════════

┌────────────────────────────────────────────────────────────┐
│  Client                                                     │
│  POST /graphql {"query": "..."}                             │
└─────────┬──────────────────────────────────────────────────┘
          │
          ▼
┌────────────────────────────────────────────────────────────┐
│  gql-firewall sidecar  (Go)                                 │
│                                                             │
│  1. Parse GraphQL body (JSON)                                │
│  2. Parse GraphQL query (Go gqlparser/v2, in-process)        │
│  3. Evaluate OPA policies (embedded or sidecar)              │
│     │                                    ┌───────────────┐  │
│     └───────────────────────────────────▶│ OPA           │  │
│                                          │ (:8181)       │  │
│                                          └───────────────┘  │
│  4. Forward or block?                                        │
└─────────┬──────────────────────────────────────────────────┘
          │                    ┌──── Blocked ────▶ 403 {error, reason}
          ▼                    │
┌────────────────────┐         │
│  Upstream GraphQL  │         │
│  Server            │         │
└────────────────────┘         │
          │                    │
          ▼                    ▼
     200 {data}           403 {"error": "request blocked",
                              "reason": "query depth exceeded limit"}
```

## Project Structure

```
gql-firewall/
├── cmd/server/main.go            # Entry point — wires everything together (+ test, 63 tests)
├── config/params.json             # Sample OPA parameters
├── internal/
│   ├── parser/                    # GraphQL query analysis (138 tests, including Rust compat)
│   ├── opa/                       # OPA evaluator: sidecar, embedded, data store, input builder (63 tests)
│   ├── metrics/                   # Prometheus instrumentation (11 tests)
│   ├── proxy/                     # HTTP reverse proxy (181 tests, incl. rounds 1–22)
│   ├── tenant/                    # Tenant identity: header/HMAC/JWT/mTLS, revocation (70 tests)
│   ├── ratelimit/                 # Token-bucket rate limiter (7 tests)
│   ├── testutil/                  # Shared test helpers  
│   └── integration/               # End-to-end pipeline tests (28 tests, including e2e HTTP tests)
├── opa-policies/                  # OPA Rego policy templates (55 tests)
│   ├── graphql.rego              # 13 attack categories, secure defaults + overrides via input.params
│   └── graphql_test.rego         # 55 policy tests
├── README.md
├── go.mod / go.sum
└── .gitignore
```

## Test Suite

```
Go:           573 test functions (676 including subtests)
              server(68), tenant(77), parser(138), proxy(181), integration(28), opa(63), metrics(11), ratelimit(7)
OPA/Rego:     55 tests   — 13 attack categories, edge cases, combined rules, tenant assurance
Total:        628 test functions (731 including subtests) — all passing
```

### Dependency & toolchain hygiene

`govulncheck ./...` reports **0 vulnerabilities affecting this codebase** (0 in imported
packages). Five regression guards (`internal/integration/toolchain_floor_test.go`) fail the
build if `runtime.Version()`, the `go.mod` `toolchain` pin, the README's advertised floor, the
`Dockerfile` builder image (`FROM golang:X.Y.Z`, which decides the stdlib baked into the
released container), or the CI `GO_VERSION` line drops below `go1.26.12`, so a downgrade
cannot silently reintroduce the fixed stdlib vectors (HPACK encoder race crash,
HTTP/2 trailer memory exhaustion, MIME header memory-limit bypass, CONNECT
desynchronization, x509 trust, MaxBytesReader header-race crash, ReverseProxy
trailer/IDNA CPU exhaustion, HTTP/2 authority pooling, media-type allocation).

```bash
# Run everything
go test ./... -count=1
opa test opa-policies/
```

---
## Deployment

### Docker

Build the image:

```bash
docker build -t gql-firewall:latest .
```

Run with embedded OPA (single container, zero external dependencies):

```bash
docker run -p 8081:8081 \
  -v $(pwd)/config/params.json:/app/config/params.json \
  gql-firewall:latest \
  --upstream http://host.docker.internal:8080 \
  --opa-embed /app/opa-policies/graphql.rego \
  --opa-params /app/config/params.json \
  --listen :8081
```

Run with OPA sidecar (separate OPA container required):

```bash
# Start OPA
docker run -d --name opa -p 8181:8181 \
  -v $(pwd)/opa-policies:/policies \
  openpolicyagent/opa:1.1.0 run --server /policies

# Start firewall
docker run -p 8081:8081 \
  gql-firewall:latest \
  --upstream http://host.docker.internal:8080 \
  --opa http://opa:8181/v1/data/graphql \
  --listen :8081
```

### Kubernetes Sidecar

Deploy the firewall as a sidecar container alongside your GraphQL server in the same pod:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: graphql-server
spec:
  replicas: 2
  selector:
    matchLabels:
      app: graphql
  template:
    metadata:
      labels:
        app: graphql
    spec:
      containers:
        - name: graphql
          image: my-graphql-server:latest
          ports:
            - containerPort: 8080
          readinessProbe:
            httpGet:
              path: /health
              port: 8080
        - name: gql-firewall
          image: gql-firewall:latest
          args:
            - --upstream=http://localhost:8080
            - --opa-embed=/app/opa-policies/graphql.rego
            - --opa-params=/app/config/params.json
            - --listen=:8081
            - --admin=:8082
          ports:
            - containerPort: 8081
              name: http
            - containerPort: 8082
              name: admin
          volumeMounts:
            - name: opa-policy
              mountPath: /app/opa-policies
            - name: config
              mountPath: /app/config
          readinessProbe:
            httpGet:
              path: /admin/health
              port: 8082
            initialDelaySeconds: 3
            periodSeconds: 10
          resources:
            limits:
              memory: "64Mi"
              cpu: "100m"
            requests:
              memory: "32Mi"
              cpu: "50m"
      volumes:
        - name: opa-policy
          configMap:
            name: gql-firewall-policy
        - name: config
          configMap:
            name: gql-firewall-config
```

The service routes incoming GraphQL traffic to the firewall sidecar port, which inspects and forwards to the local upstream:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: graphql
spec:
  selector:
    app: graphql
  ports:
    - port: 80
      targetPort: 8081
      name: http
```

ConfigMaps for policy and parameters:

```bash
# Create ConfigMaps from your policy and config files
kubectl create configmap gql-firewall-policy \
  --from-file=opa-policies/graphql.rego

kubectl create configmap gql-firewall-config \
  --from-file=config/params.json
```

With OPA sidecar (separate container in the same pod):

```yaml
        - name: opa
          image: openpolicyagent/opa:1.1.0
          args:
            - run
            - --server
            - /policies/graphql.rego
          ports:
            - containerPort: 8181
          volumeMounts:
            - name: opa-policy
              mountPath: /policies
        - name: gql-firewall
          image: gql-firewall:latest
          args:
            - --upstream=http://localhost:8080
            - --opa=http://localhost:8181/v1/data/graphql
            - --listen=:8081
```

### Docker Compose

```yaml
version: "3.8"
services:
  graphql:
    image: my-graphql-server:latest
    expose:
      - "8080"
  gql-firewall:
    build: .
    ports:
      - "8081:8081"
    command:
      - --upstream=http://graphql:8080
      - --opa-embed=/app/opa-policies/graphql.rego
      - --opa-params=/app/config/params.json
      - --listen=:8081
    volumes:
      - ./opa-policies:/app/opa-policies
      - ./config:/app/config
```

---

## Suggested New Features

The following features align with the product's business model — a standalone GraphQL firewall for mid-market API teams, Go-only binary with OPA-based policy, and an eventual acquisition path to Datadog, Kong, or Cloudflare.

### Learning Resources
- **[Writing Custom OPA Policies](docs/opa-samples/tutorial.md)** — Hands-on tutorial with worked examples, testing guide, and reference for all input fields
- **[25 Sample Policies](docs/opa-samples/)** — Runnable Rego files covering every attack category, tenant isolation, CIDR filtering, time-based access, and combined rules
- **[OPA Policy Language](https://www.openpolicyagent.org/docs/latest/policy-language/)** — Official Rego reference


### Near-term (Phase 1 — build on existing architecture) ✅ Completed

**1. Prometheus metrics endpoint** — Expose deny counters, latency histograms, and active tenant counts as Prometheus `/metrics`. **✅ Implemented.** `gql_firewall_requests_total`, `gql_firewall_requests_blocked_total`, `gql_firewall_request_duration_seconds`, `gql_firewall_active_tenants`, `gql_firewall_rule_evaluations_total`, `gql_firewall_config_reloads_total`, `gql_firewall_opa_requests_total`, and `gql_firewall_opa_audit_blocks_total` all exposed at `/metrics`.

**2. GraphQL schema-aware validation** — Accept an SDL schema file (`--schema schema.graphql`). Use it to detect queries requesting fields that don't exist, arguments of the wrong type, or deprecated fields. **✅ Implemented.** Full schema validation with field existence checking, type coverage for Query/Mutation fields, and deprecation directive detection. See `SchemaInfo.Validate()`.

**3. Operation-name-based allowlist** — Allow only known operation names in production (e.g. `query GetUser { ... }` but block arbitrary unnamed queries). **✅ Implemented.** Use `--allowed-operation-names GetUser,ListPosts` to enable. Unnamed queries and unlisted names are blocked. Works with both embedded and sidecar OPA modes.

### Mid-term (Phase 2 — premium tier enablers)

**4. Per-tenant isolation with OPA data bundles** — Route requests to tenant-specific OPA data bundles based on API key or JWT claims. Each tenant gets their own policy scope without deploying separate sidecars. This is the product moat that differentiates from generic API gateways.

**5. Rego policy caching in the Go sidecar** — Cache OPA decisions locally with a TTL to avoid the network hop on repeat queries. For a typical mid-market GraphQL API, ~70% of query patterns repeat within a 60-second window. This brings P99 latency from ~2ms (OPA RPC) to ~200µs (local cache hit).

**6. REST API for live rule management** — Add admin endpoints (`POST /admin/rules`, `GET /admin/stats`) so platform teams can update rules without file access or sidecar restarts. This is a table-stakes enterprise feature that enables the Silver/Gold tier pricing model ($15K-$40K/mo).

### Long-term (Phase 3 — acquisition value)

**7. Datadog native integration** — Ship a Datadog Integration tile with out-of-the-box dashboards (blocked queries by rule, latency heatmaps, tenant-level cost attribution). This is the single highest-leverage feature for the Datadog acquisition path — it removes the "integration cost" objection from due diligence.

**8. GraphQL cost analysis engine** — Replace the simple `depth × field_count` heuristic with schema-aware cost weights (per-resolver cost, list size multipliers, join complexity). Expose cost budgets per API key. This moves the product from "WAF for GraphQL" to "cost management platform" — a higher-value category.

**9. Kong/Konnect plugin packaging** — Package the Go sidecar as a Kong plugin (Go PDK) to capture the 30% of the market running Kong. This doesn't change the architecture — it's a deployment packaging change — but it opens the Kong acquisition path.

## Development

### Adding a New Attack Detection

1. Add the deny rule to `opa-policies/graphql.rego` with a unique message
2. Write test cases in `opa-policies/graphql_test.rego`
3. Validate with `opa test opa-policies/`
4. Add Go-level integration test in `internal/opa/owasp_test.go`

## Roadmap

| Phase | Timeline | Features | Revenue |
|---|---|---|---|
| **Phase 1** | Months 0-6 | Prometheus, schema-aware validation, operation-name allowlist | $99-499/mo |
| **Phase 2** | Months 6-12 | Per-tenant isolation, policy caching, live admin API | $1,999-9,999/mo |
| **Phase 3** | Months 12-24 | Datadog integration, cost analysis engine, Kong packaging | $40-100K/mo |

## License

MIT
