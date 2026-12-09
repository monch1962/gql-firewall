// gql-firewall — GraphQL firewall sidecar.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/monch1962/gql-firewall/internal/metrics"
	"github.com/monch1962/gql-firewall/internal/opa"
	"github.com/monch1962/gql-firewall/internal/parser"
	"github.com/monch1962/gql-firewall/internal/proxy"
	"github.com/monch1962/gql-firewall/internal/ratelimit"
	"github.com/monch1962/gql-firewall/internal/tenant"
)

const version = "0.7.0"

// versionString is what --version prints and what the admin API reports.
func versionString() string {
	return "gql-firewall " + version
}

// defaultOPAFailClosed selects the behaviour when the policy engine cannot be
// reached: closed (block) is the secure default. Failing open means an
// attacker who can make OPA slow or unreachable disables every rule.
const defaultOPAFailClosed = true

// trustProxyHeaders controls whether X-Forwarded-For is honoured for rate
// limiting. It must stay off unless the firewall sits behind a proxy that
// overwrites the header, because clients can otherwise mint fresh buckets.
var trustProxyHeaders = false

// tenantSecrets resolves the HMAC secret list: the flag first, then the
// environment, so the value need not appear in the process list.
func tenantSecrets(spec string) []string {
	if spec == "" {
		spec = os.Getenv("GQL_TENANT_KEY_SECRET")
	}
	var secrets []string
	for _, s := range strings.Split(spec, ",") {
		if s = strings.TrimSpace(s); s != "" {
			secrets = append(secrets, s)
		}
	}
	return secrets
}

// validateAdminBind rejects admin API binds that would expose unauthenticated
// rule management beyond the local host.
func validateAdminBind(addr, token string) error {
	if addr == "" || token != "" {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = strings.Trim(addr, "[]")
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("admin API would be reachable without authentication on %q: set --admin-token or bind to 127.0.0.1", addr)
}

func main() {
	var (
		listenAddr      = flag.String("listen", ":8081", "Address to listen on")
		upstreamURL     = flag.String("upstream", "http://localhost:8080", "Upstream GraphQL server URL")
		opaEndpoint     = flag.String("opa", "", "OPA sidecar endpoint (e.g. http://localhost:8181/v1/data/graphql)")
		opaEmbed        = flag.String("opa-embed", "", "Path to Rego policy file for embedded evaluation (default: built-in policy)")
		opaParams       = flag.String("opa-params", "", "Path to parameters JSON file for embedded OPA")
		schemaPath      = flag.String("schema", "", "Path to GraphQL SDL schema file (optional)")
		adminListenAddr = flag.String("admin", "127.0.0.1:8082", "Admin API listen address (set to empty to disable)")
		adminToken      = flag.String("admin-token", "", "Required bearer token for admin API (C-1 fix)")
		cacheTTL        = flag.Duration("opa-cache-ttl", 60*time.Second, "TTL for cached OPA decisions (0 = disabled)")
		opaFailClosed   = flag.Bool("opa-fail-closed", defaultOPAFailClosed, "Block requests when OPA is unreachable (set false to fail open)")
		opaAuditOnly    = flag.Bool("opa-audit-only", false, "Run OPA in audit-only mode (log would-be blocks, don't enforce)")
		maxBodyMB       = flag.Int64("max-body-mb", 1, "Maximum request body size in MB (H-6 fix)")
		maxBatchSize    = flag.Int("max-batch-size", proxy.DefaultMaxBatchSize, "Maximum queries accepted in one batch request")
		maxConcurrent   = flag.Int("max-concurrent-parses", proxy.DefaultMaxConcurrentParses, "Maximum concurrent query parses (<=0 disables the cap)")
		tlsCert         = flag.String("tls-cert", "", "Path to TLS certificate file (H-5 fix)")
		tlsKey          = flag.String("tls-key", "", "Path to TLS private key file (H-5 fix)")
		metricsListen   = flag.String("metrics-listen", "", "Separate listen address for metrics (M-4 fix)")
		logFormat       = flag.String("log-format", "text", "Log format: text or json")
		ratePerSec      = flag.Float64("rate-limit", 0, "Per-tenant/IP rate limit (requests/sec, 0 = disabled)")
		rateBurst       = flag.Int("rate-burst", 0, "Rate limit burst size (0 = 2x rate-limit)")
		trustProxy      = flag.Bool("trust-proxy-headers", false, "Honour X-Forwarded-For for rate limiting (only behind a trusted proxy)")
		allowedOpNames  = flag.String("allowed-operation-names", "", "Comma-separated list of allowed operation names (empty = allow all)")
		tenantMode      = flag.String("tenant-mode", "header", "Tenant identity mode: header (unverified, for trusted gateways) or hmac (signed keys)")
		unknownTenant   = flag.String("unknown-tenant", "deny", "Unregistered tenant IDs: deny|allow (deny applies only when tenants are registered)")
		cacheMaxEntries = flag.Int("opa-cache-max-entries", defaultDecisionCacheEntries, "Maximum cached OPA decisions (0 = default, negative = unlimited)")
		tenantKeySecret = flag.String("tenant-key-secret", "", "HMAC secret(s) for --tenant-mode=hmac, comma-separated newest first (or env GQL_TENANT_KEY_SECRET)")
		allowUnsigned   = flag.Bool("tenant-allow-unsigned", false, "Accept unsigned tenant keys in hmac mode during migration (still labelled unverified)")
		issueTenant     = flag.String("tenant-key-issue", "", "Issue a signed tenant key for this tenant ID, print it and exit")
		issueTTL        = flag.Duration("tenant-key-ttl", 720*time.Hour, "Lifetime for --tenant-key-issue (0 = no expiry)")
		revocationFile  = flag.String("tenant-key-revocations", "", "Path to a revoked-key fingerprint file (created empty; required to exist)")
		revocationMax   = flag.Int("tenant-key-revocations-max", tenant.DefaultMaxRevocations, "Maximum revoked key fingerprints held in memory")
		jwksSource      = flag.String("jwt-jwks", "", "JWKS document for --tenant-mode=jwt: a file path or an http(s) URL")
		jwtIssuer       = flag.String("jwt-issuer", "", "Required iss claim for --tenant-mode=jwt (empty = accept any issuer)")
		jwtAudience     = flag.String("jwt-audience", "", "Required aud value for --tenant-mode=jwt (empty = accept any audience)")
		jwtTenantClaim  = flag.String("jwt-tenant-claim", "tenant_id", "JWT claim carrying the tenant ID")
		jwtAllowNoExp   = flag.Bool("jwt-allow-no-expiry", false, "Accept JWTs without an exp claim (not recommended: such tokens never expire)")
		jwksRefresh     = flag.Duration("jwt-jwks-refresh", 15*time.Minute, "How often to re-read the JWKS (0 disables background refresh)")
		tlsClientCA     = flag.String("tls-client-ca", "", "PEM bundle of trusted client CAs (enables client certificate checks)")
		tlsClientAuth   = flag.String("tls-client-auth", "none", "Client certificate mode: none, request or require")
		mtlsSource      = flag.String("mtls-tenant-source", "cn", "Where the tenant ID lives in the client certificate: cn, san-dns or san-uri")
		showVersion     = flag.Bool("version", false, "Print the version and exit")
	)
	flag.Parse()

	// Report the version and exit: an operator must be able to confirm which
	// build is running without reading the binary's metadata.
	if *showVersion {
		fmt.Println(versionString())
		return
	}

	// Structured logging setup
	var logHandler slog.Handler
	switch *logFormat {
	case "json":
		logHandler = slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})
	default:
		logHandler = slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})
	}
	slog.SetDefault(slog.New(logHandler))
	log.SetFlags(0)
	log.SetOutput(slog.NewLogLogger(logHandler, slog.LevelInfo).Writer())

	slog.Info("starting",
		"version", version,
		"listen", *listenAddr,
		"upstream", *upstreamURL,
		"log_format", *logFormat,
	)

	// Issue a tenant key and exit; no server or policy engine is needed.
	if *issueTenant != "" {
		key, err := tenant.IssueKey(*issueTenant, tenantSecrets(*tenantKeySecret), *issueTTL, time.Now())
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(key)
		return
	}

	// Validate: at least one OPA mode must be configured
	if *opaEndpoint == "" && *opaEmbed == "" {
		log.Fatal("either --opa (sidecar) or --opa-embed (embedded Rego) must be configured")
	}
	if *opaEndpoint != "" && *opaEmbed != "" {
		log.Fatal("--opa and --opa-embed are mutually exclusive")
	}

	// Validate flags with non-positive defaults
	if *maxBodyMB < 0 {
		log.Fatal("--max-body-mb must be >= 0 (0 = unlimited)")
	}

	trustProxyHeaders = *trustProxy

	if err := validateAdminBind(*adminListenAddr, *adminToken); err != nil {
		log.Fatal(err)
	}

	tlsConfig, err := buildTLSConfig(*tlsCert, *tlsKey, *tlsClientCA, *tlsClientAuth, *tenantMode)
	if err != nil {
		log.Fatal(err)
	}
	var clientCAs *x509.CertPool
	if tlsConfig != nil {
		clientCAs = tlsConfig.ClientCAs
	}

	revocations, err := newRevocationStore(*revocationMax, *revocationFile)
	if err != nil {
		log.Fatal(err)
	}

	var jwksDoc []byte
	if *tenantMode == "jwt" {
		if *jwksSource == "" {
			log.Fatal("--tenant-mode=jwt requires --jwt-jwks (a JWKS file path or https URL)")
		}
		var err error
		jwksDoc, err = loadJWKS(*jwksSource)
		if err != nil {
			log.Fatal(err)
		}
		if *tenantKeySecret != "" {
			slog.Warn("--tenant-key-secret is ignored in jwt mode")
		}
	}

	resolver, err := tenant.ResolverFor(*tenantMode, tenant.Options{
		Secrets:       tenantSecrets(*tenantKeySecret),
		AllowUnsigned: *allowUnsigned,
		ClockSkew:     60 * time.Second,
		Revoked:       revocations.set,
		JWKS:          jwksDoc,
		JWKSSource: func() ([]byte, error) {
			if *jwksSource == "" {
				return nil, fmt.Errorf("no JWKS source configured")
			}
			return loadJWKS(*jwksSource)
		},
		Issuer:        *jwtIssuer,
		Audience:      *jwtAudience,
		TenantClaim:   *jwtTenantClaim,
		AllowNoExpiry: *jwtAllowNoExp,
		ClientCAs:     clientCAs,
		MTLSSource:    *mtlsSource,
	})
	if err != nil {
		log.Fatal(err)
	}
	// Background key rotation: the source is re-read on an interval and swapped
	// in atomically. A failed refresh keeps the previous keys.
	refreshCtx, stopRefresh := context.WithCancel(context.Background())
	defer stopRefresh()
	if jwtResolver, ok := resolver.(*tenant.JWTResolver); ok && *jwksRefresh > 0 {
		go jwtResolver.StartAutoRefresh(refreshCtx, *jwksRefresh)
		slog.Info("JWKS auto-refresh enabled", "source", *jwksSource, "interval", jwksRefresh.String())
	}
	var jwksReload func() error
	if jwtResolver, ok := resolver.(*tenant.JWTResolver); ok {
		jwksReload = jwtResolver.Refresh
	}

	if *tenantMode == "hmac" && *allowUnsigned {
		slog.Warn("unsigned tenant keys are still accepted (migration mode); set --tenant-allow-unsigned=false once clients use signed keys")
	}
	if *revocationFile != "" && (*tenantMode == "" || *tenantMode == "header") {
		slog.Warn("revocations are configured but tenant mode is header: unverified identities cannot be revoked",
			"mode", *tenantMode)
	}
	switch *unknownTenant {
	case "deny", "allow":
	default:
		log.Fatalf("--unknown-tenant must be deny or allow, got %q", *unknownTenant)
	}

	// Load SDL schema for schema-aware validation
	var schemaDoc *parser.SchemaInfo
	if *schemaPath != "" {
		var err error
		schemaDoc, err = parser.LoadSchema(*schemaPath)
		if err != nil {
			log.Fatalf("failed to load schema: %v", err)
		}
		log.Printf("loaded schema from %s (%d types)", *schemaPath, schemaDoc.TypeCount)
	}

	// Build the OPA evaluator
	opaStore := opa.NewDataStore()

	var opaEval opa.Evaluator
	if *opaEndpoint != "" {
		opaEval = opa.NewSidecar(*opaEndpoint)
		log.Printf("OPA sidecar configured at %s (cache TTL: %s, fail-closed: %v, audit-only: %v)",
			*opaEndpoint, *cacheTTL, *opaFailClosed, *opaAuditOnly)
	} else {
		// Embedded mode — policy file is required
		if *opaEmbed == "" {
			log.Fatal("--opa-embed requires a path to a Rego policy file")
		}
		policyData, err := os.ReadFile(*opaEmbed)
		if err != nil {
			log.Fatalf("failed to read policy file %s: %v", *opaEmbed, err)
		}

		// Load params if provided
		if *opaParams != "" {
			paramsData, err := os.ReadFile(*opaParams)
			if err != nil {
				log.Fatalf("failed to read params file %s: %v", *opaParams, err)
			}
			if err := opaStore.LoadParamsFromJSON(paramsData); err != nil {
				log.Fatalf("failed to parse params JSON: %v", err)
			}
			log.Printf("loaded OPA params from %s", *opaParams)
		}

		// Apply CLI-level params overrides
		if *allowedOpNames != "" {
			names := strings.Split(*allowedOpNames, ",")
			params := opaStore.GetParams()
			if params == nil {
				params = make(map[string]interface{})
			}
			params["allowed_operation_names"] = names
			opaStore.SetParams(params)
			log.Printf("operation name allowlist enabled: %v", names)
		}

		opaEval, err = opa.NewEmbedded(opa.EmbedConfig{
			Policy: string(policyData),
			Store:  opaStore,
		})
		if err != nil {
			log.Fatalf("failed to initialize embedded OPA: %v", err)
		}
		log.Printf("embedded OPA evaluator ready (audit-only: %v)", *opaAuditOnly)
	}

	evaluator := &compositeEvaluator{
		opa:                 opaEval,
		opaStore:            opaStore,
		schema:              schemaDoc,
		cacheTTL:            *cacheTTL,
		maxCacheSize:        *cacheMaxEntries,
		opaFailClosed:       *opaFailClosed,
		opaAuditOnly:        *opaAuditOnly,
		allowUnknownTenants: *unknownTenant == "allow",
	}

	// Set up the admin API for live rule management
	if *adminListenAddr != "" {
		startAdminAPI(*adminListenAddr, *adminToken, evaluator, opaEval, opaStore, *tenantMode, revocations, jwksReload)
	}

	// Create the proxy handler with body size limit (H-6 fix)
	handler, err := proxy.New(*upstreamURL, evaluator)
	if err != nil {
		slog.Error("invalid upstream URL", "error", err)
		os.Exit(1)
	}
	handler.MaxBodyBytes = *maxBodyMB * 1024 * 1024
	handler.MaxBatchSize = *maxBatchSize
	handler.SetParseConcurrency(*maxConcurrent)
	handler.TenantResolver = resolver

	// Make the trust assumption audible: header mode is an assertion, not a
	// proof, and only acceptable when a trusted gateway has authenticated the
	// caller and stripped inbound X-API-Key headers.
	if *tenantMode == "header" && *adminListenAddr != "" {
		slog.Warn("tenant identity is unverified (mode=header): authenticate at the edge or use a verified tenant mode for multi-tenant deployments")
	}

	// Rate limiter (optional)
	var rateLimitHandler http.Handler = handler
	if *ratePerSec > 0 {
		burst := *rateBurst
		if burst <= 0 {
			burst = int(*ratePerSec) * 2
		}
		rl := ratelimit.New(ratelimit.Config{
			RequestsPerSecond: *ratePerSec,
			Burst:             burst,
			MaxKeys:           ratelimit.DefaultMaxKeys,
		})
		defer rl.Stop()
		rateLimitHandler = rateLimitMiddleware(rl, handler)
		slog.Info("rate limiting enabled", "req_per_sec", *ratePerSec, "burst", burst)
	}

	// Build main mux — proxy
	mux := http.NewServeMux()
	mux.Handle("/", rateLimitHandler)

	// Metrics on separate port or main port (M-4 fix)
	if *metricsListen != "" {
		metricsMux := http.NewServeMux()
		metricsMux.Handle("/metrics", metrics.Handler())
		metricsServer := &http.Server{
			Addr:              *metricsListen,
			Handler:           metricsMux,
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		go func() {
			log.Printf("metrics listening on %s", *metricsListen)
			if *tlsCert != "" && *tlsKey != "" {
				metricsServer.ListenAndServeTLS(*tlsCert, *tlsKey)
			} else {
				metricsServer.ListenAndServe()
			}
		}()
	} else {
		mux.Handle("/metrics", metrics.Handler())
	}

	// Server hardening: timeouts (H-7 fix)
	server := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		TLSConfig:         tlsConfig,
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	// Graceful shutdown (M-3 fix)
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Println("shutting down gracefully...")
		stopRefresh()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			log.Printf("shutdown error: %v", err)
		}
	}()

	log.Printf("listening on %s", *listenAddr)
	if *tlsCert != "" && *tlsKey != "" {
		log.Printf("TLS enabled (cert=%s)", *tlsCert)
		if err := server.ListenAndServeTLS(*tlsCert, *tlsKey); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	} else {
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}
}

// rateLimitMiddleware wraps an http.Handler with per-key token-bucket rate limiting.
func rateLimitMiddleware(rl *ratelimit.Limiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, key := range rateLimitKeys(r) {
			if !rl.Allow(key) {
				writeRateLimited(w, r, key)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// rateLimitKeys returns every bucket a request must satisfy: the peer address
// (always) plus a hash of the API key (when supplied). Client-controlled
// headers must never *replace* the address key, otherwise rotating them mints
// an unlimited supply of fresh buckets.
func rateLimitKeys(r *http.Request) []string {
	keys := []string{"ip:" + peerIP(r)}
	if apiKey := r.Header.Get("X-API-Key"); apiKey != "" {
		sum := sha256.Sum256([]byte(apiKey))
		keys = append(keys, fmt.Sprintf("key:%x", sum[:8]))
	}
	return keys
}

// peerIP returns the address used for rate limiting. X-Forwarded-For is only
// honoured when explicitly enabled with --trust-proxy-headers.
func peerIP(r *http.Request) string {
	if trustProxyHeaders {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := xff
			if idx := strings.IndexByte(xff, ','); idx > 0 {
				first = xff[:idx]
			}
			if ip := strings.TrimSpace(first); ip != "" {
				return ip
			}
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func writeRateLimited(w http.ResponseWriter, r *http.Request, key string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", "1")
	w.WriteHeader(http.StatusTooManyRequests)
	w.Write([]byte(`{"error":"rate limit exceeded","retry_after":1}`))
	slog.Warn("rate limit exceeded", "key", key, "path", r.URL.Path)
}

// requireAdminAuth is HTTP middleware for admin API authentication (C-1 fix).
func requireAdminAuth(expectedToken string, next http.HandlerFunc) http.HandlerFunc {
	if expectedToken == "" {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			http.Error(w, `{"error": "authorization required"}`, http.StatusUnauthorized)
			return
		}
		var token string
		if len(auth) > 7 && auth[:7] == "Bearer " {
			token = auth[7:]
		} else {
			token = auth
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(expectedToken)) != 1 {
			http.Error(w, `{"error": "invalid authorization token"}`, http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// adminMux creates the admin API HTTP mux with all handlers configured.
func adminMux(token string, eval *compositeEvaluator, opaEval opa.Evaluator, store *opa.DataStore, tenantMode string, revocations *revocationStore, jwksReload func() error) *http.ServeMux {
	mux := http.NewServeMux()

	if revocations != nil {
		revocations.registerRoutes(mux, token)
	}
	if jwksReload != nil {
		mux.HandleFunc("/admin/jwks/reload", jwksReloadHandler(token, jwksReload))
	}

	mux.HandleFunc("/admin/rules", requireAdminAuth(token, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		params := store.GetParams()
		if params == nil {
			params = map[string]interface{}{}
		}
		json.NewEncoder(w).Encode(params)
	}))

	mux.HandleFunc("/admin/rules/update", requireAdminAuth(token, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			http.Error(w, "use POST or PUT", http.StatusMethodNotAllowed)
			return
		}
		// Apply body limit to prevent OOM from oversized config payloads
		r.Body = http.MaxBytesReader(w, r.Body, 10*1024*1024) // 10MB limit
		var params map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&params); err != nil {
			http.Error(w, fmt.Sprintf(`{"error": "invalid JSON: %s"}`, err), http.StatusBadRequest)
			return
		}
		store.SetParams(params)
		if embedded, ok := opaEval.(*opa.EmbeddedEvaluator); ok {
			embedded.SetParams(params)
		}
		metrics.ConfigReloads.Inc()
		log.Printf("admin API: rules updated via OPA data store")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	}))

	mux.HandleFunc("/admin/tenants", requireAdminAuth(token, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(store.ListTenants())
	}))

	mux.HandleFunc("/admin/tenants/", requireAdminAuth(token, func(w http.ResponseWriter, r *http.Request) {
		tenantID := r.URL.Path[len("/admin/tenants/"):]
		if tenantID == "" {
			http.Error(w, "tenant ID required", http.StatusBadRequest)
			return
		}

		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			cfg := store.GetTenant(tenantID)
			json.NewEncoder(w).Encode(cfg)

		case http.MethodPost, http.MethodPut:
			r.Body = http.MaxBytesReader(w, r.Body, 10*1024*1024) // 10MB limit
			var cfg map[string]interface{}
			if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
				http.Error(w, fmt.Sprintf("invalid JSON: %s", err), http.StatusBadRequest)
				return
			}
			store.SetTenant(tenantID, cfg)
			metrics.ActiveTenants.Set(float64(store.CountTenants()))
			if tenantMode == "header" {
				slog.Warn("tenant registered but tenant identity is unverified",
					"tenant", tenantID, "mode", tenantMode)
			}
			log.Printf("admin API: tenant %q rules updated", tenantID)
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"status": "ok"})

		case http.MethodDelete:
			store.DeleteTenant(tenantID)
			metrics.ActiveTenants.Set(float64(store.CountTenants()))
			log.Printf("admin API: tenant %q deleted", tenantID)
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"status": "ok"})

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))

	mux.HandleFunc("/admin/stats", requireAdminAuth(token, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		stats := map[string]interface{}{
			"version": version,
			"uptime":  time.Since(startTime).String(),
			"tenants": store.CountTenants(),
		}
		json.NewEncoder(w).Encode(stats)
	}))

	mux.HandleFunc("/admin/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	return mux
}

// startAdminAPI starts the admin HTTP server for live rule management.
func startAdminAPI(addr, token string, eval *compositeEvaluator, opaEval opa.Evaluator, store *opa.DataStore, tenantMode string, revocations *revocationStore, jwksReload func() error) {
	mux := adminMux(token, eval, opaEval, store, tenantMode, revocations, jwksReload)
	adminServer := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		log.Printf("admin API listening on %s", addr)
		if err := adminServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("admin API error: %v", err)
		}
	}()
}

var startTime = time.Now()

// compositeEvaluator runs schema validation then OPA evaluation with caching.
type compositeEvaluator struct {
	mu            sync.RWMutex
	opa           opa.Evaluator
	opaStore      *opa.DataStore
	schema        *parser.SchemaInfo
	cacheTTL      time.Duration
	cache         map[string]cachedDecision
	lastSweep     time.Time
	maxCacheSize  int
	opaFailClosed bool
	opaAuditOnly  bool

	// allowUnknownTenants permits a claimed-but-unregistered tenant ID. The
	// zero value denies such claims once any tenant is registered.
	allowUnknownTenants bool
}

type cachedDecision struct {
	result *opa.Result
	expiry time.Time
}

// Evaluate implements proxy.Evaluator for the OPA-only pipeline.
func (c *compositeEvaluator) Evaluate(info *parser.QueryInfo) (*opa.Result, error) {
	c.mu.RLock()
	schema := c.schema
	opaEval := c.opa
	cacheTTL := c.cacheTTL
	opaFailClosed := c.opaFailClosed
	opaAuditOnly := c.opaAuditOnly
	store := c.opaStore
	allowUnknown := c.allowUnknownTenants
	c.mu.RUnlock()

	// 0. Tenant identity. Once any tenant is registered, a claimed-but-unknown
	// tenant ID is refused: otherwise a client chooses which configuration set
	// its request is measured against (CAPEC-21, trusted identifiers).
	if reason, blocked := unregisteredTenant(info, store, allowUnknown); blocked {
		metrics.RecordBlock(reason)
		slog.Warn("rejected unregistered tenant",
			"tenant", info.TenantID,
			"source", info.TenantIdentitySource,
			"operation", info.OperationType,
		)
		return &opa.Result{Allowed: false, Reason: reason}, nil
	}

	// 1. Schema-aware validation
	if schema != nil {
		allowed, reason := schema.Validate(info)
		if !allowed {
			metrics.RecordBlock(reason)
			return &opa.Result{Allowed: false, Reason: reason}, nil
		}
	}

	// 2. Build OPA input with params and tenant config
	input := opa.BuildInput(info, store)

	// 3. OPA evaluation with caching
	cacheKey := decisionCacheKey(info)
	if cacheTTL > 0 {
		c.mu.RLock()
		if cached, ok := c.cache[cacheKey]; ok && time.Now().Before(cached.expiry) {
			c.mu.RUnlock()
			metrics.RecordOPA("cache_hit")
			if opaAuditOnly && !cached.result.Allowed {
				metrics.RecordOPAAuditBlock(cached.result.Reason)
				log.Printf("[AUDIT] OPA would block: %s (allowed in audit-only mode)", cached.result.Reason)
				return &opa.Result{Allowed: true}, nil
			}
			return cached.result, nil
		}
		c.mu.RUnlock()
	}

	result, err := opaEval.Evaluate(input)
	if err != nil {
		metrics.RecordOPA("error")
		if opaFailClosed {
			return &opa.Result{Allowed: false, Reason: "OPA unavailable — request blocked for safety"}, nil
		}
		return &opa.Result{Allowed: true}, nil
	}

	metrics.RecordOPA("evaluated")
	if !result.Allowed {
		if opaAuditOnly {
			metrics.RecordOPAAuditBlock(result.Reason)
			log.Printf("[AUDIT] OPA would block: %s (allowed in audit-only mode)", result.Reason)
			result = &opa.Result{Allowed: true}
		} else {
			metrics.RecordBlock(result.Reason)
		}
	}

	if cacheTTL > 0 {
		c.storeDecision(cacheKey, result, cacheTTL)
	}

	return result, nil
}

// defaultDecisionCacheEntries bounds the decision cache when no explicit limit
// is configured.
const defaultDecisionCacheEntries = 10_000

// storeDecision caches a decision while keeping the cache bounded. Tenant
// identity is attacker-influenced and part of the cache key, so an unbounded
// map would turn identity spoofing into unbounded memory growth. When the limit
// is reached, expired entries are reclaimed (at most once a second) and, if the
// cache is still full, the decision is simply not cached.
func (c *compositeEvaluator) storeDecision(key string, result *opa.Result, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.cache == nil {
		c.cache = make(map[string]cachedDecision)
	}

	max := c.maxCacheSize
	if max == 0 {
		max = defaultDecisionCacheEntries
	}
	if max > 0 && len(c.cache) >= max {
		now := time.Now()
		if now.Sub(c.lastSweep) >= time.Second {
			for k, v := range c.cache {
				if !now.Before(v.expiry) {
					delete(c.cache, k)
				}
			}
			c.lastSweep = now
		}
		if len(c.cache) >= max {
			return
		}
	}

	c.cache[key] = cachedDecision{result: result, expiry: time.Now().Add(ttl)}
}

// unregisteredTenant reports whether a claimed tenant identity should be
// refused. It applies only when tenants are registered (so single-tenant
// deployments are unaffected) and never to anonymous requests.
func unregisteredTenant(info *parser.QueryInfo, store *opa.DataStore, allowUnknown bool) (string, bool) {
	if allowUnknown || info.TenantID == "" || store == nil || store.CountTenants() == 0 {
		return "", false
	}
	if store.GetTenant(info.TenantID) != nil {
		return "", false
	}
	// Deliberately does not echo the claimed identifier: a client that sends a
	// raw secret in this header must not have it reflected back in the response.
	return "unknown tenant is not registered", true
}

// decisionCacheKey builds a cache key from everything that can change a
// decision: operation type and name, tenant identity and its trust source,
// request variables, depth, field count and the exact field paths. Field paths
// are length-prefixed so distinct path sets cannot encode identically
// (["x.y","z"] vs ["x.yz"]), and the tenant plus variables are included so one
// caller's cached decision can never be replayed for another.
func decisionCacheKey(info *parser.QueryInfo) string {
	h := sha256.New()
	write := func(parts ...string) {
		for _, s := range parts {
			fmt.Fprintf(h, "%d:%s|", len(s), s)
		}
	}
	write(info.OperationType, info.OperationName, info.TenantID, info.TenantIdentitySource, info.QueryHash)
	write(strconv.Itoa(info.Depth), strconv.Itoa(info.FieldCount))
	write(string(info.RequestVariables))
	for _, p := range info.FieldPaths {
		write(p)
	}
	return fmt.Sprintf("%x", h.Sum(nil)[:16])
}
