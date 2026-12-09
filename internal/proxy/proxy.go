// Package proxy provides an HTTP reverse proxy that intercepts GraphQL
// requests, parses them, evaluates firewall rules via OPA, and either forwards
// or blocks the request.
package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/monch1962/gql-firewall/internal/metrics"
	"github.com/monch1962/gql-firewall/internal/opa"
	"github.com/monch1962/gql-firewall/internal/parser"
	"github.com/monch1962/gql-firewall/internal/tenant"
)

// DefaultMaxBodyBytes is the maximum request body size (1MB).
const DefaultMaxBodyBytes = 1 * 1024 * 1024

// DefaultParseTimeout is the maximum time allowed for GraphQL query parsing.
const DefaultParseTimeout = 5 * time.Second

// DefaultMaxBatchSize is the maximum number of queries accepted in one batch.
const DefaultMaxBatchSize = 100

// DefaultMaxConcurrentParses bounds how many queries are parsed at once.
// A timeout abandons the wait but not the work, so without a cap an attacker
// can grow parse goroutines without bound.
const DefaultMaxConcurrentParses = 64

// errParseBusy is returned when the bounded parse pool is saturated.
var errParseBusy = errors.New("parse pool saturated")

// sanitizeError returns a generic error message suitable for client responses.
func sanitizeError(context string) string {
	switch context {
	case "body":
		return "invalid request body"
	case "json":
		return "invalid JSON in request"
	case "query":
		return "invalid GraphQL query"
	case "eval":
		return "rule evaluation error"
	default:
		return "request processing error"
	}
}

// sanitizeReason strips characters from a reason string that could break
// JSON parsers or inject content into HTTP responses.
func sanitizeReason(reason string) string {
	var b strings.Builder
	b.Grow(len(reason))
	for _, r := range reason {
		if r >= 32 && r <= 126 {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Evaluator is the interface for rule evaluation.
type Evaluator interface {
	Evaluate(info *parser.QueryInfo) (*opa.Result, error)
}

// graphQLBody represents the expected JSON body of a GraphQL HTTP request.
type graphQLBody struct {
	Query         string          `json:"query"`
	OperationName string          `json:"operationName,omitempty"`
	Variables     json.RawMessage `json:"variables,omitempty"`
	Extensions    json.RawMessage `json:"extensions,omitempty"`
}

// batchGraphQLBody is used for batch requests sent as JSON arrays.
type batchGraphQLBody []graphQLBody

// Handler is an HTTP handler that proxies GraphQL requests through a firewall.
type Handler struct {
	upstream             *httputil.ReverseProxy
	evaluator            Evaluator
	MaxBodyBytes         int64
	MaxBatchSize         int // 0 = DefaultMaxBatchSize
	ParseTimeout         time.Duration
	TenantResolver       tenant.Resolver // nil = HeaderResolver (unverified)
	parseSem             chan struct{}   // bounded parse concurrency
	disablePanicRecovery bool            // for testing
}

// New creates a new proxy handler that forwards to upstreamURL after
// evaluating requests through the provided evaluator.
func New(upstreamURL string, evaluator Evaluator) (*Handler, error) {
	u, err := url.Parse(upstreamURL)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream URL %q: %w", upstreamURL, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q: must include scheme and host", upstreamURL)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("invalid upstream URL scheme %q: must be http or https", u.Scheme)
	}
	return &Handler{
		upstream:     newHostFixedReverseProxy(u),
		evaluator:    evaluator,
		MaxBodyBytes: DefaultMaxBodyBytes,
		ParseTimeout: DefaultParseTimeout,
		parseSem:     make(chan struct{}, DefaultMaxConcurrentParses),
	}, nil
}

// newHostFixedReverseProxy creates a ReverseProxy that overrides the Host
// header to match the upstream target, preventing Host header injection
// (CAPEC-664: SSRF via Host manipulation).
func newHostFixedReverseProxy(target *url.URL) *httputil.ReverseProxy {
	proxy := httputil.NewSingleHostReverseProxy(target)
	origDirector := proxy.Director
	proxy.Director = func(r *http.Request) {
		origDirector(r)
		r.Host = r.URL.Host
	}
	return proxy
}

// MustNew is like New but panics on error. Used in tests and bootstrap code.
func MustNew(upstreamURL string, evaluator Evaluator) *Handler {
	h, err := New(upstreamURL, evaluator)
	if err != nil {
		panic(err)
	}
	return h
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Prevent panic from crashing the process (H1 fix)
	if !h.disablePanicRecovery {
		defer h.recoverPanic(w, r)
	}

	if isGraphQLPath(r.URL.Path) {
		switch r.Method {
		case http.MethodPost:
			if !hasJSONContentType(r.Header) {
				http.Error(w, `{"error": "Content-Type must be application/json"}`, http.StatusUnsupportedMediaType)
				return
			}
			h.handleGraphQL(w, r)
			return
		case http.MethodGet:
			h.handleGraphQLGet(w, r)
			return
		default:
			// Reject all other HTTP methods on GraphQL paths to prevent
			// verb tampering bypass (CAPEC-274).
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, `{"error": "method not allowed on GraphQL endpoint"}`, http.StatusMethodNotAllowed)
			return
		}
	}
	h.upstream.ServeHTTP(w, r)
}

// recoverPanic catches panics from downstream handlers and returns a 500
// instead of crashing the process.
func (h *Handler) recoverPanic(w http.ResponseWriter, r *http.Request) {
	if rec := recover(); rec != nil {
		log.Printf("[PANIC] recovered in %s %s: %v", r.Method, r.URL.Path, rec)
		metrics.RecordRequest("error", "unknown", 0)
		http.Error(w, `{"error": "internal server error"}`, http.StatusInternalServerError)
	}
}

// normalizePath collapses duplicate separators and dot segments so every
// spelling of the endpoint is recognised (/graphql/, /graphql//, /graphql/.,
// /api/graphql/). Without this, the firewall inspects only the exact
// "/graphql" suffix and forwards all other spellings uninspected, while
// prefix-mounting servers (Express, many ingresses) still execute them.
func normalizePath(p string) string {
	if p == "" {
		return "/"
	}
	clean := path.Clean(p)
	if len(clean) > 1 {
		clean = strings.TrimRight(clean, "/")
	}
	return strings.ToLower(clean)
}

func isGraphQLPath(path string) bool {
	return strings.HasSuffix(normalizePath(path), "/graphql")
}

// maxBatchSize returns the effective batch limit.
func (h *Handler) maxBatchSize() int {
	if h.MaxBatchSize > 0 {
		return h.MaxBatchSize
	}
	return DefaultMaxBatchSize
}

// applyIdentity records the resolved tenant identity on the query info.
func applyIdentity(info *parser.QueryInfo, id tenant.Identity) {
	info.TenantID = id.TenantID
	info.TenantIdentitySource = string(id.Source)
}

// resolveIdentity establishes tenant identity and records how it was
// established, so operators can see how much traffic is unverified, invalid or
// unregistered.
func (h *Handler) resolveIdentity(r *http.Request) (tenant.Identity, error) {
	id, err := h.resolver().Resolve(r)
	if id.Source == "" {
		id.Source = tenant.SourceNone
	}
	result := "present"
	switch {
	case errors.Is(err, tenant.ErrRevokedKey):
		result = "revoked"
	case err != nil:
		result = "invalid"
	case id.TenantID == "":
		result = "absent"
	}
	metrics.RecordTenantIdentity(string(id.Source), result)
	return id, err
}

// writeTenantAuthError responds 401 for credentials that cannot be verified.
// The presented value is never echoed back: a client that sent a secret in this
// header must not see it reflected in the response.
func writeTenantAuthError(w http.ResponseWriter, err error, start time.Time) {
	log.Printf("[TENANT] rejected credentials: %v", err)
	setSecurityHeaders(w)
	http.Error(w, `{"error": "invalid tenant credentials"}`, http.StatusUnauthorized)
	metrics.RecordRequest("error", "unknown", time.Since(start))
}

// resolver returns the configured tenant resolver, defaulting to the
// unverified header resolver.
func (h *Handler) resolver() tenant.Resolver {
	if h.TenantResolver != nil {
		return h.TenantResolver
	}
	return tenant.HeaderResolver{}
}

// SetParseConcurrency resizes the parse worker pool. A value <= 0 disables the
// cap. Call before serving; it is not safe to call concurrently with requests.
func (h *Handler) SetParseConcurrency(n int) {
	if n <= 0 {
		h.parseSem = nil
		return
	}
	h.parseSem = make(chan struct{}, n)
}

// parse runs the parser inside the bounded worker pool. A saturated pool is
// reported rather than queued, so load cannot be amplified by waiting.
//
// The slot is handed back by the parse goroutine when the work has actually
// finished — never by this caller. A timeout abandons the wait but not the
// work: refunding the slot here would let a stream of slow queries push the
// number of live parses past the cap while their abandoned goroutines keep
// allocating and burning CPU, which is precisely the amplifier the cap exists
// to cut (CAPEC-130).
func (h *Handler) parse(query string) (*parser.QueryInfo, error) {
	if h.parseSem == nil {
		return parseQueryWithTimeout(query, h.ParseTimeout)
	}
	select {
	case h.parseSem <- struct{}{}:
	default:
		return nil, errParseBusy
	}
	return parseQueryWithTimeoutOnDone(query, h.ParseTimeout, func() { <-h.parseSem })
}

// writeParseError responds to a parse failure, distinguishing pool saturation
// (503, retryable) from an invalid query (400).
func writeParseError(w http.ResponseWriter, err error, start time.Time) {
	status := http.StatusBadRequest
	msg := sanitizeError("query")
	if errors.Is(err, errParseBusy) {
		status = http.StatusServiceUnavailable
		msg = "server busy"
	}
	http.Error(w, fmt.Sprintf(`{"error": %q}`, msg), status)
	metrics.RecordRequest("error", "unknown", time.Since(start))
}

func hasJSONContentType(headers http.Header) bool {
	ct := headers.Get("Content-Type")
	if !strings.HasPrefix(ct, "application/json") {
		return false
	}
	// Allow application/json, application/json; charset=utf-8, etc.
	// Reject application/json-fake or application/jsonml
	if len(ct) > len("application/json") {
		next := ct[len("application/json")]
		return next == ';' || next == ' '
	}
	return true
}

func (h *Handler) handleGraphQL(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	ident, err := h.resolveIdentity(r)
	if err != nil {
		writeTenantAuthError(w, err, start)
		return
	}

	// Apply body size limit only when positive (0 or negative = unlimited)
	if h.MaxBodyBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, h.MaxBodyBytes)
	}

	bodyBytes, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		if err.Error() == "http: request body too large" {
			http.Error(w, fmt.Sprintf(`{"error": %q}`, sanitizeError("body")), http.StatusRequestEntityTooLarge)
			metrics.RecordRequest("error", "unknown", time.Since(start))
			return
		}
		http.Error(w, fmt.Sprintf(`{"error": %q}`, sanitizeError("body")), http.StatusBadRequest)
		metrics.RecordRequest("error", "unknown", time.Since(start))
		return
	}

	// Detect batch request: body starts with '['
	trimmed := bytes.TrimLeft(bodyBytes, " 	\r\n")
	isBatch := len(trimmed) > 0 && trimmed[0] == '['

	if isBatch {
		h.handleGraphQLBatch(w, r, bodyBytes, start)
		return
	}

	// Single request — use json.Decoder to reject trailing garbage
	var gqlReq graphQLBody
	dec := json.NewDecoder(bytes.NewReader(bodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&gqlReq); err != nil {
		http.Error(w, fmt.Sprintf(`{"error": %q}`, sanitizeError("json")), http.StatusBadRequest)
		metrics.RecordRequest("error", "unknown", time.Since(start))
		return
	}
	// Reject trailing data after the JSON object (injection via garbage suffix)
	if dec.More() {
		http.Error(w, fmt.Sprintf(`{"error": %q}`, sanitizeError("json")), http.StatusBadRequest)
		metrics.RecordRequest("error", "unknown", time.Since(start))
		return
	}

	if gqlReq.Query == "" {
		http.Error(w, fmt.Sprintf(`{"error": %q}`, sanitizeError("query")), http.StatusBadRequest)
		metrics.RecordRequest("error", "unknown", time.Since(start))
		return
	}

	// Parse GraphQL query with timeout to prevent CPU exhaustion (H3 fix)
	queryInfo, err := h.parse(gqlReq.Query)
	if err != nil {
		writeParseError(w, err, start)
		return
	}

	// Enrich with variables from request
	if len(gqlReq.Variables) > 0 {
		queryInfo.RequestVariables = gqlReq.Variables
	}

	h.evaluateAndForward(w, r, bodyBytes, queryInfo, ident, start)
}

// handleGraphQLGet handles GET requests to GraphQL endpoints.
// The query is read from the URL query parameter, variables from JSON in the
// variables query parameter. This follows the GraphQL-over-HTTP specification.
func (h *Handler) handleGraphQLGet(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	ident, err := h.resolveIdentity(r)
	if err != nil {
		writeTenantAuthError(w, err, start)
		return
	}

	query := r.URL.Query().Get("query")
	if query == "" {
		http.Error(w, fmt.Sprintf(`{"error": %q}`, sanitizeError("query")), http.StatusBadRequest)
		metrics.RecordRequest("error", "unknown", time.Since(start))
		return
	}

	queryInfo, err := h.parse(query)
	if err != nil {
		writeParseError(w, err, start)
		return
	}

	// Parse variables from query parameter (JSON object)
	if varsParam := r.URL.Query().Get("variables"); varsParam != "" {
		queryInfo.RequestVariables = json.RawMessage(varsParam)
	}

	// Build the request body for forwarding to upstream
	forwardBody, _ := json.Marshal(graphQLBody{
		Query:         query,
		OperationName: r.URL.Query().Get("operationName"),
		Variables:     queryInfo.RequestVariables,
	})

	h.evaluateAndForward(w, r, forwardBody, queryInfo, ident, start)
}

// handleGraphQLBatch handles batch GraphQL requests (JSON array of query objects).
// Each query is parsed and evaluated independently. If ANY query is blocked by
// OPA, the entire batch is rejected.
func (h *Handler) handleGraphQLBatch(w http.ResponseWriter, r *http.Request, bodyBytes []byte, start time.Time) {
	ident, err := h.resolveIdentity(r)
	if err != nil {
		writeTenantAuthError(w, err, start)
		return
	}

	var batch batchGraphQLBody
	if err := json.Unmarshal(bodyBytes, &batch); err != nil {
		http.Error(w, fmt.Sprintf(`{"error": %q}`, sanitizeError("json")), http.StatusBadRequest)
		metrics.RecordRequest("error", "unknown", time.Since(start))
		return
	}

	if len(batch) == 0 {
		http.Error(w, fmt.Sprintf(`{"error": %q}`, sanitizeError("query")), http.StatusBadRequest)
		metrics.RecordRequest("error", "unknown", time.Since(start))
		return
	}

	// Cap the batch: every item costs a parse plus an evaluation, so an
	// unbounded array turns one request into thousands of pipeline runs.
	if max := h.maxBatchSize(); len(batch) > max {
		http.Error(w, fmt.Sprintf(`{"error": "batch size exceeds limit of %d"}`, max), http.StatusBadRequest)
		metrics.RecordRequest("error", "unknown", time.Since(start))
		return
	}

	// Tenant identity must apply to every item, exactly as it does to a single
	// request: otherwise the array envelope sidesteps all per-tenant rules.

	// Evaluate each query in the batch
	firstOpType := "unknown"
	for i, req := range batch {
		if req.Query == "" {
			http.Error(w, fmt.Sprintf(`{"error": "batch item %d has empty query"}`, i), http.StatusBadRequest)
			metrics.RecordRequest("error", "unknown", time.Since(start))
			return
		}
		queryInfo, err := h.parse(req.Query)
		if err != nil {
			if errors.Is(err, errParseBusy) {
				writeParseError(w, err, start)
				return
			}
			http.Error(w, fmt.Sprintf(`{"error": "invalid GraphQL query at batch index %d"}`, i), http.StatusBadRequest)
			metrics.RecordRequest("error", "unknown", time.Since(start))
			return
		}
		applyIdentity(queryInfo, ident)
		if len(req.Variables) > 0 {
			queryInfo.RequestVariables = req.Variables
		}
		if i == 0 {
			firstOpType = queryInfo.OperationType
		}

		result, err := h.evaluator.Evaluate(queryInfo)
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error": %q}`, sanitizeError("eval")), http.StatusInternalServerError)
			metrics.RecordRequest("error", queryInfo.OperationType, time.Since(start))
			return
		}
		if !result.Allowed {
			w.Header().Set("Content-Type", "application/json")
			setSecurityHeaders(w)
			w.WriteHeader(http.StatusForbidden)
			reason := sanitizeReason(result.Reason)
			fmt.Fprintf(w, `{"error": "request blocked", "reason": %q}`, reason)
			metrics.RecordBlock(result.Reason)
			metrics.RecordRequest("blocked", queryInfo.OperationType, time.Since(start))
			return
		}
	}

	metrics.RecordRequest("allowed", firstOpType, time.Since(start))

	// All queries passed — forward the original batch body
	setSecurityHeaders(w)
	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	r.ContentLength = int64(len(bodyBytes))
	h.upstream.ServeHTTP(w, r)
}

// evaluateAndForward evaluates a single query and forwards it upstream if allowed.
func (h *Handler) evaluateAndForward(w http.ResponseWriter, r *http.Request, bodyBytes []byte, queryInfo *parser.QueryInfo, ident tenant.Identity, start time.Time) {
	applyIdentity(queryInfo, ident)

	metrics.RecordRuleEval(fmt.Sprintf("op_%s", queryInfo.OperationType))

	result, err := h.evaluator.Evaluate(queryInfo)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error": %q}`, sanitizeError("eval")), http.StatusInternalServerError)
		metrics.RecordRequest("error", queryInfo.OperationType, time.Since(start))
		return
	}

	if !result.Allowed {
		w.Header().Set("Content-Type", "application/json")
		setSecurityHeaders(w)
		w.WriteHeader(http.StatusForbidden)
		reason := sanitizeReason(result.Reason)
		fmt.Fprintf(w, `{"error": "request blocked", "reason": %q}`, reason)
		metrics.RecordBlock(result.Reason)
		metrics.RecordRequest("blocked", queryInfo.OperationType, time.Since(start))
		return
	}

	metrics.RecordRequest("allowed", queryInfo.OperationType, time.Since(start))

	// Set security headers on forwarded responses too
	setSecurityHeaders(w)

	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	r.ContentLength = int64(len(bodyBytes))
	h.upstream.ServeHTTP(w, r)
}

// parseQueryWithTimeout runs GraphQL parsing with a timeout to prevent
// CPU exhaustion from crafted queries (H3 fix).
func parseQueryWithTimeout(query string, timeout time.Duration) (*parser.QueryInfo, error) {
	return parseQueryWithTimeoutOnDone(query, timeout, nil)
}

// parseQueryWithTimeoutOnDone runs the parse in a goroutine and stops waiting
// after timeout. onDone, if set, runs inside that goroutine once the parse has
// finished — including when the caller has already given up — so a caller can
// hold a resource (a concurrency slot) for the real duration of the work rather
// than for the duration of its own patience.
func parseQueryWithTimeoutOnDone(query string, timeout time.Duration, onDone func()) (*parser.QueryInfo, error) {
	type result struct {
		info *parser.QueryInfo
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		if onDone != nil {
			defer onDone()
		}
		info, err := parser.Parse(query)
		ch <- result{info, err}
	}()
	select {
	case r := <-ch:
		return r.info, r.err
	case <-time.After(timeout):
		return nil, fmt.Errorf("query parsing timed out")
	}
}

// setSecurityHeaders adds hardening headers to responses (H2 fix).
func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
}
