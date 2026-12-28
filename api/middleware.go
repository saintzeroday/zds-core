// middleware.go implements the API security and observability middleware stack.
//
// Middleware chain (applied in Start()):
//  1. maxBodySize — prevents resource exhaustion from oversized request bodies
//  2. rateLimit — per-IP token bucket rate limiter (60 req/sec)
//  3. requestLogger — logs method, path, and duration for every request
//  4. requireAuth — API key validation (applied per-handler, not globally)
//
// Security notes:
//   - API key is compared with constant-time comparison to prevent timing attacks
//   - Rate limiter state is protected by a mutex; stale entries are reaped every 5 min
//   - Client IP is extracted from RemoteAddr only; X-Forwarded-For is NOT trusted
package api

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/auditlog"
	"github.com/saintzeroday/zds-core/auth"
)

// contextKey is an unexported type for context keys in this package.
type contextKey int

const (
	contextKeyUser contextKey = iota
	contextKeyTenant
	contextKeyAgent      // agent ID authenticated by X-Agent-Token
	contextKeyEnrollOnly // registration with no credential (enrollment secret only)
)

// userFromContext extracts the authenticated user from the request context.
// Returns nil if no user is set (e.g. API key auth without auth manager).
func userFromContext(r *http.Request) *auth.User {
	u, _ := r.Context().Value(contextKeyUser).(*auth.User)
	return u
}

// requireAuth returns a handler that checks for valid authentication.
// Authentication is checked in this order:
//  1. Session cookie (zds_session) — validated via auth manager
//  2. Authorization: Bearer <jwt> header — validated via auth manager
//  3. X-API-Key header — constant-time comparison
//
// If an auth manager is configured and session/JWT auth succeeds, the
// authenticated user is stored in the request context.
// SECURITY: Uses crypto/subtle.ConstantTimeCompare to prevent timing-based key extraction.
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	// Decorate the handler once at registration time so every success path below
	// (session, JWT, API key, web session, and the no-auth single-install path)
	// dispatches through the audit recorder with the user + tenant already in
	// context. State-changing requests are recorded; reads are not (see auditMutation).
	next = s.auditMutation(next)
	return func(w http.ResponseWriter, r *http.Request) {
		// Skip auth entirely if no API key and no auth manager configured.
		if s.apiKey == "" && s.authMgr == nil {
			next(w, r)
			return
		}
		// Skip auth for web dashboard pages (non-API paths).
		// This is intentional — web routes use their own auth middleware
		// (requireWebAuth) applied per-handler in the web package.
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next(w, r)
			return
		}

		// Resolve the caller's selected tenant once and carry it through the rest
		// of the chain in context, so tenantID(r) returns it for every handler.
		// (The dashboard's /api/v1 fetches carry the same session cookie the web
		// UI uses to pick a customer; programmatic callers may pass X-Tenant-ID.)
		r = r.WithContext(context.WithValue(r.Context(), contextKeyTenant, s.resolveTenant(r)))

		// 1. Check session cookie (only if auth manager is configured).
		if s.authMgr != nil {
			if cookie, err := r.Cookie("zds_session"); err == nil && cookie.Value != "" {
				sess, err := s.authMgr.ValidateSession(cookie.Value)
				if err == nil {
					user, err := s.authMgr.GetUser(sess.UserID)
					if err == nil && user.Status == auth.StatusActive {
						ctx := context.WithValue(r.Context(), contextKeyUser, user)
						// Named users are bound to their stored tenant, including request audit.
						ctx = context.WithValue(ctx, contextKeyTenant, user.TenantID)
						next(w, r.WithContext(ctx))
						return
					}
				}
			}
		}

		// 2. Check Authorization: Bearer <jwt> header (only if auth manager is configured).
		if s.authMgr != nil {
			if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Bearer ") {
				tokenStr := strings.TrimPrefix(authHeader, "Bearer ")
				claims, err := auth.ValidateJWT(tokenStr, s.authMgr.JWTSecret())
				if err == nil {
					user, err := s.authMgr.GetUser(claims.UserID)
					if err == nil && user.Status == auth.StatusActive {
						ctx := context.WithValue(r.Context(), contextKeyUser, user)
						// Named users are bound to their stored tenant, including request audit.
						ctx = context.WithValue(ctx, contextKeyTenant, user.TenantID)
						next(w, r.WithContext(ctx))
						return
					}
				}
			}
		}

		// 3. Fall back to API key auth via header only (constant-time comparison).
		// SECURITY: API key query parameter removed to prevent key leakage in
		// server logs, browser history, and referrer headers.
		if s.apiKey != "" {
			key := r.Header.Get("X-API-Key")
			if subtle.ConstantTimeCompare([]byte(key), []byte(s.apiKey)) == 1 {
				next(w, r.WithContext(context.WithValue(r.Context(), contextKeyUser, apiKeyAdmin())))
				return
			}
		}

		// 4. Accept a logged-in dashboard web session. The browser UI's fetch and
		// WebSocket calls to /api/v1 (e.g. opening a remote terminal) carry only the
		// web-session cookie, not the API key. A valid web session is established by
		// the same API key, so it is an equivalent authenticated principal here.
		if s.webServer != nil {
			if c, err := r.Cookie("zds_web_session"); err == nil && s.webServer.ValidateSession(c.Value) {
				next(w, r.WithContext(context.WithValue(r.Context(), contextKeyUser, apiKeyAdmin())))
				return
			}
		}

		writeError(w, http.StatusUnauthorized, "invalid or missing credentials")
	}
}

// apiKeyAdmin is the principal for callers authenticated by the shared API key
// or a dashboard web session. With no multi-user store, the API key is the single
// full-admin credential — so it must satisfy role gates, otherwise requireRole
// would 403 the legitimate operator while the same destructive action stays
// reachable through ungated routes with the same key. Named users (when a user
// store is added) get their own roles via the session/JWT paths above.
func apiKeyAdmin() *auth.User {
	return &auth.User{ID: 0, Email: "api-key", Role: auth.RoleAdmin, Status: auth.StatusActive, TenantID: 1}
}

// requireRole returns middleware that checks the authenticated user has the
// specified role. Must be used after requireAuth. A caller with no user in
// context (e.g. unauthenticated) is denied.
func (s *Server) requireRole(role string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := userFromContext(r)
		if user == nil {
			writeError(w, http.StatusForbidden, "role-based access requires user authentication")
			return
		}
		if user.Role != role && user.Role != auth.RoleAdmin {
			writeError(w, http.StatusForbidden, "insufficient permissions")
			return
		}
		next(w, r)
	}
}

// requireRoleIfAuth enforces the specified role whenever authentication is
// configured (authMgr or apiKey), while preserving --no-auth dev/test behavior
// without fabricating a privileged user in context.
func (s *Server) requireRoleIfAuth(role string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.apiKey == "" && s.authMgr == nil {
			next(w, r)
			return
		}
		s.requireRole(role, next)(w, r)
	}
}

// tenantID returns the tenant scope for the request — the customer whose data the
// handler may read or write. It is resolved once by requireAuth (see resolveTenant)
// and stored in the request context; this reads it back, defaulting to tenant 1
// (single-install) when unset. Every per-tenant store call funnels through here.
//
// SECURITY: the value is set only by requireAuth from a validated source (the
// operator's dashboard session selection, or the X-Tenant-ID header on an
// API-key/admin caller) — never from unauthenticated, attacker-controlled input.
func tenantID(r *http.Request) int64 {
	if tid, ok := r.Context().Value(contextKeyTenant).(int64); ok && tid > 0 {
		return tid
	}
	return 1
}

// resolveTenant determines the caller's selected tenant for an authenticated API
// request. Priority: (1) the tenant chosen in the operator's dashboard session
// (same zds_web_session cookie the web UI switches with); (2) an explicit
// X-Tenant-ID header from a programmatic API-key/admin caller. Defaults to 1.
//
// Both sources are operator-trusted: the API key is the single full-admin
// credential and the web session is established by it, so selecting a tenant is
// not a privilege escalation. Data isolation between tenants is enforced in the
// store layer (every per-tenant query is scoped by this id), not here.
func (s *Server) resolveTenant(r *http.Request) int64 {
	if s.webServer != nil {
		if c, err := r.Cookie("zds_web_session"); err == nil && c.Value != "" {
			if tid := s.webServer.TenantForSession(c.Value); tid > 0 {
				return tid
			}
		}
	}
	if h := r.Header.Get("X-Tenant-ID"); h != "" {
		if tid, err := strconv.ParseInt(h, 10, 64); err == nil && tid > 0 {
			return tid
		}
	}
	return 1
}

// requestLogger logs HTTP requests.
func (s *Server) requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
	})
}

// auditMutation wraps an authenticated handler so every state-changing API
// request (POST/PUT/PATCH/DELETE under /api/) emits an audit event attributed to
// the caller. It is applied once inside requireAuth, so the user and tenant are
// already resolved in the request context by the time it runs.
//
// Reads (GET/HEAD) are intentionally not audited here: they are high-volume and
// low-risk, and sensitive reads can still emit a data.access event from their
// own handler. Recording happens after the handler returns so the event captures
// whether the action actually succeeded (success = status < 400).
func (s *Server) auditMutation(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isMutation(r.Method) || !strings.HasPrefix(r.URL.Path, "/api/") {
			next(w, r)
			return
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next(rec, r)
		s.recordMutation(r, rec.status)
	}
}

// recordMutation writes a single audit event for a completed state-changing
// request. It is best-effort: a logging failure must never break the request
// (which has already been served), so errors are logged and swallowed.
func (s *Server) recordMutation(r *http.Request, status int) {
	evt := &auditlog.AuditEvent{
		TenantID:  tenantID(r),
		Action:    actionForMethod(r.Method),
		IPAddress: clientIP(r),
		Resource:  r.URL.Path,
		Success:   status < 400,
		Detail:    fmt.Sprintf("%s %s -> %d", r.Method, r.URL.Path, status),
	}
	if u := userFromContext(r); u != nil {
		evt.UserID = strconv.FormatInt(u.ID, 10)
		evt.Username = u.Email
	}
	if _, err := auditlog.NewLogger(s.db).RecordFull(evt); err != nil {
		log.Printf("audit: failed to record %s %s: %v", r.Method, r.URL.Path, err)
	}
}

// isMutation reports whether the HTTP method changes server state.
func isMutation(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// actionForMethod maps an HTTP method to a coarse audit action. Handlers that
// need a more specific action (e.g. scan.started, api_key.revoked) still record
// their own richer event; this guarantees a baseline record for every mutation.
func actionForMethod(method string) auditlog.UserAction {
	switch method {
	case http.MethodPost:
		return auditlog.ActionDataCreate
	case http.MethodDelete:
		return auditlog.ActionDataDelete
	default: // PUT, PATCH
		return auditlog.ActionDataUpdate
	}
}

// statusRecorder wraps http.ResponseWriter to capture the response status code
// so the audit layer can record whether a mutation succeeded. It only wraps
// non-GET requests, so it never intercepts a WebSocket upgrade (those are GETs);
// Flush is forwarded for any streaming mutation handlers.
type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (rec *statusRecorder) WriteHeader(code int) {
	if !rec.wroteHeader {
		rec.status = code
		rec.wroteHeader = true
	}
	rec.ResponseWriter.WriteHeader(code)
}

func (rec *statusRecorder) Write(b []byte) (int, error) {
	rec.wroteHeader = true // an implicit 200 is now committed
	return rec.ResponseWriter.Write(b)
}

func (rec *statusRecorder) Flush() {
	if f, ok := rec.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// rateLimiter is a per-IP token-bucket rate limiter.
//
// Each IP starts with `rate` tokens. Each request consumes one token.
// Tokens refill at one per `interval`. When tokens reach zero, requests
// are rejected with 429 Too Many Requests.
//
// GOTCHA: The mutex protects the visitors map. The cleanup goroutine runs
// on a separate ticker and evicts IPs not seen for 10+ minutes to prevent
// unbounded memory growth from scanning/brute-force traffic.
type rateLimiter struct {
	mu       sync.Mutex
	visitors map[string]*visitor
	rate     int           // tokens per interval
	interval time.Duration // refill interval
}

type visitor struct {
	tokens   int
	lastSeen time.Time
}

func newRateLimiter(ctx context.Context, rate int, interval time.Duration) *rateLimiter {
	rl := &rateLimiter{
		visitors: make(map[string]*visitor),
		rate:     rate,
		interval: interval,
	}
	go rl.cleanup(ctx)
	return rl
}

func (rl *rateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	v, exists := rl.visitors[ip]
	if !exists {
		rl.visitors[ip] = &visitor{tokens: rl.rate - 1, lastSeen: time.Now()}
		return true
	}

	elapsed := time.Since(v.lastSeen)
	refills := int(elapsed / rl.interval)
	if refills > 0 {
		v.tokens = min(rl.rate, v.tokens+refills)
		v.lastSeen = time.Now()
	}

	if v.tokens <= 0 {
		return false
	}
	v.tokens--
	return true
}

func (rl *rateLimiter) cleanup(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rl.mu.Lock()
			for ip, v := range rl.visitors {
				if time.Since(v.lastSeen) > 10*time.Minute {
					delete(rl.visitors, ip)
				}
			}
			rl.mu.Unlock()
		}
	}
}

// clientIP extracts the client IP from RemoteAddr only.
// X-Forwarded-For and X-Real-IP are NOT trusted because this server is
// typically deployed without a trusted reverse proxy, and those headers are
// trivially spoofable — allowing complete rate-limit bypass.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// maxBodySize limits the size of incoming request bodies to prevent resource exhaustion.
// POST/PUT/PATCH bodies are limited to 10 MB.
func (s *Server) maxBodySize(next http.Handler) http.Handler {
	const maxBytes = 10 << 20 // 10 MB
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// securityHeaders sets defense-in-depth HTTP response headers on every response.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		// CSP: everything self-hosted ('self') — scripts, styles, and fonts
		// (web/static/fonts/); no third-party origins at all, works air-gapped.
		// 'unsafe-eval' is GONE — Alpine (the only eval user) was replaced by a
		// vanilla nav toggle. 'unsafe-inline' remains for the per-page inline
		// <script> blocks and inline event handlers; externalizing those is the
		// remaining step to drop it.
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: blob:; connect-src 'self'")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		if strings.HasPrefix(r.URL.Path, "/static/") {
			w.Header().Set("Cache-Control", "public, max-age=300, must-revalidate")
		} else {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// rateLimit wraps a handler with per-IP rate limiting.
func (s *Server) rateLimit(next http.Handler) http.Handler {
	limiter := newRateLimiter(s.ctx, 120, time.Second/60) // 120 burst, 60 req/sec refill per IP
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		ip := clientIP(r)
		if !limiter.allow(ip) {
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type gzipResponseWriter struct {
	http.ResponseWriter
	writer io.Writer
}

func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	return g.writer.Write(b)
}

func (g *gzipResponseWriter) Flush() {
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gzipResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := g.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("response writer does not support hijacking")
	}
	return h.Hijack()
}

// gzipCompress transparently compresses text/JSON/HTML/CSS/JS responses when
// the client advertises Accept-Encoding: gzip, skipping WebSocket/SSE upgrades.
func (s *Server) gzipCompress(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") ||
			strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
			strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Add("Vary", "Accept-Encoding")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Del("Content-Length")
		gz, err := gzip.NewWriterLevel(w, gzip.DefaultCompression)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		defer gz.Close()
		next.ServeHTTP(&gzipResponseWriter{ResponseWriter: w, writer: gz}, r)
	})
}
