// Package web serves the ZDS Core operator dashboard: a server-rendered HTML UI
// backed by html/template plus HTMX partials, with static assets vendored under
// web/static and templates under web/templates (both go:embed'd via embed.go).
//
// Entry point is NewServer, which wires every route on an internal mux (returned
// by Handler for mounting). Auth is dual-mode: an X-API-Key header for
// programmatic callers, or a server-side session cookie (zds_web_session) stored
// in-memory in Server.sessions. State-changing requests are guarded by stateless
// per-session CSRF tokens (HMAC of the session token). ValidateSession is
// exported so the API server can treat a logged-in dashboard cookie as an
// authenticated caller — the dashboard's fetch/WebSocket calls to /api/v1 carry
// only the cookie, not the API key.
//
// Where to look if it breaks: route wiring in registerRoutes (handlers.go);
// template parsing/registration in templates.go (a missing page name there is a
// common cause of "no template" errors); embedded asset paths in embed.go.
package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/agenthub"
	"github.com/saintzeroday/zds-core/aisec"
	"github.com/saintzeroday/zds-core/detection"
	"github.com/saintzeroday/zds-core/grc"
	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/module"
	"github.com/saintzeroday/zds-core/redteam"
	"github.com/saintzeroday/zds-core/report"
	"github.com/saintzeroday/zds-core/scuba"
	"github.com/saintzeroday/zds-core/sentinel"
	"github.com/saintzeroday/zds-core/shadowai"
	"github.com/saintzeroday/zds-core/store"
)

const webSessionMaxAge = 24 * time.Hour

// webSession is the server-side state for one logged-in dashboard session. It
// holds the creation time (for expiry) and the operator's currently-selected
// tenant — the customer whose data every page renders. Defaults to tenant 1
// (single-install behavior) until the operator switches customers.
type webSession struct {
	created  time.Time
	tenantID int64
}

// Server serves the web dashboard.
type Server struct {
	db                *store.DB
	mux               *http.ServeMux
	apiKey            string
	mu                sync.RWMutex
	sessions          map[string]*webSession // server-side session tokens → session state
	csrfSecret        []byte                 // HMAC key deriving per-session CSRF tokens
	calderaMu         sync.Mutex
	calderaJob        calderaJob
	malcolmRuntimeMu  sync.Mutex
	malcolmRuntimeJob malcolmRuntimeJob
	malcolmRuntimeRun func(context.Context, string) error
	sentinelAuthority *sentinel.SwarmAuthority
	sentinelBarrier   sentinel.ContainmentBarrierConfig
	version           string
	stopCh            chan struct{}
	stopOnce          sync.Once
}

// SetSentinelAuthority configures the server-only Ed25519 authority for signing dashboard containment orders.
func (s *Server) SetSentinelAuthority(auth *sentinel.SwarmAuthority) {
	s.sentinelAuthority = auth
}

// SetSentinelBarrierConfig configures the Control Barrier Function safety bounds used by dashboard approvals.
func (s *Server) SetSentinelBarrierConfig(cfg sentinel.ContainmentBarrierConfig) {
	s.sentinelBarrier = cfg
}

// SetVersion configures the running application version displayed in Settings.
func (s *Server) SetVersion(v string) {
	s.version = strings.TrimSpace(v)
}

// NewServer creates a web dashboard server with all routes registered.
func NewServer(db *store.DB, apiKey ...string) *Server {
	s := &Server{
		db:         db,
		mux:        http.NewServeMux(),
		sessions:   make(map[string]*webSession),
		csrfSecret: make([]byte, 32),
		stopCh:     make(chan struct{}),
	}
	if _, err := rand.Read(s.csrfSecret); err != nil {
		panic("web: failed to generate CSRF secret: " + err.Error())
	}
	if len(apiKey) > 0 {
		s.apiKey = apiKey[0]
	}
	s.registerRoutes()
	ReloadModules(db)

	// Start background goroutine to clean up expired sessions every hour.
	go s.cleanupExpiredSessions()

	return s
}

// Handler returns the underlying HTTP handler for mounting on an existing mux.
func (s *Server) Handler() http.Handler {
	return s.mux
}

// Close stops background goroutines owned by the web server.
func (s *Server) Close() {
	s.stopOnce.Do(func() {
		if s.stopCh != nil {
			close(s.stopCh)
		}
	})
}

const loginPageHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%%3E%%3Crect width='32' height='32' rx='8' fill='%%2312141a'/%%3E%%3Cpath d='M7 9h18L7 23h18' fill='none' stroke='%%23f5f5f7' stroke-width='3' stroke-linecap='square'/%%3E%%3C/svg%%3E">
<title>ZDS Core — Sign In</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;
background:radial-gradient(1000px 600px at 50%% -10%%,rgba(255,255,255,0.06),transparent 60%%),
radial-gradient(700px 420px at 85%% 95%%,rgba(230,25,46,0.08),transparent 65%%),#06070a;
color:#f5f5f7;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display",Inter,system-ui,sans-serif;-webkit-font-smoothing:antialiased}
.card{width:100%%;max-width:380px;padding:32px;border-radius:24px;
background:linear-gradient(160deg,rgba(255,255,255,0.08) 0%%,rgba(255,255,255,0.025) 45%%,rgba(10,12,18,0.88) 100%%);
border:1px solid rgba(255,255,255,0.12);backdrop-filter:blur(28px);-webkit-backdrop-filter:blur(28px);
box-shadow:0 24px 64px rgba(0,0,0,0.65),inset 0 1px 0 rgba(255,255,255,0.14)}
.brand{display:flex;align-items:center;gap:10px;margin-bottom:20px}
.crest{width:32px;height:32px;border-radius:10px;display:grid;place-items:center;
background:linear-gradient(145deg,#2c303a,#12141a);border:1px solid rgba(255,255,255,0.22)}
.word{font-size:12px;font-weight:600;letter-spacing:0.22em;text-transform:uppercase}
.word span{color:#949ba8;font-weight:400}
h1{margin:0 0 6px;font-size:22px;font-weight:600;letter-spacing:-0.02em}
.sub{margin:0 0 20px;font-size:13px;color:#949ba8}
label{display:block;font-size:11px;text-transform:uppercase;letter-spacing:0.12em;color:#949ba8;margin-bottom:8px}
input{width:100%%;padding:11px 14px;border-radius:14px;background:rgba(6,7,10,0.75);
border:1px solid rgba(255,255,255,0.14);color:#f5f5f7;font-size:14px;font-family:ui-monospace,"SF Mono",monospace;outline:none}
input:focus{border-color:#7dd3fc;box-shadow:0 0 0 3px rgba(125,211,252,0.16)}
button{width:100%%;margin-top:14px;padding:11px 16px;border-radius:9999px;border:none;
background:#f5f5f7;color:#06070a;font-size:13px;font-weight:600;cursor:pointer;transition:transform .15s,background .15s}
button:hover{background:#ffffff;transform:translateY(-1px)}
.err{margin:0 0 14px;padding:10px 12px;border-radius:12px;background:rgba(230,25,46,0.14);
border:1px solid rgba(230,25,46,0.4);color:#ff6b78;font-size:12px}
.hint{margin:18px 0 0;padding-top:14px;border-top:1px solid rgba(255,255,255,0.08);font-size:11px;color:#949ba8;line-height:1.5}
code{font-family:ui-monospace,"SF Mono",monospace;color:#f5f5f7;background:rgba(255,255,255,0.08);padding:2px 6px;border-radius:6px}
</style></head>
<body><div class="card">
<div class="brand"><div class="crest"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="#f5f5f7" stroke-width="2.4" stroke-linecap="square"><path d="M4 6h16L4 18h16"/></svg></div><div class="word">ZDS <span>Core</span></div></div>
<h1>Operator Sign In</h1><p class="sub">Enter your ZDS Core API key to open the Command Bridge.</p>%s
<form method="POST" action="/login">
<label for="api-key">API Key</label>
<input id="api-key" type="password" name="key" placeholder="zds_..." autocomplete="current-password" autofocus required>
<button type="submit">Enter Command Bridge</button>
</form>
<p class="hint">Need your local key? Run <code>zds-core apikey show</code> on the host.</p>
</div></body></html>`

// requireWebAuth wraps a handler with web session authentication.
// Auth is checked via session cookie (server-side token) or X-API-Key header.
// SECURITY: API key query parameter removed to prevent key leakage in logs/history.
func (s *Server) requireWebAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Module gate: a disabled add-on product's pages are not served (404),
		// regardless of auth. Core pages and non-product routes resolve to "".
		if key := module.ProductForPath(r.URL.Path); key != "" && !hasModuleForTenant(s.currentTenant(r), key) {
			http.NotFound(w, r)
			return
		}
		// If no API key configured, skip auth (backward compatible).
		if s.apiKey == "" {
			next(w, r)
			return
		}

		// Check X-API-Key header (for programmatic access).
		key := r.Header.Get("X-API-Key")
		if subtle.ConstantTimeCompare([]byte(key), []byte(s.apiKey)) == 1 {
			next(w, r)
			return
		}

		// Check zds_web_session cookie against server-side session store.
		if c, err := r.Cookie("zds_web_session"); err == nil {
			s.mu.RLock()
			sess, exists := s.sessions[c.Value]
			s.mu.RUnlock()
			if exists && time.Since(sess.created) < webSessionMaxAge {
				next(w, r)
				return
			}
			// Remove expired session.
			if exists {
				s.mu.Lock()
				delete(s.sessions, c.Value)
				s.mu.Unlock()
			}
		}

		// Auth failed — show login page.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, loginPageHTML, "")
	}
}

// ValidateSession reports whether a web-dashboard session token is valid and
// unexpired. Exposed so the API server can accept a logged-in dashboard session
// as an authenticated caller — the dashboard's fetch/WebSocket calls to /api/v1
// (e.g. opening a remote terminal) carry only this cookie, not the API key.
func (s *Server) ValidateSession(token string) bool {
	if token == "" {
		return false
	}
	s.mu.RLock()
	sess, exists := s.sessions[token]
	s.mu.RUnlock()
	if !exists {
		return false
	}
	if time.Since(sess.created) >= webSessionMaxAge {
		s.mu.Lock()
		delete(s.sessions, token)
		s.mu.Unlock()
		return false
	}
	return true
}

// currentTenant returns the tenant the operator's session has selected, or 1
// (the default/single-install tenant) when there is no session or no selection.
// This is the read-side tenant for every web page — change the selection via the
// customer switcher (handleSwitchTenant) and the whole dashboard follows it.
func (s *Server) currentTenant(r *http.Request) int64 {
	c, err := r.Cookie("zds_web_session")
	if err != nil {
		return 1
	}
	return s.TenantForSession(c.Value)
}

// TenantForSession returns the selected tenant for a session token, or 1 if the
// token is unknown/unset. Exported so the API server can resolve the operator's
// selected tenant from the same dashboard session cookie (see api tenantID).
func (s *Server) TenantForSession(token string) int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if sess, ok := s.sessions[token]; ok && sess.tenantID > 0 {
		return sess.tenantID
	}
	return 1
}

// SetSessionTenant records the operator's selected tenant on their session.
// Returns false if the session token is unknown.
func (s *Server) SetSessionTenant(token string, tenantID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[token]
	if !ok {
		return false
	}
	sess.tenantID = tenantID
	return true
}

// csrfToken derives a per-session CSRF token = HMAC-SHA256(secret, sessionToken).
// Stateless: it needs no storage and is bound to the session, so a token is only
// valid for the session that rendered it.
func (s *Server) csrfToken(sessionToken string) string {
	if sessionToken == "" {
		return ""
	}
	mac := hmac.New(sha256.New, s.csrfSecret)
	mac.Write([]byte(sessionToken))
	return hex.EncodeToString(mac.Sum(nil))
}

// CSRFToken returns the CSRF token for the request's session (for embedding in
// forms), or "" when auth is off / no session.
func (s *Server) CSRFToken(r *http.Request) string {
	if c, err := r.Cookie("zds_web_session"); err == nil {
		return s.csrfToken(c.Value)
	}
	return ""
}

// checkCSRF verifies a state-changing request carries the CSRF token matching its
// session. No-ops when auth is disabled (no session to bind to). Accepts the token
// from the csrf_token form field or the X-CSRF-Token header.
func (s *Server) checkCSRF(r *http.Request) bool {
	if s.apiKey == "" {
		return true // auth off — nothing to protect
	}
	c, err := r.Cookie("zds_web_session")
	if err != nil {
		return false
	}
	want := s.csrfToken(c.Value)
	got := r.Header.Get("X-CSRF-Token")
	if got == "" {
		got = r.FormValue("csrf_token")
	}
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	key := r.FormValue("key")
	if subtle.ConstantTimeCompare([]byte(key), []byte(s.apiKey)) != 1 {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, loginPageHTML, `<p class="err">Invalid API key</p>`)
		return
	}

	// Generate a random session token — never store the raw API key in the cookie.
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	token := hex.EncodeToString(tokenBytes)

	s.mu.Lock()
	s.sessions[token] = &webSession{created: time.Now(), tenantID: 1}
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "zds_web_session",
		Value:    token,
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	// Remove session from server-side store.
	if c, err := r.Cookie("zds_web_session"); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "zds_web_session",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// cleanupExpiredSessions runs in the background and removes sessions older than
// webSessionMaxAge every hour. Runs until the process exits.
func (s *Server) cleanupExpiredSessions() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.mu.Lock()
			for token, sess := range s.sessions {
				if time.Since(sess.created) >= webSessionMaxAge {
					delete(s.sessions, token)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *Server) registerRoutes() {
	// Static files — block directory listing
	staticSub, _ := fs.Sub(staticFS, "static")
	fileServer := http.FileServer(http.FS(staticSub))
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Block directory listing
		if r.URL.Path == "" || r.URL.Path == "/" || r.URL.Path[len(r.URL.Path)-1] == '/' {
			http.NotFound(w, r)
			return
		}
		fileServer.ServeHTTP(w, r)
	})))

	s.mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("User-agent: *\nDisallow: /\n"))
	})

	// Auth routes (not wrapped)
	s.mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, loginPageHTML, "")
	})
	s.mux.HandleFunc("POST /login", s.handleLogin)
	s.mux.HandleFunc("GET /logout", s.handleLogout)

	// Dashboard pages (all wrapped with requireWebAuth)
	s.mux.HandleFunc("GET /{$}", s.requireWebAuth(s.handleDashboard))
	s.mux.HandleFunc("GET /assets", s.requireWebAuth(s.handleAssets))
	s.mux.HandleFunc("GET /network-map", s.requireWebAuth(s.handleNetworkMap))
	s.mux.HandleFunc("GET /findings", s.requireWebAuth(s.handleFindings))
	s.mux.HandleFunc("GET /scans", s.requireWebAuth(s.handleScans))
	s.mux.HandleFunc("GET /ad-results", s.requireWebAuth(s.handleADResults))
	s.mux.HandleFunc("GET /reports", s.requireWebAuth(s.handleReports))
	s.mux.HandleFunc("GET /reports/download-pdf", s.requireWebAuth(s.handleDownloadPDF))
	s.mux.HandleFunc("GET /reports/download-html", s.requireWebAuth(s.handleDownloadHTML))
	s.mux.HandleFunc("GET /reports/download-csv", s.requireWebAuth(s.handleDownloadCSV))
	s.mux.HandleFunc("GET /reports/download-json", s.requireWebAuth(s.handleDownloadJSON))
	s.mux.HandleFunc("GET /reports/download-oscal", s.requireWebAuth(s.handleDownloadOSCAL))
	s.mux.HandleFunc("GET /reports/download-sbom", s.requireWebAuth(s.handleDownloadSBOM))
	s.mux.HandleFunc("GET /reports/download-csaf", s.requireWebAuth(s.handleDownloadCSAF))
	// EDR pages
	s.mux.HandleFunc("GET /edr", s.requireWebAuth(s.handleEDR))
	s.mux.HandleFunc("GET /edr/agents", s.requireWebAuth(s.handleEDRAgents))
	s.mux.HandleFunc("POST /edr/agents/dispatch", s.requireWebAuth(s.handleDispatchAgentCommand))
	s.mux.HandleFunc("POST /edr/agents/revoke", s.requireWebAuth(s.handleRevokeAgent))
	s.mux.HandleFunc("GET /edr/agents/tasks.json", s.requireWebAuth(s.handleAgentTasksJSON))
	s.mux.HandleFunc("GET /edr/alerts", s.requireWebAuth(s.handleEDRAlerts))
	s.mux.HandleFunc("GET /edr/fim", s.requireWebAuth(s.handleEDRFIM))

	// EDR Shield & Sentinel Swarm
	s.mux.HandleFunc("GET /edr/shield", s.requireWebAuth(s.handleEDRShield))
	s.mux.HandleFunc("GET /edr/sentinel", s.requireWebAuth(s.handleSentinelSwarm))
	s.mux.HandleFunc("POST /edr/sentinel/campaigns/{id}/approve", s.requireWebAuth(s.handleWebApproveSentinelCampaign))
	s.mux.HandleFunc("POST /edr/sentinel/campaigns/{id}/dismiss", s.requireWebAuth(s.handleWebDismissSentinelCampaign))
	s.mux.HandleFunc("POST /edr/sentinel/campaigns/{id}/rollback", s.requireWebAuth(s.handleWebRollbackSentinelCampaign))

	// Patches
	s.mux.HandleFunc("GET /patches", s.requireWebAuth(s.handlePatches))

	// Incidents
	s.mux.HandleFunc("GET /incidents", s.requireWebAuth(s.handleIncidents))

	// Workflows
	s.mux.HandleFunc("GET /workflows", s.requireWebAuth(s.handleWorkflows))

	// Audit log
	s.mux.HandleFunc("GET /audit", s.requireWebAuth(s.handleAudit))

	// Attack paths
	s.mux.HandleFunc("GET /attackpath", s.requireWebAuth(s.handleAttackpath))

	// Threat Intel
	s.mux.HandleFunc("GET /threatintel", s.requireWebAuth(s.handleThreatIntel))
	s.mux.HandleFunc("GET /global-intel", s.requireWebAuth(s.handleGlobalIntel))

	// Integrations
	s.mux.HandleFunc("GET /integrations", s.requireWebAuth(s.handleIntegrations))

	// EASM
	s.mux.HandleFunc("GET /easm/graph/{id}", s.requireWebAuth(s.handleIntelligenceGraph))
	s.mux.HandleFunc("GET /easm", s.requireWebAuth(s.handleEASM))

	// ITDR
	s.mux.HandleFunc("GET /itdr", s.requireWebAuth(s.handleITDR))

	// CIRP
	s.mux.HandleFunc("GET /cirp", s.requireWebAuth(s.handleCIRP))

	// Tabletop
	s.mux.HandleFunc("GET /tabletop", s.requireWebAuth(s.handleTabletop))

	// Diamond
	s.mux.HandleFunc("GET /diamond", s.requireWebAuth(s.handleDiamond))

	// Shadow AI
	s.mux.HandleFunc("GET /shadow-ai", s.requireWebAuth(s.handleShadowAI))
	s.mux.HandleFunc("GET /shadow-builders", s.requireWebAuth(s.handleShadowBuilders))

	// AI Security (Arcanum-based defense)
	s.mux.HandleFunc("GET /aisec", s.requireWebAuth(s.handleAISec))

	// CISA SCuBA baselines (M365 + Google Workspace)
	s.mux.HandleFunc("GET /scuba", s.requireWebAuth(s.handleSCuBA))

	// Red Team / Pentest
	s.mux.HandleFunc("GET /redteam", s.requireWebAuth(s.handleRedTeam))

	// CALDERA has its own page and does not use Red Team records.
	s.mux.HandleFunc("GET /caldera", s.requireWebAuth(s.handleCaldera))
	s.mux.HandleFunc("GET /malcolm", s.requireWebAuth(s.handleMalcolm))
	s.mux.HandleFunc("POST /malcolm/import", s.requireWebAuth(s.handleMalcolmImport))
	s.mux.HandleFunc("POST /malcolm/sync", s.requireWebAuth(s.handleMalcolmImport))
	s.mux.HandleFunc("GET /malcolm/exports/{id}", s.requireWebAuth(s.handleMalcolmExport))
	s.mux.HandleFunc("POST /malcolm/runtime/start", s.requireWebAuth(s.handleMalcolmRuntime))
	s.mux.HandleFunc("POST /malcolm/runtime/stop", s.requireWebAuth(s.handleMalcolmRuntime))
	s.mux.HandleFunc("POST /malcolm/runtime/check", s.requireWebAuth(s.handleMalcolmRuntime))
	s.mux.HandleFunc("GET /malcolm/runtime/status", s.requireWebAuth(s.handleMalcolmRuntimeStatus))
	s.mux.HandleFunc("POST /caldera/start", s.requireWebAuth(s.handleCalderaStart))
	s.mux.HandleFunc("POST /caldera/init", s.requireWebAuth(s.handleCalderaInit))
	s.mux.HandleFunc("POST /caldera/run", s.requireWebAuth(s.handleCalderaRun))
	s.mux.HandleFunc("POST /caldera/stop", s.requireWebAuth(s.handleCalderaStop))

	// Actions
	s.mux.HandleFunc("GET /actions", s.requireWebAuth(s.handleActions))

	// Settings
	s.mux.HandleFunc("GET /settings", s.requireWebAuth(s.handleSettings))
	s.mux.HandleFunc("POST /settings/modules", s.requireWebAuth(s.handleToggleModule))
	s.mux.HandleFunc("GET /tenants", s.requireWebAuth(s.handleTenants))
	s.mux.HandleFunc("POST /tenants", s.requireWebAuth(s.handleCreateTenantWeb))
	s.mux.HandleFunc("POST /tenants/{id}/regen-secret", s.requireWebAuth(s.handleRegenEnrollSecret))
	s.mux.HandleFunc("POST /switch-tenant", s.requireWebAuth(s.handleSwitchTenant))

	// Remote access
	s.mux.HandleFunc("GET /remote", s.requireWebAuth(s.handleRemote))
	s.mux.HandleFunc("GET /remote/terminal", s.requireWebAuth(s.handleRemoteTerminal))
	s.mux.HandleFunc("GET /remote/desktop", s.requireWebAuth(s.handleRemoteDesktop))
}

// assetRow is a view model for the assets page.
type assetRow struct {
	IPAddress   string
	Hostname    string
	OSFamily    string
	Context     string
	Criticality string
	Total       int
	LastSeen    string
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	counts, err := s.db.CountFindingsBySeverity(tid)
	if err != nil {
		log.Printf("dashboard: count findings: %v", err)
		counts = &store.SeverityCounts{}
	}

	topAssets, err := s.db.TopAssetsByFindings(tid, 5)
	if err != nil {
		log.Printf("dashboard: top assets: %v", err)
	}

	breaches, err := s.db.ListSLABreaches(tid)
	if err != nil {
		log.Printf("dashboard: sla breaches: %v", err)
	}

	compliance, err := s.db.GetComplianceStats(tid)
	if err != nil {
		log.Printf("dashboard: compliance stats: %v", err)
		compliance = &store.ComplianceStats{}
	}

	riskScore := report.ComputeRiskScore(counts, compliance)

	patchStats, err := s.db.GetPatchStats(tid)
	if err != nil {
		log.Printf("dashboard: patch stats: %v", err)
		patchStats = &model.PatchStats{}
	}

	var latestAD *model.ADScanResult
	adResults, err := s.db.ListADScanResults(tid)
	if err != nil {
		log.Printf("dashboard: ad results: %v", err)
	}
	if len(adResults) > 0 {
		latestAD = &adResults[0]
	}

	intAssets, extAssets, err := s.db.CountAssetsByContext(tid)
	if err != nil {
		log.Printf("dashboard: count assets: %v", err)
	}

	scans, err := s.db.ListScanRuns(tid)
	if err != nil {
		log.Printf("dashboard: list scans: %v", err)
	}
	var lastScanTime string
	if len(scans) > 0 {
		lastScanTime = scans[0].EndTime.Format("Jan 2, 15:04")
	}

	type bridgeNode struct {
		ID       string `json:"id"`
		Label    string `json:"label"`
		IP       string `json:"ip"`
		Critical int    `json:"critical"`
		High     int    `json:"high"`
		Medium   int    `json:"medium"`
		Low      int    `json:"low"`
		Total    int    `json:"total"`
	}
	bridgeNodes := make([]bridgeNode, 0, len(topAssets))
	for _, a := range topAssets {
		label := a.Hostname
		if label == "" {
			label = a.IPAddress
		}
		bridgeNodes = append(bridgeNodes, bridgeNode{
			ID:       a.IPAddress,
			Label:    label,
			IP:       a.IPAddress,
			Critical: a.Critical,
			High:     a.High,
			Medium:   a.Medium,
			Low:      a.Low,
			Total:    a.Total,
		})
	}
	bridgeJSON := `{"nodes":[]}`
	if b, mErr := json.Marshal(struct {
		Nodes []bridgeNode `json:"nodes"`
	}{Nodes: bridgeNodes}); mErr == nil {
		bridgeJSON = strings.ReplaceAll(string(b), "</", `<\/`)
	}

	networkMapJSON, _, _, _ := s.buildNetworkTopologyJSON(tid)

	data := map[string]interface{}{
		"Title":          "Dashboard",
		"Nav":            "dashboard",
		"Counts":         counts,
		"TopAssets":      topAssets,
		"Breaches":       breaches,
		"KEVCount":       compliance.KEVOpenFindings,
		"RiskScore":      riskScore,
		"Compliance":     compliance,
		"PatchStats":     patchStats,
		"LatestAD":       latestAD,
		"TotalAssets":    intAssets + extAssets,
		"InternalAssets": intAssets,
		"ExternalAssets": extAssets,
		"LastScanTime":   lastScanTime,
		"BridgeDataJSON": template.JS(bridgeJSON),
		"NetworkMapJSON": networkMapJSON,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "dashboard.html", data); err != nil {
		log.Printf("dashboard: render: %v", err)
	}
}

func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	summaries, err := s.db.ListAssetSummaries(tid, "")
	if err != nil {
		log.Printf("assets: list: %v", err)
	}

	lastSeenByKey := make(map[string]string)
	for _, ctxName := range []string{"internal", "external"} {
		if rawAssets, lErr := s.db.ListAssets(ctxName, tid); lErr == nil {
			for _, raw := range rawAssets {
				if !raw.LastSeen.IsZero() {
					lastSeenByKey[raw.Context+"|"+raw.IPAddress] = raw.LastSeen.Format("2006-01-02 15:04")
				}
			}
		}
	}

	var rows []assetRow
	for _, a := range summaries {
		rows = append(rows, assetRow{
			IPAddress:   a.IPAddress,
			Hostname:    a.Hostname,
			OSFamily:    a.OSFamily,
			Context:     a.Context,
			Criticality: a.Criticality,
			Total:       a.Total,
			LastSeen:    lastSeenByKey[a.Context+"|"+a.IPAddress],
		})
	}

	data := map[string]interface{}{
		"Title":  "Assets",
		"Nav":    "assets",
		"Assets": rows,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "assets.html", data); err != nil {
		log.Printf("assets: render: %v", err)
	}
}

func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)
	severity := r.URL.Query().Get("severity")
	partial := r.URL.Query().Get("partial")

	findings, err := s.db.ListFindingsFiltered(tid, "", severity, "", "")
	if err != nil {
		log.Printf("findings: list: %v", err)
	}

	totalCount := len(findings)
	if severity != "" {
		if c, cErr := s.db.CountFindingsBySeverity(tid); cErr == nil && c != nil {
			totalCount = c.Total
		}
	}

	data := map[string]interface{}{
		"Title":      "Findings",
		"Nav":        "findings",
		"Findings":   findings,
		"Filter":     severity,
		"TotalCount": totalCount,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if partial == "1" {
		if err := s.renderPartial(w, r, "findings.html", "findings_rows", data); err != nil {
			log.Printf("findings: render partial: %v", err)
		}
		return
	}
	if err := s.render(w, r, "findings.html", data); err != nil {
		log.Printf("findings: render: %v", err)
	}
}

func (s *Server) handleScans(w http.ResponseWriter, r *http.Request) {
	scans, err := s.db.ListScanRuns(s.currentTenant(r))
	if err != nil {
		log.Printf("scans: list: %v", err)
	}

	data := map[string]interface{}{
		"Title": "Scans",
		"Nav":   "scans",
		"Scans": scans,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "scans.html", data); err != nil {
		log.Printf("scans: render: %v", err)
	}
}

func (s *Server) handleADResults(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	results, err := s.db.ListADScanResults(tid)
	if err != nil {
		log.Printf("ad results: list: %v", err)
	}

	data := map[string]interface{}{
		"Title":   "AD Results",
		"Nav":     "ad_results",
		"Results": results,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "ad_results.html", data); err != nil {
		log.Printf("ad results: render: %v", err)
	}
}

func (s *Server) handleReports(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	counts, err := s.db.CountFindingsBySeverity(tid)
	if err != nil {
		log.Printf("reports: count findings: %v", err)
		counts = &store.SeverityCounts{}
	}

	intCount, extCount, err := s.db.CountAssetsByContext(tid)
	if err != nil {
		log.Printf("reports: count assets: %v", err)
	}

	compliance, err := s.db.GetComplianceStats(tid)
	if err != nil {
		log.Printf("reports: compliance stats: %v", err)
		compliance = &store.ComplianceStats{}
	}

	breaches, err := s.db.ListSLABreaches(tid)
	if err != nil {
		log.Printf("reports: sla breaches: %v", err)
	}

	data := map[string]interface{}{
		"Title":         "Reports",
		"Nav":           "reports",
		"RiskScore":     report.ComputeRiskScore(counts, compliance),
		"TotalAssets":   intCount + extCount,
		"TotalFindings": counts.Total,
		"SLABreaches":   len(breaches),
		"Compliance":    compliance,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "reports.html", data); err != nil {
		log.Printf("reports: render: %v", err)
	}
}

func (s *Server) handleDownloadPDF(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	tenant, err := s.db.GetTenant(tid)
	if err != nil {
		http.Error(w, "failed to get tenant", http.StatusInternalServerError)
		return
	}

	sevCounts, err := s.db.CountFindingsBySeverity(tid)
	if err != nil {
		http.Error(w, "failed to count findings", http.StatusInternalServerError)
		return
	}

	intCount, extCount, err := s.db.CountAssetsByContext(tid)
	if err != nil {
		http.Error(w, "failed to count assets", http.StatusInternalServerError)
		return
	}

	topAssets, err := s.db.TopAssetsByFindings(tid, 15)
	if err != nil {
		http.Error(w, "failed to get top assets", http.StatusInternalServerError)
		return
	}

	findings, err := s.db.ListFindingsFiltered(tid, "", "", "", "open")
	if err != nil {
		http.Error(w, "failed to list findings", http.StatusInternalServerError)
		return
	}

	stats, err := s.db.GetComplianceStats(tid)
	if err != nil {
		http.Error(w, "failed to get compliance stats", http.StatusInternalServerError)
		return
	}

	breaches, err := s.db.ListSLABreaches(tid)
	if err != nil {
		http.Error(w, "failed to get sla breaches", http.StatusInternalServerError)
		return
	}

	data := &report.ReportData{
		TenantName:      tenant.Name,
		GeneratedAt:     time.Now(),
		SeverityCounts:  sevCounts,
		InternalAssets:  intCount,
		ExternalAssets:  extCount,
		TopAssets:       topAssets,
		Findings:        findings,
		ComplianceStats: stats,
		SLABreaches:     len(breaches),
		RiskScore:       report.ComputeRiskScore(sevCounts, stats),
	}

	// Random, 0600 temp file — not a predictable world-readable /tmp path another
	// local user could race or read.
	tmp, err := os.CreateTemp("", "zds-report-*.pdf")
	if err != nil {
		http.Error(w, "failed to generate pdf", http.StatusInternalServerError)
		return
	}
	tmpFile := tmp.Name()
	tmp.Close()
	defer os.Remove(tmpFile)
	if err := report.GeneratePDF(data, tmpFile); err != nil {
		http.Error(w, "failed to generate pdf", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"zds-report-%s.pdf\"", time.Now().Format("2006-01-02")))
	http.ServeFile(w, r, tmpFile)
}

func (s *Server) handleEDR(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	counts, err := s.db.CountEDRAgents(tid)
	if err != nil {
		log.Printf("edr: count agents: %v", err)
		counts = &store.EDRAgentCounts{}
	}

	recentAlerts, err := s.db.ListEDRFindings(tid, "wazuh", "alert", "", 25)
	if err != nil {
		log.Printf("edr: recent alerts: %v", err)
	}

	topAgents, err := s.db.TopAssetsByFindings(tid, 10)
	if err != nil {
		log.Printf("edr: top agents: %v", err)
	}

	data := map[string]interface{}{
		"Title":              "EDR",
		"Nav":                "edr",
		"Connected":          counts.Active > 0,
		"ActiveAgents":       counts.Active,
		"DisconnectedAgents": counts.Disconnected,
		"NeverConnected":     counts.NeverConnected,
		"TotalAgents":        counts.Total,
		"RecentAlerts":       recentAlerts,
		"TopAgents":          topAgents,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "edr.html", data); err != nil {
		log.Printf("edr: render: %v", err)
	}
}

func (s *Server) handleEDRAgents(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	agents, err := s.db.ListAgents(tid)
	if err != nil {
		log.Printf("edr agents: list: %v", err)
	}
	tasks, err := s.db.ListRecentAgentTasks(tid, 50)
	if err != nil {
		log.Printf("edr agents: tasks: %v", err)
	}

	data := map[string]interface{}{
		"Title":     "EDR Agents",
		"Nav":       "edr_agents",
		"Agents":    agents,
		"Tasks":     tasks,
		"Commands":  []string{"run_command", "scan_ports", "collect_software", "collect_patches", "collect_services", "collect_now", "ad_scan"},
		"CSRFToken": s.CSRFToken(r),
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "edr_agents.html", data); err != nil {
		log.Printf("edr agents: render: %v", err)
	}
}

// webAgentInTenant avoids disclosing or mutating agents outside the selected tenant.
func (s *Server) webAgentInTenant(w http.ResponseWriter, r *http.Request, agentID string, tenantID int64) bool {
	a, err := s.db.GetAgentByAgentID(agentID)
	if err != nil {
		http.Error(w, "failed to look up agent", http.StatusInternalServerError)
		return false
	}
	if a == nil || a.TenantID != tenantID {
		http.NotFound(w, r)
		return false
	}
	return true
}

// handleDispatchAgentCommand queues a command/scan for an agent from the console.
// The agent picks it up on its next outbound poll and reports the result back —
// no inbound connection to the endpoint.
func (s *Server) handleDispatchAgentCommand(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	agentID := r.FormValue("agent_id")
	command := r.FormValue("command")
	params := r.FormValue("params")
	if agentID == "" || command == "" {
		http.Redirect(w, r, "/edr/agents", http.StatusSeeOther)
		return
	}
	tenantID := s.currentTenant(r)
	if !s.webAgentInTenant(w, r, agentID, tenantID) {
		return
	}
	// Keep this list aligned with the API's allowedAgentCommands policy.
	allowed := map[string]bool{
		"scan_ports": true, "collect_software": true, "collect_patches": true,
		"collect_services": true, "run_command": true, "collect_now": true, "ad_scan": true,
	}
	if !allowed[command] {
		http.Error(w, "unknown command", http.StatusBadRequest)
		return
	}
	idb := make([]byte, 16)
	_, _ = rand.Read(idb)
	task := &store.AgentTask{
		TaskID:    hex.EncodeToString(idb),
		AgentID:   agentID,
		Command:   command,
		Params:    params,
		CreatedBy: "console",
	}
	inserted, err := s.db.InsertAgentTaskForTenant(task, tenantID)
	if err != nil {
		log.Printf("dispatch agent task: %v", err)
		http.Error(w, "failed to dispatch agent task", http.StatusInternalServerError)
		return
	}
	if !inserted {
		http.NotFound(w, r)
		return
	}
	if msg, err := json.Marshal(agent.AgentTask{TaskID: task.TaskID, Command: command, Params: params}); err == nil {
		agenthub.Default.Push(agentID, msg) // instant if agent online; else next poll
	}
	http.Redirect(w, r, "/edr/agents", http.StatusSeeOther)
}

// handleRevokeAgent marks an agent deregistered and tells it to stop. The agent
// connects outbound, so we can't force it off — we push a deregister command
// (instant if online, else delivered on its next poll) and flip its status so it
// stops receiving work and drops out of the active fleet.
func (s *Server) handleRevokeAgent(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	agentID := r.FormValue("agent_id")
	if agentID == "" {
		http.Redirect(w, r, "/edr/agents", http.StatusSeeOther)
		return
	}
	tenantID := s.currentTenant(r)
	if !s.webAgentInTenant(w, r, agentID, tenantID) {
		return
	}
	updated, err := s.db.DeregisterAgentForTenant(agentID, tenantID)
	if err != nil {
		log.Printf("revoke agent %s: %v", agentID, err)
		http.Error(w, "failed to revoke agent", http.StatusInternalServerError)
		return
	}
	if !updated {
		http.NotFound(w, r)
		return
	}
	if msg, err := json.Marshal(agent.AgentTask{Command: "deregister"}); err == nil {
		agenthub.Default.Push(agentID, msg)
	}
	http.Redirect(w, r, "/edr/agents", http.StatusSeeOther)
}

// handleAgentTasksJSON returns recent dispatched-task activity as JSON so the
// agents page can live-refresh the table (results land on the agent's next report).
func (s *Server) handleAgentTasksJSON(w http.ResponseWriter, r *http.Request) {
	tasks, err := s.db.ListRecentAgentTasks(s.currentTenant(r), 50)
	if err != nil {
		http.Error(w, "failed to list tasks", http.StatusInternalServerError)
		return
	}
	type taskView struct {
		Time    string `json:"time"`
		Agent   string `json:"agent"`
		Command string `json:"command"`
		Params  string `json:"params"`
		Status  string `json:"status"`
		Exit    int    `json:"exit"`
		Output  string `json:"output"`
	}
	out := make([]taskView, 0, len(tasks))
	for _, t := range tasks {
		agentShort := t.AgentID
		if len(agentShort) > 8 {
			agentShort = agentShort[:8]
		}
		result := t.Result
		if result == "" && t.Error != "" {
			result = t.Error
		}
		out = append(out, taskView{
			Time:    t.CreatedAt.Format("01-02 15:04"),
			Agent:   agentShort,
			Command: t.Command,
			Params:  t.Params,
			Status:  t.Status,
			Exit:    t.ExitCode,
			Output:  result,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *Server) handleEDRAlerts(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)
	severity := r.URL.Query().Get("severity")
	partial := r.URL.Query().Get("partial")

	alerts, err := s.db.ListEDRFindings(tid, "wazuh", "alert", severity, 0)
	if err != nil {
		log.Printf("edr alerts: list: %v", err)
	}

	data := map[string]interface{}{
		"Title":  "EDR Alerts",
		"Nav":    "edr_alerts",
		"Alerts": alerts,
		"Filter": severity,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if partial == "1" {
		if err := s.renderPartial(w, r, "edr_alerts.html", "alerts_rows", data); err != nil {
			log.Printf("edr alerts: render partial: %v", err)
		}
		return
	}
	if err := s.render(w, r, "edr_alerts.html", data); err != nil {
		log.Printf("edr alerts: render: %v", err)
	}
}

func (s *Server) handleEDRFIM(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	events, err := s.db.ListEDRFindings(tid, "wazuh", "fim", "", 0)
	if err != nil {
		log.Printf("edr fim: list: %v", err)
	}

	data := map[string]interface{}{
		"Title":  "File Integrity Monitoring",
		"Nav":    "edr_fim",
		"Events": events,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "edr_fim.html", data); err != nil {
		log.Printf("edr fim: render: %v", err)
	}
}

func (s *Server) handleEDRShield(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	alerts, err := s.db.ListShieldAlerts(tid)
	if err != nil {
		log.Printf("edr shield: list alerts: %v", err)
	}

	events, err := s.db.ListShieldEvents(tid, 50)
	if err != nil {
		log.Printf("edr shield: list events: %v", err)
	}

	baselines, err := s.db.ListAgentBaselines(tid)
	if err != nil {
		log.Printf("edr shield: list baselines: %v", err)
	}

	driverCount, err := s.db.CountLOLDrivers()
	if err != nil {
		log.Printf("edr shield: count loldrivers: %v", err)
	}

	unackCount := 0
	critCount := 0
	for _, a := range alerts {
		if !a.Acknowledged {
			unackCount++
		}
		if a.Severity == "critical" {
			critCount++
		}
	}

	data := map[string]interface{}{
		"Title":           "EDR Shield",
		"Nav":             "edr_shield",
		"Alerts":          alerts,
		"Events":          events,
		"Baselines":       baselines,
		"TotalAlerts":     len(alerts),
		"Critical":        critCount,
		"Unacked":         unackCount,
		"AgentsBaselined": len(baselines),
		"LOLDriverCount":  driverCount,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "edr_shield.html", data); err != nil {
		log.Printf("edr shield: render: %v", err)
	}
}

func (s *Server) handlePatches(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	stats, err := s.db.GetPatchStats(tid)
	if err != nil {
		log.Printf("patches: stats: %v", err)
		stats = &model.PatchStats{}
	}

	patches, err := s.db.ListPatchEntries(tid, "")
	if err != nil {
		log.Printf("patches: list: %v", err)
	}

	data := map[string]interface{}{
		"Title":   "Patches",
		"Nav":     "patches",
		"Stats":   stats,
		"Patches": patches,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "patches.html", data); err != nil {
		log.Printf("patches: render: %v", err)
	}
}

func (s *Server) handleRemote(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	agents, err := s.db.ListAgents(tid)
	if err != nil {
		log.Printf("remote: list agents: %v", err)
	}

	sessions, err := s.db.ListRemoteSessions(tid)
	if err != nil {
		log.Printf("remote: list sessions: %v", err)
	}

	data := map[string]interface{}{
		"Title":    "Remote Access",
		"Nav":      "remote",
		"Agents":   agents,
		"Sessions": sessions,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "remote.html", data); err != nil {
		log.Printf("remote: render: %v", err)
	}
}

func (s *Server) handleRemoteTerminal(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("session")
	agentID := r.URL.Query().Get("agent")

	var agentHostname string
	if agentID != "" {
		a, err := s.db.GetAgentByAgentID(agentID)
		if err == nil && a != nil && a.TenantID == s.currentTenant(r) {
			agentHostname = a.Hostname
		}
	}

	data := map[string]interface{}{
		"Title":     "Terminal",
		"Nav":       "remote",
		"SessionID": sessionID,
		"AgentID":   agentID,
		"Agent":     map[string]string{"Hostname": agentHostname},
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "remote_terminal.html", data); err != nil {
		log.Printf("remote terminal: render: %v", err)
	}
}

func (s *Server) handleActions(w http.ResponseWriter, r *http.Request) {
	data := map[string]interface{}{
		"Title": "Actions",
		"Nav":   "actions",
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "actions.html", data); err != nil {
		log.Printf("actions: render: %v", err)
	}
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)
	en, _ := s.db.EnabledModules(tid)
	type prodView struct {
		Key, Name, Group string
		Enabled          bool
	}
	var products []prodView
	for _, p := range module.AddOns() {
		products = append(products, prodView{Key: p.Key, Name: p.Name, Group: p.Group, Enabled: en[p.Key]})
	}
	tenantName := "Default"
	if t, err := s.db.GetTenant(tid); err == nil && t != nil {
		tenantName = t.Name
	}
	schemaVersion := 0
	if v, err := s.db.SchemaVersion(); err == nil {
		schemaVersion = v
	}
	appVer := s.version
	if appVer == "" {
		appVer = "dev"
	}
	data := map[string]interface{}{
		"Title":         "Settings",
		"Nav":           "settings",
		"Products":      products,
		"CSRFToken":     s.CSRFToken(r),
		"TenantName":    tenantName,
		"TenantID":      tid,
		"SchemaVersion": schemaVersion,
		"AppVersion":    appVer,
		"GoVersion":     runtime.Version(),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "settings.html", data); err != nil {
		log.Printf("settings: render: %v", err)
	}
}

// handleToggleModule enables or disables an add-on product for the currently
// selected customer (the bolt-on/remove control). Core products can't be toggled.
func (s *Server) handleToggleModule(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	tid := s.currentTenant(r)
	key := r.FormValue("module_key")
	if key != "" && module.Known(key) && !module.IsCore(key) {
		if err := s.db.SetModule(tid, key, r.FormValue("enabled") == "true"); err != nil {
			log.Printf("toggle module %s: %v", key, err)
		}
		reloadTenant(tid) // refresh just this customer's cached entitlements
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

// renderTenants renders the Customers page. extra carries one-shot banner fields
// (a freshly minted enrollment token, or an error) without a redirect, so the
// secret never lands in a URL or the server log.
func (s *Server) renderTenants(w http.ResponseWriter, r *http.Request, extra map[string]interface{}) {
	customers, err := s.db.ListTenants()
	if err != nil {
		log.Printf("tenants: list: %v", err)
	}
	data := map[string]interface{}{
		"Title":     "Customers",
		"Nav":       "tenants",
		"Customers": customers,
		"Current":   s.currentTenant(r),
		"CSRFToken": s.CSRFToken(r),
	}
	for k, v := range extra {
		data[k] = v
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "tenants.html", data); err != nil {
		log.Printf("tenants: render: %v", err)
	}
}

// handleTenants lists customers and the add-customer form.
func (s *Server) handleTenants(w http.ResponseWriter, r *http.Request) {
	s.renderTenants(w, r, nil)
}

// handleCreateTenantWeb creates a customer and shows its one-time enrollment token.
func (s *Server) handleCreateTenantWeb(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	slug := strings.TrimSpace(r.FormValue("slug"))
	if name == "" || slug == "" {
		s.renderTenants(w, r, map[string]interface{}{"Error": "name and slug are required"})
		return
	}
	if len(name) > model.MaxTenantNameLen {
		s.renderTenants(w, r, map[string]interface{}{"Error": "name is too long"})
		return
	}
	if !model.ValidTenantSlug(slug) {
		s.renderTenants(w, r, map[string]interface{}{"Error": "slug must be 1-64 lowercase letters, numbers, or hyphens"})
		return
	}
	t := &model.Tenant{
		Name: name, Slug: slug, Frameworks: r.FormValue("frameworks"),
		CriticalSLADays: 15, HighSLADays: 30, MediumSLADays: 90, LowSLADays: 180,
	}
	if _, err := s.db.InsertTenant(t); err != nil {
		msg := "failed to create customer"
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			msg = "a customer with that slug already exists"
		}
		s.renderTenants(w, r, map[string]interface{}{"Error": msg})
		return
	}
	// New customer starts base-only (no module rows) — entitlements default off.
	s.renderTenants(w, r, map[string]interface{}{
		"NewSecret":     t.EnrollSecret,
		"NewSecretFor":  t.Name,
		"NewSecretSlug": t.Slug,
	})
}

// handleSwitchTenant sets the operator's active customer for this session. Every
// page and API call then scopes to that customer until switched again.
func (s *Server) handleSwitchTenant(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	tid, err := strconv.ParseInt(r.FormValue("tenant_id"), 10, 64)
	if err != nil || tid <= 0 {
		http.Error(w, "invalid tenant", http.StatusBadRequest)
		return
	}
	// Only switch to a customer that exists.
	if t, err := s.db.GetTenant(tid); err != nil || t == nil {
		http.Error(w, "unknown customer", http.StatusBadRequest)
		return
	}
	if c, err := r.Cookie("zds_web_session"); err == nil {
		s.SetSessionTenant(c.Value, tid)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// handleRegenEnrollSecret issues a new enrollment token for a customer (rotating
// the install token). Existing agents keep working; new enrollments need it.
func (s *Server) handleRegenEnrollSecret(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if !s.checkCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	tid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || tid <= 0 {
		http.Error(w, "invalid tenant", http.StatusBadRequest)
		return
	}
	t, err := s.db.GetTenant(tid)
	if err != nil || t == nil {
		http.Error(w, "unknown customer", http.StatusBadRequest)
		return
	}
	secret, err := s.db.RegenerateEnrollSecret(tid)
	if err != nil {
		s.renderTenants(w, r, map[string]interface{}{"Error": "failed to regenerate token"})
		return
	}
	s.renderTenants(w, r, map[string]interface{}{
		"NewSecret": secret, "NewSecretFor": t.Name, "NewSecretSlug": t.Slug,
	})
}

func (s *Server) handleRemoteDesktop(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("session")
	agentID := r.URL.Query().Get("agent")

	var agentHostname string
	if agentID != "" {
		a, err := s.db.GetAgentByAgentID(agentID)
		if err == nil && a != nil && a.TenantID == s.currentTenant(r) {
			agentHostname = a.Hostname
		}
	}

	data := map[string]interface{}{
		"Title":     "Desktop",
		"Nav":       "remote",
		"SessionID": sessionID,
		"AgentID":   agentID,
		"Agent":     map[string]string{"Hostname": agentHostname},
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "remote_desktop.html", data); err != nil {
		log.Printf("remote desktop: render: %v", err)
	}
}

func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	incidents, err := s.db.ListIncidents(tid)
	if err != nil {
		log.Printf("incidents: list: %v", err)
	}

	// Aggregate status counts from the incidents list.
	statusCounts := struct {
		Open, Investigating, Containing, Resolved, Total int
	}{}
	for _, inc := range incidents {
		statusCounts.Total++
		switch inc.Status {
		case "open":
			statusCounts.Open++
		case "investigating":
			statusCounts.Investigating++
		case "containing":
			statusCounts.Containing++
		case "resolved", "closed":
			statusCounts.Resolved++
		}
	}

	data := map[string]interface{}{
		"Title":        "Incidents",
		"Nav":          "incidents",
		"Incidents":    incidents,
		"StatusCounts": statusCounts,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "incidents.html", data); err != nil {
		log.Printf("incidents: render: %v", err)
	}
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)
	actionFilter := strings.TrimSpace(r.URL.Query().Get("action"))
	partial := r.URL.Query().Get("partial")

	allEvents, err := s.db.ListAuditEvents(tid, 100)
	if err != nil {
		log.Printf("audit: list events: %v", err)
	}

	total, failed, unique, err := s.db.AuditEventSummary(tid)
	if err != nil {
		log.Printf("audit: summary: %v", err)
	}

	// Build by-action map from full list so filter dropdown keeps all choices.
	byAction := make(map[string]int)
	events := allEvents
	if actionFilter != "" {
		events = allEvents[:0:0]
	}
	for _, e := range allEvents {
		byAction[e.Action]++
		if actionFilter != "" && e.Action == actionFilter {
			events = append(events, e)
		}
	}

	summary := map[string]interface{}{
		"TotalEvents":  total,
		"UniqueUsers":  unique,
		"FailedEvents": failed,
		"ByAction":     byAction,
	}

	data := map[string]interface{}{
		"Title":   "Audit Log",
		"Nav":     "audit",
		"Events":  events,
		"Summary": summary,
		"Filter":  actionFilter,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if partial == "1" {
		if err := s.renderPartial(w, r, "audit.html", "audit_rows", data); err != nil {
			log.Printf("audit: render partial: %v", err)
		}
		return
	}
	if err := s.render(w, r, "audit.html", data); err != nil {
		log.Printf("audit: render: %v", err)
	}
}

func (s *Server) handleAttackpath(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	results, err := s.db.ListAnalysisResults(tid)
	if err != nil {
		log.Printf("attackpath: list results: %v", err)
	}

	data := map[string]interface{}{
		"Title":   "Attack Paths",
		"Nav":     "attackpath",
		"Results": results,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "attackpath.html", data); err != nil {
		log.Printf("attackpath: render: %v", err)
	}
}

func (s *Server) handleWorkflows(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	workflows, err := s.db.ListWorkflows(tid)
	if err != nil {
		log.Printf("workflows: list: %v", err)
	}

	executions, err := s.db.ListExecutions(tid)
	if err != nil {
		log.Printf("workflows: list executions: %v", err)
	}

	data := map[string]interface{}{
		"Title":      "Workflows",
		"Nav":        "workflows",
		"Workflows":  workflows,
		"Executions": executions,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "workflows.html", data); err != nil {
		log.Printf("workflows: render: %v", err)
	}
}

func (s *Server) handleThreatIntel(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	feeds, err := s.db.ListThreatFeeds(tid)
	if err != nil {
		log.Printf("threatintel: list feeds: %v", err)
	}

	total, active, byType, err := s.db.ThreatIOCStats(tid)
	if err != nil {
		log.Printf("threatintel: stats: %v", err)
	}

	iocs, err := s.db.SearchThreatIOCs(tid, "", "", "", true, 50)
	if err != nil {
		log.Printf("threatintel: search iocs: %v", err)
	}

	data := map[string]interface{}{
		"Title":      "Threat Intel",
		"Nav":        "threatintel",
		"Feeds":      feeds,
		"IOCs":       iocs,
		"TotalIOCs":  total,
		"ActiveIOCs": active,
		"IOCsByType": byType,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "threatintel.html", data); err != nil {
		log.Printf("threatintel: render: %v", err)
	}
}

func (s *Server) handleIntegrations(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	integrations, err := s.db.ListIntegrations(tid)
	if err != nil {
		log.Printf("integrations: list: %v", err)
	}

	data := map[string]interface{}{
		"Title":        "Integrations",
		"Nav":          "integrations",
		"Integrations": integrations,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "integrations.html", data); err != nil {
		log.Printf("integrations: render: %v", err)
	}
}

func (s *Server) handleEASM(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	stats, err := s.db.ExternalAssetStats(tid)
	if err != nil {
		log.Printf("easm: stats: %v", err)
		stats = &store.AttackSurfaceStatsRow{}
	}

	assets, err := s.db.ListExternalAssets(tid)
	if err != nil {
		log.Printf("easm: list assets: %v", err)
	}

	certs, err := s.db.ListCertificates(tid)
	if err != nil {
		log.Printf("easm: list certs: %v", err)
	}

	data := map[string]interface{}{
		"Title":  "Attack Surface",
		"Nav":    "easm",
		"Stats":  stats,
		"Assets": assets,
		"Certs":  certs,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "easm.html", data); err != nil {
		log.Printf("easm: render: %v", err)
	}
}

func (s *Server) handleCIRP(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	plans, err := s.db.ListCIRPPlans(tid)
	if err != nil {
		log.Printf("cirp: list plans: %v", err)
	}

	// Count active vs draft
	activeCount := 0
	draftCount := 0
	for _, p := range plans {
		switch p.Status {
		case "active":
			activeCount++
		case "draft":
			draftCount++
		}
	}

	exercises, err := s.db.ListTabletopExercises(tid)
	if err != nil {
		log.Printf("cirp: list exercises: %v", err)
	}

	// Count completed exercises this year
	completedThisYear := 0
	now := time.Now()
	for _, e := range exercises {
		if e.Status == "completed" && e.CompletedAt != nil && e.CompletedAt.Year() == now.Year() {
			completedThisYear++
		}
	}

	data := map[string]interface{}{
		"Title":             "CIRP",
		"Nav":               "cirp",
		"Plans":             plans,
		"ActivePlans":       activeCount,
		"DraftPlans":        draftCount,
		"Exercises":         exercises,
		"CompletedThisYear": completedThisYear,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "cirp.html", data); err != nil {
		log.Printf("cirp: render: %v", err)
	}
}

func (s *Server) handleTabletop(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	scenarios, err := s.db.ListScenarios(tid)
	if err != nil {
		log.Printf("tabletop: list scenarios: %v", err)
	}

	exercises, err := s.db.ListTabletopExercises(tid)
	if err != nil {
		log.Printf("tabletop: list exercises: %v", err)
	}

	data := map[string]interface{}{
		"Title":     "Tabletop Exercises",
		"Nav":       "tabletop",
		"Scenarios": scenarios,
		"Exercises": exercises,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "tabletop.html", data); err != nil {
		log.Printf("tabletop: render: %v", err)
	}
}

func (s *Server) handleITDR(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	alerts, err := s.db.ListIdentityAlerts(tid)
	if err != nil {
		log.Printf("itdr: list alerts: %v", err)
	}

	events, err := s.db.ListIdentityEventsLimited(tid, 50)
	if err != nil {
		log.Printf("itdr: list events: %v", err)
	}

	// Count unacknowledged
	unackCount := 0
	critCount := 0
	highCount := 0
	for _, a := range alerts {
		if !a.Acknowledged {
			unackCount++
		}
		if a.Severity == "critical" {
			critCount++
		}
		if a.Severity == "high" {
			highCount++
		}
	}

	data := map[string]interface{}{
		"Title":       "Identity Threats",
		"Nav":         "itdr",
		"Alerts":      alerts,
		"Events":      events,
		"TotalAlerts": len(alerts),
		"Unacked":     unackCount,
		"Critical":    critCount,
		"High":        highCount,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "itdr.html", data); err != nil {
		log.Printf("itdr: render: %v", err)
	}
}

func (s *Server) handleShadowAI(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	discoveries, err := s.db.ListShadowAIDiscoveries(tid)
	if err != nil {
		log.Printf("shadow-ai: list discoveries: %v", err)
	}

	stats, err := s.db.ShadowAIStats(tid)
	if err != nil {
		log.Printf("shadow-ai: stats: %v", err)
		stats = &shadowai.Stats{}
	}

	policies, err := s.db.ListShadowAIPolicies(tid)
	if err != nil {
		log.Printf("shadow-ai: list policies: %v", err)
	}

	data := map[string]interface{}{
		"Title":       "Shadow AI",
		"Nav":         "shadow_ai",
		"Discoveries": discoveries,
		"Stats":       stats,
		"Policies":    policies,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "shadow_ai.html", data); err != nil {
		log.Printf("shadow-ai: render: %v", err)
	}
}

func (s *Server) handleShadowBuilders(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	view, rollups, err := s.db.GetShadowBuilderView(tid)
	if err != nil {
		log.Printf("shadow-builders: view: %v", err)
	}
	sanctioned, err := s.db.ListSanctionedPaths(tid)
	if err != nil {
		log.Printf("shadow-builders: sanctioned: %v", err)
	}

	data := map[string]interface{}{
		"Title":      "Shadow Builders",
		"Nav":        "shadow_builders",
		"Apps":       view,
		"Rollups":    rollups,
		"Sanctioned": sanctioned,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "shadow_builders.html", data); err != nil {
		log.Printf("shadow-builders: render: %v", err)
	}
}

func (s *Server) handleRedTeam(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	engagements, err := s.db.ListRTEngagements(tid)
	if err != nil {
		log.Printf("redteam: list engagements: %v", err)
	}

	findings, err := s.db.ListRTFindings(tid)
	if err != nil {
		log.Printf("redteam: list findings: %v", err)
	}

	basResults, err := s.db.ListRTBASResults(tid)
	if err != nil {
		log.Printf("redteam: list bas results: %v", err)
	}

	coverage, err := s.db.ListRTCoverage(tid)
	if err != nil {
		log.Printf("redteam: list coverage: %v", err)
	}

	stats, err := s.db.GetRTFindingStats(tid)
	if err != nil {
		log.Printf("redteam: stats: %v", err)
		stats = &store.RTFindingStats{}
	}

	var testedPct, detectedPct, blockedPct float64
	if len(coverage) > 0 {
		total := float64(len(coverage))
		var tested, detected, blocked float64
		for _, c := range coverage {
			if c.Tested {
				tested++
			}
			if c.Detected {
				detected++
			}
			if c.Blocked {
				blocked++
			}
		}
		testedPct = (tested / total) * 100
		detectedPct = (detected / total) * 100
		blockedPct = (blocked / total) * 100
	}

	// Load threat actors
	actors := redteam.DefaultActors()

	// Build rule MITRE ID list for cross-reference
	builtinRules := detection.BuiltinRules()
	var ruleMitreIDs []redteam.RuleMitreIDs
	for _, r := range builtinRules {
		ruleMitreIDs = append(ruleMitreIDs, redteam.RuleMitreIDs{
			RuleName: r.Name,
			MitreIDs: r.MitreIDs,
		})
	}

	// Get expanded technique list
	allTechniques := redteam.DefaultTechniques()

	// Calculate detection gaps
	gaps := redteam.DetectionGaps(allTechniques, ruleMitreIDs, actors)

	// Calculate per-actor detection scores
	actorScores := make(map[string]float64)
	for _, a := range actors {
		actorScores[a.Name] = redteam.ActorDetectionScore(a, ruleMitreIDs)
	}

	data := map[string]interface{}{
		"Title":              "Red Team",
		"Nav":                "redteam",
		"Engagements":        engagements,
		"Findings":           findings,
		"BASResults":         basResults,
		"Coverage":           coverage,
		"CoverageTotal":      len(coverage),
		"TestedPct":          testedPct,
		"DetectedPct":        detectedPct,
		"BlockedPct":         blockedPct,
		"Stats":              stats,
		"Actors":             actors,
		"Gaps":               gaps,
		"ActorScores":        actorScores,
		"DetectionRuleCount": len(builtinRules),
		"TechniqueCount":     len(allTechniques),
		"GapCount":           len(gaps),
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "redteam.html", data); err != nil {
		log.Printf("redteam: render: %v", err)
	}
}

func (s *Server) handleDiamond(w http.ResponseWriter, r *http.Request) {
	tid := s.currentTenant(r)

	threads, err := s.db.ListActivityThreads(tid)
	if err != nil {
		log.Printf("diamond: list threads: %v", err)
	}

	events, err := s.db.ListDiamondEvents(tid, 50)
	if err != nil {
		log.Printf("diamond: list events: %v", err)
	}

	// Count events by phase.
	phaseCount := make(map[string]int)
	for _, e := range events {
		phaseCount[e.Phase]++
	}

	// Count active threads.
	activeCount := 0
	for _, th := range threads {
		if th.Status == "active" {
			activeCount++
		}
	}

	data := map[string]interface{}{
		"Title":         "Diamond Model",
		"Nav":           "diamond",
		"Threads":       threads,
		"Events":        events,
		"PhaseCount":    phaseCount,
		"ActiveThreads": activeCount,
		"TotalEvents":   len(events),
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "diamond.html", data); err != nil {
		log.Printf("diamond: render: %v", err)
	}
}

// handleAISec renders the AI security dashboard.
func (s *Server) handleAISec(w http.ResponseWriter, r *http.Request) {
	checklistByLayer := aisec.ChecklistByLayer()
	taxonomy := aisec.TaxonomyByCategory()
	controls := grc.AIControls()

	data := map[string]interface{}{
		"Title":            "AI Security",
		"Nav":              "aisec",
		"Layers":           aisec.ChecklistLayerOrder(),
		"ChecklistByLayer": checklistByLayer,
		"Intents":          taxonomy["intent"],
		"Techniques":       taxonomy["technique"],
		"Evasions":         taxonomy["evasion"],
		"Probes":           aisec.Probes,
		"ProbeCount":       len(aisec.Probes),
		"Controls":         controls,
		"ThreatModel":      aisec.ThreatModelQuestions,
		"Sections":         aisec.ThreatModelSections(),
		"Attribution":      "Arcanum Prompt Injection Taxonomy (CC BY 4.0) — Jason Haddix",
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "aisec.html", data); err != nil {
		log.Printf("aisec: render: %v", err)
	}
}

// handleSCuBA renders the CISA SCuBA dashboard.
func (s *Server) handleSCuBA(w http.ResponseWriter, r *http.Request) {
	m365 := scuba.M365Baseline()
	gws := scuba.GWSBaseline()
	m365ByProduct := scuba.ControlsByProduct(scuba.SuiteM365)
	gwsByProduct := scuba.ControlsByProduct(scuba.SuiteGWS)

	productSummary := func(by map[string][]scuba.BaselineControl) []map[string]any {
		out := make([]map[string]any, 0, len(by))
		for product, controls := range by {
			shall := 0
			should := 0
			for _, c := range controls {
				switch c.Criticality {
				case "SHALL":
					shall++
				case "SHOULD":
					should++
				}
			}
			out = append(out, map[string]any{
				"Product": product,
				"Total":   len(controls),
				"Shall":   shall,
				"Should":  should,
			})
		}
		return out
	}

	data := map[string]interface{}{
		"Title":           "CISA SCuBA",
		"Nav":             "scuba",
		"M365Count":       len(m365),
		"GWSCount":        len(gws),
		"M365Products":    productSummary(m365ByProduct),
		"GWSProducts":     productSummary(gwsByProduct),
		"M365Baseline":    m365,
		"GWSBaseline":     gws,
		"Attribution":     "CISA Secure Cloud Business Applications (CC0-1.0)",
		"ScubaGearURL":    "https://github.com/cisagov/ScubaGear",
		"ScubaGogglesURL": "https://github.com/cisagov/ScubaGoggles",
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.render(w, r, "scuba.html", data); err != nil {
		log.Printf("scuba: render: %v", err)
	}
}
