// Package api implements the ZDS Core REST API server.
//
// Architecture:
//   - Uses Go stdlib net/http.ServeMux with Go 1.22+ method routing (e.g. "GET /api/v1/assets")
//   - All API endpoints live under /api/v1/ and require API key auth (X-API-Key header)
//   - Web dashboard pages are served without auth at the root path when enabled
//   - Request pipeline: securityHeaders -> maxBodySize -> rateLimit -> requestLogger -> mux -> requireAuth -> handler
//
// Long-running operations (scans, syncs, pipelines) run in background goroutines
// and return a job_id immediately. Clients poll GET /api/v1/jobs/{id} for status.
//
// Security:
//   - API key comparison uses crypto/subtle.ConstantTimeCompare to prevent timing attacks
//   - Per-IP rate limiting (60 req/sec token bucket) with automatic cleanup
//   - 10 MB body size limit on POST/PUT/PATCH to prevent resource exhaustion
//   - WebSocket origin checking enabled by default for remote sessions
package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/freeassess"
	"github.com/saintzeroday/zds-core/itdr"
	"github.com/saintzeroday/zds-core/notify"
	"github.com/saintzeroday/zds-core/remote"
	"github.com/saintzeroday/zds-core/sentinel"
	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/web"
	"github.com/saintzeroday/zds-core/workflow"
)

// AuthManager defines the interface for user authentication and session
// management. Implement this to integrate the auth package with the API server.
type AuthManager interface {
	// Authenticate checks email and password, returning the user on success.
	Authenticate(email, password string) (*auth.User, error)
	// CreateSession creates a new session for the given user.
	CreateSession(userID, tenantID int64, ip, userAgent string) (*auth.Session, string, error)
	// ValidateSession validates a session token and returns the session.
	ValidateSession(token string) (*auth.Session, error)
	// InvalidateSession removes a session by token.
	InvalidateSession(token string) error
	// GetUser returns a user by ID.
	GetUser(id int64) (*auth.User, error)
	// ListUsers returns all users for a tenant.
	ListUsers(tenantID int64) ([]auth.User, error)
	// CreateUser creates a new user.
	CreateUser(user *auth.User, password string) error
	// JWTSecret returns the signing secret for JWT validation.
	JWTSecret() []byte
}

// Server is the ZDS Core REST API server. It owns the HTTP mux, database
// connection, session manager for remote desktop, and the async job tracker.
type Server struct {
	staging               *stagingBinding
	stagingHTTP           http.Handler
	localResolver         func(int64, int64) workflow.ActionExecutor
	localWorkflow         *localWorkflowBinding
	db                    *store.DB
	mux                   *http.ServeMux
	apiKey                string
	addr                  string
	srv                   *http.Server
	webEnabled            bool
	wazuhURL              string
	wazuhUser             string
	wazuhPassword         string
	wazuhInsecure         bool
	notifier              notify.Notifier
	sessionMgr            *remote.SessionManager
	jobs                  *JobTracker
	authMgr               AuthManager
	loginAttempts         map[string]*loginAttempt // keyed by email
	loginMu               sync.Mutex
	ctx                   context.Context
	cancel                context.CancelFunc
	tlsConfig             *tls.Config
	certPin               string
	ca                    *CA
	itdrDetector          *itdr.Detector
	sentinelSwarm         *sentinel.SwarmCoordinator
	sentinelBarrier       sentinel.ContainmentBarrierConfig
	sentinelContainSigner *sentinel.ContainmentSigner
	sentinelAuthority     *sentinel.SwarmAuthority
	sentinelAttest        *sentinel.AttestationRegistry
	sentinelBlocklist     *sentinel.DecentralizedBlocklist
	sentinelUseEd25519    bool
	webServer             *web.Server
	version               string

	freeAssess        *freeassess.Service
	freeAssessLimiter *rateLimiter
	trustCloudflare   bool
}

// loginAttempt tracks failed login attempts for account lockout.
type loginAttempt struct {
	failures    int
	lockedUntil time.Time
}

// Option configures a Server.
type Option func(*Server)

// localWorkflowBinding is explicit trusted startup wiring for one workflow only.
// HTTP input cannot choose an executor, endpoint or authority policy.
type localWorkflowBinding struct {
	tenant, workflowID int64
	action             workflow.ActionExecutor
}

func WithLocalRemediationWorkflow(tenant, workflowID int64, action workflow.ActionExecutor) Option {
	return func(s *Server) {
		if tenant > 0 && workflowID > 0 && action != nil {
			s.localWorkflow = &localWorkflowBinding{tenant, workflowID, action}
		}
	}
}

// WithAPIKey sets the required API key for authenticated endpoints.
func WithAPIKey(key string) Option { return func(s *Server) { s.apiKey = key } }

// WithSentinelContainmentSecret configures the HMAC key used to sign operator-approved containment orders.
func WithSentinelContainmentSecret(secret []byte) Option {
	return func(s *Server) {
		if len(secret) > 0 {
			s.sentinelContainSigner = sentinel.NewContainmentSigner(secret)
		}
	}
}

// WithSentinelAuthority configures a server-only Ed25519 Root CA & Containment Signing Authority.
func WithSentinelAuthority(auth *sentinel.SwarmAuthority) Option {
	return func(s *Server) {
		if auth != nil {
			s.sentinelAuthority = auth
			s.sentinelUseEd25519 = true
		}
	}
}

// WithAddr sets the listen address.
func WithAddr(addr string) Option { return func(s *Server) { s.addr = addr } }

// WithVersion sets the application version string displayed in the UI.
func WithVersion(v string) Option { return func(s *Server) { s.version = v } }

// WithWebEnabled enables the web dashboard at the root path.
func WithWebEnabled() Option { return func(s *Server) { s.webEnabled = true } }

// WithAuthManager sets the authentication manager for session-based auth and RBAC.
// When set, the server supports session cookies, Bearer JWT tokens, and API key auth.
// When not set, only API key auth is used (backward compatible).
func WithAuthManager(am AuthManager) Option { return func(s *Server) { s.authMgr = am } }

// WithNotifier sets the notification backend for alerts and incident updates.
func WithNotifier(n notify.Notifier) Option { return func(s *Server) { s.notifier = n } }

// WithFreeAssess enables the public free-assessment lead-gen endpoints.
func WithFreeAssess(svc *freeassess.Service) Option {
	return func(s *Server) { s.freeAssess = svc }
}

// WithWazuh configures Wazuh EDR integration for the API server.
func WithWazuh(url, user, password string, insecure bool) Option {
	return func(s *Server) {
		s.wazuhURL = url
		s.wazuhUser = user
		s.wazuhPassword = password
		s.wazuhInsecure = insecure
	}
}

// NewServer creates a configured API server.
func NewServer(db *store.DB, opts ...Option) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		db:            db,
		mux:           http.NewServeMux(),
		addr:          ":8443",
		loginAttempts: make(map[string]*loginAttempt),
		ctx:           ctx,
		cancel:        cancel,
	}
	for _, opt := range opts {
		opt(s)
	}
	// mTLS: when a CA is configured alongside TLS, verify any client cert the peer
	// presents against it. VerifyClientCertIfGiven (not Require) so register, the
	// web dashboard, and browsers still work without a cert — agent data endpoints
	// enforce the cert at the handler level via requireAgentCert.
	if s.ca != nil && s.tlsConfig != nil {
		s.tlsConfig.ClientCAs = s.ca.Pool()
		s.tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
	}
	s.sessionMgr = remote.NewSessionManager()
	s.jobs = NewPersistentJobTracker(db)
	s.itdrDetector = itdr.NewDetector()
	s.sentinelSwarm = sentinel.NewSwarmCoordinator(5 * time.Second)
	if secret := os.Getenv("ZDS_SENTINEL_SWARM_SECRET"); secret != "" {
		s.sentinelSwarm.SetSigningSecret([]byte(secret))
	}
	s.sentinelBarrier = sentinel.DefaultBarrierConfig()
	explicitHMAC := s.sentinelContainSigner != nil
	if s.sentinelContainSigner == nil {
		s.sentinelContainSigner = sentinel.NewContainmentSigner([]byte(os.Getenv("ZDS_SENTINEL_SWARM_SECRET")))
	}
	if s.sentinelAuthority == nil {
		if sa, err := sentinel.NewSwarmAuthority(nil); err == nil {
			s.sentinelAuthority = sa
		}
	}
	if s.sentinelAuthority != nil {
		if !explicitHMAC {
			s.sentinelUseEd25519 = true
		}
		s.sentinelAttest = sentinel.NewAttestationRegistry(s.sentinelAuthority.PublicKey())
		s.sentinelBlocklist = sentinel.NewDecentralizedBlocklist(s.sentinelAuthority.PublicKey(), 2)
	}
	if s.freeAssess != nil {
		// Cheap in-memory burst guard in front of the public submit endpoint —
		// 10 requests/minute/IP — before the heavier store-backed hourly limit.
		s.freeAssessLimiter = newRateLimiter(ctx, 10, time.Minute)
	}
	s.registerRoutes()
	if s.staging != nil {
		s.stagingHTTP = s.stagingHandler()
	}
	if s.webEnabled {
		s.mountWeb()
	}
	return s
}

func (s *Server) registerRoutes() {
	// Health
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	// Public: lets an enrolling agent fetch the server's cert pin to bind it.
	s.mux.HandleFunc("GET /api/v1/server-cert-pin", s.handleServerCertPin)

	// Public: free self-serve external assessment (lead generation). No auth.
	// The submit endpoint gets an extra per-IP burst limiter; deeper abuse
	// controls (validation, denylist, per-IP/hour, per-email/day) are enforced
	// in freeassess.Service.
	if s.freeAssess != nil {
		// User-facing pages live under /free-assessment/* (landing + the email
		// link targets); the JSON API lives under /api/v1/free-assessment. The
		// confirm/unsubscribe paths MUST match the URLs freeassess.Service builds
		// into the emails, or the opt-in links 404. All are burst-rate-limited.
		s.mux.HandleFunc("GET /free-assessment", s.handleFreeAssessLanding)
		s.mux.HandleFunc("GET /free-assessment/confirm", s.freeAssessRateLimit(s.handleFreeAssessConfirm))
		s.mux.HandleFunc("POST /free-assessment/confirm", s.freeAssessRateLimit(s.handleFreeAssessConfirm))
		s.mux.HandleFunc("GET /free-assessment/unsubscribe", s.freeAssessRateLimit(s.handleFreeAssessUnsubscribe))
		s.mux.HandleFunc("POST /free-assessment/unsubscribe", s.freeAssessRateLimit(s.handleFreeAssessUnsubscribe))
		s.mux.HandleFunc("POST /api/v1/free-assessment", s.freeAssessRateLimit(s.handleFreeAssessSubmit))
		s.mux.HandleFunc("GET /api/v1/free-assessment/status", s.freeAssessRateLimit(s.handleFreeAssessStatus))
	}

	// Auth (only registered when auth manager is configured)
	if s.authMgr != nil {
		s.mux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)
		s.mux.HandleFunc("POST /api/v1/auth/logout", s.requireAuth(s.handleAuthLogout))
		s.mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(s.handleAuthMe))
		s.mux.HandleFunc("POST /api/v1/users", s.requireAuth(s.requireRole(auth.RoleAdmin, s.handleCreateUser)))
		s.mux.HandleFunc("GET /api/v1/users", s.requireAuth(s.requireRole(auth.RoleAdmin, s.handleListUsers)))
	}

	// Assets
	s.mux.HandleFunc("GET /api/v1/assets", s.requireAuth(s.handleListAssets))
	s.mux.HandleFunc("GET /api/v1/assets/{id}", s.requireAuth(s.handleGetAsset))

	// Findings
	s.mux.HandleFunc("GET /api/v1/findings", s.requireAuth(s.handleListFindings))

	// Reports
	s.mux.HandleFunc("GET /api/v1/reports/summary", s.requireAuth(s.handleReportSummary))
	s.mux.HandleFunc("GET /api/v1/reports/compliance", s.requireAuth(s.handleReportCompliance))
	s.mux.HandleFunc("GET /api/v1/reports/breaches", s.requireAuth(s.handleReportBreaches))

	// Scans
	s.mux.HandleFunc("GET /api/v1/scans/{id}", s.requireAuth(s.handleGetScan))

	// Tenants
	s.mux.HandleFunc("GET /api/v1/tenants", s.requireAuth(s.handleListTenants))
	s.mux.HandleFunc("GET /api/v1/tenants/{id}", s.requireAuth(s.handleGetTenant))
	s.mux.HandleFunc("POST /api/v1/tenants", s.requireAuth(s.handleCreateTenant))

	// IOCs
	s.mux.HandleFunc("GET /api/v1/iocs", s.requireAuth(s.handleListIOCs))

	// Vulnerabilities
	s.mux.HandleFunc("GET /api/v1/vulnerabilities", s.requireAuth(s.handleListVulnerabilities))

	// Cloud / M365
	s.mux.HandleFunc("GET /api/v1/cloud/m365/results", s.requireAuth(s.handleListM365Results))
	s.mux.HandleFunc("GET /api/v1/cloud/m365/results/{id}", s.requireAuth(s.handleGetM365Result))

	// Agents
	// register issues the agent its client cert, so it can't require one yet.
	s.mux.HandleFunc("POST /api/v1/agents/register", s.requireAuthOrEnrollment(s.handleRegisterAgent))
	// Agent-facing endpoints: when mTLS is on, the agent must present its issued cert.
	s.mux.HandleFunc("POST /api/v1/agents/heartbeat", s.requireAgentAuth(true, s.requireAgentCert(s.handleAgentHeartbeat)))
	s.mux.HandleFunc("POST /api/v1/agents/attest", s.requireAgentAuth(true, s.requireAgentCert(s.handleAgentAttest)))
	s.mux.HandleFunc("POST /api/v1/sentinel/swarm/accuse", s.requireAgentAuth(true, s.requireAgentCert(s.handleSentinelPeerAccuse)))
	s.mux.HandleFunc("POST /api/v1/agents/results", s.requireAgentAuth(true, s.requireAgentCert(s.handleAgentResults)))
	s.mux.HandleFunc("POST /api/v1/agents/results/v2", s.requireAgentAuth(true, s.requireAgentCert(s.handleAgentResults)))
	s.mux.HandleFunc("GET /api/v1/agents/{id}/tasks", s.requireAgentAuth(true, s.requireAgentCert(s.handleAgentTasks)))
	s.mux.HandleFunc("POST /api/v1/agents/{id}/tasks/{taskId}/result", s.requireAgentAuth(true, s.requireAgentCert(s.handleAgentTaskResult)))
	s.mux.HandleFunc("POST /api/v1/agents/{id}/tasks/{taskId}/result/v2", s.requireAgentAuth(true, s.requireAgentCert(s.handleAgentTaskResult)))
	s.mux.HandleFunc("GET /api/v1/agents/{id}/stream", s.requireAgentAuth(true, s.requireAgentCert(s.handleAgentStream)))
	// Operator-facing endpoints: authenticated by session/JWT/API key, not an agent cert.
	s.mux.HandleFunc("GET /api/v1/agents", s.requireAuth(s.handleListAgents))
	s.mux.HandleFunc("GET /api/v1/sentinel/swarm/status", s.requireAuth(s.handleSentinelSwarmStatus))
	s.mux.HandleFunc("GET /api/v1/sentinel/swarm/timeline", s.requireAuth(s.handleSentinelSwarmTimeline))
	s.mux.HandleFunc("GET /api/v1/sentinel/swarm/authority", s.requireAuth(s.handleSentinelAuthorityInfo))
	s.mux.HandleFunc("POST /api/v1/sentinel/swarm/campaigns/{id}/approve", s.requireAuth(s.requireRoleIfAuth(auth.RoleAnalyst, s.handleApproveSentinelCampaign)))
	s.mux.HandleFunc("POST /api/v1/sentinel/swarm/campaigns/{id}/dismiss", s.requireAuth(s.requireRoleIfAuth(auth.RoleAnalyst, s.handleDismissSentinelCampaign)))
	s.mux.HandleFunc("POST /api/v1/sentinel/swarm/campaigns/{id}/rollback", s.requireAuth(s.requireRoleIfAuth(auth.RoleAnalyst, s.handleRollbackSentinelCampaign)))
	s.mux.HandleFunc("GET /api/v1/agents/{id}", s.requireAuth(s.handleGetAgent))
	s.mux.HandleFunc("POST /api/v1/agents/{id}/tasks", s.requireAuth(s.requireRole(auth.RoleAnalyst, s.handleDispatchAgentTask)))
	s.mux.HandleFunc("GET /api/v1/agents/{id}/task-history", s.requireAuth(s.handleAgentTaskHistory))
	s.mux.HandleFunc("POST /api/v1/agents/{id}/revoke", s.requireAuth(s.requireRole(auth.RoleAnalyst, s.handleRevokeAgent)))

	// EDR (Wazuh)
	s.mux.HandleFunc("GET /api/v1/edr/status", s.requireAuth(s.handleEDRStatus))
	s.mux.HandleFunc("GET /api/v1/edr/agents", s.requireAuth(s.handleEDRAgents))
	s.mux.HandleFunc("GET /api/v1/edr/agents/{id}/vulns", s.requireAuth(s.handleEDRAgentVulns))
	s.mux.HandleFunc("GET /api/v1/edr/alerts", s.requireAuth(s.handleEDRAlerts))
	s.mux.HandleFunc("GET /api/v1/edr/syncs", s.requireAuth(s.handleEDRSyncs))

	// EDR Shield
	s.mux.HandleFunc("GET /api/v1/edr/shield/status", s.requireAuth(s.handleShieldStatus))
	s.mux.HandleFunc("GET /api/v1/edr/shield/alerts", s.requireAuth(s.handleListShieldAlerts))
	s.mux.HandleFunc("GET /api/v1/edr/shield/alerts/{id}", s.requireAuth(s.handleGetShieldAlert))
	s.mux.HandleFunc("POST /api/v1/edr/shield/alerts/{id}/ack", s.requireAuth(s.handleAckShieldAlert))
	s.mux.HandleFunc("GET /api/v1/edr/shield/events", s.requireAuth(s.handleListShieldEvents))
	s.mux.HandleFunc("POST /api/v1/edr/shield/events", s.requireAuth(s.handleIngestShieldEvent))
	s.mux.HandleFunc("GET /api/v1/edr/shield/baselines", s.requireAuth(s.handleListShieldBaselines))
	s.mux.HandleFunc("GET /api/v1/edr/shield/baselines/{id}", s.requireAuth(s.handleGetShieldBaseline))
	s.mux.HandleFunc("GET /api/v1/edr/shield/loldrivers", s.requireAuth(s.handleListLOLDrivers))
	s.mux.HandleFunc("POST /api/v1/edr/shield/loldrivers/sync", s.requireAuth(s.handleSyncLOLDrivers))
	s.mux.HandleFunc("GET /api/v1/edr/shield/health", s.requireAuth(s.handleShieldFleetHealth))

	// Patches
	s.mux.HandleFunc("GET /api/v1/patches", s.requireAuth(s.handleListPatches))
	s.mux.HandleFunc("GET /api/v1/patches/{id}", s.requireAuth(s.handleGetPatch))
	s.mux.HandleFunc("POST /api/v1/patches/{id}/approve", s.requireAuth(s.handleApprovePatch))
	s.mux.HandleFunc("GET /api/v1/patches/stats", s.requireAuth(s.handlePatchStats))
	s.mux.HandleFunc("GET /api/v1/patches/policies", s.requireAuth(s.handleListPatchPolicies))
	s.mux.HandleFunc("POST /api/v1/patches/policies", s.requireAuth(s.handleCreatePatchPolicy))
	s.mux.HandleFunc("GET /api/v1/patches/deployments", s.requireAuth(s.handleListPatchDeployments))
	s.mux.HandleFunc("POST /api/v1/patches/deployments", s.requireAuth(s.handleCreatePatchDeployment))
	s.mux.HandleFunc("PUT /api/v1/patches/deployments/{id}/status", s.requireAuth(s.handleUpdateDeploymentStatus))

	// Incidents
	s.mux.HandleFunc("GET /api/v1/incidents", s.requireAuth(s.handleListIncidents))
	s.mux.HandleFunc("POST /api/v1/incidents", s.requireAuth(s.handleCreateIncident))
	s.mux.HandleFunc("GET /api/v1/incidents/playbooks", s.requireAuth(s.handleListPlaybooks))
	s.mux.HandleFunc("GET /api/v1/incidents/{id}", s.requireAuth(s.handleGetIncident))
	s.mux.HandleFunc("PUT /api/v1/incidents/{id}/status", s.requireAuth(s.handleUpdateIncidentStatus))
	s.mux.HandleFunc("POST /api/v1/incidents/{id}/findings", s.requireAuth(s.handleLinkIncidentFinding))
	s.mux.HandleFunc("GET /api/v1/incidents/{id}/timeline", s.requireAuth(s.handleGetIncidentTimeline))

	// Workflows
	s.mux.HandleFunc("GET /api/v1/workflows", s.requireAuth(s.handleListWorkflows))
	s.mux.HandleFunc("POST /api/v1/workflows", s.requireAuth(s.handleCreateWorkflow))
	s.mux.HandleFunc("GET /api/v1/workflows/executions", s.requireAuth(s.handleListExecutions))
	s.mux.HandleFunc("GET /api/v1/workflows/templates", s.requireAuth(s.handleListWorkflowTemplates))
	s.mux.HandleFunc("GET /api/v1/workflows/{id}", s.requireAuth(s.handleGetWorkflow))
	s.mux.HandleFunc("PUT /api/v1/workflows/{id}/enable", s.requireAuth(s.handleEnableWorkflow))
	s.mux.HandleFunc("PUT /api/v1/workflows/{id}/disable", s.requireAuth(s.handleDisableWorkflow))
	s.mux.HandleFunc("POST /api/v1/workflows/{id}/execute", s.requireAuth(s.requireRoleIfAuth(auth.RoleAnalyst, s.handleExecuteWorkflow)))

	// EASM
	s.mux.HandleFunc("GET /api/v1/easm/assets/{id}/intelligence", s.requireAuth(s.handleGetIntelligence))
	s.mux.HandleFunc("POST /api/v1/easm/assets/{id}/intelligence", s.requireAuth(s.handleSnapshotIntelligence))
	s.mux.HandleFunc("GET /api/v1/easm/assets", s.requireAuth(s.handleListEASMAssets))
	s.mux.HandleFunc("POST /api/v1/easm/assets", s.requireAuth(s.handleAddEASMAsset))
	s.mux.HandleFunc("GET /api/v1/easm/assets/{id}", s.requireAuth(s.handleGetEASMAsset))
	s.mux.HandleFunc("DELETE /api/v1/easm/assets/{id}", s.requireAuth(s.handleDeleteEASMAsset))
	s.mux.HandleFunc("POST /api/v1/easm/assets/{id}/score", s.requireAuth(s.handleScoreEASMAsset))
	s.mux.HandleFunc("POST /api/v1/easm/assets/{id}/enrich", s.requireAuth(s.handleEnrichEASMAsset))
	s.mux.HandleFunc("GET /api/v1/easm/certs", s.requireAuth(s.handleListEASMCerts))
	s.mux.HandleFunc("GET /api/v1/easm/certs/expiring", s.requireAuth(s.handleExpiringEASMCerts))
	s.mux.HandleFunc("GET /api/v1/easm/subdomains", s.requireAuth(s.handleListEASMSubdomains))
	s.mux.HandleFunc("GET /api/v1/easm/stats", s.requireAuth(s.handleEASMStats))
	s.mux.HandleFunc("POST /api/v1/easm/discover", s.requireAuth(s.handleEASMDiscover))

	// ITDR
	s.mux.HandleFunc("GET /api/v1/itdr/alerts", s.requireAuth(s.handleListITDRAlerts))
	s.mux.HandleFunc("GET /api/v1/itdr/alerts/{id}", s.requireAuth(s.handleGetITDRAlert))
	s.mux.HandleFunc("POST /api/v1/itdr/alerts/{id}/acknowledge", s.requireAuth(s.handleAcknowledgeITDRAlert))
	s.mux.HandleFunc("GET /api/v1/itdr/events", s.requireAuth(s.handleListITDREvents))
	s.mux.HandleFunc("POST /api/v1/itdr/events", s.requireAuth(s.handleRecordITDREvent))
	s.mux.HandleFunc("GET /api/v1/itdr/baseline/{user}", s.requireAuth(s.handleGetITDRBaseline))
	s.mux.HandleFunc("GET /api/v1/itdr/risk/{user}", s.requireAuth(s.handleAssessITDRRisk))

	// Remote sessions
	s.mux.HandleFunc("POST /api/v1/remote/sessions", s.requireAuth(s.handleCreateRemoteSession))
	s.mux.HandleFunc("GET /api/v1/remote/sessions", s.requireAuth(s.handleListRemoteSessions))
	s.mux.HandleFunc("GET /api/v1/remote/sessions/{id}", s.requireAuth(s.handleGetRemoteSession))
	s.mux.HandleFunc("POST /api/v1/remote/sessions/{id}/close", s.requireAuth(s.handleCloseRemoteSession))

	// Remote WebSocket
	s.mux.HandleFunc("GET /api/v1/remote/sessions/{id}/ws", s.requireAuth(s.handleRemoteSessionWS))
	s.mux.HandleFunc("GET /api/v1/remote/agent-ws/{id}", s.requireAgentAuth(false, s.handleAgentSessionWS))

	// Action endpoints
	s.mux.HandleFunc("POST /api/v1/actions/discover", s.requireAuth(s.handleRunDiscovery))
	s.mux.HandleFunc("POST /api/v1/actions/scan", s.requireAuth(s.handleRunPortScan))
	s.mux.HandleFunc("POST /api/v1/actions/pipeline", s.requireAuth(s.handleRunPipeline))
	s.mux.HandleFunc("POST /api/v1/actions/sync/kev", s.requireAuth(s.handleSyncKEV))
	s.mux.HandleFunc("POST /api/v1/actions/sync/epss", s.requireAuth(s.handleSyncEPSS))
	s.mux.HandleFunc("POST /api/v1/actions/sync/nvd", s.requireAuth(s.handleSyncNVD))
	s.mux.HandleFunc("POST /api/v1/actions/sync/correlate", s.requireAuth(s.handleVulnCorrelate))
	s.mux.HandleFunc("POST /api/v1/actions/sync/ioc-blocklist", s.requireAuth(s.handleSyncIOCBlocklist))

	// Threat Intel
	s.mux.HandleFunc("GET /api/v1/threatintel/feeds", s.requireAuth(s.handleListThreatFeeds))
	s.mux.HandleFunc("POST /api/v1/threatintel/feeds", s.requireAuth(s.handleAddThreatFeed))
	s.mux.HandleFunc("DELETE /api/v1/threatintel/feeds/{id}", s.requireAuth(s.handleDeleteThreatFeed))
	s.mux.HandleFunc("GET /api/v1/threatintel/iocs", s.requireAuth(s.handleSearchThreatIOCs))
	s.mux.HandleFunc("POST /api/v1/threatintel/match", s.requireAuth(s.handleMatchThreatIOC))
	s.mux.HandleFunc("POST /api/v1/threatintel/enrich", s.requireAuth(s.handleEnrichThreatIntel))
	s.mux.HandleFunc("GET /api/v1/threatintel/stats", s.requireAuth(s.handleThreatIOCStats))
	s.mux.HandleFunc("POST /api/v1/threatintel/poll", s.requireAuth(s.handlePollThreatFeeds))

	// Integrations
	s.mux.HandleFunc("GET /api/v1/integrations", s.requireAuth(s.handleListIntegrations))
	s.mux.HandleFunc("POST /api/v1/integrations", s.requireAuth(s.handleCreateIntegration))
	s.mux.HandleFunc("GET /api/v1/integrations/{id}", s.requireAuth(s.handleGetIntegration))
	s.mux.HandleFunc("DELETE /api/v1/integrations/{id}", s.requireAuth(s.handleDeleteIntegration))
	s.mux.HandleFunc("POST /api/v1/integrations/{id}/test", s.requireAuth(s.handleTestIntegration))
	s.mux.HandleFunc("POST /api/v1/integrations/{id}/send", s.requireAuth(s.handleSendIntegration))
	s.mux.HandleFunc("GET /api/v1/integrations/{id}/results", s.requireAuth(s.handleIntegrationResults))

	// Job tracking
	s.mux.HandleFunc("GET /api/v1/jobs", s.requireAuth(s.handleListJobs))
	s.mux.HandleFunc("GET /api/v1/jobs/{id}", s.requireAuth(s.handleGetJob))

	// Audit log
	s.mux.HandleFunc("GET /api/v1/audit", s.requireAuth(s.handleListAuditEvents))
	s.mux.HandleFunc("GET /api/v1/audit/summary", s.requireAuth(s.handleAuditSummary))

	// CIRP (Cyber Incident Response Plan)
	s.mux.HandleFunc("GET /api/v1/cirp/plans", s.requireAuth(s.handleListCIRPPlans))
	s.mux.HandleFunc("POST /api/v1/cirp/plans", s.requireAuth(s.handleCreateCIRPPlan))
	s.mux.HandleFunc("GET /api/v1/cirp/plans/{id}", s.requireAuth(s.handleGetCIRPPlan))
	s.mux.HandleFunc("PUT /api/v1/cirp/plans/{id}/status", s.requireAuth(s.handleUpdateCIRPPlanStatus))
	s.mux.HandleFunc("PUT /api/v1/cirp/plans/{id}/section", s.requireAuth(s.handleUpdateCIRPPlanSection))
	s.mux.HandleFunc("POST /api/v1/cirp/plans/{id}/approve", s.requireAuth(s.handleApproveCIRPPlan))
	s.mux.HandleFunc("GET /api/v1/cirp/plans/{id}/contacts", s.requireAuth(s.handleListCIRPContacts))
	s.mux.HandleFunc("POST /api/v1/cirp/plans/{id}/contacts", s.requireAuth(s.handleAddCIRPContact))
	s.mux.HandleFunc("DELETE /api/v1/cirp/plans/{id}/contacts/{contactId}", s.requireAuth(s.handleDeleteCIRPContact))

	// Tabletop Exercises
	s.mux.HandleFunc("GET /api/v1/tabletop/scenarios", s.requireAuth(s.handleListScenarios))
	s.mux.HandleFunc("POST /api/v1/tabletop/scenarios", s.requireAuth(s.handleCreateScenario))
	s.mux.HandleFunc("GET /api/v1/tabletop/scenarios/templates", s.requireAuth(s.handleListScenarioTemplates))
	s.mux.HandleFunc("GET /api/v1/tabletop/scenarios/{id}", s.requireAuth(s.handleGetScenario))
	s.mux.HandleFunc("POST /api/v1/tabletop/scenarios/seed/{index}", s.requireAuth(s.handleSeedScenarioTemplate))
	s.mux.HandleFunc("GET /api/v1/tabletop/exercises", s.requireAuth(s.handleListExercises))
	s.mux.HandleFunc("POST /api/v1/tabletop/exercises", s.requireAuth(s.handleCreateExercise))
	s.mux.HandleFunc("GET /api/v1/tabletop/exercises/{id}", s.requireAuth(s.handleGetExercise))
	s.mux.HandleFunc("PUT /api/v1/tabletop/exercises/{id}/status", s.requireAuth(s.handleUpdateExerciseStatus))
	s.mux.HandleFunc("POST /api/v1/tabletop/exercises/{id}/advance", s.requireAuth(s.handleAdvanceExerciseInject))
	s.mux.HandleFunc("POST /api/v1/tabletop/exercises/{id}/responses", s.requireAuth(s.handleRecordResponse))
	s.mux.HandleFunc("POST /api/v1/tabletop/exercises/{id}/findings", s.requireAuth(s.handleAddExerciseFinding))
	s.mux.HandleFunc("POST /api/v1/tabletop/exercises/{id}/complete", s.requireAuth(s.handleCompleteExercise))

	// Attack path
	s.mux.HandleFunc("POST /api/v1/attackpath/analyze", s.requireAuth(s.handleAttackpathAnalyze))
	s.mux.HandleFunc("GET /api/v1/attackpath/results", s.requireAuth(s.handleListAttackpathResults))
	s.mux.HandleFunc("GET /api/v1/attackpath/results/{id}", s.requireAuth(s.handleGetAttackpathResult))
	s.mux.HandleFunc("DELETE /api/v1/attackpath/results/{id}", s.requireAuth(s.handleDeleteAttackpathResult))
	s.mux.HandleFunc("GET /api/v1/attackpath/tier0", s.requireAuth(s.handleAttackpathTier0))

	// Shadow AI
	s.mux.HandleFunc("GET /api/v1/shadowai/discoveries", s.requireAuth(s.handleListShadowAIDiscoveries))
	s.mux.HandleFunc("GET /api/v1/shadowai/discoveries/{id}", s.requireAuth(s.handleGetShadowAIDiscovery))
	s.mux.HandleFunc("POST /api/v1/shadowai/discoveries/{id}/approve", s.requireAuth(s.handleApproveShadowAIDiscovery))
	s.mux.HandleFunc("POST /api/v1/shadowai/discoveries/{id}/block", s.requireAuth(s.handleBlockShadowAIDiscovery))
	s.mux.HandleFunc("GET /api/v1/shadowai/stats", s.requireAuth(s.handleShadowAIStats))
	s.mux.HandleFunc("POST /api/v1/shadowai/scan", s.requireAuth(s.handleShadowAIScan))
	s.mux.HandleFunc("GET /api/v1/shadowai/catalog", s.requireAuth(s.handleListShadowAICatalog))
	s.mux.HandleFunc("POST /api/v1/shadowai/catalog", s.requireAuth(s.handleAddShadowAICatalogEntry))
	s.mux.HandleFunc("GET /api/v1/shadowai/policies", s.requireAuth(s.handleListShadowAIPolicies))
	s.mux.HandleFunc("POST /api/v1/shadowai/policies", s.requireAuth(s.handleCreateShadowAIPolicy))
	s.mux.HandleFunc("DELETE /api/v1/shadowai/policies/{id}", s.requireAuth(s.handleDeleteShadowAIPolicy))

	// Shadow Builder Governance — unified view of employee-built apps wired to prod.
	// Reads are auth-gated (row-level: builders see their own); state-changing and
	// scope-defining actions require the analyst role.
	s.mux.HandleFunc("POST /api/v1/shadow-builders/scan", s.requireAuth(s.requireRole(auth.RoleAnalyst, s.handleShadowBuilderScan)))
	s.mux.HandleFunc("POST /api/v1/shadow-builders/ingest", s.requireAuth(s.requireRole(auth.RoleAnalyst, s.handleShadowBuilderIngest)))
	s.mux.HandleFunc("POST /api/v1/shadow-builders/intake", s.requireAuth(s.handleShadowBuilderIntake))
	s.mux.HandleFunc("GET /api/v1/shadow-builders", s.requireAuth(s.handleShadowBuilderList))
	s.mux.HandleFunc("GET /api/v1/shadow-builders/rollups", s.requireAuth(s.handleShadowBuilderRollups))
	s.mux.HandleFunc("GET /api/v1/shadow-builders/report", s.requireAuth(s.requireRole(auth.RoleAnalyst, s.handleShadowBuilderReport)))
	s.mux.HandleFunc("POST /api/v1/shadow-builders/{id}/review", s.requireAuth(s.requireRole(auth.RoleAnalyst, s.handleShadowBuilderReview)))
	s.mux.HandleFunc("GET /api/v1/shadow-builders/sanctioned", s.requireAuth(s.handleListSanctionedPaths))
	s.mux.HandleFunc("POST /api/v1/shadow-builders/sanctioned", s.requireAuth(s.requireRole(auth.RoleAnalyst, s.handleCreateSanctionedPath)))
	s.mux.HandleFunc("GET /api/v1/shadow-builders/weights", s.requireAuth(s.handleGetShadowBuilderWeights))
	s.mux.HandleFunc("PUT /api/v1/shadow-builders/weights", s.requireAuth(s.requireRole(auth.RoleAnalyst, s.handleSetShadowBuilderWeights)))

	// AI Security (defensive: probes, controls, checklist, threat-model, taxonomy)
	s.mux.HandleFunc("GET /api/v1/aisec/taxonomy", s.requireAuth(s.handleAISecTaxonomy))
	s.mux.HandleFunc("GET /api/v1/aisec/probes", s.requireAuth(s.handleAISecProbes))
	s.mux.HandleFunc("GET /api/v1/aisec/checklist", s.requireAuth(s.handleAISecChecklist))
	s.mux.HandleFunc("GET /api/v1/aisec/threatmodel", s.requireAuth(s.handleAISecThreatModel))
	s.mux.HandleFunc("GET /api/v1/aisec/controls", s.requireAuth(s.handleAISecControls))
	s.mux.HandleFunc("POST /api/v1/aisec/probe-runs", s.requireAuth(s.handleAISecProbeRun))

	// CISA SCuBA (M365 + Google Workspace baselines)
	s.mux.HandleFunc("GET /api/v1/scuba/controls", s.requireAuth(s.handleSCuBAControls))
	s.mux.HandleFunc("GET /api/v1/scuba/controls/grc", s.requireAuth(s.handleSCuBAControlsGRC))
	s.mux.HandleFunc("POST /api/v1/scuba/import", s.requireAuth(s.handleSCuBAImport))
	s.mux.HandleFunc("POST /api/v1/scuba/coverage", s.requireAuth(s.handleSCuBACoverage))

	// Diamond Model
	s.mux.HandleFunc("GET /api/v1/diamond/events", s.requireAuth(s.handleListDiamondEvents))
	s.mux.HandleFunc("POST /api/v1/diamond/events", s.requireAuth(s.handleCreateDiamondEvent))
	s.mux.HandleFunc("GET /api/v1/diamond/events/{id}", s.requireAuth(s.handleGetDiamondEvent))
	s.mux.HandleFunc("GET /api/v1/diamond/threads", s.requireAuth(s.handleListDiamondThreads))
	s.mux.HandleFunc("POST /api/v1/diamond/threads", s.requireAuth(s.handleCreateDiamondThread))
	s.mux.HandleFunc("GET /api/v1/diamond/threads/{id}", s.requireAuth(s.handleGetDiamondThread))
	s.mux.HandleFunc("GET /api/v1/diamond/threads/{id}/events", s.requireAuth(s.handleListDiamondThreadEvents))
	s.mux.HandleFunc("PUT /api/v1/diamond/threads/{id}/status", s.requireAuth(s.handleUpdateDiamondThreadStatus))
	s.mux.HandleFunc("POST /api/v1/diamond/threads/{id}/incidents", s.requireAuth(s.handleLinkDiamondIncident))
	s.mux.HandleFunc("GET /api/v1/diamond/coverage", s.requireAuth(s.handleDiamondCoverage))
	s.mux.HandleFunc("POST /api/v1/diamond/build", s.requireAuth(s.handleDiamondBuild))
}

func (s *Server) mountWeb() {
	ws := web.NewServer(s.db, s.apiKey)
	if s.sentinelAuthority != nil && s.sentinelUseEd25519 {
		ws.SetSentinelAuthority(s.sentinelAuthority)
	}
	ws.SetSentinelBarrierConfig(s.sentinelBarrier)
	if s.version != "" {
		ws.SetVersion(s.version)
	}
	s.webServer = ws // lets requireAuth accept a logged-in dashboard session
	h := ws.Handler()

	// Auth routes — GET /login renders the form, POST /login submits it,
	// GET /logout clears the session.
	s.mux.Handle("GET /login", h)
	s.mux.Handle("POST /login", h)
	s.mux.Handle("GET /logout", h)

	s.mux.Handle("GET /{$}", h)
	s.mux.Handle("GET /assets", h)
	s.mux.Handle("GET /network-map", h)
	s.mux.Handle("GET /findings", h)
	s.mux.Handle("GET /scans", h)
	s.mux.Handle("GET /ad-results", h)
	s.mux.Handle("GET /reports", h)
	s.mux.Handle("GET /reports/download-pdf", h)
	s.mux.Handle("GET /reports/download-html", h)
	s.mux.Handle("GET /reports/download-csv", h)
	s.mux.Handle("GET /reports/download-json", h)
	s.mux.Handle("GET /reports/download-oscal", h)
	s.mux.Handle("GET /reports/download-sbom", h)
	s.mux.Handle("GET /reports/download-csaf", h)
	s.mux.Handle("GET /settings", h)
	s.mux.Handle("POST /settings/modules", h)
	s.mux.Handle("GET /tenants", h)
	s.mux.Handle("POST /tenants", h)
	s.mux.Handle("POST /tenants/{id}/regen-secret", h)
	s.mux.Handle("POST /switch-tenant", h)
	s.mux.Handle("GET /edr", h)
	s.mux.Handle("GET /edr/agents", h)
	s.mux.Handle("POST /edr/agents/dispatch", h)
	s.mux.Handle("POST /edr/agents/revoke", h)
	s.mux.Handle("GET /edr/agents/tasks.json", h)
	s.mux.Handle("GET /edr/alerts", h)
	s.mux.Handle("GET /edr/fim", h)
	s.mux.Handle("GET /edr/shield", h)
	s.mux.Handle("GET /edr/sentinel", h)
	s.mux.Handle("POST /edr/sentinel/campaigns/{id}/approve", h)
	s.mux.Handle("POST /edr/sentinel/campaigns/{id}/dismiss", h)
	s.mux.Handle("POST /edr/sentinel/campaigns/{id}/rollback", h)
	s.mux.Handle("GET /actions", h)
	s.mux.Handle("GET /patches", h)
	s.mux.Handle("GET /incidents", h)
	s.mux.Handle("GET /workflows", h)
	s.mux.Handle("GET /audit", h)
	s.mux.Handle("GET /attackpath", h)
	s.mux.Handle("GET /threatintel", h)
	s.mux.Handle("GET /global-intel", h)
	s.mux.Handle("GET /integrations", h)
	s.mux.Handle("GET /easm", h)
	s.mux.Handle("GET /easm/graph/{id}", h)
	s.mux.Handle("GET /itdr", h)
	s.mux.Handle("GET /cirp", h)
	s.mux.Handle("GET /tabletop", h)
	s.mux.Handle("GET /remote", h)
	s.mux.Handle("GET /remote/terminal", h)
	s.mux.Handle("GET /remote/desktop", h)
	s.mux.Handle("GET /shadow-ai", h)
	s.mux.Handle("GET /shadow-builders", h)
	s.mux.Handle("GET /aisec", h)
	s.mux.Handle("GET /scuba", h)
	s.mux.Handle("GET /redteam", h)
	s.mux.Handle("GET /caldera", h)
	s.mux.Handle("GET /malcolm", h)
	s.mux.Handle("POST /malcolm/import", h)
	s.mux.Handle("POST /malcolm/sync", h)
	s.mux.Handle("GET /malcolm/exports/{id}", h)
	s.mux.Handle("POST /malcolm/runtime/start", h)
	s.mux.Handle("POST /malcolm/runtime/stop", h)
	s.mux.Handle("POST /malcolm/runtime/check", h)
	s.mux.Handle("GET /malcolm/runtime/status", h)
	s.mux.Handle("POST /caldera/start", h)
	s.mux.Handle("POST /caldera/init", h)
	s.mux.Handle("POST /caldera/run", h)
	s.mux.Handle("POST /caldera/stop", h)
	s.mux.Handle("GET /diamond", h)
	s.mux.Handle("GET /static/", h)
	s.mux.Handle("GET /robots.txt", h)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.staging != nil {
		s.stagingHTTP.ServeHTTP(w, r)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// Start begins listening and serving HTTP requests.
// The middleware chain wraps the mux in this order (outermost first):
//
//	securityHeaders -> maxBodySize -> rateLimit -> requestLogger -> mux
//
// Rate limiting is intentionally applied before authentication to prevent
// brute-force credential stuffing attacks.
func (s *Server) Start() error {
	s.srv = &http.Server{
		Addr:              s.addr,
		Handler:           s.securityHeaders(s.gzipCompress(s.maxBodySize(s.rateLimit(s.requestLogger(s))))),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20, // 1 MB
	}

	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", s.addr, err)
	}

	if s.tlsConfig != nil {
		log.Printf("[*] API server listening on %s (TLS, cert pin sha256:%s)", s.addr, s.certPin)
		return s.srv.Serve(tls.NewListener(ln, s.tlsConfig))
	}

	log.Printf("[*] API server listening on %s", s.addr)
	return s.srv.Serve(ln)
}

// Shutdown gracefully stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	s.cancel() // stop background goroutines (rate limiter cleanup, etc.)
	if s.webServer != nil {
		s.webServer.Close()
	}
	if s.srv != nil {
		return s.srv.Shutdown(ctx)
	}
	return nil
}

// writeJSON writes a JSON response with the given status code.
func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

// writeError writes a JSON error response.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
