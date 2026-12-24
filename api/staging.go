package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/workflow"
)

// StagingRoute is trusted host configuration. Only these routes are reachable
// in staging mode, including routes historically registered without requireAuth.
type StagingRoute struct {
	Pattern, Kind string
	Handler       http.HandlerFunc
}
type stagingBinding struct {
	verify func(context.Context, string, string) (*auth.User, error)
	routes []StagingRoute
	mux    *http.ServeMux
}

func WithStagingRoutes(verify func(context.Context, string, string) (*auth.User, error), routes []StagingRoute) Option {
	return func(s *Server) {
		s.staging = &stagingBinding{verify: verify, routes: append([]StagingRoute(nil), routes...)}
	}
}

// WithLocalRemediationResolver binds an existing dynamic workflow to a trusted
// host executor. The request never chooses its policy, backend or destination.
func WithLocalRemediationResolver(resolve func(int64, int64) workflow.ActionExecutor) Option {
	return func(s *Server) { s.localResolver = resolve }
}
func StagingUser(r *http.Request) *auth.User { return userFromContext(r) }
func (s *Server) stagingHandler() http.Handler {
	b := s.staging
	b.mux = http.NewServeMux()
	for _, route := range b.routes {
		next := route.Handler
		if next == nil {
			switch route.Pattern {
			case "POST /api/v1/workflows/{id}/execute":
				next = s.handleExecuteWorkflow
			case "GET /api/v1/assets":
				next = s.handleListAssets
			case "GET /api/v1/findings":
				next = s.handleListFindings
			default:
				continue
			}
		}
		b.mux.HandleFunc(route.Pattern, func(w http.ResponseWriter, r *http.Request) {
			// Only these two bounded health responses may be anonymous.
			if route.Kind == "health" && (route.Pattern == "GET /livez" || route.Pattern == "GET /readyz") {
				next(w, r)
				return
			}
			h := r.Header.Get("Authorization")
			if b.verify == nil || !strings.HasPrefix(h, "Bearer ") || len(h) > 8192 {
				writeError(w, 401, "staging identity required")
				return
			}
			u, err := b.verify(r.Context(), strings.TrimPrefix(h, "Bearer "), route.Kind)
			if err != nil || u == nil || u.Status != auth.StatusActive {
				writeError(w, 401, "staging identity denied")
				return
			}
			if tenant := r.Header.Get("X-Tenant-ID"); tenant != "" && tenant != strconv.FormatInt(u.TenantID, 10) {
				writeError(w, 403, "tenant denied")
				return
			}
			if route.Kind == "human" && u.Role != auth.RoleAdmin {
				writeError(w, 403, "staging administrator required")
				return
			}
			ctx := context.WithValue(r.Context(), contextKeyUser, u)
			ctx = context.WithValue(ctx, contextKeyTenant, u.TenantID)
			next(w, r.WithContext(ctx))
		})
	}
	return b.mux
}
