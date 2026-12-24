package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"github.com/saintzeroday/zds-core/auth"
)

// agentTokenHeader carries an agent's own credential: the token issued at
// registration. Unlike the shared admin API key it is scoped to agent routes,
// bound to one agent and tenant, and revoked with the agent.
const agentTokenHeader = "X-Agent-Token"

// hashAgentToken is what the server stores; the token itself is never kept.
func hashAgentToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// tokenAgentID returns the agent authenticated by X-Agent-Token, if any.
func tokenAgentID(r *http.Request) (string, bool) {
	id, ok := r.Context().Value(contextKeyAgent).(string)
	return id, ok
}

// requireAgentAuth guards agent-only routes. A request with X-Agent-Token is
// authenticated as that agent (tenant bound to the agent's tenant, path {id}
// bound to the agent when bindPathID is set); a revoked agent may only reach
// the heartbeat, which tells it to stand down. Without the header — or with an
// unknown token plus an API key (agents enrolled before tokens were stored) —
// the request falls back to requireAuth, so API-key agents keep working.
func (s *Server) requireAgentAuth(bindPathID bool, next http.HandlerFunc) http.HandlerFunc {
	viaAdmin := s.requireAuth(next)
	audited := s.auditMutation(next)
	return func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get(agentTokenHeader)
		if token == "" {
			viaAdmin(w, r)
			return
		}
		a, err := s.db.GetAgentByTokenHash(hashAgentToken(token))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to verify agent token")
			return
		}
		if a == nil {
			// Agents enrolled before tokens were stored hold a token the server
			// never recorded; if they also send the API key, use that.
			if r.Header.Get("X-API-Key") != "" {
				viaAdmin(w, r)
				return
			}
			writeError(w, http.StatusUnauthorized, "invalid agent token")
			return
		}
		if a.Status == "deregistered" && r.URL.Path != "/api/v1/agents/heartbeat" {
			writeError(w, http.StatusUnauthorized, "agent revoked")
			return
		}
		if bindPathID {
			if id := r.PathValue("id"); id != "" && id != a.AgentID {
				writeError(w, http.StatusForbidden, "agent token does not match agent id")
				return
			}
		}
		ctx := context.WithValue(r.Context(), contextKeyTenant, a.TenantID)
		ctx = context.WithValue(ctx, contextKeyAgent, a.AgentID)
		ctx = context.WithValue(ctx, contextKeyUser, &auth.User{
			Email:    "agent:" + a.AgentID,
			Role:     auth.RoleViewer,
			Status:   auth.StatusActive,
			TenantID: a.TenantID,
		})
		audited(w, r.WithContext(ctx))
	}
}

// requireAuthOrEnrollment guards agent registration. A caller presenting any
// credential goes through requireAuth as before. A caller presenting none is
// let through marked enroll-only; the handler then accepts it only for a
// tenant with an enrollment secret and only if the secret matches, so agents
// can enroll without ever holding the admin API key.
func (s *Server) requireAuthOrEnrollment(next http.HandlerFunc) http.HandlerFunc {
	viaAdmin := s.requireAuth(next)
	audited := s.auditMutation(next)
	return func(w http.ResponseWriter, r *http.Request) {
		if s.apiKey == "" && s.authMgr == nil {
			viaAdmin(w, r)
			return
		}
		hasCredential := r.Header.Get("X-API-Key") != "" || r.Header.Get("Authorization") != ""
		if !hasCredential {
			if _, err := r.Cookie("zds_web_session"); err == nil {
				hasCredential = true
			}
			if _, err := r.Cookie("zds_session"); err == nil {
				hasCredential = true
			}
		}
		if hasCredential {
			viaAdmin(w, r)
			return
		}
		audited(w, r.WithContext(context.WithValue(r.Context(), contextKeyEnrollOnly, true)))
	}
}

func enrollOnly(r *http.Request) bool {
	v, _ := r.Context().Value(contextKeyEnrollOnly).(bool)
	return v
}
