package api

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"

	"github.com/saintzeroday/zds-core/agent"
	"github.com/saintzeroday/zds-core/agenthub"
	"github.com/saintzeroday/zds-core/remote"
)

func (s *Server) handleCreateRemoteSession(w http.ResponseWriter, r *http.Request) {
	if !s.authorizePrivilegedAction(w, r) {
		return
	}
	var req remote.SessionRequest
	if err := decodeActionJSONBody(http.MaxBytesReader(w, r.Body, 10<<20), &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a := s.agentInTenant(w, r, req.AgentID)
	if a == nil {
		return
	}
	if a.Status == "deregistered" {
		writeError(w, http.StatusNotFound, "agent not found")
		return
	}
	id, err := s.sessionMgr.CreateSession(req.AgentID, tenantID(r), req.SessionType, req.Width, req.Height, req.Quality)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	// Tell the agent to dial out and connect this session (terminal/desktop). The
	// agent opens the shell locally and bridges it back — no inbound port.
	if msg, err := json.Marshal(agent.AgentTask{Command: "open_" + req.SessionType, Params: id}); err == nil {
		if !agenthub.Default.Push(req.AgentID, msg) {
			log.Printf("remote session %s: agent %s not connected (push failed)", id, req.AgentID)
		}
	}

	wsPath := fmt.Sprintf("/api/v1/remote/sessions/%s/ws", id)
	writeJSON(w, http.StatusCreated, remote.SessionResponse{
		SessionID: id,
		Accepted:  true,
		WSPath:    wsPath,
	})
}

func (s *Server) handleListRemoteSessions(w http.ResponseWriter, r *http.Request) {
	sessions := s.sessionMgr.ListSessions()
	type sessionInfo struct {
		ID        string `json:"id"`
		AgentID   string `json:"agent_id"`
		Type      string `json:"type"`
		Status    string `json:"status"`
		StartedAt string `json:"started_at"`
	}
	var result []sessionInfo
	for _, sess := range sessions {
		if sess.TenantID != tenantID(r) {
			continue
		}
		result = append(result, sessionInfo{
			ID:        sess.ID,
			AgentID:   sess.AgentID,
			Type:      sess.Type,
			Status:    sess.Status,
			StartedAt: sess.StartedAt.Format("2006-01-02T15:04:05Z"),
		})
	}
	if result == nil {
		result = []sessionInfo{}
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleGetRemoteSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sess := s.remoteSessionInTenant(w, r, id)
	if sess == nil {
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"id":         sess.ID,
		"agent_id":   sess.AgentID,
		"type":       sess.Type,
		"status":     sess.Status,
		"started_at": sess.StartedAt.Format("2006-01-02T15:04:05Z"),
	})
}

func (s *Server) handleCloseRemoteSession(w http.ResponseWriter, r *http.Request) {
	if !s.authorizePrivilegedAction(w, r) {
		return
	}
	id := r.PathValue("id")
	if s.remoteSessionInTenant(w, r, id) == nil {
		return
	}
	if err := s.sessionMgr.CloseSession(id); err != nil {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	s.sessionMgr.RemoveSession(id)
	writeJSON(w, http.StatusOK, map[string]string{"status": "closed"})
}

func (s *Server) handleRemoteSessionWS(w http.ResponseWriter, r *http.Request) {
	if !s.authorizePrivilegedAction(w, r) {
		return
	}
	sessionID := r.PathValue("id")
	if s.sessionMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "remote sessions not enabled")
		return
	}
	if s.remoteSessionInTenant(w, r, sessionID) == nil {
		return
	}
	remote.BrowserHandler(s.sessionMgr, sessionID)(w, r)
}

func (s *Server) handleAgentSessionWS(w http.ResponseWriter, r *http.Request) {
	sessionID := r.PathValue("id")
	if s.sessionMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "remote sessions not enabled")
		return
	}
	sess := s.remoteSessionInTenant(w, r, sessionID)
	if sess == nil {
		return
	}
	// A token-authenticated agent may only attach to its own sessions.
	if id, ok := tokenAgentID(r); ok {
		if sess.AgentID != id || !s.agentCertMatches(r, sess.AgentID) {
			writeError(w, http.StatusForbidden, "session does not belong to this agent")
			return
		}
	} else if !s.authorizePrivilegedAction(w, r) {
		// Legacy API-key agents use the privileged fallback; viewer sessions
		// must not attach as an agent and inject remote-session frames.
		return
	}
	remote.AgentHandler(s.sessionMgr, sessionID)(w, r)
}

// remoteSessionInTenant prevents IDs from granting access across tenant scopes.
func (s *Server) remoteSessionInTenant(w http.ResponseWriter, r *http.Request, id string) *remote.Session {
	if s.sessionMgr == nil {
		writeError(w, http.StatusServiceUnavailable, "remote sessions not enabled")
		return nil
	}
	sess, err := s.sessionMgr.GetSession(id)
	if err != nil || sess == nil || sess.TenantID != tenantID(r) {
		writeError(w, http.StatusNotFound, "session not found")
		return nil
	}
	return sess
}
