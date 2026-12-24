package api

import (
	"net/http"
	"strconv"

	"github.com/saintzeroday/zds-core/edr/wazuh"
)

// handleEDRStatus returns Wazuh manager status + agent overview.
func (s *Server) handleEDRStatus(w http.ResponseWriter, _ *http.Request) {
	if s.wazuhURL == "" {
		writeError(w, http.StatusServiceUnavailable, "edr not configured")
		return
	}

	client := wazuh.NewClient(s.wazuhURL, s.wazuhUser, s.wazuhPassword, s.wazuhInsecure)
	if err := client.Authenticate(); err != nil {
		writeError(w, http.StatusBadGateway, "wazuh authentication failed")
		return
	}

	statuses, err := client.ManagerStatus()
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to get manager status")
		return
	}

	summary, err := client.AgentOverview()
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to get agent summary")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"daemons": statuses,
		"agents":  summary,
	})
}

// handleEDRAgents lists Wazuh agents.
func (s *Server) handleEDRAgents(w http.ResponseWriter, _ *http.Request) {
	if s.wazuhURL == "" {
		writeError(w, http.StatusServiceUnavailable, "edr not configured")
		return
	}

	client := wazuh.NewClient(s.wazuhURL, s.wazuhUser, s.wazuhPassword, s.wazuhInsecure)
	if err := client.Authenticate(); err != nil {
		writeError(w, http.StatusBadGateway, "wazuh authentication failed")
		return
	}

	agents, total, err := client.ListAgents(500, 0)
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to list agents")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"agents": agents,
		"total":  total,
	})
}

// handleEDRAgentVulns returns vulns for a specific Wazuh agent.
func (s *Server) handleEDRAgentVulns(w http.ResponseWriter, r *http.Request) {
	if s.wazuhURL == "" {
		writeError(w, http.StatusServiceUnavailable, "edr not configured")
		return
	}

	agentID := r.PathValue("id")
	if agentID == "" {
		writeError(w, http.StatusBadRequest, "agent id required")
		return
	}

	client := wazuh.NewClient(s.wazuhURL, s.wazuhUser, s.wazuhPassword, s.wazuhInsecure)
	if err := client.Authenticate(); err != nil {
		writeError(w, http.StatusBadGateway, "wazuh authentication failed")
		return
	}

	vulns, total, err := client.ListAgentVulns(agentID, 500, 0)
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to get agent vulnerabilities")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"vulnerabilities": vulns,
		"total":           total,
	})
}

// handleEDRAlerts returns recent alerts from Wazuh.
func (s *Server) handleEDRAlerts(w http.ResponseWriter, r *http.Request) {
	if s.wazuhURL == "" {
		writeError(w, http.StatusServiceUnavailable, "edr not configured")
		return
	}

	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
		}
	}

	client := wazuh.NewClient(s.wazuhURL, s.wazuhUser, s.wazuhPassword, s.wazuhInsecure)
	if err := client.Authenticate(); err != nil {
		writeError(w, http.StatusBadGateway, "wazuh authentication failed")
		return
	}

	alerts, total, err := client.ListAlerts(limit, 0)
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to get alerts")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"alerts": alerts,
		"total":  total,
	})
}

// handleEDRSyncs lists recent sync operations.
func (s *Server) handleEDRSyncs(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
		}
	}

	syncs, err := s.db.ListEDRSyncs(tid, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list syncs")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"syncs": syncs,
		"total": len(syncs),
	})
}
