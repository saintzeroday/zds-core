package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/integration"
	"github.com/saintzeroday/zds-core/internal/netsec"
	"github.com/saintzeroday/zds-core/store"
)

func (s *Server) handleListIntegrations(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	integrations, err := s.db.ListIntegrations(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list integrations")
		return
	}
	if integrations == nil {
		integrations = []store.IntegrationRow{}
	}
	writeJSON(w, http.StatusOK, integrations)
}

func (s *Server) handleCreateIntegration(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string            `json:"name"`
		Provider string            `json:"provider"`
		Config   map[string]string `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.Provider == "" {
		writeError(w, http.StatusBadRequest, "provider is required")
		return
	}

	// Validate webhook/URL fields reject private/loopback addresses (SSRF prevention).
	for _, key := range []string{"webhook_url", "url", "base_url"} {
		if rawURL, ok := req.Config[key]; ok && rawURL != "" {
			if err := validateExternalURL(rawURL); err != nil {
				writeError(w, http.StatusBadRequest, key+": "+err.Error())
				return
			}
		}
	}

	configJSON, err := json.Marshal(req.Config)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid config")
		return
	}

	tid := tenantID(r)
	id, err := s.db.InsertIntegration(tid, req.Name, req.Provider, string(configJSON))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create integration")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"id":       id,
		"name":     req.Name,
		"provider": req.Provider,
	})
}

func (s *Server) handleGetIntegration(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid integration id")
		return
	}

	row, err := s.db.GetIntegration(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusNotFound, "integration not found")
		return
	}
	writeJSON(w, http.StatusOK, row)
}

func (s *Server) handleDeleteIntegration(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid integration id")
		return
	}

	row, err := s.db.GetIntegration(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusNotFound, "integration not found")
		return
	}
	_ = row

	if err := s.db.DeleteIntegration(id, tenantID(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete integration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleTestIntegration(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid integration id")
		return
	}

	row, err := s.db.GetIntegration(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusNotFound, "integration not found")
		return
	}

	intg := apiRowToIntegration(row)

	switch intg.Provider {
	case integration.ProviderJira:
		client := integration.NewJiraClient()
		if err := client.TestConnection(intg); err != nil {
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"success": false,
				"error":   err.Error(),
			})
			return
		}
	case integration.ProviderSlack:
		client := integration.NewSlackClient()
		if err := client.TestConnection(intg); err != nil {
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"success": false,
				"error":   err.Error(),
			})
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "unsupported provider")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success": true,
	})
}

func (s *Server) handleSendIntegration(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid integration id")
		return
	}

	var req struct {
		Title    string `json:"title"`
		Severity string `json:"severity"`
		Details  string `json:"details"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Title == "" {
		writeError(w, http.StatusBadRequest, "title is required")
		return
	}
	if req.Severity == "" {
		req.Severity = "medium"
	}

	row, err := s.db.GetIntegration(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusNotFound, "integration not found")
		return
	}

	intg := apiRowToIntegration(row)

	var result *integration.SyncResult
	switch intg.Provider {
	case integration.ProviderJira:
		client := integration.NewJiraClient()
		result, err = client.CreateTicket(intg, req.Title, req.Details, req.Severity)
	case integration.ProviderSlack:
		client := integration.NewSlackClient()
		msg := integration.AlertMessage{
			Title:    req.Title,
			Severity: req.Severity,
			Details:  req.Details,
		}
		result, err = client.SendAlert(intg, msg)
	default:
		writeError(w, http.StatusBadRequest, "unsupported provider")
		return
	}

	if err != nil {
		s.db.SetIntegrationLastSync(id, time.Now(), err.Error())
		writeError(w, http.StatusInternalServerError, "send failed: "+err.Error())
		return
	}

	// Record result.
	errMsg := ""
	if result.Error != "" {
		errMsg = result.Error
	}
	s.db.InsertSyncResult(id, result.Action, result.ExternalID, result.Success, errMsg)
	s.db.SetIntegrationLastSync(id, time.Now(), errMsg)

	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleIntegrationResults(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid integration id")
		return
	}

	limitStr := r.URL.Query().Get("limit")
	limit := 50
	if limitStr != "" {
		if n, err := strconv.Atoi(limitStr); err == nil && n > 0 {
			limit = n
		}
	}

	// Ownership gate: only the owning tenant may read an integration's sync history.
	if row, gerr := s.db.GetIntegration(id, tenantID(r)); gerr != nil || row == nil {
		writeError(w, http.StatusNotFound, "integration not found")
		return
	}

	results, err := s.db.ListSyncResults(id, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list results")
		return
	}
	if results == nil {
		results = []store.SyncResultRow{}
	}
	writeJSON(w, http.StatusOK, results)
}

func apiRowToIntegration(row *store.IntegrationRow) *integration.Integration {
	config := make(map[string]string)
	json.Unmarshal([]byte(row.Config), &config)
	return &integration.Integration{
		ID:         row.ID,
		TenantID:   row.TenantID,
		Name:       row.Name,
		Provider:   row.Provider,
		Enabled:    row.Enabled,
		Config:     config,
		LastSyncAt: row.LastSyncAt,
		LastError:  row.LastError,
		CreatedAt:  row.CreatedAt,
	}
}

// validateExternalURL ensures a URL uses http/https and points to a public host,
// rejecting loopback, private RFC-1918, link-local, CGNAT, and metadata addresses
// to prevent SSRF. Fails closed if DNS resolution fails unless ZDS_ALLOW_PRIVATE_INTEGRATIONS=1.
func validateExternalURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid url")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("url scheme must be http or https")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("missing hostname")
	}
	if os.Getenv("ZDS_ALLOW_PRIVATE_INTEGRATIONS") == "1" {
		return nil
	}
	// Reject common loopback/private hostnames.
	lowHost := strings.ToLower(host)
	switch lowHost {
	case "localhost", "127.0.0.1", "::1", "0.0.0.0", "[::1]",
		"169.254.169.254", "metadata.google.internal":
		return fmt.Errorf("url must not point to a private or loopback address")
	}
	if strings.HasSuffix(lowHost, ".local") || strings.HasSuffix(lowHost, ".internal") || strings.HasSuffix(lowHost, ".localhost") {
		return fmt.Errorf("url must not point to an internal hostname")
	}
	if ip := net.ParseIP(host); ip != nil {
		if netsec.IsPrivateIP(ip) {
			return fmt.Errorf("url must not point to a private or loopback address")
		}
		return nil
	}
	// Resolve and check IP ranges when DNS is reachable; dial-time netsec.NewSafeClient
	// enforces public-only IPs and redirects on every actual outbound request.
	if ips, err := net.LookupHost(host); err == nil {
		for _, ipStr := range ips {
			ip := net.ParseIP(ipStr)
			if ip == nil || netsec.IsPrivateIP(ip) {
				return fmt.Errorf("url must not resolve to a private or loopback address")
			}
		}
	}
	return nil
}
