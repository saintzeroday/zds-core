package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/saintzeroday/zds-core/model"
)

func (s *Server) handleListPatches(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	status := r.URL.Query().Get("status")

	patches, err := s.db.ListPatchEntries(tid, status)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list patches")
		return
	}
	if patches == nil {
		patches = []model.PatchEntry{}
	}
	writeJSON(w, http.StatusOK, patches)
}

func (s *Server) handleGetPatch(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid patch id")
		return
	}

	tid := tenantID(r)
	patch, err := s.db.GetPatchEntry(id, tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get patch")
		return
	}
	if patch == nil {
		writeError(w, http.StatusNotFound, "patch not found")
		return
	}
	writeJSON(w, http.StatusOK, patch)
}

func (s *Server) handleApprovePatch(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid patch id")
		return
	}

	tid := tenantID(r)
	patch, err := s.db.GetPatchEntry(id, tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get patch")
		return
	}
	if patch == nil {
		writeError(w, http.StatusNotFound, "patch not found")
		return
	}

	if err := s.db.ApprovePatch(id, tenantID(r), "api"); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to approve patch")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}

func (s *Server) handlePatchStats(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	stats, err := s.db.GetPatchStats(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get patch stats")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleListPatchPolicies(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	policies, err := s.db.ListPatchPolicies(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list policies")
		return
	}
	if policies == nil {
		policies = []model.PatchPolicy{}
	}
	writeJSON(w, http.StatusOK, policies)
}

func (s *Server) handleCreatePatchPolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name              string `json:"name"`
		Description       string `json:"description"`
		OSFilter          string `json:"os_filter"`
		CategoryFilter    string `json:"category_filter"`
		SeverityFilter    string `json:"severity_filter"`
		AutoApprove       bool   `json:"auto_approve"`
		ApprovalDelayDays int    `json:"approval_delay_days"`
		MaintenanceWindow string `json:"maintenance_window"`
		RebootPolicy      string `json:"reboot_policy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	tid := tenantID(r)
	p := &model.PatchPolicy{
		TenantID:          tid,
		Name:              req.Name,
		Description:       req.Description,
		OSFilter:          req.OSFilter,
		CategoryFilter:    req.CategoryFilter,
		SeverityFilter:    req.SeverityFilter,
		AutoApprove:       req.AutoApprove,
		ApprovalDelayDays: req.ApprovalDelayDays,
		MaintenanceWindow: req.MaintenanceWindow,
		RebootPolicy:      req.RebootPolicy,
		Enabled:           true,
	}
	if p.OSFilter == "" {
		p.OSFilter = "all"
	}
	if p.CategoryFilter == "" {
		p.CategoryFilter = "all"
	}
	if p.SeverityFilter == "" {
		p.SeverityFilter = "all"
	}
	if p.RebootPolicy == "" {
		p.RebootPolicy = "if_required"
	}

	id, err := s.db.InsertPatchPolicy(p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create policy")
		return
	}
	p.ID = id
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) handleListPatchDeployments(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	var patchID int64
	if pidStr := r.URL.Query().Get("patch_id"); pidStr != "" {
		pid, err := strconv.ParseInt(pidStr, 10, 64)
		if err == nil {
			patchID = pid
		}
	}

	deployments, err := s.db.ListPatchDeployments(tid, patchID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list deployments")
		return
	}
	if deployments == nil {
		deployments = []model.PatchDeployment{}
	}
	writeJSON(w, http.StatusOK, deployments)
}

func (s *Server) handleCreatePatchDeployment(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PatchID int64  `json:"patch_id"`
		AssetID int64  `json:"asset_id"`
		AgentID string `json:"agent_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.PatchID == 0 || req.AssetID == 0 {
		writeError(w, http.StatusBadRequest, "patch_id and asset_id are required")
		return
	}

	tid := tenantID(r)
	d := &model.PatchDeployment{
		TenantID: tid,
		PatchID:  req.PatchID,
		AssetID:  req.AssetID,
		AgentID:  req.AgentID,
		Status:   "pending",
	}

	id, err := s.db.InsertPatchDeployment(d)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create deployment")
		return
	}
	d.ID = id
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) handleUpdateDeploymentStatus(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid deployment id")
		return
	}

	var req struct {
		Status   string `json:"status"`
		ErrorMsg string `json:"error_msg"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Status == "" {
		writeError(w, http.StatusBadRequest, "status is required")
		return
	}

	if err := s.db.UpdateDeploymentStatus(id, tenantID(r), req.Status, req.ErrorMsg); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update deployment status")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": req.Status})
}
