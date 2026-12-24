package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/saintzeroday/zds-core/cirp"
)

func (s *Server) handleListCIRPPlans(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	plans, err := s.db.ListCIRPPlans(tid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list plans"})
		return
	}
	writeJSON(w, http.StatusOK, plans)
}

func (s *Server) handleCreateCIRPPlan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OrgName  string `json:"org_name"`
		Industry string `json:"industry"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if req.OrgName == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "org_name is required"})
		return
	}

	plan := cirp.GenerateDefaultPlan(req.OrgName, req.Industry)
	tid := tenantID(r)
	id, err := s.db.InsertCIRPPlan(tid, plan.OrgName, plan.Industry,
		plan.Scope, plan.Objectives, plan.ClassificationJSON,
		plan.EscalationJSON, plan.CommunicationJSON, plan.DetectionJSON,
		plan.ContainmentJSON, plan.ToolsJSON, plan.TrainingJSON, plan.RegulatoryJSON)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create plan"})
		return
	}

	created, err := s.db.GetCIRPPlan(id, tid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to retrieve created plan"})
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleGetCIRPPlan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid plan id"})
		return
	}

	tid := tenantID(r)
	plan, err := s.db.GetCIRPPlan(id, tid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "plan not found"})
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func (s *Server) handleUpdateCIRPPlanStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid plan id"})
		return
	}

	var req struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if !cirp.ValidPlanStatus(req.Status) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid status"})
		return
	}

	if err := s.db.UpdateCIRPPlanStatus(id, tenantID(r), req.Status); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update status"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleUpdateCIRPPlanSection(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid plan id"})
		return
	}

	var req struct {
		Section string `json:"section"`
		Value   string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	if err := s.db.UpdateCIRPPlanSection(id, tenantID(r), req.Section, req.Value); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleApproveCIRPPlan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid plan id"})
		return
	}

	var req struct {
		ApprovedBy string `json:"approved_by"`
		ReviewDate string `json:"review_date"` // YYYY-MM-DD
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if req.ApprovedBy == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "approved_by is required"})
		return
	}
	if req.ReviewDate == "" {
		// Default: review in 1 year
		req.ReviewDate = time.Now().AddDate(1, 0, 0).Format("2006-01-02")
	}

	if err := s.db.ApproveCIRPPlan(id, tenantID(r), req.ApprovedBy, req.ReviewDate); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to approve plan"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}

func (s *Server) handleListCIRPContacts(w http.ResponseWriter, r *http.Request) {
	planID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid plan id"})
		return
	}

	// Ownership gate: only the owning tenant may read a plan's contacts.
	if plan, perr := s.db.GetCIRPPlan(planID, tenantID(r)); perr != nil || plan == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "plan not found"})
		return
	}

	contacts, err := s.db.ListCIRPContacts(planID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list contacts"})
		return
	}
	writeJSON(w, http.StatusOK, contacts)
}

func (s *Server) handleAddCIRPContact(w http.ResponseWriter, r *http.Request) {
	planID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid plan id"})
		return
	}

	var req struct {
		Name            string `json:"name"`
		Title           string `json:"title"`
		Role            string `json:"role"`
		Email           string `json:"email"`
		Phone           string `json:"phone"`
		EscalationOrder int    `json:"escalation_order"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if req.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	if !cirp.ValidContactRole(req.Role) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid role"})
		return
	}

	// Ownership gate: refuse to add a contact to a plan owned by another tenant.
	if plan, perr := s.db.GetCIRPPlan(planID, tenantID(r)); perr != nil || plan == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "plan not found"})
		return
	}

	id, err := s.db.InsertCIRPContact(planID, req.Name, req.Title, req.Role, req.Email, req.Phone, req.EscalationOrder)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to add contact"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{"id": id})
}

func (s *Server) handleDeleteCIRPContact(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("contactId"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid contact id"})
		return
	}

	if err := s.db.DeleteCIRPContact(id, tenantID(r)); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete contact"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
