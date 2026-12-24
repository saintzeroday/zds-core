package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/saintzeroday/zds-core/incident"
	"github.com/saintzeroday/zds-core/notify"
	"github.com/saintzeroday/zds-core/store"
)

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	status := r.URL.Query().Get("status")
	severity := r.URL.Query().Get("severity")

	var incidents []store.IncidentRow
	var err error

	if status != "" {
		incidents, err = s.db.ListIncidentsByStatus(tid, status)
	} else {
		incidents, err = s.db.ListIncidents(tid)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list incidents")
		return
	}

	// Filter by severity if specified.
	if severity != "" {
		var filtered []store.IncidentRow
		for _, inc := range incidents {
			if inc.Severity == severity {
				filtered = append(filtered, inc)
			}
		}
		incidents = filtered
	}

	if incidents == nil {
		incidents = []store.IncidentRow{}
	}
	writeJSON(w, http.StatusOK, incidents)
}

func (s *Server) handleCreateIncident(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Title       string `json:"title"`
		Description string `json:"description"`
		Severity    string `json:"severity"`
		Category    string `json:"category"`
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
		writeError(w, http.StatusBadRequest, "severity is required")
		return
	}
	if req.Category == "" {
		writeError(w, http.StatusBadRequest, "category is required")
		return
	}
	if !incident.ValidCategory(req.Category) {
		writeError(w, http.StatusBadRequest, "invalid category")
		return
	}

	tid := tenantID(r)
	id, err := s.db.InsertIncident(tid, req.Title, req.Description, req.Severity, req.Category)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create incident")
		return
	}

	// Record in timeline.
	_, _ = s.db.InsertTimelineEntry(id, "api", "created", "incident created: "+req.Title)

	inc, err := s.db.GetIncident(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get created incident")
		return
	}
	writeJSON(w, http.StatusCreated, inc)
}

func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid incident id")
		return
	}

	inc, err := s.db.GetIncident(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get incident")
		return
	}
	if inc == nil {
		writeError(w, http.StatusNotFound, "incident not found")
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

func (s *Server) handleUpdateIncidentStatus(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid incident id")
		return
	}

	var req struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Status == "" {
		writeError(w, http.StatusBadRequest, "status is required")
		return
	}
	if !incident.ValidStatus(req.Status) {
		writeError(w, http.StatusBadRequest, "invalid status")
		return
	}

	inc, err := s.db.GetIncident(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get incident")
		return
	}
	if inc == nil {
		writeError(w, http.StatusNotFound, "incident not found")
		return
	}

	if !incident.ValidTransition(inc.Status, req.Status) {
		writeError(w, http.StatusBadRequest, "invalid status transition from "+inc.Status+" to "+req.Status)
		return
	}

	if err := s.db.UpdateIncidentStatus(id, tenantID(r), req.Status); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update incident status")
		return
	}

	// Record in timeline.
	_, _ = s.db.InsertTimelineEntry(id, "api", "status_change", "status changed from "+inc.Status+" to "+req.Status)

	// Send notification on resolved or closed.
	if s.notifier != nil && (req.Status == "resolved" || req.Status == "closed") {
		alert := notify.Alert{
			Title:     fmt.Sprintf("[Incident #%d] Status changed to %s", id, req.Status),
			Message:   inc.Title,
			Severity:  inc.Severity,
			Source:    "incident",
			Timestamp: time.Now(),
			Fields: map[string]string{
				"previous_status": inc.Status,
				"new_status":      req.Status,
			},
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := s.notifier.Send(ctx, alert); err != nil {
			log.Printf("[notify] incident %d status change notification failed: %v", id, err)
		}
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": req.Status})
}

func (s *Server) handleLinkIncidentFinding(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid incident id")
		return
	}

	var req struct {
		FindingID int64 `json:"finding_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.FindingID == 0 {
		writeError(w, http.StatusBadRequest, "finding_id is required")
		return
	}

	inc, err := s.db.GetIncident(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get incident")
		return
	}
	if inc == nil {
		writeError(w, http.StatusNotFound, "incident not found")
		return
	}

	// The linked finding must belong to the same tenant — don't let a foreign
	// finding id be attached to this customer's incident.
	if f, ferr := s.db.GetFinding(req.FindingID, tenantID(r)); ferr != nil || f == nil {
		writeError(w, http.StatusNotFound, "finding not found")
		return
	}

	if err := s.db.AddIncidentFinding(id, req.FindingID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to link finding")
		return
	}

	// Record in timeline.
	_, _ = s.db.InsertTimelineEntry(id, "api", "finding_linked", "linked finding "+strconv.FormatInt(req.FindingID, 10))

	writeJSON(w, http.StatusOK, map[string]string{"status": "linked"})
}

func (s *Server) handleGetIncidentTimeline(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid incident id")
		return
	}

	inc, err := s.db.GetIncident(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get incident")
		return
	}
	if inc == nil {
		writeError(w, http.StatusNotFound, "incident not found")
		return
	}

	entries, err := s.db.ListTimelineEntries(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list timeline")
		return
	}
	if entries == nil {
		entries = []store.TimelineEntryRow{}
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleListPlaybooks(w http.ResponseWriter, _ *http.Request) {
	playbooks := incident.DefaultPlaybooks()
	writeJSON(w, http.StatusOK, playbooks)
}
