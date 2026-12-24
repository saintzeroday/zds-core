package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"

	"github.com/saintzeroday/zds-core/itdr"
)

// handleListITDRAlerts returns identity alerts with optional filters.
func (s *Server) handleListITDRAlerts(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	userID := r.URL.Query().Get("user")
	severity := r.URL.Query().Get("severity")
	unack := r.URL.Query().Get("unacknowledged")

	var alerts []itdr.IdentityAlert
	var err error

	switch {
	case unack == "true" || unack == "1":
		alerts, err = s.db.ListUnacknowledgedAlerts(tid)
	case userID != "":
		alerts, err = s.db.ListIdentityAlertsByUser(tid, userID)
	case severity != "":
		alerts, err = s.db.ListIdentityAlertsBySeverity(tid, severity)
	default:
		alerts, err = s.db.ListIdentityAlerts(tid)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list alerts")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"alerts": alerts,
		"total":  len(alerts),
	})
}

// handleGetITDRAlert returns a single identity alert by ID.
func (s *Server) handleGetITDRAlert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid alert id")
		return
	}

	alert, err := s.db.GetIdentityAlert(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get alert")
		return
	}
	if alert == nil {
		writeError(w, http.StatusNotFound, "alert not found")
		return
	}

	writeJSON(w, http.StatusOK, alert)
}

// handleAcknowledgeITDRAlert marks an alert as acknowledged.
func (s *Server) handleAcknowledgeITDRAlert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid alert id")
		return
	}

	var body struct {
		By string `json:"by"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if body.By == "" {
		writeError(w, http.StatusBadRequest, "acknowledged_by is required")
		return
	}

	alert, err := s.db.GetIdentityAlert(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get alert")
		return
	}
	if alert == nil {
		writeError(w, http.StatusNotFound, "alert not found")
		return
	}

	if err := s.db.AcknowledgeIdentityAlert(id, body.By, tenantID(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to acknowledge alert")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "acknowledged"})
}

// handleListITDREvents returns identity events with optional filters.
func (s *Server) handleListITDREvents(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	userID := r.URL.Query().Get("user")

	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
		}
	}

	var events []itdr.IdentityEvent
	var err error

	if userID != "" {
		events, err = s.db.ListIdentityEventsByUser(tid, userID, limit)
	} else {
		events, err = s.db.ListIdentityEventsLimited(tid, limit)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list events")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"events": events,
		"total":  len(events),
	})
}

// handleRecordITDREvent records a new identity event (for agent submission).
func (s *Server) handleRecordITDREvent(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	var evt itdr.IdentityEvent
	if err := json.NewDecoder(r.Body).Decode(&evt); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	evt.TenantID = tid

	id, err := s.db.InsertIdentityEvent(&evt)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to record event")
		return
	}
	evt.ID = id

	// Run the event through the identity-threat detector and persist any alert it
	// raises (impossible travel, credential spray, brute force, privilege
	// escalation, ...). Without this, events were stored but never analyzed, so no
	// ITDR alert was ever generated.
	var alert *itdr.IdentityAlert
	if s.itdrDetector != nil {
		if a := s.itdrDetector.RecordEvent(&evt); a != nil {
			if alertID, aerr := s.db.InsertIdentityAlert(a); aerr != nil {
				log.Printf("itdr: failed to persist alert for user %s: %v", evt.UserID, aerr)
			} else {
				a.ID = alertID
			}
			alert = a
		}
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"event": evt,
		"alert": alert,
	})
}

// handleGetITDRBaseline returns the behavior baseline for a user.
func (s *Server) handleGetITDRBaseline(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	userID := r.PathValue("user")
	if userID == "" {
		writeError(w, http.StatusBadRequest, "user id required")
		return
	}

	bl, err := s.db.GetIdentityBaseline(tid, userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get baseline")
		return
	}
	if bl == nil {
		writeError(w, http.StatusNotFound, "no baseline for user")
		return
	}

	writeJSON(w, http.StatusOK, bl)
}

// handleAssessITDRRisk computes a risk score for a user based on recent alerts.
func (s *Server) handleAssessITDRRisk(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	userID := r.PathValue("user")
	if userID == "" {
		writeError(w, http.StatusBadRequest, "user id required")
		return
	}

	// Get recent alerts to compute risk
	alerts, err := s.db.ListIdentityAlertsByUser(tid, userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get alerts")
		return
	}

	score := 0.0
	for _, a := range alerts {
		if !a.Acknowledged {
			score += a.RiskScore
		}
	}
	if score > 100 {
		score = 100
	}

	riskLevel := "low"
	switch {
	case score >= 80:
		riskLevel = "critical"
	case score >= 60:
		riskLevel = "high"
	case score >= 40:
		riskLevel = "medium"
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"user_id":       userID,
		"risk_score":    score,
		"risk_level":    riskLevel,
		"active_alerts": len(alerts),
	})
}
