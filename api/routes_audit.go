package api

import (
	"net/http"
	"strconv"

	"github.com/saintzeroday/zds-core/auditlog"
)

// handleListAuditEvents returns audit events filtered by query params.
func (s *Server) handleListAuditEvents(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	user := r.URL.Query().Get("user")
	action := r.URL.Query().Get("action")

	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
		}
	}

	var events []interface{}
	var err error

	switch {
	case user != "":
		rows, e := s.db.ListAuditEventsByUser(tid, user, limit)
		err = e
		for _, r := range rows {
			events = append(events, r)
		}
	case action != "":
		rows, e := s.db.ListAuditEventsByAction(tid, action, limit)
		err = e
		for _, r := range rows {
			events = append(events, r)
		}
	default:
		rows, e := s.db.ListAuditEvents(tid, limit)
		err = e
		for _, r := range rows {
			events = append(events, r)
		}
	}

	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list audit events")
		return
	}

	if events == nil {
		events = []interface{}{}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"events": events,
		"total":  len(events),
	})
}

// handleAuditSummary returns aggregate audit event statistics.
func (s *Server) handleAuditSummary(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	logger := auditlog.NewLogger(s.db)
	summary, err := logger.Summary(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get audit summary")
		return
	}

	writeJSON(w, http.StatusOK, summary)
}
