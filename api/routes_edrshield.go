package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/saintzeroday/zds-core/edrshield"
)

func (s *Server) handleShieldStatus(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	total, critical, unacked, err := s.db.ShieldAlertCounts(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get shield alert counts")
		return
	}

	driverCount, err := s.db.CountLOLDrivers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to count loldrivers")
		return
	}

	baselines, err := s.db.ListAgentBaselines(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list baselines")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"total_alerts":     total,
		"critical_alerts":  critical,
		"unacked_alerts":   unacked,
		"loldrivers":       driverCount,
		"agents_baselined": len(baselines),
	})
}

func (s *Server) handleListShieldAlerts(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	severity := r.URL.Query().Get("severity")
	threatType := r.URL.Query().Get("threat_type")
	unacked := r.URL.Query().Get("unacked")

	var (
		alerts []edrshield.ShieldAlert
		err    error
	)

	switch {
	case unacked == "true":
		alerts, err = s.db.ListUnacknowledgedShieldAlerts(tid)
	case severity != "":
		alerts, err = s.db.ListShieldAlertsBySeverity(tid, severity)
	default:
		alerts, err = s.db.ListShieldAlerts(tid)
	}

	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list shield alerts")
		return
	}

	// Filter by threat_type if provided
	if threatType != "" && len(alerts) > 0 {
		var filtered []edrshield.ShieldAlert
		for _, a := range alerts {
			if a.ThreatType == threatType {
				filtered = append(filtered, a)
			}
		}
		alerts = filtered
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"alerts": alerts,
		"total":  len(alerts),
	})
}

func (s *Server) handleGetShieldAlert(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid alert id")
		return
	}

	alert, err := s.db.GetShieldAlert(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get shield alert")
		return
	}
	if alert == nil {
		writeError(w, http.StatusNotFound, "alert not found")
		return
	}

	writeJSON(w, http.StatusOK, alert)
}

func (s *Server) handleAckShieldAlert(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid alert id")
		return
	}

	var body struct {
		AcknowledgedBy string `json:"acknowledged_by"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		body.AcknowledgedBy = "api"
	}
	if body.AcknowledgedBy == "" {
		body.AcknowledgedBy = "api"
	}

	if err := s.db.AcknowledgeShieldAlert(id, body.AcknowledgedBy, tenantID(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to acknowledge alert")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "acknowledged"})
}

func (s *Server) handleListShieldEvents(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	assetID := r.URL.Query().Get("asset_id")
	limitStr := r.URL.Query().Get("limit")
	limit := 100
	if limitStr != "" {
		if v, err := strconv.Atoi(limitStr); err == nil && v > 0 {
			limit = v
		}
	}

	var (
		events []edrshield.ShieldEvent
		err    error
	)

	if assetID != "" {
		events, err = s.db.ListShieldEventsByAsset(tid, assetID, limit)
	} else {
		events, err = s.db.ListShieldEvents(tid, limit)
	}

	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list shield events")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"events": events,
		"total":  len(events),
	})
}

func (s *Server) handleIngestShieldEvent(w http.ResponseWriter, r *http.Request) {
	var evt edrshield.ShieldEvent
	if err := json.NewDecoder(r.Body).Decode(&evt); err != nil {
		writeError(w, http.StatusBadRequest, "invalid event payload")
		return
	}

	if evt.TenantID == 0 {
		evt.TenantID = 1
	}
	if evt.AssetID == "" {
		writeError(w, http.StatusBadRequest, "asset_id required")
		return
	}
	if evt.Category == "" {
		writeError(w, http.StatusBadRequest, "category required")
		return
	}

	id, err := s.db.InsertShieldEvent(&evt)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to insert shield event")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"id":     id,
		"status": "ingested",
	})
}

func (s *Server) handleListShieldBaselines(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	baselines, err := s.db.ListAgentBaselines(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list baselines")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"baselines": baselines,
		"total":     len(baselines),
	})
}

func (s *Server) handleGetShieldBaseline(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	assetID := r.PathValue("id")

	bl, err := s.db.GetAgentBaseline(tid, assetID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get baseline")
		return
	}
	if bl == nil {
		writeError(w, http.StatusNotFound, "baseline not found")
		return
	}

	writeJSON(w, http.StatusOK, bl)
}

func (s *Server) handleListLOLDrivers(w http.ResponseWriter, r *http.Request) {
	limitStr := r.URL.Query().Get("limit")
	limit := 100
	if limitStr != "" {
		if v, err := strconv.Atoi(limitStr); err == nil && v > 0 {
			limit = v
		}
	}

	drivers, err := s.db.ListLOLDrivers(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list loldrivers")
		return
	}

	count, err := s.db.CountLOLDrivers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to count loldrivers")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"drivers": drivers,
		"total":   count,
	})
}

func (s *Server) handleSyncLOLDrivers(w http.ResponseWriter, r *http.Request) {
	data, err := edrshield.FetchLOLDrivers(nil)
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to fetch loldrivers feed")
		return
	}

	drivers, err := edrshield.ParseLOLDrivers(data)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to parse loldrivers feed")
		return
	}

	synced := 0
	for _, d := range drivers {
		if err := s.db.UpsertLOLDriver(&d); err == nil {
			synced++
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"synced": synced,
		"total":  len(drivers),
	})
}

func (s *Server) handleShieldFleetHealth(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	baselines, err := s.db.ListAgentBaselines(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list baselines")
		return
	}

	checks, err := s.db.ListHealthChecks(tid, 50)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list health checks")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"agents":        len(baselines),
		"health_checks": checks,
	})
}
