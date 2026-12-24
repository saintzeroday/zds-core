package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/saintzeroday/zds-core/store"
	"github.com/saintzeroday/zds-core/threatintel"
)

func (s *Server) handleListThreatFeeds(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	feeds, err := s.db.ListThreatFeeds(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list feeds")
		return
	}
	if feeds == nil {
		feeds = []store.ThreatFeedRow{}
	}
	writeJSON(w, http.StatusOK, feeds)
}

func (s *Server) handleAddThreatFeed(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name                string `json:"name"`
		FeedType            string `json:"feed_type"`
		URL                 string `json:"url"`
		Description         string `json:"description"`
		PollIntervalMinutes int    `json:"poll_interval_minutes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.FeedType == "" {
		writeError(w, http.StatusBadRequest, "feed_type is required")
		return
	}
	if req.URL == "" {
		writeError(w, http.StatusBadRequest, "url is required")
		return
	}
	if req.PollIntervalMinutes == 0 {
		req.PollIntervalMinutes = 60
	}

	tid := tenantID(r)
	id, err := s.db.InsertThreatFeed(tid, req.Name, req.FeedType, req.URL, req.Description, req.PollIntervalMinutes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to add feed")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"id":   id,
		"name": req.Name,
	})
}

func (s *Server) handleDeleteThreatFeed(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid feed id")
		return
	}

	feed, err := s.db.GetThreatFeed(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusNotFound, "feed not found")
		return
	}
	_ = feed

	if err := s.db.DeleteThreatFeed(id, tenantID(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete feed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleSearchThreatIOCs(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	iocType := r.URL.Query().Get("type")
	source := r.URL.Query().Get("source")
	severity := r.URL.Query().Get("severity")
	limitStr := r.URL.Query().Get("limit")

	limit := 100
	if limitStr != "" {
		if n, err := strconv.Atoi(limitStr); err == nil && n > 0 {
			limit = n
		}
	}

	iocs, err := s.db.SearchThreatIOCs(tid, iocType, source, severity, true, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to search iocs")
		return
	}
	if iocs == nil {
		iocs = []store.ThreatIOCRow{}
	}
	writeJSON(w, http.StatusOK, iocs)
}

func (s *Server) handleMatchThreatIOC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Type == "" || req.Value == "" {
		writeError(w, http.StatusBadRequest, "type and value are required")
		return
	}

	tid := tenantID(r)
	matcher := threatintel.NewMatcher(s.db)
	matches, err := matcher.Match(tid, req.Type, req.Value)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "match failed")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"matches": matches,
		"count":   len(matches),
	})
}

func (s *Server) handleEnrichThreatIntel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FindingID int64    `json:"finding_id"`
		CVEID     string   `json:"cve_id"`
		AssetIP   string   `json:"asset_ip"`
		Domains   []string `json:"domains"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.FindingID == 0 {
		writeError(w, http.StatusBadRequest, "finding_id is required")
		return
	}

	tid := tenantID(r)
	enricher := threatintel.NewEnricher(s.db)
	result, err := enricher.EnrichFinding(tid, req.FindingID, req.CVEID, req.AssetIP, req.Domains)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "enrichment failed")
		return
	}

	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handlePollThreatFeeds(w http.ResponseWriter, r *http.Request) {
	feeds, err := s.db.ListAllEnabledThreatFeeds()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list enabled feeds")
		return
	}

	poller := threatintel.NewPoller(s.db, nil, 0)
	poller.PollAll(r.Context())

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":       "completed",
		"feeds_polled": len(feeds),
	})
}

func (s *Server) handleThreatIOCStats(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	total, active, byType, err := s.db.ThreatIOCStats(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get stats")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"total":   total,
		"active":  active,
		"by_type": byType,
	})
}
