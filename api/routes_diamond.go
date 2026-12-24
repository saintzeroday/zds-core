package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/saintzeroday/zds-core/diamond"
	"github.com/saintzeroday/zds-core/store"
)

func (s *Server) handleListDiamondEvents(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	threadStr := r.URL.Query().Get("thread")
	phase := r.URL.Query().Get("phase")
	adversary := r.URL.Query().Get("adversary")

	var events []store.DiamondEventRow
	var err error

	switch {
	case threadStr != "":
		threadID, _ := strconv.ParseInt(threadStr, 10, 64)
		events, err = s.db.ListDiamondEventsByThread(threadID, tenantID(r))
	case phase != "":
		events, err = s.db.ListDiamondEventsByPhase(tid, phase)
	case adversary != "":
		events, err = s.db.ListDiamondEventsByAdversary(tid, adversary)
	default:
		events, err = s.db.ListDiamondEvents(tid, 100)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list diamond events")
		return
	}
	if events == nil {
		events = []store.DiamondEventRow{}
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) handleCreateDiamondEvent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ThreadID       int64    `json:"thread_id"`
		Phase          string   `json:"phase"`
		Adversary      string   `json:"adversary"`
		Infrastructure string   `json:"infrastructure"`
		Capability     string   `json:"capability"`
		Victim         string   `json:"victim"`
		TechniqueIDs   []string `json:"technique_ids"`
		SourceType     string   `json:"source_type"`
		SourceID       int64    `json:"source_id"`
		Confidence     float64  `json:"confidence"`
		Notes          string   `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Phase == "" {
		writeError(w, http.StatusBadRequest, "phase is required")
		return
	}

	tid := tenantID(r)
	techJSON := diamond.MarshalTechniqueIDs(req.TechniqueIDs)

	if req.Adversary == "" {
		req.Adversary = "unknown"
	}
	if req.Confidence == 0 {
		req.Confidence = 0.5
	}
	if req.SourceType == "" {
		req.SourceType = "manual"
	}

	id, err := s.db.InsertDiamondEvent(
		tid, req.ThreadID, time.Now(), req.Phase, req.Adversary,
		req.Infrastructure, req.Capability, req.Victim, techJSON,
		req.SourceType, req.SourceID, req.Confidence, req.Notes, "analyst",
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create diamond event")
		return
	}

	if req.ThreadID > 0 {
		_ = s.db.UpdateThreadTimestamps(req.ThreadID, tenantID(r))
	}

	writeJSON(w, http.StatusCreated, map[string]int64{"id": id})
}

func (s *Server) handleGetDiamondEvent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid event id")
		return
	}
	event, err := s.db.GetDiamondEvent(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get event")
		return
	}
	if event == nil {
		writeError(w, http.StatusNotFound, "event not found")
		return
	}
	writeJSON(w, http.StatusOK, event)
}

func (s *Server) handleListDiamondThreads(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	status := r.URL.Query().Get("status")

	var threads []store.ActivityThreadRow
	var err error

	if status == "active" {
		threads, err = s.db.ListActiveThreads(tid)
	} else {
		threads, err = s.db.ListActivityThreads(tid)
		if status != "" {
			var filtered []store.ActivityThreadRow
			for _, th := range threads {
				if th.Status == status {
					filtered = append(filtered, th)
				}
			}
			threads = filtered
		}
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list threads")
		return
	}
	if threads == nil {
		threads = []store.ActivityThreadRow{}
	}
	writeJSON(w, http.StatusOK, threads)
}

func (s *Server) handleCreateDiamondThread(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		Adversary string `json:"adversary"`
		Campaign  string `json:"campaign"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if req.Adversary == "" {
		req.Adversary = "unknown"
	}

	tid := tenantID(r)
	id, err := s.db.InsertActivityThread(tid, req.Name, req.Adversary, req.Campaign)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create thread")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]int64{"id": id})
}

func (s *Server) handleGetDiamondThread(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid thread id")
		return
	}
	thread, err := s.db.GetActivityThread(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get thread")
		return
	}
	if thread == nil {
		writeError(w, http.StatusNotFound, "thread not found")
		return
	}

	// Include events.
	events, _ := s.db.ListDiamondEventsByThread(id, tenantID(r))
	if events == nil {
		events = []store.DiamondEventRow{}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"thread": thread,
		"events": events,
	})
}

func (s *Server) handleListDiamondThreadEvents(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid thread id")
		return
	}
	events, err := s.db.ListDiamondEventsByThread(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list thread events")
		return
	}
	if events == nil {
		events = []store.DiamondEventRow{}
	}
	writeJSON(w, http.StatusOK, events)
}

func (s *Server) handleUpdateDiamondThreadStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid thread id")
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if !diamond.ValidThreadStatus(req.Status) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid status: %s", req.Status))
		return
	}
	if err := s.db.UpdateThreadStatus(id, req.Status, tenantID(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update status")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) handleLinkDiamondIncident(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid thread id")
		return
	}
	var req struct {
		IncidentID int64 `json:"incident_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.IncidentID == 0 {
		writeError(w, http.StatusBadRequest, "incident_id is required")
		return
	}
	if err := s.db.LinkIncidentToThread(id, req.IncidentID, tenantID(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to link incident")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "linked"})
}

func (s *Server) handleDiamondCoverage(w http.ResponseWriter, r *http.Request) {
	entries := diamond.AllDetectableTechniques()
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleDiamondBuild(w http.ResponseWriter, r *http.Request) {
	// This is a simplified version — the full build logic is in the CLI command.
	writeJSON(w, http.StatusOK, map[string]string{"status": "use the CLI command 'diamond build' for full auto-build"})
}
