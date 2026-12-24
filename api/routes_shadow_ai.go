package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"

	"github.com/saintzeroday/zds-core/shadowai"
)

// Acknowledgement metadata was historically optional; preserve an empty body
// while requiring any supplied document to be bounded and unambiguous.
func decodeShadowAIAcknowledgement(w http.ResponseWriter, r *http.Request, body any) error {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		return err
	}
	if len(bytes.Trim(data, " \t\r\n")) == 0 {
		return nil
	}
	if err := decodeActionJSONBody(bytes.NewReader(data), body); err != nil {
		return err
	}
	return rejectActionAliases(data, []string{"by"})
}

func (s *Server) handleListShadowAIDiscoveries(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	status := r.URL.Query().Get("status")
	category := r.URL.Query().Get("category")
	assetIDStr := r.URL.Query().Get("asset_id")

	var (
		discoveries []shadowai.Discovery
		err         error
	)

	switch {
	case assetIDStr != "":
		assetID, _ := strconv.ParseInt(assetIDStr, 10, 64)
		discoveries, err = s.db.ListShadowAIDiscoveriesByAsset(tid, assetID)
	case status != "":
		discoveries, err = s.db.ListShadowAIDiscoveriesByStatus(tid, status)
	default:
		discoveries, err = s.db.ListShadowAIDiscoveries(tid)
	}

	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list discoveries")
		return
	}

	// Client-side category filter if both status and category specified
	if category != "" && assetIDStr == "" && status == "" {
		var filtered []shadowai.Discovery
		for _, d := range discoveries {
			if d.Category == category {
				filtered = append(filtered, d)
			}
		}
		discoveries = filtered
	}

	writeJSON(w, http.StatusOK, discoveries)
}

func (s *Server) handleGetShadowAIDiscovery(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}

	disc, err := s.db.GetShadowAIDiscovery(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get discovery")
		return
	}
	if disc == nil {
		writeError(w, http.StatusNotFound, "discovery not found")
		return
	}
	writeJSON(w, http.StatusOK, disc)
}

func (s *Server) handleApproveShadowAIDiscovery(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}

	var body struct {
		By string `json:"by"`
	}
	if err := decodeShadowAIAcknowledgement(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	if err := s.db.UpdateShadowAIDiscoveryStatus(id, tenantID(r), shadowai.StatusApproved, body.By); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to approve")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}

func (s *Server) handleBlockShadowAIDiscovery(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}

	var body struct {
		By string `json:"by"`
	}
	if err := decodeShadowAIAcknowledgement(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}

	if err := s.db.UpdateShadowAIDiscoveryStatus(id, tenantID(r), shadowai.StatusUnauthorized, body.By); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to block")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "unauthorized"})
}

func (s *Server) handleShadowAIStats(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	stats, err := s.db.ShadowAIStats(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get stats")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleShadowAIScan(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	detector := shadowai.NewDetector()

	// Seed catalog on first scan
	if err := s.db.SeedShadowAICatalog(shadowai.DefaultCatalog()); err != nil {
		log.Printf("shadow ai: seed catalog: %v", err)
	}

	// Load policies
	policies, err := s.db.ListShadowAIPolicies(tid)
	if err != nil {
		log.Printf("shadow ai: list policies: %v", err)
	}

	// Load all software for tenant
	software, err := s.db.ListSoftwareByTenant(tid)
	if err != nil {
		log.Printf("shadow ai: list software: %v", err)
	}

	// Group software by asset
	byAsset := make(map[int64][]struct {
		sw       []interface{}
		hostname string
		ip       string
	})
	_ = byAsset // we'll scan all software flat

	// Run software matching
	var allDiscoveries []*shadowai.Discovery
	matches := detector.MatchSoftware(software, 0, "", "")
	allDiscoveries = append(allDiscoveries, matches...)

	// Apply policies
	allDiscoveries = detector.ApplyPolicies(allDiscoveries, policies)

	// Upsert all discoveries
	result := &shadowai.ScanResult{}
	for _, disc := range allDiscoveries {
		disc.TenantID = tid
		_, isNew, err := s.db.UpsertShadowAIDiscovery(disc)
		if err != nil {
			log.Printf("shadow ai: upsert discovery: %v", err)
			continue
		}
		if isNew {
			result.NewDiscoveries++
		} else {
			result.UpdatedDiscoveries++
		}
		result.TotalMatches++
	}
	result.Discoveries = allDiscoveries

	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleListShadowAICatalog(w http.ResponseWriter, r *http.Request) {
	catalog, err := s.db.ListShadowAICatalog()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list catalog")
		return
	}
	writeJSON(w, http.StatusOK, catalog)
}

func (s *Server) handleAddShadowAICatalogEntry(w http.ResponseWriter, r *http.Request) {
	var entry shadowai.CatalogEntry
	if err := json.NewDecoder(r.Body).Decode(&entry); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if entry.Name == "" || entry.Category == "" {
		writeError(w, http.StatusBadRequest, "name and category required")
		return
	}

	id, err := s.db.InsertShadowAICatalogEntry(&entry)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to add catalog entry")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]int64{"id": id})
}

func (s *Server) handleListShadowAIPolicies(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	policies, err := s.db.ListShadowAIPolicies(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list policies")
		return
	}
	writeJSON(w, http.StatusOK, policies)
}

func (s *Server) handleCreateShadowAIPolicy(w http.ResponseWriter, r *http.Request) {
	var p shadowai.Policy
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if p.Action == "" {
		writeError(w, http.StatusBadRequest, "action required")
		return
	}
	p.TenantID = 1

	id, err := s.db.InsertShadowAIPolicy(&p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create policy")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]int64{"id": id})
}

func (s *Server) handleDeleteShadowAIPolicy(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := s.db.DeleteShadowAIPolicy(id, tenantID(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete policy")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
