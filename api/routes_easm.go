package api

import (
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/enrichment"
)

// handleListEASMAssets returns external assets with optional type/risk filters.
func (s *Server) handleListEASMAssets(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	assetType := r.URL.Query().Get("type")
	riskLevel := r.URL.Query().Get("risk")

	var assets []easm.ExternalAsset
	var err error

	switch {
	case assetType != "":
		assets, err = s.db.ListExternalAssetsByType(tid, assetType)
	case riskLevel != "":
		assets, err = s.db.ListExternalAssetsByRisk(tid, riskLevel)
	default:
		assets, err = s.db.ListExternalAssets(tid)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list external assets")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"assets": assets,
		"total":  len(assets),
	})
}

// handleAddEASMAsset creates a new external asset.
func (s *Server) handleAddEASMAsset(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	var asset easm.ExternalAsset
	if err := json.NewDecoder(r.Body).Decode(&asset); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	asset.TenantID = tid
	if asset.Source == "" {
		asset.Source = easm.SourceManual
	}

	id, err := s.db.InsertExternalAsset(&asset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to insert asset")
		return
	}
	asset.ID = id

	writeJSON(w, http.StatusCreated, asset)
}

// handleGetEASMAsset returns a single external asset by ID.
func (s *Server) handleGetEASMAsset(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid asset id")
		return
	}

	asset, err := s.db.GetExternalAsset(id, tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get asset")
		return
	}
	if asset == nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}

	writeJSON(w, http.StatusOK, asset)
}

// handleDeleteEASMAsset deletes an external asset by ID.
func (s *Server) handleDeleteEASMAsset(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid asset id")
		return
	}

	if err := s.db.DeleteExternalAsset(id, tenantID(r)); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete asset")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleScoreEASMAsset scores or rescores an external asset.
func (s *Server) handleScoreEASMAsset(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid asset id")
		return
	}

	tid := tenantID(r)
	asset, err := s.db.GetExternalAsset(id, tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get asset")
		return
	}
	if asset == nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}

	engine := easm.NewEngine()
	engine.ScoreAsset(asset)

	if err := s.db.UpdateExternalAssetRisk(asset.ID, tid, asset.RiskScore, asset.RiskLevel, asset.RiskFactors); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update risk")
		return
	}

	writeJSON(w, http.StatusOK, asset)
}

// handleListEASMCerts returns certificates for a tenant.
func (s *Server) handleListEASMCerts(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	certs, err := s.db.ListCertificates(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list certificates")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"certificates": certs,
		"total":        len(certs),
	})
}

// handleExpiringEASMCerts returns certificates expiring within N days.
func (s *Server) handleExpiringEASMCerts(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	days := 30
	if d := r.URL.Query().Get("days"); d != "" {
		if parsed, err := strconv.Atoi(d); err == nil && parsed > 0 {
			days = parsed
		}
	}

	certs, err := s.db.ExpiringCertificates(tid, days)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list expiring certificates")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"certificates": certs,
		"total":        len(certs),
		"within_days":  days,
	})
}

// handleListEASMSubdomains returns subdomains with optional domain filter.
func (s *Server) handleListEASMSubdomains(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	domain := r.URL.Query().Get("domain")

	var subs []easm.SubdomainRecord
	var err error

	if domain != "" {
		subs, err = s.db.ListSubdomainsByDomain(tid, domain)
	} else {
		subs, err = s.db.ListSubdomains(tid)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list subdomains")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"subdomains": subs,
		"total":      len(subs),
	})
}

// handleEASMDiscover runs full EASM discovery on a domain.
func (s *Server) handleEASMDiscover(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Domain = strings.TrimSpace(req.Domain)
	if req.Domain == "" {
		writeError(w, http.StatusBadRequest, "domain is required")
		return
	}

	tid := tenantID(r)
	engine := easm.NewDiscoveryEngine(s.db, easm.WithTenantID(tid))

	result, err := engine.FullDiscovery(r.Context(), req.Domain)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "discovery failed")
		return
	}

	writeJSON(w, http.StatusOK, result)
}

// handleEASMStats returns attack surface statistics.
func (s *Server) handleEASMStats(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	stats, err := s.db.ExternalAssetStats(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get attack surface stats")
		return
	}

	writeJSON(w, http.StatusOK, stats)
}

// handleEnrichEASMAsset enriches an external asset with Shodan data.
// POST /api/v1/easm/assets/{id}/enrich
//
// Requires SHODAN_API_KEY env var to be set. Only works on assets with a
// public IP address. Caches results to avoid duplicate lookups.
func (s *Server) handleEnrichEASMAsset(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid asset id")
		return
	}

	tid := tenantID(r)
	asset, err := s.db.GetExternalAsset(id, tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get asset")
		return
	}
	if asset == nil {
		writeError(w, http.StatusNotFound, "asset not found")
		return
	}

	apiKey := os.Getenv("SHODAN_API_KEY")
	if apiKey == "" {
		writeError(w, http.StatusServiceUnavailable, "SHODAN_API_KEY not configured")
		return
	}

	enricher, err := enrichment.NewShodanEnricher(map[string]string{
		"api_key": apiKey,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create shodan enricher")
		return
	}

	// Determine the IP to look up.
	ip := asset.IPAddress
	if ip == "" {
		ip = asset.Value
	}
	if ip == "" {
		writeError(w, http.StatusBadRequest, "asset has no ip address to enrich")
		return
	}

	result, err := enricher.LookupHost(r.Context(), ip)
	if err != nil {
		writeError(w, http.StatusBadGateway, "shodan lookup failed")
		return
	}

	// Update asset fields from Shodan data.
	svc := ""
	ver := ""
	if len(result.Services) > 0 {
		// Use the first service with a product name.
		for _, s := range result.Services {
			if s.Product != "" {
				svc = s.Product
				ver = s.Version
				break
			}
		}
	}

	tags := asset.Tags
	tags = appendUniqueTag(tags, "shodan-enriched")
	if len(result.Vulns) > 0 {
		tags = appendUniqueTag(tags, "shodan-vulns-observed")
	}

	// Store raw Shodan JSON.
	rawJSON := ""
	if result.Raw != nil {
		rawJSON = string(result.Raw)
	}

	// Rescore with Shodan context.
	engine := easm.NewEngine()
	if svc != "" && asset.Service == "" {
		asset.Service = svc
	}
	if ver != "" && asset.Version == "" {
		asset.Version = ver
	}
	asset.Tags = tags
	engine.ScoreAsset(asset)

	// Persist enrichment.
	if err := s.db.UpdateExternalAssetShodan(
		asset.ID, tid, svc, ver, rawJSON, tags,
		asset.RiskScore, asset.RiskLevel, asset.RiskFactors,
	); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save enrichment")
		return
	}

	asset.ShodanData = rawJSON

	writeJSON(w, http.StatusOK, map[string]any{
		"asset":     asset,
		"shodan_ip": result.IP,
		"ports":     result.Ports,
		"hostnames": result.Hostnames,
		"org":       result.Org,
		"asn":       result.ASN,
		"os":        result.OS,
		"services":  result.Services,
		"vulns":     result.Vulns,
		"vuln_note": "cves observed by shodan — may be inferred from version/cpe, not confirmed exploitable",
	})
}

func appendUniqueTag(tags []string, tag string) []string {
	for _, t := range tags {
		if t == tag {
			return tags
		}
	}
	return append(tags, tag)
}
