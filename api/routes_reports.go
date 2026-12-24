package api

import (
	"net/http"

	"github.com/saintzeroday/zds-core/model"
)

func (s *Server) handleReportSummary(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	severity, err := s.db.CountFindingsBySeverity(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to count findings")
		return
	}

	internal, external, err := s.db.CountAssetsByContext(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to count assets")
		return
	}

	topAssets, err := s.db.TopAssetsByFindings(tid, 10)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get top assets")
		return
	}

	compliance, err := s.db.GetComplianceStats(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get compliance stats")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"findings":   severity,
		"assets":     map[string]int{"internal": internal, "external": external},
		"top_assets": topAssets,
		"compliance": compliance,
	})
}

func (s *Server) handleReportCompliance(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	stats, err := s.db.GetComplianceStats(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get compliance stats")
		return
	}

	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleReportBreaches(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	breaches, err := s.db.ListSLABreaches(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list sla breaches")
		return
	}
	if breaches == nil {
		breaches = []model.SLABreach{}
	}

	writeJSON(w, http.StatusOK, breaches)
}
