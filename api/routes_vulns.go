package api

import (
	"net/http"

	"github.com/saintzeroday/zds-core/model"
)

func (s *Server) handleListVulnerabilities(w http.ResponseWriter, r *http.Request) {
	vulns, err := s.db.ListKEVVulnerabilities()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list vulnerabilities")
		return
	}
	if vulns == nil {
		vulns = []model.Vulnerability{}
	}

	// Apply pagination.
	limit := clampLimit(r)
	offset := parseOffset(r)
	if offset >= len(vulns) {
		vulns = []model.Vulnerability{}
	} else {
		end := offset + limit
		if end > len(vulns) {
			end = len(vulns)
		}
		vulns = vulns[offset:end]
	}

	writeJSON(w, http.StatusOK, vulns)
}
