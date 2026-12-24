package api

import (
	"net/http"
	"strconv"

	"github.com/saintzeroday/zds-core/store"
)

const (
	defaultPageLimit = 100
	maxPageLimit     = 1000
)

// clampLimit parses a "limit" query parameter and clamps it to [1, maxPageLimit].
// Returns defaultPageLimit if not specified or invalid.
func clampLimit(r *http.Request) int {
	s := r.URL.Query().Get("limit")
	if s == "" {
		return defaultPageLimit
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return defaultPageLimit
	}
	if n > maxPageLimit {
		return maxPageLimit
	}
	return n
}

// parseOffset parses an "offset" query parameter. Returns 0 if not specified.
func parseOffset(r *http.Request) int {
	s := r.URL.Query().Get("offset")
	if s == "" {
		return 0
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	q := r.URL.Query()
	ctx := q.Get("context")
	severity := q.Get("severity")
	assetIP := q.Get("asset_ip")
	state := q.Get("state")

	findings, err := s.db.ListFindingsFiltered(tid, ctx, severity, assetIP, state)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list findings")
		return
	}
	if findings == nil {
		findings = []store.FindingRow{}
	}

	// Apply pagination.
	limit := clampLimit(r)
	offset := parseOffset(r)
	if offset >= len(findings) {
		findings = []store.FindingRow{}
	} else {
		end := offset + limit
		if end > len(findings) {
			end = len(findings)
		}
		findings = findings[offset:end]
	}

	writeJSON(w, http.StatusOK, findings)
}
