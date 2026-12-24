package api

import (
	"database/sql"
	"net/http"
	"strconv"

	"github.com/saintzeroday/zds-core/model"
)

func (s *Server) handleListM365Results(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)

	results, err := s.db.ListM365ScanResults(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list m365 scan results")
		return
	}
	if results == nil {
		results = []model.M365ScanResult{}
	}
	writeJSON(w, http.StatusOK, results)
}

func (s *Server) handleGetM365Result(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid result id")
		return
	}

	result, err := s.db.GetM365ScanResult(id)
	if err != nil {
		if err == sql.ErrNoRows {
			writeError(w, http.StatusNotFound, "m365 scan result not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to get m365 scan result")
		return
	}

	tid := tenantID(r)
	if result.TenantID != tid {
		writeError(w, http.StatusNotFound, "m365 scan result not found")
		return
	}

	writeJSON(w, http.StatusOK, result)
}
