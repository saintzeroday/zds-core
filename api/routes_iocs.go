package api

import (
	"net/http"

	"github.com/saintzeroday/zds-core/model"
)

func (s *Server) handleListIOCs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	iocType := q.Get("type")
	source := q.Get("source")
	search := q.Get("search")

	var iocs []model.IOC
	var err error

	switch {
	case search != "":
		iocs, err = s.db.SearchIOCs(search)
	case iocType != "":
		iocs, err = s.db.ListIOCsByType(iocType)
	case source != "":
		iocs, err = s.db.ListIOCsBySource(source)
	default:
		// No filter — return all by listing each type
		for _, t := range []string{"ip", "domain", "hash", "url"} {
			batch, e := s.db.ListIOCsByType(t)
			if e != nil {
				err = e
				break
			}
			iocs = append(iocs, batch...)
		}
	}

	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list iocs")
		return
	}
	if iocs == nil {
		iocs = []model.IOC{}
	}

	// Apply pagination.
	limit := clampLimit(r)
	offset := parseOffset(r)
	if offset >= len(iocs) {
		iocs = []model.IOC{}
	} else {
		end := offset + limit
		if end > len(iocs) {
			end = len(iocs)
		}
		iocs = iocs[offset:end]
	}

	writeJSON(w, http.StatusOK, iocs)
}
