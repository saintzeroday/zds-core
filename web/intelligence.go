package web

import (
	"net/http"
	"strconv"
)

func (s *Server) handleIntelligenceGraph(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	tenant := s.currentTenant(r)
	a, err := s.db.GetExternalAsset(id, tenant)
	if err != nil {
		http.Error(w, "asset unavailable", 500)
		return
	}
	if a == nil {
		// Deleting an inventory row does not erase already captured evidence.
		if _, err = s.db.EASMIntelligence(r.Context(), tenant, id, ""); err != nil {
			http.NotFound(w, r)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err = s.render(w, r, "intelligence.html", map[string]any{"Title": "Asset investigation", "Nav": "easm", "AssetID": id, "CSRFToken": s.CSRFToken(r)}); err != nil {
		http.Error(w, "graph page unavailable", 500)
	}
}
