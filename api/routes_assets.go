package api

import (
	"net/http"
	"strconv"

	"github.com/saintzeroday/zds-core/store"
)

func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	ctx := r.URL.Query().Get("context")

	assets, err := s.db.ListAssetSummaries(tid, ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list assets")
		return
	}
	if assets == nil {
		assets = []store.AssetSummaryRow{}
	}

	// Apply pagination.
	limit := clampLimit(r)
	offset := parseOffset(r)
	if offset >= len(assets) {
		assets = []store.AssetSummaryRow{}
	} else {
		end := offset + limit
		if end > len(assets) {
			end = len(assets)
		}
		assets = assets[offset:end]
	}

	writeJSON(w, http.StatusOK, assets)
}

func (s *Server) handleGetAsset(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid asset id")
		return
	}

	asset, err := s.db.GetAsset(id, tenantID(r))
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
