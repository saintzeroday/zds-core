package api

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/intelligence"
)

// intelligenceAccess builds on Core auth, but pins named users to their stored
// tenant. The existing shared operator key retains its selected-tenant behavior.
func (s *Server) intelligenceAccess(w http.ResponseWriter, r *http.Request, write bool) (int64, int64, string, bool) {
	u := userFromContext(r)
	if u == nil {
		writeError(w, 401, "authentication required")
		return 0, 0, "", false
	}
	tenant := tenantID(r)
	if u.ID != 0 {
		tenant = u.TenantID
	}
	if tenant <= 0 {
		writeError(w, 403, "tenant required")
		return 0, 0, "", false
	}
	action := auth.ActionRead
	if write {
		action = auth.ActionCreate
	}
	if !auth.HasPermission(u.Role, auth.ResourceEASM, action) {
		writeError(w, 403, "analyst access required")
		return 0, 0, "", false
	}
	en, err := s.db.EnabledModules(tenant)
	if err != nil {
		writeError(w, 500, "unable to check module access")
		return 0, 0, "", false
	}
	if !en["easm"] {
		writeError(w, 404, "not found")
		return 0, 0, "", false
	}
	if write {
		// Cookie mutations require same-origin requests plus a custom header.
		// Web sessions also require the existing session-bound Core CSRF token.
		if r.Header.Get("X-ZDS-Intelligence") != "snapshot" {
			writeError(w, 403, "snapshot intent required")
			return 0, 0, "", false
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			o, e := url.Parse(origin)
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			}
			if e != nil || o.Host != r.Host || o.Scheme != scheme {
				writeError(w, 403, "origin denied")
				return 0, 0, "", false
			}
		}
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			writeError(w, 403, "origin denied")
			return 0, 0, "", false
		}
		if _, e := r.Cookie("zds_web_session"); e == nil {
			if s.webServer == nil {
				writeError(w, 403, "session unavailable")
				return 0, 0, "", false
			}
			want := s.webServer.CSRFToken(r)
			if want == "" || subtle.ConstantTimeCompare([]byte(want), []byte(r.Header.Get("X-CSRF-Token"))) != 1 {
				writeError(w, 403, "invalid csrf token")
				return 0, 0, "", false
			}
		}
	}
	asset, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || asset <= 0 {
		writeError(w, 400, "invalid asset id")
		return 0, 0, "", false
	}
	actor := "operator"
	if u.ID != 0 {
		actor = "user:" + strconv.FormatInt(u.ID, 10)
	}
	w.Header().Set("Cache-Control", "no-store")
	return tenant, asset, actor, true
}

func intelligenceError(w http.ResponseWriter, err error) {
	status, message := 500, "intelligence storage unavailable"
	switch {
	case errors.Is(err, intelligence.ErrNotFound):
		status, message = 404, "no saved graph for this asset"
	case errors.Is(err, intelligence.ErrInvalid), errors.Is(err, intelligence.ErrProvider):
		status, message = 422, "stored asset evidence cannot be normalized"
	case errors.Is(err, intelligence.ErrBudget):
		status, message = 409, "snapshot or graph limit reached"
	}
	writeError(w, status, message)
}
func (s *Server) handleSnapshotIntelligence(w http.ResponseWriter, r *http.Request) {
	tenant, asset, actor, ok := s.intelligenceAccess(w, r, true)
	if !ok {
		return
	}
	meta, created, err := s.db.SnapshotEASM(r.Context(), tenant, asset, actor)
	if err != nil {
		intelligenceError(w, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"snapshot": meta, "created": created, "external_requests": 0})
}
func (s *Server) handleGetIntelligence(w http.ResponseWriter, r *http.Request) {
	tenant, asset, _, ok := s.intelligenceAccess(w, r, false)
	if !ok {
		return
	}
	g, err := s.db.EASMIntelligence(r.Context(), tenant, asset, r.URL.Query().Get("snapshot"))
	if err != nil {
		intelligenceError(w, err)
		return
	}
	writeJSON(w, 200, g)
}
