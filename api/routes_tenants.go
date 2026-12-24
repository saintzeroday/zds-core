package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/saintzeroday/zds-core/model"
)

func (s *Server) handleListTenants(w http.ResponseWriter, r *http.Request) {
	tenants, err := s.db.ListTenants()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list tenants")
		return
	}
	if tenants == nil {
		tenants = []model.Tenant{}
	}
	writeJSON(w, http.StatusOK, tenants)
}

func (s *Server) handleGetTenant(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid tenant id")
		return
	}

	tid := tenantID(r)
	if id != tid {
		writeError(w, http.StatusForbidden, "access denied")
		return
	}

	tenant, err := s.db.GetTenant(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get tenant")
		return
	}
	if tenant == nil {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	writeJSON(w, http.StatusOK, tenant)
}

func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string `json:"name"`
		Slug       string `json:"slug"`
		Frameworks string `json:"frameworks"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if req.Name == "" || req.Slug == "" {
		writeError(w, http.StatusBadRequest, "name and slug are required")
		return
	}
	if len(req.Name) > model.MaxTenantNameLen {
		writeError(w, http.StatusBadRequest, "name must be 128 characters or fewer")
		return
	}
	if !model.ValidTenantSlug(req.Slug) {
		writeError(w, http.StatusBadRequest, "slug must be 1-64 lowercase letters, numbers, or hyphens")
		return
	}

	t := &model.Tenant{
		Name:            req.Name,
		Slug:            req.Slug,
		Frameworks:      req.Frameworks,
		CriticalSLADays: 15,
		HighSLADays:     30,
		MediumSLADays:   90,
		LowSLADays:      180,
	}
	id, err := s.db.InsertTenant(t)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			writeError(w, http.StatusConflict, "tenant slug already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create tenant")
		return
	}
	t.ID = id
	writeJSON(w, http.StatusCreated, t)
}
