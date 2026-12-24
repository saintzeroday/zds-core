package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/saintzeroday/zds-core/connector/malcolm"
)

func (s *Server) handleMalcolm(w http.ResponseWriter, r *http.Request) {
	s.renderMalcolm(w, r, "", http.StatusOK)
}

func (s *Server) renderMalcolm(w http.ResponseWriter, r *http.Request, problem string, status int) {
	tenant := s.currentTenant(r)
	assets, err := s.db.ListAssetSummaries(tenant, "")
	if err != nil {
		http.Error(w, "cannot load selected customer assets", 500)
		return
	}
	batches, err := s.db.ListMalcolmBatches(tenant)
	if err != nil {
		http.Error(w, "cannot load Malcolm evidence", 500)
		return
	}
	data := map[string]interface{}{"Title": "Malcolm", "Nav": "malcolm", "Assets": assets, "Batches": batches, "Problem": problem, "MalcolmTenantID": tenant, "From": time.Now().UTC().Add(-time.Hour).Format(time.RFC3339), "To": time.Now().UTC().Format(time.RFC3339)}
	data["Direction"] = "destination"
	_, managerErr := verifiedMalcolmManager()
	data["RuntimeAvailable"] = managerErr == nil
	data["RuntimeJob"] = s.malcolmRuntimeSnapshotFor(r)
	data["SelectedAssetID"] = int64(0)
	if r.FormValue("direction") == "source" {
		data["Direction"] = "source"
	}
	for name, key := range map[string]string{"from": "From", "to": "To"} {
		value := r.FormValue(name)
		if len(value) <= 40 {
			if parsed, err := time.Parse(time.RFC3339, value); err == nil {
				data[key] = parsed.UTC().Format(time.RFC3339)
			}
		}
	}
	if selected, err := strconv.ParseInt(r.FormValue("asset_id"), 10, 64); err == nil {
		for _, asset := range assets {
			if asset.AssetID == selected {
				data["SelectedAssetID"] = selected
				break
			}
		}
	}
	if id, e := strconv.ParseInt(r.URL.Query().Get("batch"), 10, 64); e == nil && id > 0 {
		batch, e := s.db.GetMalcolmBatch(id, tenant)
		if e != nil {
			http.Error(w, "cannot verify stored Malcolm evidence", 500)
			return
		}
		if batch != nil {
			data["SelectedBatch"] = batch
			if data["SelectedAssetID"] == int64(0) {
				data["SelectedAssetID"] = batch.AssetID
			}
			parsed, e := malcolm.Parse(batch.Envelope)
			if e != nil {
				http.Error(w, "cannot parse stored Malcolm evidence", 500)
				return
			}
			data["Documents"] = parsed.Documents
		}
	}
	client, err := malcolm.FromEnv()
	if err == nil {
		defer client.Close()
		data["MalcolmURL"] = client.URL()
		data["Configured"] = true
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		health, e := client.Status(ctx)
		cancel()
		data["Connected"] = e == nil
		data["Health"] = health
		if e != nil {
			data["ConnectionProblem"] = e.Error()
		}
	} else if !errors.Is(err, malcolm.ErrNotConfigured) {
		data["ConnectionProblem"] = err.Error()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err = s.render(w, r, "malcolm.html", data); err != nil {
		log.Printf("malcolm: page render failed")
	}
}

// Local-host data acquisition follows the CALDERA boundary. A Core API key by
// itself cannot make Core read a local service or bind evidence to a customer.
func (s *Server) authorizeMalcolmImport(r *http.Request) bool {
	c, e := r.Cookie("zds_web_session")
	if s.apiKey == "" || e != nil || !s.ValidateSession(c.Value) || !s.checkCSRF(r) {
		return false
	}
	peer, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil || net.ParseIP(peer) == nil || !net.ParseIP(peer).IsLoopback() {
		return false
	}
	host, _, e := net.SplitHostPort(r.Host)
	if e != nil || (host != "127.0.0.1" && host != "::1" && host != "localhost") {
		return false
	}
	origin, e := url.Parse(r.Header.Get("Origin"))
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return e == nil && origin.Scheme == scheme && origin.Host == r.Host && origin.User == nil && origin.Path == "" && origin.RawQuery == "" && origin.Fragment == ""
}

func (s *Server) handleMalcolmImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, malcolm.MaxBytes+(1<<20))
	if r.URL.Path == "/malcolm/import" {
		if err := r.ParseMultipartForm(malcolm.MaxBytes + (1 << 20)); err != nil {
			http.Error(w, "upload must be a Malcolm JSON export of at most 8 MiB", http.StatusBadRequest)
			return
		}
		defer r.MultipartForm.RemoveAll()
	} else if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid Malcolm request", 400)
		return
	}
	if !s.authorizeMalcolmImport(r) {
		http.Error(w, "a signed-in local browser and same-origin CSRF token are required", http.StatusForbidden)
		return
	}
	tenant := s.currentTenant(r)
	selected, e := strconv.ParseInt(r.FormValue("tenant_id"), 10, 64)
	if e != nil || selected != tenant {
		http.Error(w, "customer selection changed; refresh the Malcolm page", 409)
		return
	}
	asset, e := strconv.ParseInt(r.FormValue("asset_id"), 10, 64)
	if e != nil || asset <= 0 {
		http.Error(w, "choose an existing asset", 400)
		return
	}
	owned, e := s.db.GetAsset(asset, tenant)
	if e != nil {
		http.Error(w, "cannot load selected asset", 500)
		return
	}
	if owned == nil {
		http.Error(w, "asset not found in selected customer", 404)
		return
	}
	var input []byte
	if r.URL.Path == "/malcolm/sync" {
		client, e := malcolm.FromEnv()
		if e != nil {
			s.renderMalcolm(w, r, e.Error(), 400)
			return
		}
		defer client.Close()
		input, e = client.Lookup(r.Context(), owned.IPAddress, r.FormValue("direction"), r.FormValue("from"), r.FormValue("to"))
		if e != nil {
			s.renderMalcolm(w, r, e.Error(), http.StatusBadGateway)
			return
		}
	} else {
		file, _, err := r.FormFile("export")
		if err != nil {
			http.Error(w, "choose a Malcolm document-lookup JSON export", 400)
			return
		}
		defer file.Close()
		input, e = io.ReadAll(io.LimitReader(file, malcolm.MaxBytes+1))
		if e != nil || len(input) > malcolm.MaxBytes {
			http.Error(w, "cannot read export or export exceeds 8 MiB", 400)
			return
		}
	}
	result, e := s.db.ImportMalcolm(tenant, asset, input)
	if e != nil {
		s.renderMalcolm(w, r, e.Error(), http.StatusBadRequest)
		return
	}
	query := url.Values{"batch": {strconv.FormatInt(result.BatchID, 10)}}
	if r.URL.Path == "/malcolm/sync" {
		query.Set("asset_id", strconv.FormatInt(asset, 10))
		for _, field := range []string{"direction", "from", "to"} {
			query.Set(field, r.FormValue(field))
		}
	}
	http.Redirect(w, r, "/malcolm?"+query.Encode(), http.StatusSeeOther)
}

func (s *Server) handleMalcolmExport(w http.ResponseWriter, r *http.Request) {
	id, e := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if e != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	b, e := s.db.GetMalcolmBatch(id, s.currentTenant(r))
	if e != nil {
		http.Error(w, "stored evidence could not be verified", 500)
		return
	}
	if b == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=malcolm-%d.json", id))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Content-SHA256", b.ReportSHA256)
	w.Write(b.Envelope)
}
