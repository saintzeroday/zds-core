package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/saintzeroday/zds-core/auth"
	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/export"
	"github.com/saintzeroday/zds-core/notify"
	"github.com/saintzeroday/zds-core/shadowbuilder"
	"github.com/saintzeroday/zds-core/store"
)

// easmCTLookup adapts easm's certificate-transparency query to the
// shadowbuilder.CTLookup signature so the external scanner reuses it.
func easmCTLookup(ctx context.Context, domain string) ([]string, error) {
	eng := easm.NewDiscoveryEngine(nil)
	subs, err := eng.CheckCertTransparency(ctx, domain)
	if err != nil {
		return nil, err
	}
	hosts := make([]string, 0, len(subs))
	for _, s := range subs {
		hosts = append(hosts, s.Subdomain)
	}
	return hosts, nil
}

// isReviewer reports whether the request's user may see all apps (reviewer) vs.
// only their own (builder). Admin and analyst are reviewers; everyone else sees
// just what they submitted/own. When auth is disabled, treat as reviewer.
func isReviewer(r *http.Request) bool {
	u := userFromContext(r)
	if u == nil {
		return true
	}
	return u.Role == auth.RoleAdmin || u.Role == auth.RoleAnalyst
}

func requestEmail(r *http.Request) string {
	if u := userFromContext(r); u != nil {
		return u.Email
	}
	return ""
}

// runExternalScan executes a scoped external discovery, upserts results into the
// shared store, re-correlates the tenant set, and alerts on high/critical drift.
// It is shared by the HTTP trigger and the continuous scheduler.
func (s *Server) runExternalScan(ctx context.Context, tid int64, scope shadowbuilder.Scope) (shadowbuilder.DiffResult, error) {
	weights, err := s.db.GetShadowBuilderRiskWeights(tid)
	if err != nil {
		return shadowbuilder.DiffResult{}, err
	}

	// Snapshot prior state for drift detection.
	priorView, _, _ := s.db.GetShadowBuilderView(tid)

	scanner := shadowbuilder.NewExternalScanner(
		shadowbuilder.WithCTLookup(easmCTLookup),
		shadowbuilder.WithExternalTenant(tid),
	)
	apps, err := scanner.Discover(ctx, scope, weights)
	if err != nil {
		return shadowbuilder.DiffResult{}, err
	}
	for _, a := range apps {
		a.TenantID = tid
		if _, _, err := s.db.UpsertShadowApp(a); err != nil {
			continue
		}
	}
	s.recorrelate(tid)

	diff := shadowbuilder.Diff(priorView, apps)
	s.alertDrift(tid, diff)
	return diff, nil
}

// recorrelate loads the full tenant set, runs correlation, and persists the
// resulting correlation ids so the unified view stays consistent.
func (s *Server) recorrelate(tid int64) {
	records, err := s.db.ListShadowApps(tid, store.ShadowAppFilter{})
	if err != nil {
		return
	}
	ptrs := make([]*shadowbuilder.ShadowApp, len(records))
	for i := range records {
		r := records[i]
		ptrs[i] = &r
	}
	shadowbuilder.Correlate(ptrs)
	for _, a := range ptrs {
		_ = s.db.SetShadowAppCorrelation(a.ID, a.CorrelationID)
	}
}

// alertDrift sends a notification for each high/critical drift event.
func (s *Server) alertDrift(tid int64, diff shadowbuilder.DiffResult) {
	if s.notifier == nil {
		return
	}
	for _, d := range diff.Drift {
		sev := "high"
		if d.App != nil && d.App.RiskTier == shadowbuilder.RiskCritical {
			sev = "critical"
		}
		_ = s.notifier.Send(context.Background(), notify.Alert{
			Title:     "Shadow Builder drift: " + string(d.Kind),
			Message:   d.Detail + " (" + d.Identity + ")",
			Severity:  sev,
			Source:    "shadowbuilder",
			Timestamp: time.Now(),
		})
	}
}

// --- HTTP handlers ---

// handleShadowBuilderScan triggers a scoped external discovery run.
func (s *Server) handleShadowBuilderScan(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	var scope shadowbuilder.Scope
	if err := json.NewDecoder(r.Body).Decode(&scope); err != nil {
		writeError(w, http.StatusBadRequest, "invalid scope body")
		return
	}
	if err := scope.Authorize(); err != nil {
		// Authorization/consent gate: refuse out-of-scope runs.
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	diff, err := s.runExternalScan(r.Context(), tid, scope)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "scan failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"new":      len(diff.New),
		"changed":  len(diff.Changed),
		"resolved": len(diff.Resolved),
		"drift":    diff.Drift,
	})
}

// handleShadowBuilderIngest accepts metadata-only ShadowApp findings pushed by
// the endpoint agent. Bodies must already be redacted at the source.
func (s *Server) handleShadowBuilderIngest(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	var apps []*shadowbuilder.ShadowApp
	if err := json.NewDecoder(r.Body).Decode(&apps); err != nil {
		writeError(w, http.StatusBadRequest, "invalid apps body")
		return
	}
	n := 0
	for _, a := range apps {
		if a == nil {
			continue
		}
		a.TenantID = tid
		a.Source = shadowbuilder.SourceEndpoint
		if _, _, err := s.db.UpsertShadowApp(a); err == nil {
			n++
		}
	}
	s.recorrelate(tid)
	writeJSON(w, http.StatusOK, map[string]int{"ingested": n})
}

// handleShadowBuilderIntake accepts a builder self-report and stores it.
func (s *Server) handleShadowBuilderIntake(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	var sub shadowbuilder.IntakeSubmission
	if err := json.NewDecoder(r.Body).Decode(&sub); err != nil {
		writeError(w, http.StatusBadRequest, "invalid intake body")
		return
	}
	// Bind the submission to the authenticated user when available.
	if email := requestEmail(r); email != "" {
		sub.Submitter = email
	}
	if sub.Submitter == "" {
		writeError(w, http.StatusBadRequest, "submitter required")
		return
	}
	weights, _ := s.db.GetShadowBuilderRiskWeights(tid)
	app := sub.ToShadowApp(weights)
	app.TenantID = tid
	if _, _, err := s.db.UpsertShadowApp(app); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to record intake")
		return
	}
	s.recorrelate(tid)
	writeJSON(w, http.StatusCreated, map[string]string{"status": "received", "id": strconv.FormatInt(app.ID, 10)})
}

// handleShadowBuilderList returns the unified view. Reviewers see all apps;
// builders see only their own (row-level RBAC).
func (s *Server) handleShadowBuilderList(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	if !isReviewer(r) {
		apps, err := s.db.ListShadowAppsBySubmitter(tid, requestEmail(r))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to list")
			return
		}
		writeJSON(w, http.StatusOK, apps)
		return
	}

	view, _, err := s.db.GetShadowBuilderView(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to build view")
		return
	}
	// Optional filters applied to the unified view.
	source := r.URL.Query().Get("source")
	tier := r.URL.Query().Get("risk")
	state := r.URL.Query().Get("state")
	owner := r.URL.Query().Get("owner")
	if source != "" || tier != "" || state != "" || owner != "" {
		var filtered []*shadowbuilder.ShadowApp
		for _, a := range view {
			if source != "" && a.Source != source && !containsSource(a.Source, source) {
				continue
			}
			if tier != "" && a.RiskTier != tier {
				continue
			}
			if state != "" && a.LifecycleState != state {
				continue
			}
			if owner != "" && a.Owner != owner {
				continue
			}
			filtered = append(filtered, a)
		}
		view = filtered
	}
	writeJSON(w, http.StatusOK, view)
}

// containsSource reports whether a merged source label (e.g. "external+intake")
// includes the requested single source.
func containsSource(merged, want string) bool {
	for _, p := range splitPlus(merged) {
		if p == want {
			return true
		}
	}
	return false
}

func splitPlus(s string) []string {
	var out []string
	cur := ""
	for _, c := range s {
		if c == '+' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(c)
	}
	return append(out, cur)
}

// handleShadowBuilderRollups returns dashboard rollups over the unified view.
func (s *Server) handleShadowBuilderRollups(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	_, rollups, err := s.db.GetShadowBuilderView(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to compute rollups")
		return
	}
	writeJSON(w, http.StatusOK, rollups)
}

// handleShadowBuilderReview applies a reviewer disposition to an app.
func (s *Server) handleShadowBuilderReview(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	var body struct {
		State string `json:"state"`
		Owner string `json:"owner"`
		Notes string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if !validLifecycle(body.State) {
		writeError(w, http.StatusBadRequest, "invalid lifecycle state")
		return
	}
	if err := s.db.UpdateShadowAppGovernance(id, tenantID(r), body.State, body.Owner, body.Notes); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": body.State})
}

func validLifecycle(s string) bool {
	switch s {
	case shadowbuilder.LifecycleSanctioned, shadowbuilder.LifecycleAccepted,
		shadowbuilder.LifecycleDecommissioned, shadowbuilder.LifecycleNew,
		shadowbuilder.LifecycleChanged, shadowbuilder.LifecycleResolved:
		return true
	}
	return false
}

// handleShadowBuilderReport returns the client-facing audit report as markdown.
func (s *Server) handleShadowBuilderReport(w http.ResponseWriter, r *http.Request) {
	tid := tenantID(r)
	view, rollups, err := s.db.GetShadowBuilderView(tid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to build view")
		return
	}
	sanctioned, _ := s.db.ListSanctionedPaths(tid)

	// Derive coverage from what the view actually contains.
	cov := export.ShadowBuilderCoverage{IntakeOpen: true}
	for _, a := range view {
		if containsSource(a.Source, shadowbuilder.SourceExternal) {
			cov.ExternalScanned = true
		}
		if containsSource(a.Source, shadowbuilder.SourceEndpoint) {
			cov.EndpointScanned = true
		}
	}

	report := export.GenerateShadowBuilderReport("Client", time.Now(), view, rollups, sanctioned, cov)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, report.RenderMarkdown())
}

// --- sanctioned-path registry ---

func (s *Server) handleListSanctionedPaths(w http.ResponseWriter, r *http.Request) {
	paths, err := s.db.ListSanctionedPaths(tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list")
		return
	}
	writeJSON(w, http.StatusOK, paths)
}

func (s *Server) handleCreateSanctionedPath(w http.ResponseWriter, r *http.Request) {
	var p shadowbuilder.SanctionedPath
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if p.Platform == "" {
		writeError(w, http.StatusBadRequest, "platform required")
		return
	}
	p.TenantID = tenantID(r)
	p.CreatedBy = requestEmail(r)
	id, err := s.db.InsertSanctionedPath(&p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]int64{"id": id})
}

// --- risk weights (config-driven) ---

func (s *Server) handleGetShadowBuilderWeights(w http.ResponseWriter, r *http.Request) {
	weights, err := s.db.GetShadowBuilderRiskWeights(tenantID(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load weights")
		return
	}
	writeJSON(w, http.StatusOK, weights)
}

func (s *Server) handleSetShadowBuilderWeights(w http.ResponseWriter, r *http.Request) {
	var weights shadowbuilder.RiskWeights
	if err := json.NewDecoder(r.Body).Decode(&weights); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if err := s.db.SetShadowBuilderRiskWeights(tenantID(r), weights); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save weights")
		return
	}
	writeJSON(w, http.StatusOK, weights)
}
