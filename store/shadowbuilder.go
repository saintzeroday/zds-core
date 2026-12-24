package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/saintzeroday/zds-core/shadowbuilder"
)

// --- Shadow Builder Apps ---

// UpsertShadowApp inserts or updates a ShadowApp, deduplicating per source by the
// app's identity key (tenant_id, identity_key). On a match it refreshes posture,
// connected systems, redacted credentials, risk, and last_seen while preserving
// first_seen and any reviewer-set governance fields. Returns (id, isNew, error).
//
// Embedded credentials are stored as redacted fingerprints only — callers must
// pass app records that already went through shadowbuilder.Redact at the source.
func (db *DB) UpsertShadowApp(app *shadowbuilder.ShadowApp) (int64, bool, error) {
	if app.TenantID == 0 {
		app.TenantID = 1
	}
	now := time.Now()
	if app.FirstSeen.IsZero() {
		app.FirstSeen = now
	}
	if app.LastSeen.IsZero() {
		app.LastSeen = now
	}

	systems, _ := json.Marshal(app.ConnectedSystems)
	creds, _ := json.Marshal(app.EmbeddedCredentials)
	idKey := shadowbuilder.IdentityKey(app)

	var existingID int64
	err := db.conn.QueryRow(`
		SELECT id FROM shadow_builder_apps WHERE tenant_id = ? AND identity_key = ?`,
		app.TenantID, idKey).Scan(&existingID)

	if err == nil {
		_, err = db.conn.Exec(`
			UPDATE shadow_builder_apps SET
				source = ?, confidence = ?, correlation_id = ?, name = ?,
				platform = ?, runtime = ?, url = ?, host = ?, path = ?, submitter = ?,
				reachability = ?, auth_posture = ?, sensitive_surface = ?,
				connected_systems = ?, embedded_credentials = ?,
				risk_score = ?, risk_tier = ?, lifecycle_state = ?,
				last_seen = ?
			WHERE id = ?`,
			app.Source, app.Confidence, app.CorrelationID, app.Name,
			app.Platform, app.Runtime, app.URL, app.Host, app.Path, app.Submitter,
			app.Reachability, app.AuthPosture, boolToInt(app.SensitiveSurface),
			string(systems), string(creds),
			app.RiskScore, app.RiskTier, app.LifecycleState,
			app.LastSeen, existingID)
		if err != nil {
			return 0, false, err
		}
		app.ID = existingID
		return existingID, false, nil
	}
	if err != sql.ErrNoRows {
		return 0, false, err
	}

	res, err := db.conn.Exec(`
		INSERT INTO shadow_builder_apps (
			tenant_id, source, confidence, identity_key, correlation_id, name,
			platform, runtime, url, host, path, submitter,
			reachability, auth_posture, sensitive_surface,
			connected_systems, embedded_credentials,
			risk_score, risk_tier, lifecycle_state, owner, reviewer_notes,
			first_seen, last_seen
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		app.TenantID, app.Source, app.Confidence, idKey, app.CorrelationID, app.Name,
		app.Platform, app.Runtime, app.URL, app.Host, app.Path, app.Submitter,
		app.Reachability, app.AuthPosture, boolToInt(app.SensitiveSurface),
		string(systems), string(creds),
		app.RiskScore, app.RiskTier, app.LifecycleState, app.Owner, app.ReviewerNotes,
		app.FirstSeen, app.LastSeen)
	if err != nil {
		return 0, false, err
	}
	id, err := res.LastInsertId()
	app.ID = id
	return id, true, err
}

// ShadowAppFilter narrows a unified-view query. Zero-value fields are ignored.
type ShadowAppFilter struct {
	Source   string // external | endpoint | intake
	RiskTier string // critical | high | medium | low | info
	State    string // lifecycle state
	Owner    string // assigned owner
}

// ListShadowApps returns ShadowApp records for a tenant matching the filter,
// ordered by risk score descending then most-recently-seen.
func (db *DB) ListShadowApps(tenantID int64, f ShadowAppFilter) ([]shadowbuilder.ShadowApp, error) {
	q := `SELECT id, tenant_id, source, confidence, correlation_id, name,
			platform, runtime, url, host, path, submitter,
			reachability, auth_posture, sensitive_surface,
			connected_systems, embedded_credentials,
			risk_score, risk_tier, lifecycle_state, owner, reviewer_notes,
			first_seen, last_seen
		FROM shadow_builder_apps WHERE tenant_id = ?`
	args := []interface{}{tenantID}
	if f.Source != "" {
		q += ` AND source = ?`
		args = append(args, f.Source)
	}
	if f.RiskTier != "" {
		q += ` AND risk_tier = ?`
		args = append(args, f.RiskTier)
	}
	if f.State != "" {
		q += ` AND lifecycle_state = ?`
		args = append(args, f.State)
	}
	if f.Owner != "" {
		q += ` AND owner = ?`
		args = append(args, f.Owner)
	}
	q += ` ORDER BY risk_score DESC, last_seen DESC`

	rows, err := db.conn.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanShadowAppRows(rows)
}

// ListShadowAppsBySubmitter returns only the apps a given builder submitted/owns.
// This backs the row-level RBAC rule "builders see their own".
func (db *DB) ListShadowAppsBySubmitter(tenantID int64, submitter string) ([]shadowbuilder.ShadowApp, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, source, confidence, correlation_id, name,
			platform, runtime, url, host, path, submitter,
			reachability, auth_posture, sensitive_surface,
			connected_systems, embedded_credentials,
			risk_score, risk_tier, lifecycle_state, owner, reviewer_notes,
			first_seen, last_seen
		FROM shadow_builder_apps
		WHERE tenant_id = ? AND (submitter = ? OR owner = ?)
		ORDER BY risk_score DESC, last_seen DESC`, tenantID, submitter, submitter)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanShadowAppRows(rows)
}

// GetShadowApp returns a single app by ID.
func (db *DB) GetShadowApp(id int64) (*shadowbuilder.ShadowApp, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, source, confidence, correlation_id, name,
			platform, runtime, url, host, path, submitter,
			reachability, auth_posture, sensitive_surface,
			connected_systems, embedded_credentials,
			risk_score, risk_tier, lifecycle_state, owner, reviewer_notes,
			first_seen, last_seen
		FROM shadow_builder_apps WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps, err := scanShadowAppRows(rows)
	if err != nil {
		return nil, err
	}
	if len(apps) == 0 {
		return nil, nil
	}
	return &apps[0], nil
}

// UpdateShadowAppGovernance applies a reviewer disposition: lifecycle state,
// owner, and notes. This is the only path that sets a sticky governance state.
func (db *DB) UpdateShadowAppGovernance(id, tenantID int64, state, owner, notes string) error {
	_, err := db.conn.Exec(`
		UPDATE shadow_builder_apps SET lifecycle_state = ?, owner = ?, reviewer_notes = ?
		WHERE id = ? AND tenant_id = ?`, state, owner, notes, id, tenantID)
	return err
}

// SetShadowAppCorrelation persists a correlation id on a record (used after the
// correlation engine runs over the full tenant set).
func (db *DB) SetShadowAppCorrelation(id int64, correlationID string) error {
	_, err := db.conn.Exec(`
		UPDATE shadow_builder_apps SET correlation_id = ? WHERE id = ?`, correlationID, id)
	return err
}

func scanShadowAppRows(rows *sql.Rows) ([]shadowbuilder.ShadowApp, error) {
	var apps []shadowbuilder.ShadowApp
	for rows.Next() {
		var a shadowbuilder.ShadowApp
		var systems, creds string
		var sensitive int
		if err := rows.Scan(
			&a.ID, &a.TenantID, &a.Source, &a.Confidence, &a.CorrelationID, &a.Name,
			&a.Platform, &a.Runtime, &a.URL, &a.Host, &a.Path, &a.Submitter,
			&a.Reachability, &a.AuthPosture, &sensitive,
			&systems, &creds,
			&a.RiskScore, &a.RiskTier, &a.LifecycleState, &a.Owner, &a.ReviewerNotes,
			&a.FirstSeen, &a.LastSeen,
		); err != nil {
			return nil, err
		}
		a.SensitiveSurface = sensitive != 0
		_ = json.Unmarshal([]byte(systems), &a.ConnectedSystems)
		_ = json.Unmarshal([]byte(creds), &a.EmbeddedCredentials)
		apps = append(apps, a)
	}
	return apps, rows.Err()
}

// GetShadowBuilderView loads every record for a tenant, correlates and merges
// them into the unified Shadow Builder view (one logical app per real app),
// scores them under the tenant's risk weights, and returns the view plus
// dashboard rollups. This is the single read path for the dashboard and report.
func (db *DB) GetShadowBuilderView(tenantID int64) ([]*shadowbuilder.ShadowApp, shadowbuilder.Rollups, error) {
	records, err := db.ListShadowApps(tenantID, ShadowAppFilter{})
	if err != nil {
		return nil, shadowbuilder.Rollups{}, err
	}
	w, err := db.GetShadowBuilderRiskWeights(tenantID)
	if err != nil {
		return nil, shadowbuilder.Rollups{}, err
	}
	ptrs := make([]*shadowbuilder.ShadowApp, len(records))
	for i := range records {
		r := records[i]
		ptrs[i] = &r
	}
	view := shadowbuilder.UnifiedView(ptrs, w)
	return view, shadowbuilder.ComputeRollups(view), nil
}

// MarkStaleIntakeForReview flags self-reported apps that haven't been
// re-confirmed since the cutoff back into the review queue (lifecycle "changed"),
// unless they already carry a governance disposition. This implements the
// "re-prompt stale intake" half of continuous discovery. Returns the count flagged.
func (db *DB) MarkStaleIntakeForReview(tenantID int64, cutoff time.Time) (int64, error) {
	res, err := db.conn.Exec(`
		UPDATE shadow_builder_apps
		SET lifecycle_state = ?
		WHERE tenant_id = ? AND source = ? AND last_seen < ?
		  AND lifecycle_state NOT IN (?, ?, ?)`,
		shadowbuilder.LifecycleChanged, tenantID, shadowbuilder.SourceIntake, cutoff,
		shadowbuilder.LifecycleSanctioned, shadowbuilder.LifecycleAccepted, shadowbuilder.LifecycleDecommissioned)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// --- Risk weights (config-driven, per tenant) ---

// GetShadowBuilderRiskWeights returns the tenant's risk weights, falling back to
// the built-in defaults when no override row exists. The binary stays
// self-contained: defaults ship in code; this row is an optional override.
func (db *DB) GetShadowBuilderRiskWeights(tenantID int64) (shadowbuilder.RiskWeights, error) {
	var blob string
	err := db.conn.QueryRow(`
		SELECT weights_json FROM shadow_builder_risk_weights WHERE tenant_id = ?`,
		tenantID).Scan(&blob)
	if err == sql.ErrNoRows {
		return shadowbuilder.DefaultRiskWeights(), nil
	}
	if err != nil {
		return shadowbuilder.DefaultRiskWeights(), err
	}
	w := shadowbuilder.DefaultRiskWeights()
	if err := json.Unmarshal([]byte(blob), &w); err != nil {
		return shadowbuilder.DefaultRiskWeights(), err
	}
	return w, nil
}

// SetShadowBuilderRiskWeights persists a per-tenant risk-weight override.
func (db *DB) SetShadowBuilderRiskWeights(tenantID int64, w shadowbuilder.RiskWeights) error {
	blob, err := json.Marshal(w)
	if err != nil {
		return err
	}
	_, err = db.conn.Exec(`
		INSERT INTO shadow_builder_risk_weights (tenant_id, weights_json, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(tenant_id) DO UPDATE SET weights_json = excluded.weights_json, updated_at = excluded.updated_at`,
		tenantID, string(blob), time.Now())
	return err
}

// --- Sanctioned-path registry ---

// InsertSanctionedPath adds an approved-platform entry to the registry.
func (db *DB) InsertSanctionedPath(p *shadowbuilder.SanctionedPath) (int64, error) {
	if p.TenantID == 0 {
		p.TenantID = 1
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now()
	}
	cats, _ := json.Marshal(p.DataCategories)
	res, err := db.conn.Exec(`
		INSERT INTO shadow_builder_sanctioned (
			tenant_id, platform, data_categories, min_auth_standard, notes, created_by, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		p.TenantID, p.Platform, string(cats), p.MinAuthStandard, p.Notes, p.CreatedBy, p.CreatedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListSanctionedPaths returns the registry for a tenant.
func (db *DB) ListSanctionedPaths(tenantID int64) ([]shadowbuilder.SanctionedPath, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, platform, data_categories, min_auth_standard, notes, created_by, created_at
		FROM shadow_builder_sanctioned WHERE tenant_id = ? ORDER BY platform`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []shadowbuilder.SanctionedPath
	for rows.Next() {
		var p shadowbuilder.SanctionedPath
		var cats string
		if err := rows.Scan(&p.ID, &p.TenantID, &p.Platform, &cats,
			&p.MinAuthStandard, &p.Notes, &p.CreatedBy, &p.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(cats), &p.DataCategories)
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteSanctionedPath removes a registry entry.
func (db *DB) DeleteSanctionedPath(id int64) error {
	_, err := db.conn.Exec(`DELETE FROM shadow_builder_sanctioned WHERE id = ?`, id)
	return err
}
