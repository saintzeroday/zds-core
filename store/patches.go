package store

import (
	"database/sql"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// --- Patch Policies ---

// InsertPatchPolicy creates a new patch policy and returns its ID.
func (db *DB) InsertPatchPolicy(p *model.PatchPolicy) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO patch_policies (tenant_id, name, description, os_filter, category_filter,
			severity_filter, auto_approve, approval_delay_days, maintenance_window,
			reboot_policy, enabled)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.TenantID, p.Name, p.Description, p.OSFilter, p.CategoryFilter,
		p.SeverityFilter, p.AutoApprove, p.ApprovalDelayDays, p.MaintenanceWindow,
		p.RebootPolicy, p.Enabled,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetPatchPolicy returns a patch policy by ID. If tenantID is provided, it must match.
func (db *DB) GetPatchPolicy(id int64, tenantID ...int64) (*model.PatchPolicy, error) {
	p := &model.PatchPolicy{}
	var err error
	if len(tenantID) > 0 && tenantID[0] > 0 {
		err = db.conn.QueryRow(`
			SELECT id, tenant_id, name, description, os_filter, category_filter,
				severity_filter, auto_approve, approval_delay_days, maintenance_window,
				reboot_policy, enabled, created_at, updated_at
			FROM patch_policies WHERE id = ? AND tenant_id = ?`, id, tenantID[0],
		).Scan(&p.ID, &p.TenantID, &p.Name, &p.Description, &p.OSFilter, &p.CategoryFilter,
			&p.SeverityFilter, &p.AutoApprove, &p.ApprovalDelayDays, &p.MaintenanceWindow,
			&p.RebootPolicy, &p.Enabled, &p.CreatedAt, &p.UpdatedAt)
	} else {
		err = db.conn.QueryRow(`
			SELECT id, tenant_id, name, description, os_filter, category_filter,
				severity_filter, auto_approve, approval_delay_days, maintenance_window,
				reboot_policy, enabled, created_at, updated_at
			FROM patch_policies WHERE id = ?`, id,
		).Scan(&p.ID, &p.TenantID, &p.Name, &p.Description, &p.OSFilter, &p.CategoryFilter,
			&p.SeverityFilter, &p.AutoApprove, &p.ApprovalDelayDays, &p.MaintenanceWindow,
			&p.RebootPolicy, &p.Enabled, &p.CreatedAt, &p.UpdatedAt)
	}
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// ListPatchPolicies returns all patch policies for a tenant.
func (db *DB) ListPatchPolicies(tenantID int64) ([]model.PatchPolicy, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, name, description, os_filter, category_filter,
			severity_filter, auto_approve, approval_delay_days, maintenance_window,
			reboot_policy, enabled, created_at, updated_at
		FROM patch_policies WHERE tenant_id = ? ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var policies []model.PatchPolicy
	for rows.Next() {
		var p model.PatchPolicy
		if err := rows.Scan(&p.ID, &p.TenantID, &p.Name, &p.Description, &p.OSFilter, &p.CategoryFilter,
			&p.SeverityFilter, &p.AutoApprove, &p.ApprovalDelayDays, &p.MaintenanceWindow,
			&p.RebootPolicy, &p.Enabled, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		policies = append(policies, p)
	}
	return policies, rows.Err()
}

// UpdatePatchPolicy updates an existing patch policy.
func (db *DB) UpdatePatchPolicy(p *model.PatchPolicy) error {
	_, err := db.conn.Exec(`
		UPDATE patch_policies SET name = ?, description = ?, os_filter = ?, category_filter = ?,
			severity_filter = ?, auto_approve = ?, approval_delay_days = ?, maintenance_window = ?,
			reboot_policy = ?, enabled = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?`,
		p.Name, p.Description, p.OSFilter, p.CategoryFilter,
		p.SeverityFilter, p.AutoApprove, p.ApprovalDelayDays, p.MaintenanceWindow,
		p.RebootPolicy, p.Enabled, p.ID,
	)
	return err
}

// DeletePatchPolicy removes a patch policy by ID.
func (db *DB) DeletePatchPolicy(id int64) error {
	_, err := db.conn.Exec(`DELETE FROM patch_policies WHERE id = ?`, id)
	return err
}

// --- Patch Entries ---

// InsertPatchEntry creates a new patch entry and returns its ID.
func (db *DB) InsertPatchEntry(p *model.PatchEntry) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO patch_entries (tenant_id, package_name, vendor, current_version,
			available_version, os, category, severity, cves, kb_article, release_date,
			reboot_required, status, approved_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.TenantID, p.PackageName, p.Vendor, p.CurrentVersion,
		p.AvailableVersion, p.OS, p.Category, p.Severity, p.CVEs, p.KBArticle, p.ReleaseDate,
		p.RebootRequired, p.Status, p.ApprovedBy,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetPatchEntry returns a patch entry by ID. If tenantID is provided, it must match.
func (db *DB) GetPatchEntry(id int64, tenantID ...int64) (*model.PatchEntry, error) {
	p := &model.PatchEntry{}
	var err error
	if len(tenantID) > 0 && tenantID[0] > 0 {
		err = db.conn.QueryRow(`
			SELECT id, tenant_id, package_name, vendor, current_version, available_version,
				os, category, severity, cves, kb_article, release_date, reboot_required,
				status, approved_at, approved_by, created_at, updated_at
			FROM patch_entries WHERE id = ? AND tenant_id = ?`, id, tenantID[0],
		).Scan(&p.ID, &p.TenantID, &p.PackageName, &p.Vendor, &p.CurrentVersion, &p.AvailableVersion,
			&p.OS, &p.Category, &p.Severity, &p.CVEs, &p.KBArticle, &p.ReleaseDate, &p.RebootRequired,
			&p.Status, &p.ApprovedAt, &p.ApprovedBy, &p.CreatedAt, &p.UpdatedAt)
	} else {
		err = db.conn.QueryRow(`
			SELECT id, tenant_id, package_name, vendor, current_version, available_version,
				os, category, severity, cves, kb_article, release_date, reboot_required,
				status, approved_at, approved_by, created_at, updated_at
			FROM patch_entries WHERE id = ?`, id,
		).Scan(&p.ID, &p.TenantID, &p.PackageName, &p.Vendor, &p.CurrentVersion, &p.AvailableVersion,
			&p.OS, &p.Category, &p.Severity, &p.CVEs, &p.KBArticle, &p.ReleaseDate, &p.RebootRequired,
			&p.Status, &p.ApprovedAt, &p.ApprovedBy, &p.CreatedAt, &p.UpdatedAt)
	}
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// ListPatchEntries returns patch entries for a tenant, optionally filtered by status.
func (db *DB) ListPatchEntries(tenantID int64, status string) ([]model.PatchEntry, error) {
	var rows *sql.Rows
	var err error
	if status != "" {
		rows, err = db.conn.Query(`
			SELECT id, tenant_id, package_name, vendor, current_version, available_version,
				os, category, severity, cves, kb_article, release_date, reboot_required,
				status, approved_at, approved_by, created_at, updated_at
			FROM patch_entries WHERE tenant_id = ? AND status = ? ORDER BY created_at DESC`, tenantID, status)
	} else {
		rows, err = db.conn.Query(`
			SELECT id, tenant_id, package_name, vendor, current_version, available_version,
				os, category, severity, cves, kb_article, release_date, reboot_required,
				status, approved_at, approved_by, created_at, updated_at
			FROM patch_entries WHERE tenant_id = ? ORDER BY created_at DESC`, tenantID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var patches []model.PatchEntry
	for rows.Next() {
		var p model.PatchEntry
		if err := rows.Scan(&p.ID, &p.TenantID, &p.PackageName, &p.Vendor, &p.CurrentVersion, &p.AvailableVersion,
			&p.OS, &p.Category, &p.Severity, &p.CVEs, &p.KBArticle, &p.ReleaseDate, &p.RebootRequired,
			&p.Status, &p.ApprovedAt, &p.ApprovedBy, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		patches = append(patches, p)
	}
	return patches, rows.Err()
}

// UpdatePatchStatus updates the status of a patch entry.
func (db *DB) UpdatePatchStatus(id int64, status string) error {
	_, err := db.conn.Exec(`
		UPDATE patch_entries SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		status, id)
	return err
}

// ApprovePatch marks a patch as approved.
func (db *DB) ApprovePatch(id, tenantID int64, approvedBy string) error {
	now := time.Now()
	_, err := db.conn.Exec(`
		UPDATE patch_entries SET status = 'approved', approved_at = ?, approved_by = ?,
			updated_at = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?`,
		now, approvedBy, id, tenantID)
	return err
}

// GetPatchStats returns aggregate patch statistics for a tenant.
func (db *DB) GetPatchStats(tenantID int64) (*model.PatchStats, error) {
	s := &model.PatchStats{}

	err := db.conn.QueryRow(`
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN status = 'available' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'deployed' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'installed' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN severity = 'critical' AND status = 'available' THEN 1 ELSE 0 END), 0)
		FROM patch_entries WHERE tenant_id = ?`, tenantID,
	).Scan(&s.TotalPatches, &s.PendingApproval, &s.Approved, &s.Deployed,
		&s.Installed, &s.Failed, &s.CriticalPending)
	if err != nil {
		return nil, err
	}

	err = db.conn.QueryRow(`
		SELECT COUNT(DISTINCT asset_id) FROM patch_deployments
		WHERE tenant_id = ? AND status IN ('pending', 'downloading', 'installing')`, tenantID).Scan(&s.AssetsNeedPatches)
	if err != nil {
		return nil, err
	}

	return s, nil
}

// --- Patch Deployments ---

// InsertPatchDeployment creates a new patch deployment and returns its ID.
func (db *DB) InsertPatchDeployment(d *model.PatchDeployment) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO patch_deployments (tenant_id, patch_id, asset_id, agent_id, status,
			reboot_needed, pre_snapshot, post_snapshot)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		d.TenantID, d.PatchID, d.AssetID, d.AgentID, d.Status,
		d.RebootNeeded, d.PreSnapshot, d.PostSnapshot,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetPatchDeployment returns a deployment by ID.
func (db *DB) GetPatchDeployment(id int64) (*model.PatchDeployment, error) {
	d := &model.PatchDeployment{}
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, patch_id, asset_id, agent_id, status, error_msg,
			started_at, completed_at, reboot_needed, pre_snapshot, post_snapshot, created_at
		FROM patch_deployments WHERE id = ?`, id,
	).Scan(&d.ID, &d.TenantID, &d.PatchID, &d.AssetID, &d.AgentID, &d.Status, &d.ErrorMsg,
		&d.StartedAt, &d.CompletedAt, &d.RebootNeeded, &d.PreSnapshot, &d.PostSnapshot, &d.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return d, nil
}

// ListPatchDeployments returns deployments for a tenant. If patchID > 0, filters by patch.
func (db *DB) ListPatchDeployments(tenantID int64, patchID int64) ([]model.PatchDeployment, error) {
	var rows *sql.Rows
	var err error
	if patchID > 0 {
		rows, err = db.conn.Query(`
			SELECT id, tenant_id, patch_id, asset_id, agent_id, status, error_msg,
				started_at, completed_at, reboot_needed, pre_snapshot, post_snapshot, created_at
			FROM patch_deployments WHERE tenant_id = ? AND patch_id = ? ORDER BY created_at DESC`,
			tenantID, patchID)
	} else {
		rows, err = db.conn.Query(`
			SELECT id, tenant_id, patch_id, asset_id, agent_id, status, error_msg,
				started_at, completed_at, reboot_needed, pre_snapshot, post_snapshot, created_at
			FROM patch_deployments WHERE tenant_id = ? ORDER BY created_at DESC`, tenantID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var deployments []model.PatchDeployment
	for rows.Next() {
		var d model.PatchDeployment
		if err := rows.Scan(&d.ID, &d.TenantID, &d.PatchID, &d.AssetID, &d.AgentID, &d.Status, &d.ErrorMsg,
			&d.StartedAt, &d.CompletedAt, &d.RebootNeeded, &d.PreSnapshot, &d.PostSnapshot, &d.CreatedAt); err != nil {
			return nil, err
		}
		deployments = append(deployments, d)
	}
	return deployments, rows.Err()
}

// UpdateDeploymentStatus updates a deployment's status and optional error message,
// scoped to tenantID; a no-op if not found or owned by another tenant.
func (db *DB) UpdateDeploymentStatus(id, tenantID int64, status, errorMsg string) error {
	now := time.Now()
	if status == "installed" || status == "failed" || status == "cancelled" {
		_, err := db.conn.Exec(`
			UPDATE patch_deployments SET status = ?, error_msg = ?, completed_at = ? WHERE id = ? AND tenant_id = ?`,
			status, errorMsg, now, id, tenantID)
		return err
	}
	if status == "downloading" || status == "installing" {
		_, err := db.conn.Exec(`
			UPDATE patch_deployments SET status = ?, error_msg = ?, started_at = ? WHERE id = ? AND tenant_id = ?`,
			status, errorMsg, now, id, tenantID)
		return err
	}
	_, err := db.conn.Exec(`
		UPDATE patch_deployments SET status = ?, error_msg = ? WHERE id = ? AND tenant_id = ?`,
		status, errorMsg, id, tenantID)
	return err
}

// UpsertPatchEntry inserts a new patch entry or updates an existing one.
// Matches on (tenant_id, kb_article) for KB patches, or (tenant_id, package_name) otherwise.
// Returns the ID and whether it was inserted (true) or updated (false).
func (db *DB) UpsertPatchEntry(p *model.PatchEntry) (int64, bool, error) {
	var existing *model.PatchEntry
	var err error

	if p.KBArticle != "" {
		existing, err = db.GetPatchEntryByKB(p.TenantID, p.KBArticle)
	} else {
		existing, err = db.getPatchEntryByName(p.TenantID, p.PackageName)
	}
	if err != nil {
		return 0, false, err
	}

	if existing != nil {
		_, err := db.conn.Exec(`
			UPDATE patch_entries SET vendor = ?, current_version = ?, available_version = ?,
				severity = ?, cves = ?, release_date = ?, reboot_required = ?,
				updated_at = CURRENT_TIMESTAMP
			WHERE id = ?`,
			p.Vendor, p.CurrentVersion, p.AvailableVersion,
			p.Severity, p.CVEs, p.ReleaseDate, p.RebootRequired, existing.ID)
		return existing.ID, false, err
	}

	id, err := db.InsertPatchEntry(p)
	return id, true, err
}

func (db *DB) getPatchEntryByName(tenantID int64, name string) (*model.PatchEntry, error) {
	p := &model.PatchEntry{}
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, package_name, vendor, current_version, available_version,
			os, category, severity, cves, kb_article, release_date, reboot_required,
			status, approved_at, approved_by, created_at, updated_at
		FROM patch_entries WHERE tenant_id = ? AND package_name = ?`, tenantID, name,
	).Scan(&p.ID, &p.TenantID, &p.PackageName, &p.Vendor, &p.CurrentVersion, &p.AvailableVersion,
		&p.OS, &p.Category, &p.Severity, &p.CVEs, &p.KBArticle, &p.ReleaseDate, &p.RebootRequired,
		&p.Status, &p.ApprovedAt, &p.ApprovedBy, &p.CreatedAt, &p.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// GetPatchEntryByKB returns a patch entry matching the given KB article for a tenant.
// Returns nil, nil if no match is found.
func (db *DB) GetPatchEntryByKB(tenantID int64, kb string) (*model.PatchEntry, error) {
	p := &model.PatchEntry{}
	err := db.conn.QueryRow(`
		SELECT id, tenant_id, package_name, vendor, current_version, available_version,
			os, category, severity, cves, kb_article, release_date, reboot_required,
			status, approved_at, approved_by, created_at, updated_at
		FROM patch_entries WHERE tenant_id = ? AND kb_article = ?`, tenantID, kb,
	).Scan(&p.ID, &p.TenantID, &p.PackageName, &p.Vendor, &p.CurrentVersion, &p.AvailableVersion,
		&p.OS, &p.Category, &p.Severity, &p.CVEs, &p.KBArticle, &p.ReleaseDate, &p.RebootRequired,
		&p.Status, &p.ApprovedAt, &p.ApprovedBy, &p.CreatedAt, &p.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}
