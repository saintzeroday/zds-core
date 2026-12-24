package store

import "time"

// migrationV40 records how complete each stored attack path result is, so a
// bounded search is never presented as exhaustive.
const migrationV40 = `
ALTER TABLE attack_path_results ADD COLUMN truncated INTEGER NOT NULL DEFAULT 0;
ALTER TABLE attack_path_results ADD COLUMN truncation_reasons TEXT NOT NULL DEFAULT '';
ALTER TABLE attack_path_results ADD COLUMN reachable_pairs INTEGER NOT NULL DEFAULT 0;
ALTER TABLE attack_path_results ADD COLUMN covered_pairs INTEGER NOT NULL DEFAULT 0;
ALTER TABLE attack_path_results ADD COLUMN omitted_pairs INTEGER NOT NULL DEFAULT 0;
`

// AttackPathCoverage describes how complete an attack path result is.
// TruncationReasons is a comma-separated list of the bounds that were hit.
type AttackPathCoverage struct {
	Truncated         bool   `json:"truncated"`
	TruncationReasons string `json:"truncation_reasons"`
	ReachablePairs    int    `json:"reachable_pairs"`
	CoveredPairs      int    `json:"covered_pairs"`
	OmittedPairs      int    `json:"omitted_pairs"`
}

// AttackPathRow represents a stored attack path analysis result.
type AttackPathRow struct {
	ID             int64     `json:"id"`
	TenantID       int64     `json:"tenant_id"`
	PathsJSON      string    `json:"paths_json"`
	TotalPaths     int       `json:"total_paths"`
	CriticalPaths  int       `json:"critical_paths"`
	AssetsAtRisk   int       `json:"assets_at_risk"`
	TopEntryPoints string    `json:"top_entry_points"`
	DurationMS     int64     `json:"duration_ms"`
	AnalyzedAt     time.Time `json:"analyzed_at"`
	AttackPathCoverage
}

// InsertAnalysisResult stores an attack path analysis result with no
// coverage metadata.
func (db *DB) InsertAnalysisResult(tenantID int64, pathsJSON string, totalPaths, criticalPaths, assetsAtRisk int, topEntryPoints string, durationMS int64) (int64, error) {
	return db.InsertAnalysisResultWithCoverage(tenantID, pathsJSON, totalPaths, criticalPaths, assetsAtRisk, topEntryPoints, durationMS, AttackPathCoverage{})
}

// InsertAnalysisResultWithCoverage stores an attack path analysis result and
// how complete it is.
func (db *DB) InsertAnalysisResultWithCoverage(tenantID int64, pathsJSON string, totalPaths, criticalPaths, assetsAtRisk int, topEntryPoints string, durationMS int64, cov AttackPathCoverage) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO attack_path_results (tenant_id, paths_json, total_paths, critical_paths, assets_at_risk, top_entry_points, duration_ms,
			truncated, truncation_reasons, reachable_pairs, covered_pairs, omitted_pairs)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tenantID, pathsJSON, totalPaths, criticalPaths, assetsAtRisk, topEntryPoints, durationMS,
		cov.Truncated, cov.TruncationReasons, cov.ReachablePairs, cov.CoveredPairs, cov.OmittedPairs)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetAnalysisResult retrieves a single attack path analysis result by ID,
// scoped to tenantID; returns nil if not found or owned by another tenant.
func (db *DB) GetAnalysisResult(id, tenantID int64) (*AttackPathRow, error) {
	row := &AttackPathRow{}
	err := db.conn.QueryRow(`
		SELECT `+attackPathColumns+`
		FROM attack_path_results WHERE id = ? AND tenant_id = ?`, id, tenantID).Scan(row.scanDest()...)
	if err != nil {
		return nil, err
	}
	return row, nil
}

// ListAnalysisResults returns all attack path results for a tenant, newest first.
func (db *DB) ListAnalysisResults(tenantID int64) ([]AttackPathRow, error) {
	rows, err := db.conn.Query(`
		SELECT `+attackPathColumns+`
		FROM attack_path_results WHERE tenant_id = ? ORDER BY analyzed_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []AttackPathRow
	for rows.Next() {
		var r AttackPathRow
		if err := rows.Scan(r.scanDest()...); err != nil {
			return nil, err
		}
		results = append(results, r)
	}
	return results, rows.Err()
}

const attackPathColumns = `id, tenant_id, paths_json, total_paths, critical_paths, assets_at_risk, top_entry_points, duration_ms, analyzed_at,
		truncated, truncation_reasons, reachable_pairs, covered_pairs, omitted_pairs`

// scanDest returns scan targets matching attackPathColumns.
func (r *AttackPathRow) scanDest() []any {
	return []any{&r.ID, &r.TenantID, &r.PathsJSON, &r.TotalPaths,
		&r.CriticalPaths, &r.AssetsAtRisk, &r.TopEntryPoints,
		&r.DurationMS, &r.AnalyzedAt,
		&r.Truncated, &r.TruncationReasons, &r.ReachablePairs, &r.CoveredPairs, &r.OmittedPairs}
}

// DeleteAnalysisResult removes an attack path analysis result by ID, scoped to
// tenantID; a result owned by another tenant is not deleted.
func (db *DB) DeleteAnalysisResult(id, tenantID int64) error {
	_, err := db.conn.Exec(`DELETE FROM attack_path_results WHERE id = ? AND tenant_id = ?`, id, tenantID)
	return err
}
