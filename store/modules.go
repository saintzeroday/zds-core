package store

import "github.com/saintzeroday/zds-core/module"

// EnabledModules returns, for every toggleable add-on product, whether it is
// enabled for the tenant. A product is enabled only if a tenant_modules row says
// so (no row = off / opt-in). Core products are always on and not included here.
func (db *DB) EnabledModules(tenantID int64) (map[string]bool, error) {
	out := make(map[string]bool, len(module.AddOnKeys()))
	for _, k := range module.AddOnKeys() {
		out[k] = false
	}
	rows, err := db.conn.Query(`SELECT module_key, enabled FROM tenant_modules WHERE tenant_id = ?`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var enabled int
		if err := rows.Scan(&key, &enabled); err != nil {
			return nil, err
		}
		// Only surface known add-on keys (ignore stale rows for removed products).
		if _, ok := out[key]; ok {
			out[key] = enabled != 0
		}
	}
	return out, rows.Err()
}

// SetModule enables or disables an add-on product for a tenant (upsert).
func (db *DB) SetModule(tenantID int64, key string, enabled bool) error {
	_, err := db.conn.Exec(`
		INSERT INTO tenant_modules (tenant_id, module_key, enabled, updated_at)
		VALUES (?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(tenant_id, module_key) DO UPDATE SET enabled = excluded.enabled, updated_at = CURRENT_TIMESTAMP`,
		tenantID, key, boolToInt(enabled))
	return err
}

// HasAnyModuleRows reports whether the tenant has any entitlement rows yet — used
// to decide whether to seed defaults on first run.
func (db *DB) HasAnyModuleRows(tenantID int64) (bool, error) {
	var n int
	err := db.conn.QueryRow(`SELECT COUNT(*) FROM tenant_modules WHERE tenant_id = ?`, tenantID).Scan(&n)
	return n > 0, err
}
