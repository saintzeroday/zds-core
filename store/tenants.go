package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"

	"github.com/saintzeroday/zds-core/model"
)

// genEnrollSecret returns a random 32-hex-char (128-bit) enrollment secret.
func genEnrollSecret() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// rand.Read failing is catastrophic; an empty secret would mean "no
		// secret required", so fail closed by panicking rather than weakening
		// the enrollment gate.
		panic("store: failed to generate enroll secret: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// InsertTenant inserts a new tenant and returns its ID. If the tenant has no
// EnrollSecret set, a fresh random one is generated (so every new customer gets
// a unique agent-enrollment token). The generated secret is written back onto t.
func (db *DB) InsertTenant(t *model.Tenant) (int64, error) {
	if t.EnrollSecret == "" {
		t.EnrollSecret = genEnrollSecret()
	}
	res, err := db.conn.Exec(`
		INSERT INTO tenants (name, slug, frameworks,
			critical_sla_days, high_sla_days, medium_sla_days, low_sla_days, enroll_secret)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		t.Name, t.Slug, t.Frameworks,
		t.CriticalSLADays, t.HighSLADays, t.MediumSLADays, t.LowSLADays, t.EnrollSecret,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// RegenerateEnrollSecret issues a new enrollment secret for a tenant and returns
// it. Existing agents (already holding certs) keep working; only NEW enrollments
// must use the new secret — so this revokes the ability to enroll fresh agents
// with the old token, like rotating a NinjaOne/Datto install token.
func (db *DB) RegenerateEnrollSecret(tenantID int64) (string, error) {
	secret := genEnrollSecret()
	_, err := db.conn.Exec(`UPDATE tenants SET enroll_secret = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, secret, tenantID)
	if err != nil {
		return "", err
	}
	return secret, nil
}

// GetTenant returns the tenant with the given ID.
func (db *DB) GetTenant(id int64) (*model.Tenant, error) {
	t := &model.Tenant{}
	err := db.conn.QueryRow(`
		SELECT id, name, slug, frameworks,
			critical_sla_days, high_sla_days, medium_sla_days, low_sla_days,
			enroll_secret, created_at, updated_at
		FROM tenants WHERE id = ?`, id,
	).Scan(&t.ID, &t.Name, &t.Slug, &t.Frameworks,
		&t.CriticalSLADays, &t.HighSLADays, &t.MediumSLADays, &t.LowSLADays,
		&t.EnrollSecret, &t.CreatedAt, &t.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}

// GetTenantBySlug returns the tenant matching the given slug.
func (db *DB) GetTenantBySlug(slug string) (*model.Tenant, error) {
	t := &model.Tenant{}
	err := db.conn.QueryRow(`
		SELECT id, name, slug, frameworks,
			critical_sla_days, high_sla_days, medium_sla_days, low_sla_days,
			enroll_secret, created_at, updated_at
		FROM tenants WHERE slug = ?`, slug,
	).Scan(&t.ID, &t.Name, &t.Slug, &t.Frameworks,
		&t.CriticalSLADays, &t.HighSLADays, &t.MediumSLADays, &t.LowSLADays,
		&t.EnrollSecret, &t.CreatedAt, &t.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}

// ListTenants returns all tenants.
func (db *DB) ListTenants() ([]model.Tenant, error) {
	rows, err := db.conn.Query(`
		SELECT id, name, slug, frameworks,
			critical_sla_days, high_sla_days, medium_sla_days, low_sla_days,
			created_at, updated_at
		FROM tenants ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tenants []model.Tenant
	for rows.Next() {
		var t model.Tenant
		if err := rows.Scan(&t.ID, &t.Name, &t.Slug, &t.Frameworks,
			&t.CriticalSLADays, &t.HighSLADays, &t.MediumSLADays, &t.LowSLADays,
			&t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		tenants = append(tenants, t)
	}
	return tenants, rows.Err()
}

// TenantIDBySlug resolves scope without reading enrollment credentials.
func (db *DB) TenantIDBySlug(slug string) (int64, error) {
	if slug == "" {
		return 0, fmt.Errorf("tenant slug is required")
	}
	var id int64
	if err := db.conn.QueryRow(`SELECT id FROM tenants WHERE slug = ?`, slug).Scan(&id); err != nil {
		return 0, fmt.Errorf("tenant unavailable")
	}
	return id, nil
}
