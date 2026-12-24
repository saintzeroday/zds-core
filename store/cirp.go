package store

import (
	"fmt"
	"time"
)

// CIRPPlanRow is the database representation of a CIRP plan.
type CIRPPlanRow struct {
	ID                 int64
	TenantID           int64
	Version            int
	Status             string
	OrgName            string
	Industry           string
	Scope              string
	Objectives         string
	ClassificationJSON string
	EscalationJSON     string
	CommunicationJSON  string
	DetectionJSON      string
	ContainmentJSON    string
	ToolsJSON          string
	TrainingJSON       string
	RegulatoryJSON     string
	ApprovedBy         string
	ApprovedAt         *time.Time
	ReviewDate         string
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// CIRPContactRow is the database representation of a CIRP contact.
type CIRPContactRow struct {
	ID              int64
	PlanID          int64
	Name            string
	Title           string
	Role            string
	Email           string
	Phone           string
	EscalationOrder int
	CreatedAt       time.Time
}

// InsertCIRPPlan creates a new CIRP plan and returns its ID.
func (db *DB) InsertCIRPPlan(tenantID int64, orgName, industry, scope, objectives, classification, escalation, communication, detection, containment, tools, training, regulatory string) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO cirp_plans (tenant_id, org_name, industry, scope, objectives,
			classification_json, escalation_json, communication_json, detection_json,
			containment_json, tools_json, training_json, regulatory_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tenantID, orgName, industry, scope, objectives,
		classification, escalation, communication, detection,
		containment, tools, training, regulatory)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetCIRPPlan returns a single CIRP plan by ID, scoped to tenantID;
// returns nil if not found or owned by another tenant.
func (db *DB) GetCIRPPlan(id, tenantID int64) (*CIRPPlanRow, error) {
	row := db.conn.QueryRow(`
		SELECT id, tenant_id, version, status, org_name, industry,
			scope, objectives, classification_json, escalation_json,
			communication_json, detection_json, containment_json,
			tools_json, training_json, regulatory_json,
			approved_by, approved_at, review_date, created_at, updated_at
		FROM cirp_plans WHERE id = ? AND tenant_id = ?`, id, tenantID)

	p := &CIRPPlanRow{}
	err := row.Scan(&p.ID, &p.TenantID, &p.Version, &p.Status, &p.OrgName, &p.Industry,
		&p.Scope, &p.Objectives, &p.ClassificationJSON, &p.EscalationJSON,
		&p.CommunicationJSON, &p.DetectionJSON, &p.ContainmentJSON,
		&p.ToolsJSON, &p.TrainingJSON, &p.RegulatoryJSON,
		&p.ApprovedBy, &p.ApprovedAt, &p.ReviewDate, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// ListCIRPPlans returns all CIRP plans for a tenant.
func (db *DB) ListCIRPPlans(tenantID int64) ([]CIRPPlanRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, tenant_id, version, status, org_name, industry,
			scope, objectives, classification_json, escalation_json,
			communication_json, detection_json, containment_json,
			tools_json, training_json, regulatory_json,
			approved_by, approved_at, review_date, created_at, updated_at
		FROM cirp_plans WHERE tenant_id = ? ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var plans []CIRPPlanRow
	for rows.Next() {
		var p CIRPPlanRow
		if err := rows.Scan(&p.ID, &p.TenantID, &p.Version, &p.Status, &p.OrgName, &p.Industry,
			&p.Scope, &p.Objectives, &p.ClassificationJSON, &p.EscalationJSON,
			&p.CommunicationJSON, &p.DetectionJSON, &p.ContainmentJSON,
			&p.ToolsJSON, &p.TrainingJSON, &p.RegulatoryJSON,
			&p.ApprovedBy, &p.ApprovedAt, &p.ReviewDate, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		plans = append(plans, p)
	}
	return plans, rows.Err()
}

// UpdateCIRPPlanStatus updates a plan's status, scoped to tenantID;
// affects no rows if not found or owned by another tenant.
func (db *DB) UpdateCIRPPlanStatus(id, tenantID int64, status string) error {
	_, err := db.conn.Exec(`UPDATE cirp_plans SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?`, status, id, tenantID)
	return err
}

// UpdateCIRPPlanSection updates a specific JSON section of a plan, scoped to
// tenantID; affects no rows if not found or owned by another tenant.
func (db *DB) UpdateCIRPPlanSection(id, tenantID int64, column, value string) error {
	// Only allow known JSON columns to prevent SQL injection.
	allowed := map[string]bool{
		"scope": true, "objectives": true, "classification_json": true,
		"escalation_json": true, "communication_json": true, "detection_json": true,
		"containment_json": true, "tools_json": true, "training_json": true,
		"regulatory_json": true, "org_name": true, "industry": true,
	}
	if !allowed[column] {
		return fmt.Errorf("unknown section: %s", column)
	}
	_, err := db.conn.Exec(
		`UPDATE cirp_plans SET `+column+` = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?`,
		value, id, tenantID)
	return err
}

// ApproveCIRPPlan marks a plan as active with approval metadata, scoped to
// tenantID; affects no rows if not found or owned by another tenant.
func (db *DB) ApproveCIRPPlan(id, tenantID int64, approvedBy, reviewDate string) error {
	now := time.Now()
	_, err := db.conn.Exec(`
		UPDATE cirp_plans SET status = 'active', approved_by = ?, approved_at = ?,
			review_date = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?`,
		approvedBy, now, reviewDate, id, tenantID)
	return err
}

// InsertCIRPContact adds a contact to a CIRP plan.
func (db *DB) InsertCIRPContact(planID int64, name, title, role, email, phone string, escalationOrder int) (int64, error) {
	res, err := db.conn.Exec(`
		INSERT INTO cirp_contacts (plan_id, name, title, role, email, phone, escalation_order)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		planID, name, title, role, email, phone, escalationOrder)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListCIRPContacts returns all contacts for a CIRP plan.
func (db *DB) ListCIRPContacts(planID int64) ([]CIRPContactRow, error) {
	rows, err := db.conn.Query(`
		SELECT id, plan_id, name, title, role, email, phone, escalation_order, created_at
		FROM cirp_contacts WHERE plan_id = ? ORDER BY escalation_order`, planID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var contacts []CIRPContactRow
	for rows.Next() {
		var c CIRPContactRow
		if err := rows.Scan(&c.ID, &c.PlanID, &c.Name, &c.Title, &c.Role,
			&c.Email, &c.Phone, &c.EscalationOrder, &c.CreatedAt); err != nil {
			return nil, err
		}
		contacts = append(contacts, c)
	}
	return contacts, rows.Err()
}

// DeleteCIRPContact removes a contact from a plan, scoped to tenantID via the
// parent plan; affects no rows if the contact's plan is not found or owned by
// another tenant. cirp_contacts has no tenant_id column, so ownership is
// enforced through cirp_plans.
func (db *DB) DeleteCIRPContact(id, tenantID int64) error {
	_, err := db.conn.Exec(
		`DELETE FROM cirp_contacts WHERE id = ? AND plan_id IN (SELECT id FROM cirp_plans WHERE tenant_id = ?)`,
		id, tenantID)
	return err
}
