package store

import (
	"testing"
)

func TestCIRPPlanCRUD(t *testing.T) {
	db := mustOpen(t)

	// Insert
	id, err := db.InsertCIRPPlan(1, "Acme Corp", "government",
		`{"systems":["servers"]}`, `["detect incidents"]`,
		`[{"level":"critical"}]`, `[{"condition":"severity=critical"}]`,
		`[{"name":"alert"}]`, `[{"source":"SIEM"}]`,
		`[{"phase":"containment"}]`, `[{"tool":"SIEM"}]`,
		`[{"audience":"IR Team"}]`, `[{"framework":"CMMC"}]`)
	if err != nil {
		t.Fatalf("InsertCIRPPlan() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertCIRPPlan() returned id 0")
	}

	// Get
	plan, err := db.GetCIRPPlan(id, 1)
	if err != nil {
		t.Fatalf("GetCIRPPlan(%d) error = %v", id, err)
	}
	if plan.OrgName != "Acme Corp" {
		t.Errorf("OrgName = %q, want %q", plan.OrgName, "Acme Corp")
	}
	if plan.Industry != "government" {
		t.Errorf("Industry = %q, want %q", plan.Industry, "government")
	}
	if plan.Status != "draft" {
		t.Errorf("Status = %q, want %q", plan.Status, "draft")
	}

	// List
	plans, err := db.ListCIRPPlans(1)
	if err != nil {
		t.Fatalf("ListCIRPPlans() error = %v", err)
	}
	if len(plans) != 1 {
		t.Errorf("ListCIRPPlans() returned %d plans, want 1", len(plans))
	}

	// Update status
	if err := db.UpdateCIRPPlanStatus(id, 1, "active"); err != nil {
		t.Fatalf("UpdateCIRPPlanStatus() error = %v", err)
	}
	plan, _ = db.GetCIRPPlan(id, 1)
	if plan.Status != "active" {
		t.Errorf("Status after update = %q, want %q", plan.Status, "active")
	}

	// Update section
	if err := db.UpdateCIRPPlanSection(id, 1, "org_name", "New Corp"); err != nil {
		t.Fatalf("UpdateCIRPPlanSection() error = %v", err)
	}
	plan, _ = db.GetCIRPPlan(id, 1)
	if plan.OrgName != "New Corp" {
		t.Errorf("OrgName after update = %q, want %q", plan.OrgName, "New Corp")
	}

	// Update invalid section
	if err := db.UpdateCIRPPlanSection(id, 1, "drop_table", "bad"); err == nil {
		t.Error("UpdateCIRPPlanSection() with invalid column should return error")
	}

	// Approve
	if err := db.ApproveCIRPPlan(id, 1, "admin", "2027-03-16"); err != nil {
		t.Fatalf("ApproveCIRPPlan() error = %v", err)
	}
	plan, _ = db.GetCIRPPlan(id, 1)
	if plan.ApprovedBy != "admin" {
		t.Errorf("ApprovedBy = %q, want %q", plan.ApprovedBy, "admin")
	}
	if plan.ReviewDate != "2027-03-16" {
		t.Errorf("ReviewDate = %q, want %q", plan.ReviewDate, "2027-03-16")
	}
}

func TestCIRPContactCRUD(t *testing.T) {
	db := mustOpen(t)

	planID, err := db.InsertCIRPPlan(1, "Test Corp", "", "{}", "[]", "[]", "[]", "[]", "[]", "[]", "[]", "[]", "[]")
	if err != nil {
		t.Fatalf("InsertCIRPPlan() error = %v", err)
	}

	// Insert contact
	contactID, err := db.InsertCIRPContact(planID, "John Doe", "CISO", "incident_commander", "john@test.com", "555-1234", 1)
	if err != nil {
		t.Fatalf("InsertCIRPContact() error = %v", err)
	}
	if contactID == 0 {
		t.Fatal("InsertCIRPContact() returned id 0")
	}

	// Insert second contact
	_, err = db.InsertCIRPContact(planID, "Jane Smith", "Analyst", "lead_analyst", "jane@test.com", "555-5678", 2)
	if err != nil {
		t.Fatalf("InsertCIRPContact() error = %v", err)
	}

	// List contacts
	contacts, err := db.ListCIRPContacts(planID)
	if err != nil {
		t.Fatalf("ListCIRPContacts() error = %v", err)
	}
	if len(contacts) != 2 {
		t.Errorf("ListCIRPContacts() returned %d contacts, want 2", len(contacts))
	}
	// Should be ordered by escalation_order
	if contacts[0].EscalationOrder != 1 {
		t.Errorf("first contact EscalationOrder = %d, want 1", contacts[0].EscalationOrder)
	}

	// Delete contact
	if err := db.DeleteCIRPContact(contactID, 1); err != nil {
		t.Fatalf("DeleteCIRPContact() error = %v", err)
	}
	contacts, _ = db.ListCIRPContacts(planID)
	if len(contacts) != 1 {
		t.Errorf("after delete, ListCIRPContacts() returned %d contacts, want 1", len(contacts))
	}
}
