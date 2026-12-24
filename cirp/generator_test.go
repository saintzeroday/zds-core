package cirp

import (
	"encoding/json"
	"testing"
)

func TestGenerateDefaultPlan(t *testing.T) {
	plan := GenerateDefaultPlan("Acme Corp", "government")

	if plan.OrgName != "Acme Corp" {
		t.Errorf("OrgName = %q, want %q", plan.OrgName, "Acme Corp")
	}
	if plan.Industry != "government" {
		t.Errorf("Industry = %q, want %q", plan.Industry, "government")
	}
	if plan.Status != StatusDraft {
		t.Errorf("Status = %q, want %q", plan.Status, StatusDraft)
	}
	if plan.Version != 1 {
		t.Errorf("Version = %d, want 1", plan.Version)
	}

	// Verify all JSON sections are valid JSON
	sections := map[string]string{
		"Scope":             plan.Scope,
		"Objectives":        plan.Objectives,
		"Classification":    plan.ClassificationJSON,
		"Escalation":        plan.EscalationJSON,
		"Communication":     plan.CommunicationJSON,
		"Detection":         plan.DetectionJSON,
		"Containment":       plan.ContainmentJSON,
		"Tools":             plan.ToolsJSON,
		"Training":          plan.TrainingJSON,
		"Regulatory":        plan.RegulatoryJSON,
	}

	for name, jsonStr := range sections {
		if jsonStr == "" || jsonStr == "[]" {
			t.Errorf("section %s is empty", name)
			continue
		}
		if !json.Valid([]byte(jsonStr)) {
			t.Errorf("section %s is not valid JSON: %s", name, jsonStr[:min(len(jsonStr), 100)])
		}
	}
}

func TestGenerateDefaultPlanHealthcare(t *testing.T) {
	plan := GenerateDefaultPlan("Health Corp", "healthcare")

	var reqs []RegulatoryRequirement
	if err := json.Unmarshal([]byte(plan.RegulatoryJSON), &reqs); err != nil {
		t.Fatalf("failed to unmarshal regulatory JSON: %v", err)
	}

	foundHIPAA := false
	for _, r := range reqs {
		if r.Framework == "HIPAA" {
			foundHIPAA = true
			break
		}
	}
	if !foundHIPAA {
		t.Error("healthcare plan should include HIPAA regulatory requirement")
	}
}

func TestGenerateDefaultPlanFinancial(t *testing.T) {
	plan := GenerateDefaultPlan("Bank Corp", "financial")

	var reqs []RegulatoryRequirement
	if err := json.Unmarshal([]byte(plan.RegulatoryJSON), &reqs); err != nil {
		t.Fatalf("failed to unmarshal regulatory JSON: %v", err)
	}

	foundSEC := false
	for _, r := range reqs {
		if r.Framework == "GLBA / SEC" {
			foundSEC = true
			break
		}
	}
	if !foundSEC {
		t.Error("financial plan should include GLBA/SEC regulatory requirement")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
