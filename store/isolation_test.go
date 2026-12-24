package store

import (
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/easm"
	"github.com/saintzeroday/zds-core/model"
)

// makeTenant creates a tenant and returns its id (tenant_id is a FK, so isolation
// tests must use real tenant rows rather than arbitrary ids).
func makeTenant(t *testing.T, db *DB, slug string) int64 {
	t.Helper()
	id, err := db.InsertTenant(&model.Tenant{Name: slug, Slug: slug})
	if err != nil {
		t.Fatalf("InsertTenant(%q) error = %v", slug, err)
	}
	return id
}

// TestTenantIsolation is the adversarial proof that the store's by-id accessors
// are airtight across tenants: a row created by tenant A must be invisible and
// immutable to tenant B. For every per-tenant domain it inserts a row under
// tenantA, then asserts that:
//   - the by-id getter returns nil when queried as tenantB (cross-tenant read denied),
//   - the by-id getter returns the row when queried as tenantA (own read works),
//   - by-id mutators/deletes as tenantB are no-ops (the row, read back as tenantA,
//     is unchanged / still present).
//
// This is the regression guard for the multi-tenant data walls. If someone adds a
// new by-id accessor without a tenant filter, the matching subtest here should be
// extended — and a missing filter makes the cross-tenant assertion fail loudly.
func TestTenantIsolation(t *testing.T) {
	t.Run("incidents", func(t *testing.T) {
		db := mustOpen(t)
		tenantA, tenantB := makeTenant(t, db, "a"), makeTenant(t, db, "b")
		id, err := db.InsertIncident(tenantA, "A-incident", "desc", "high", "malware")
		if err != nil {
			t.Fatalf("InsertIncident() error = %v", err)
		}
		if got, _ := db.GetIncident(id, tenantB); got != nil {
			t.Errorf("GetIncident(%d, tenantB) = %v, want nil (cross-tenant read)", id, got)
		}
		if got, _ := db.GetIncident(id, tenantA); got == nil {
			t.Errorf("GetIncident(%d, tenantA) = nil, want row", id)
		}
		// Cross-tenant status update must not take effect.
		if err := db.UpdateIncidentStatus(id, tenantB, "closed"); err != nil {
			t.Fatalf("UpdateIncidentStatus(tenantB) error = %v", err)
		}
		if got, _ := db.GetIncident(id, tenantA); got == nil || got.Status == "closed" {
			t.Errorf("incident status mutated across tenant boundary: %+v", got)
		}
	})

	t.Run("workflows", func(t *testing.T) {
		db := mustOpen(t)
		tenantA, tenantB := makeTenant(t, db, "a"), makeTenant(t, db, "b")
		id, err := db.InsertWorkflow(tenantA, "A-wf", "d", "manual", "", "[]")
		if err != nil {
			t.Fatalf("InsertWorkflow() error = %v", err)
		}
		if got, _ := db.GetWorkflow(id, tenantB); got != nil {
			t.Errorf("GetWorkflow(%d, tenantB) = %v, want nil", id, got)
		}
		if got, _ := db.GetWorkflow(id, tenantA); got == nil {
			t.Errorf("GetWorkflow(%d, tenantA) = nil, want row", id)
		}
		// Baseline via the owning tenant, then flip via the other tenant and
		// assert the baseline survives (the cross-tenant write is a no-op).
		if err := db.UpdateWorkflowEnabled(id, tenantA, false); err != nil {
			t.Fatalf("UpdateWorkflowEnabled(tenantA) error = %v", err)
		}
		if err := db.UpdateWorkflowEnabled(id, tenantB, true); err != nil {
			t.Fatalf("UpdateWorkflowEnabled(tenantB) error = %v", err)
		}
		if got, _ := db.GetWorkflow(id, tenantA); got == nil || got.Enabled {
			t.Errorf("workflow enabled flag mutated across tenant boundary: %+v", got)
		}
	})

	t.Run("integrations", func(t *testing.T) {
		db := mustOpen(t)
		tenantA, tenantB := makeTenant(t, db, "a"), makeTenant(t, db, "b")
		id, err := db.InsertIntegration(tenantA, "A-int", "jira", `{}`)
		if err != nil {
			t.Fatalf("InsertIntegration() error = %v", err)
		}
		if got, _ := db.GetIntegration(id, tenantB); got != nil {
			t.Errorf("GetIntegration(%d, tenantB) = %v, want nil", id, got)
		}
		if got, _ := db.GetIntegration(id, tenantA); got == nil {
			t.Errorf("GetIntegration(%d, tenantA) = nil, want row", id)
		}
		// Cross-tenant delete must not remove it.
		if err := db.DeleteIntegration(id, tenantB); err != nil {
			t.Fatalf("DeleteIntegration(tenantB) error = %v", err)
		}
		if got, _ := db.GetIntegration(id, tenantA); got == nil {
			t.Errorf("integration deleted across tenant boundary")
		}
		// Own delete works.
		if err := db.DeleteIntegration(id, tenantA); err != nil {
			t.Fatalf("DeleteIntegration(tenantA) error = %v", err)
		}
		if got, _ := db.GetIntegration(id, tenantA); got != nil {
			t.Errorf("own delete did not remove integration")
		}
	})

	t.Run("diamond_events", func(t *testing.T) {
		db := mustOpen(t)
		tenantA, tenantB := makeTenant(t, db, "a"), makeTenant(t, db, "b")
		id, err := db.InsertDiamondEvent(tenantA, 0, time.Now(), "delivery", "adv", "infra", "cap", "victim", "T1566", "manual", 0, 0.5, "n", "tester")
		if err != nil {
			t.Fatalf("InsertDiamondEvent() error = %v", err)
		}
		if got, _ := db.GetDiamondEvent(id, tenantB); got != nil {
			t.Errorf("GetDiamondEvent(%d, tenantB) = %v, want nil", id, got)
		}
		if got, _ := db.GetDiamondEvent(id, tenantA); got == nil {
			t.Errorf("GetDiamondEvent(%d, tenantA) = nil, want row", id)
		}
	})

	t.Run("activity_threads", func(t *testing.T) {
		db := mustOpen(t)
		tenantA, tenantB := makeTenant(t, db, "a"), makeTenant(t, db, "b")
		id, err := db.InsertActivityThread(tenantA, "A-thread", "adv", "camp")
		if err != nil {
			t.Fatalf("InsertActivityThread() error = %v", err)
		}
		if got, _ := db.GetActivityThread(id, tenantB); got != nil {
			t.Errorf("GetActivityThread(%d, tenantB) = %v, want nil", id, got)
		}
		if got, _ := db.GetActivityThread(id, tenantA); got == nil {
			t.Errorf("GetActivityThread(%d, tenantA) = nil, want row", id)
		}
		if err := db.UpdateThreadStatus(id, "closed", tenantB); err != nil {
			t.Fatalf("UpdateThreadStatus(tenantB) error = %v", err)
		}
		if got, _ := db.GetActivityThread(id, tenantA); got == nil || got.Status == "closed" {
			t.Errorf("thread status mutated across tenant boundary: %+v", got)
		}
	})

	t.Run("cirp_plans", func(t *testing.T) {
		db := mustOpen(t)
		tenantA, tenantB := makeTenant(t, db, "a"), makeTenant(t, db, "b")
		id, err := db.InsertCIRPPlan(tenantA, "Acme", "tech", "", "", "", "", "", "", "", "", "", "")
		if err != nil {
			t.Fatalf("InsertCIRPPlan() error = %v", err)
		}
		if got, _ := db.GetCIRPPlan(id, tenantB); got != nil {
			t.Errorf("GetCIRPPlan(%d, tenantB) = %v, want nil", id, got)
		}
		if got, _ := db.GetCIRPPlan(id, tenantA); got == nil {
			t.Errorf("GetCIRPPlan(%d, tenantA) = nil, want row", id)
		}
		if err := db.UpdateCIRPPlanStatus(id, tenantB, "active"); err != nil {
			t.Fatalf("UpdateCIRPPlanStatus(tenantB) error = %v", err)
		}
		if got, _ := db.GetCIRPPlan(id, tenantA); got == nil || got.Status == "active" {
			t.Errorf("cirp plan status mutated across tenant boundary: %+v", got)
		}
	})

	t.Run("tabletop_exercises", func(t *testing.T) {
		db := mustOpen(t)
		tenantA, tenantB := makeTenant(t, db, "a"), makeTenant(t, db, "b")
		scenarioID, err := db.InsertScenario(tenantA, "Scn", "d", "ransomware", "intermediate", 60, "tech", "[]", false)
		if err != nil {
			t.Fatalf("InsertScenario() error = %v", err)
		}
		id, err := db.InsertTabletopExercise(tenantA, scenarioID, 0, "A-ex", "fac", "[]", nil)
		if err != nil {
			t.Fatalf("InsertTabletopExercise() error = %v", err)
		}
		if got, _ := db.GetTabletopExercise(id, tenantB); got != nil {
			t.Errorf("GetTabletopExercise(%d, tenantB) = %v, want nil", id, got)
		}
		if got, _ := db.GetTabletopExercise(id, tenantA); got == nil {
			t.Errorf("GetTabletopExercise(%d, tenantA) = nil, want row", id)
		}
		if err := db.UpdateTabletopExerciseStatus(id, tenantB, "in_progress"); err != nil {
			t.Fatalf("UpdateTabletopExerciseStatus(tenantB) error = %v", err)
		}
		if got, _ := db.GetTabletopExercise(id, tenantA); got == nil || got.Status == "in_progress" {
			t.Errorf("exercise status mutated across tenant boundary: %+v", got)
		}
	})

	t.Run("threat_feeds", func(t *testing.T) {
		db := mustOpen(t)
		tenantA, tenantB := makeTenant(t, db, "a"), makeTenant(t, db, "b")
		id, err := db.InsertThreatFeed(tenantA, "A-feed", "stix", "https://x", "d", 60)
		if err != nil {
			t.Fatalf("InsertThreatFeed() error = %v", err)
		}
		if got, _ := db.GetThreatFeed(id, tenantB); got != nil {
			t.Errorf("GetThreatFeed(%d, tenantB) = %v, want nil", id, got)
		}
		if got, _ := db.GetThreatFeed(id, tenantA); got == nil {
			t.Errorf("GetThreatFeed(%d, tenantA) = nil, want row", id)
		}
		if err := db.DeleteThreatFeed(id, tenantB); err != nil {
			t.Fatalf("DeleteThreatFeed(tenantB) error = %v", err)
		}
		if got, _ := db.GetThreatFeed(id, tenantA); got == nil {
			t.Errorf("threat feed deleted across tenant boundary")
		}
	})

	t.Run("attack_path_results", func(t *testing.T) {
		db := mustOpen(t)
		tenantA, tenantB := makeTenant(t, db, "a"), makeTenant(t, db, "b")
		id, err := db.InsertAnalysisResult(tenantA, "[]", 0, 0, 0, "[]", 10)
		if err != nil {
			t.Fatalf("InsertAnalysisResult() error = %v", err)
		}
		if got, _ := db.GetAnalysisResult(id, tenantB); got != nil {
			t.Errorf("GetAnalysisResult(%d, tenantB) = %v, want nil", id, got)
		}
		if got, _ := db.GetAnalysisResult(id, tenantA); got == nil {
			t.Errorf("GetAnalysisResult(%d, tenantA) = nil, want row", id)
		}
		if err := db.DeleteAnalysisResult(id, tenantB); err != nil {
			t.Fatalf("DeleteAnalysisResult(tenantB) error = %v", err)
		}
		if got, _ := db.GetAnalysisResult(id, tenantA); got == nil {
			t.Errorf("analysis result deleted across tenant boundary")
		}
	})

	t.Run("external_assets", func(t *testing.T) {
		db := mustOpen(t)
		tenantA, tenantB := makeTenant(t, db, "a"), makeTenant(t, db, "b")
		id, err := db.InsertExternalAsset(&easm.ExternalAsset{
			TenantID: tenantA, Type: "host", Value: "a.example.com", Hostname: "a.example.com", Source: "ct",
		})
		if err != nil {
			t.Fatalf("InsertExternalAsset() error = %v", err)
		}
		if got, _ := db.GetExternalAsset(id, tenantB); got != nil {
			t.Errorf("GetExternalAsset(%d, tenantB) = %v, want nil", id, got)
		}
		if got, _ := db.GetExternalAsset(id, tenantA); got == nil {
			t.Errorf("GetExternalAsset(%d, tenantA) = nil, want row", id)
		}
		if err := db.DeleteExternalAsset(id, tenantB); err != nil {
			t.Fatalf("DeleteExternalAsset(tenantB) error = %v", err)
		}
		if got, _ := db.GetExternalAsset(id, tenantA); got == nil {
			t.Errorf("external asset deleted across tenant boundary")
		}
	})
}
