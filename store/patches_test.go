package store

import (
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func TestInsertPatchPolicy(t *testing.T) {
	db := mustOpen(t)

	p := &model.PatchPolicy{
		TenantID:          1,
		Name:              "Auto-approve critical",
		Description:       "Auto-approve critical OS patches",
		OSFilter:          "windows",
		CategoryFilter:    "os",
		SeverityFilter:    "critical",
		AutoApprove:       true,
		ApprovalDelayDays: 3,
		MaintenanceWindow: "0 2 * * *",
		RebootPolicy:      "if_required",
		Enabled:           true,
	}

	id, err := db.InsertPatchPolicy(p)
	if err != nil {
		t.Fatalf("InsertPatchPolicy() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertPatchPolicy() returned id 0, want non-zero")
	}

	got, err := db.GetPatchPolicy(id)
	if err != nil {
		t.Fatalf("GetPatchPolicy(%d) error = %v", id, err)
	}
	if got == nil {
		t.Fatalf("GetPatchPolicy(%d) = nil, want policy", id)
	}
	if got.Name != "Auto-approve critical" {
		t.Errorf("Name = %q, want %q", got.Name, "Auto-approve critical")
	}
	if got.OSFilter != "windows" {
		t.Errorf("OSFilter = %q, want %q", got.OSFilter, "windows")
	}
	if !got.AutoApprove {
		t.Error("AutoApprove = false, want true")
	}
	if got.ApprovalDelayDays != 3 {
		t.Errorf("ApprovalDelayDays = %d, want 3", got.ApprovalDelayDays)
	}

	// Test tenant-scoped get.
	got2, err := db.GetPatchPolicy(id, 1)
	if err != nil {
		t.Fatalf("GetPatchPolicy(%d, 1) error = %v", id, err)
	}
	if got2 == nil {
		t.Error("GetPatchPolicy with matching tenant returned nil")
	}

	got3, err := db.GetPatchPolicy(id, 999)
	if err != nil {
		t.Fatalf("GetPatchPolicy(%d, 999) error = %v", id, err)
	}
	if got3 != nil {
		t.Error("GetPatchPolicy with wrong tenant returned non-nil")
	}

	// Test list.
	policies, err := db.ListPatchPolicies(1)
	if err != nil {
		t.Fatalf("ListPatchPolicies(1) error = %v", err)
	}
	if len(policies) != 1 {
		t.Errorf("ListPatchPolicies(1) returned %d, want 1", len(policies))
	}

	// Test update.
	got.Name = "Updated policy"
	got.Enabled = false
	if err := db.UpdatePatchPolicy(got); err != nil {
		t.Fatalf("UpdatePatchPolicy() error = %v", err)
	}
	updated, _ := db.GetPatchPolicy(id)
	if updated.Name != "Updated policy" {
		t.Errorf("Name after update = %q, want %q", updated.Name, "Updated policy")
	}
	if updated.Enabled {
		t.Error("Enabled after update = true, want false")
	}

	// Test delete.
	if err := db.DeletePatchPolicy(id); err != nil {
		t.Fatalf("DeletePatchPolicy() error = %v", err)
	}
	deleted, _ := db.GetPatchPolicy(id)
	if deleted != nil {
		t.Error("GetPatchPolicy after delete returned non-nil")
	}
}

func TestInsertPatchEntry(t *testing.T) {
	db := mustOpen(t)

	p := &model.PatchEntry{
		TenantID:         1,
		PackageName:      "Google Chrome",
		Vendor:           "Google",
		CurrentVersion:   "122.0.6261.111",
		AvailableVersion: "122.0.6261.112",
		OS:               "windows",
		Category:         "third_party",
		Severity:         "high",
		CVEs:             "CVE-2024-1234,CVE-2024-1235",
		KBArticle:        "",
		ReleaseDate:      "2024-03-01",
		RebootRequired:   false,
		Status:           "available",
	}

	id, err := db.InsertPatchEntry(p)
	if err != nil {
		t.Fatalf("InsertPatchEntry() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertPatchEntry() returned id 0, want non-zero")
	}

	got, err := db.GetPatchEntry(id)
	if err != nil {
		t.Fatalf("GetPatchEntry(%d) error = %v", id, err)
	}
	if got == nil {
		t.Fatalf("GetPatchEntry(%d) = nil, want entry", id)
	}
	if got.PackageName != "Google Chrome" {
		t.Errorf("PackageName = %q, want %q", got.PackageName, "Google Chrome")
	}
	if got.Severity != "high" {
		t.Errorf("Severity = %q, want %q", got.Severity, "high")
	}
	if got.Status != "available" {
		t.Errorf("Status = %q, want %q", got.Status, "available")
	}

	// Test list with status filter.
	all, err := db.ListPatchEntries(1, "")
	if err != nil {
		t.Fatalf("ListPatchEntries(1, \"\") error = %v", err)
	}
	if len(all) != 1 {
		t.Errorf("ListPatchEntries(1, \"\") returned %d, want 1", len(all))
	}

	available, err := db.ListPatchEntries(1, "available")
	if err != nil {
		t.Fatalf("ListPatchEntries(1, \"available\") error = %v", err)
	}
	if len(available) != 1 {
		t.Errorf("ListPatchEntries(1, \"available\") returned %d, want 1", len(available))
	}

	approved, err := db.ListPatchEntries(1, "approved")
	if err != nil {
		t.Fatalf("ListPatchEntries(1, \"approved\") error = %v", err)
	}
	if len(approved) != 0 {
		t.Errorf("ListPatchEntries(1, \"approved\") returned %d, want 0", len(approved))
	}
}

func TestApprovePatch(t *testing.T) {
	db := mustOpen(t)

	p := &model.PatchEntry{
		TenantID:         1,
		PackageName:      "openssl",
		AvailableVersion: "3.0.13",
		OS:               "linux",
		Category:         "os",
		Severity:         "critical",
		Status:           "available",
	}

	id, _ := db.InsertPatchEntry(p)

	if err := db.ApprovePatch(id, 1, "admin"); err != nil {
		t.Fatalf("ApprovePatch() error = %v", err)
	}

	got, _ := db.GetPatchEntry(id)
	if got.Status != "approved" {
		t.Errorf("Status after approve = %q, want %q", got.Status, "approved")
	}
	if got.ApprovedBy != "admin" {
		t.Errorf("ApprovedBy = %q, want %q", got.ApprovedBy, "admin")
	}
	if got.ApprovedAt == nil {
		t.Error("ApprovedAt = nil, want non-nil")
	}

	// Test UpdatePatchStatus.
	if err := db.UpdatePatchStatus(id, "deployed"); err != nil {
		t.Fatalf("UpdatePatchStatus() error = %v", err)
	}
	got2, _ := db.GetPatchEntry(id)
	if got2.Status != "deployed" {
		t.Errorf("Status after UpdatePatchStatus = %q, want %q", got2.Status, "deployed")
	}
}

func TestGetPatchStats(t *testing.T) {
	db := mustOpen(t)

	entries := []model.PatchEntry{
		{TenantID: 1, PackageName: "pkg1", Severity: "critical", Status: "available"},
		{TenantID: 1, PackageName: "pkg2", Severity: "high", Status: "available"},
		{TenantID: 1, PackageName: "pkg3", Severity: "critical", Status: "approved"},
		{TenantID: 1, PackageName: "pkg4", Severity: "medium", Status: "installed"},
		{TenantID: 1, PackageName: "pkg5", Severity: "high", Status: "failed"},
	}
	for i := range entries {
		if _, err := db.InsertPatchEntry(&entries[i]); err != nil {
			t.Fatalf("InsertPatchEntry() error = %v", err)
		}
	}

	stats, err := db.GetPatchStats(1)
	if err != nil {
		t.Fatalf("GetPatchStats(1) error = %v", err)
	}

	if stats.TotalPatches != 5 {
		t.Errorf("TotalPatches = %d, want 5", stats.TotalPatches)
	}
	if stats.PendingApproval != 2 {
		t.Errorf("PendingApproval = %d, want 2", stats.PendingApproval)
	}
	if stats.Approved != 1 {
		t.Errorf("Approved = %d, want 1", stats.Approved)
	}
	if stats.Installed != 1 {
		t.Errorf("Installed = %d, want 1", stats.Installed)
	}
	if stats.Failed != 1 {
		t.Errorf("Failed = %d, want 1", stats.Failed)
	}
	if stats.CriticalPending != 1 {
		t.Errorf("CriticalPending = %d, want 1", stats.CriticalPending)
	}
}

func TestInsertPatchDeployment(t *testing.T) {
	db := mustOpen(t)

	// Create prerequisite asset.
	now := time.Now().Truncate(time.Second)
	_, err := db.conn.Exec(`
		INSERT INTO assets (context, ip_address, hostname, first_seen, last_seen)
		VALUES ('internal', '10.0.0.1', 'server-01', ?, ?)`, now, now)
	if err != nil {
		t.Fatalf("insert asset: %v", err)
	}

	// Create prerequisite patch.
	pe := &model.PatchEntry{
		TenantID:         1,
		PackageName:      "nginx",
		AvailableVersion: "1.25.4",
		OS:               "linux",
		Severity:         "high",
		Status:           "approved",
	}
	patchID, _ := db.InsertPatchEntry(pe)

	d := &model.PatchDeployment{
		TenantID:     1,
		PatchID:      patchID,
		AssetID:      1,
		AgentID:      "agent-uuid-123",
		Status:       "pending",
		RebootNeeded: false,
	}

	id, err := db.InsertPatchDeployment(d)
	if err != nil {
		t.Fatalf("InsertPatchDeployment() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertPatchDeployment() returned id 0, want non-zero")
	}

	got, err := db.GetPatchDeployment(id)
	if err != nil {
		t.Fatalf("GetPatchDeployment(%d) error = %v", id, err)
	}
	if got == nil {
		t.Fatalf("GetPatchDeployment(%d) = nil, want deployment", id)
	}
	if got.Status != "pending" {
		t.Errorf("Status = %q, want %q", got.Status, "pending")
	}
	if got.AgentID != "agent-uuid-123" {
		t.Errorf("AgentID = %q, want %q", got.AgentID, "agent-uuid-123")
	}
	if got.PatchID != patchID {
		t.Errorf("PatchID = %d, want %d", got.PatchID, patchID)
	}

	// Test list.
	all, err := db.ListPatchDeployments(1, 0)
	if err != nil {
		t.Fatalf("ListPatchDeployments(1, 0) error = %v", err)
	}
	if len(all) != 1 {
		t.Errorf("ListPatchDeployments(1, 0) returned %d, want 1", len(all))
	}

	byPatch, err := db.ListPatchDeployments(1, patchID)
	if err != nil {
		t.Fatalf("ListPatchDeployments(1, %d) error = %v", patchID, err)
	}
	if len(byPatch) != 1 {
		t.Errorf("ListPatchDeployments(1, %d) returned %d, want 1", patchID, len(byPatch))
	}

	empty, err := db.ListPatchDeployments(1, 9999)
	if err != nil {
		t.Fatalf("ListPatchDeployments(1, 9999) error = %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("ListPatchDeployments(1, 9999) returned %d, want 0", len(empty))
	}
}

func TestUpdateDeploymentStatus(t *testing.T) {
	db := mustOpen(t)

	// Create prerequisite asset.
	now := time.Now().Truncate(time.Second)
	_, err := db.conn.Exec(`
		INSERT INTO assets (context, ip_address, hostname, first_seen, last_seen)
		VALUES ('internal', '10.0.0.2', 'server-02', ?, ?)`, now, now)
	if err != nil {
		t.Fatalf("insert asset: %v", err)
	}

	pe := &model.PatchEntry{
		TenantID:         1,
		PackageName:      "curl",
		AvailableVersion: "8.6.0",
		OS:               "linux",
		Severity:         "medium",
		Status:           "approved",
	}
	patchID, _ := db.InsertPatchEntry(pe)

	d := &model.PatchDeployment{
		TenantID: 1,
		PatchID:  patchID,
		AssetID:  1,
		Status:   "pending",
	}
	id, _ := db.InsertPatchDeployment(d)

	// Transition to downloading — should set started_at.
	if err := db.UpdateDeploymentStatus(id, 1, "downloading", ""); err != nil {
		t.Fatalf("UpdateDeploymentStatus(downloading) error = %v", err)
	}
	got, _ := db.GetPatchDeployment(id)
	if got.Status != "downloading" {
		t.Errorf("Status = %q, want %q", got.Status, "downloading")
	}
	if got.StartedAt == nil {
		t.Error("StartedAt = nil after downloading, want non-nil")
	}

	// Transition to installed — should set completed_at.
	if err := db.UpdateDeploymentStatus(id, 1, "installed", ""); err != nil {
		t.Fatalf("UpdateDeploymentStatus(installed) error = %v", err)
	}
	got2, _ := db.GetPatchDeployment(id)
	if got2.Status != "installed" {
		t.Errorf("Status = %q, want %q", got2.Status, "installed")
	}
	if got2.CompletedAt == nil {
		t.Error("CompletedAt = nil after installed, want non-nil")
	}

	// Test failed with error message.
	d2 := &model.PatchDeployment{
		TenantID: 1,
		PatchID:  patchID,
		AssetID:  1,
		Status:   "pending",
	}
	id2, _ := db.InsertPatchDeployment(d2)
	if err := db.UpdateDeploymentStatus(id2, 1, "failed", "dependency conflict"); err != nil {
		t.Fatalf("UpdateDeploymentStatus(failed) error = %v", err)
	}
	got3, _ := db.GetPatchDeployment(id2)
	if got3.Status != "failed" {
		t.Errorf("Status = %q, want %q", got3.Status, "failed")
	}
	if got3.ErrorMsg != "dependency conflict" {
		t.Errorf("ErrorMsg = %q, want %q", got3.ErrorMsg, "dependency conflict")
	}
}

func TestUpsertPatchEntry(t *testing.T) {
	db := mustOpen(t)
	defer db.Close()

	p := &model.PatchEntry{
		TenantID:    1,
		PackageName: "Test Update KB123",
		Vendor:      "Microsoft",
		OS:          "windows",
		Category:    "os",
		Severity:    "high",
		KBArticle:   "KB123",
		Status:      "available",
	}

	id1, isNew, err := db.UpsertPatchEntry(p)
	if err != nil {
		t.Fatalf("UpsertPatchEntry() error = %v", err)
	}
	if !isNew {
		t.Error("UpsertPatchEntry() isNew = false, want true")
	}
	if id1 == 0 {
		t.Error("UpsertPatchEntry() id = 0, want > 0")
	}

	// Upsert same KB — should update, not insert
	p2 := &model.PatchEntry{
		TenantID:    1,
		PackageName: "Test Update KB123 v2",
		Vendor:      "Microsoft",
		OS:          "windows",
		Category:    "os",
		Severity:    "critical",
		KBArticle:   "KB123",
		CVEs:        "CVE-2026-1234",
		Status:      "available",
	}

	id2, isNew2, err := db.UpsertPatchEntry(p2)
	if err != nil {
		t.Fatalf("UpsertPatchEntry() update error = %v", err)
	}
	if isNew2 {
		t.Error("UpsertPatchEntry() isNew = true, want false (should update)")
	}
	if id2 != id1 {
		t.Errorf("UpsertPatchEntry() id = %d, want %d (same record)", id2, id1)
	}

	got, _ := db.GetPatchEntry(id1)
	if got.Severity != "critical" {
		t.Errorf("Severity = %q, want %q after upsert", got.Severity, "critical")
	}
	if got.CVEs != "CVE-2026-1234" {
		t.Errorf("CVEs = %q, want %q after upsert", got.CVEs, "CVE-2026-1234")
	}

	// Upsert by name (no KB)
	p3 := &model.PatchEntry{
		TenantID:    1,
		PackageName: "Third Party App",
		Vendor:      "Acme",
		OS:          "windows",
		Category:    "third_party",
		Severity:    "medium",
		Status:      "available",
	}

	id3, isNew3, err := db.UpsertPatchEntry(p3)
	if err != nil {
		t.Fatalf("UpsertPatchEntry() name-based error = %v", err)
	}
	if !isNew3 {
		t.Error("UpsertPatchEntry() isNew = false, want true for new name")
	}

	// Re-upsert by name
	p4 := &model.PatchEntry{
		TenantID:         1,
		PackageName:      "Third Party App",
		Vendor:           "Acme Corp",
		AvailableVersion: "2.0",
		OS:               "windows",
		Category:         "third_party",
		Severity:         "high",
		Status:           "available",
	}

	id4, isNew4, err := db.UpsertPatchEntry(p4)
	if err != nil {
		t.Fatalf("UpsertPatchEntry() name re-upsert error = %v", err)
	}
	if isNew4 {
		t.Error("UpsertPatchEntry() isNew = true, want false for same name")
	}
	if id4 != id3 {
		t.Errorf("UpsertPatchEntry() id = %d, want %d (same record)", id4, id3)
	}

	// Different KB, same tenant — should create new
	p5 := &model.PatchEntry{
		TenantID:    1,
		PackageName: "Test Update KB999",
		Vendor:      "Microsoft",
		OS:          "windows",
		KBArticle:   "KB999",
		Severity:    "high",
		Status:      "available",
	}

	_, isNew5, err := db.UpsertPatchEntry(p5)
	if err != nil {
		t.Fatalf("UpsertPatchEntry() diff KB error = %v", err)
	}
	if !isNew5 {
		t.Error("UpsertPatchEntry() isNew = false, want true for different KB")
	}
}
