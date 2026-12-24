package store

import (
	"testing"
	"time"
)

func TestIntegrationCRUD(t *testing.T) {
	db := mustOpen(t)

	// Insert.
	id, err := db.InsertIntegration(1, "Jira Cloud", "jira", `{"url":"https://test.atlassian.net","project":"SEC","token":"abc"}`)
	if err != nil {
		t.Fatalf("InsertIntegration() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertIntegration() returned id 0")
	}

	// Get.
	intg, err := db.GetIntegration(id, 1)
	if err != nil {
		t.Fatalf("GetIntegration() error = %v", err)
	}
	if intg.Name != "Jira Cloud" {
		t.Errorf("intg.Name = %q, want %q", intg.Name, "Jira Cloud")
	}
	if intg.Provider != "jira" {
		t.Errorf("intg.Provider = %q, want %q", intg.Provider, "jira")
	}
	if !intg.Enabled {
		t.Error("intg.Enabled = false, want true")
	}

	// List.
	list, err := db.ListIntegrations(1)
	if err != nil {
		t.Fatalf("ListIntegrations() error = %v", err)
	}
	if len(list) != 1 {
		t.Errorf("ListIntegrations() count = %d, want 1", len(list))
	}

	// Update.
	if err := db.UpdateIntegration(id, 1, "Jira Updated", "jira", false, `{"url":"https://new.atlassian.net"}`); err != nil {
		t.Fatalf("UpdateIntegration() error = %v", err)
	}
	updated, _ := db.GetIntegration(id, 1)
	if updated.Name != "Jira Updated" {
		t.Errorf("updated name = %q, want %q", updated.Name, "Jira Updated")
	}
	if updated.Enabled {
		t.Error("updated Enabled = true, want false")
	}

	// SetLastSync.
	now := time.Now()
	if err := db.SetIntegrationLastSync(id, now, ""); err != nil {
		t.Fatalf("SetIntegrationLastSync() error = %v", err)
	}
	synced, _ := db.GetIntegration(id, 1)
	if synced.LastSyncAt == nil {
		t.Error("LastSyncAt = nil, want non-nil")
	}

	// Delete.
	if err := db.DeleteIntegration(id, 1); err != nil {
		t.Fatalf("DeleteIntegration() error = %v", err)
	}
	list, _ = db.ListIntegrations(1)
	if len(list) != 0 {
		t.Errorf("ListIntegrations() after delete count = %d, want 0", len(list))
	}
}

func TestSyncResults(t *testing.T) {
	db := mustOpen(t)

	intgID, err := db.InsertIntegration(1, "Slack Alerts", "slack", `{"webhook_url":"https://hooks.slack.com/test"}`)
	if err != nil {
		t.Fatalf("InsertIntegration() error = %v", err)
	}

	// Insert sync results.
	id1, err := db.InsertSyncResult(intgID, "send_alert", "", true, "")
	if err != nil {
		t.Fatalf("InsertSyncResult() error = %v", err)
	}
	if id1 == 0 {
		t.Error("InsertSyncResult() returned id 0")
	}

	_, err = db.InsertSyncResult(intgID, "send_alert", "", false, "webhook returned 500")
	if err != nil {
		t.Fatalf("InsertSyncResult() error = %v", err)
	}

	// List.
	results, err := db.ListSyncResults(intgID, 10)
	if err != nil {
		t.Fatalf("ListSyncResults() error = %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("ListSyncResults() count = %d, want 2", len(results))
	}

	// Both inserts are nearly simultaneous, so ordering is not asserted.

	// Check failure has error message.
	foundError := false
	for _, r := range results {
		if !r.Success && r.Error == "webhook returned 500" {
			foundError = true
		}
	}
	if !foundError {
		t.Error("ListSyncResults() did not find error result")
	}
}
