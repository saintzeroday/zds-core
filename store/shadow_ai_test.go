package store

import (
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/shadowai"
)

func TestSeedAndListShadowAICatalog(t *testing.T) {
	db := mustOpen(t)

	entries := []shadowai.CatalogEntry{
		{
			Name: "TestAI", Vendor: "TestVendor", Category: shadowai.CategoryChatAssistant,
			SoftwarePatterns: []string{`(?i)testai`},
			ProcessNames:     []string{"testai"},
			Domains:          []string{"testai.com"},
			DefaultPorts:     []int{9999},
			DataCapable:      true, CloudBased: true, EnterpriseAvail: false, BuiltIn: true,
		},
	}

	if err := db.SeedShadowAICatalog(entries); err != nil {
		t.Fatalf("SeedShadowAICatalog() error = %v", err)
	}

	list, err := db.ListShadowAICatalog()
	if err != nil {
		t.Fatalf("ListShadowAICatalog() error = %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("ListShadowAICatalog() returned %d, want 1", len(list))
	}
	if list[0].Name != "TestAI" {
		t.Errorf("Name = %q, want %q", list[0].Name, "TestAI")
	}
	if !list[0].DataCapable {
		t.Error("DataCapable = false, want true")
	}
	if len(list[0].SoftwarePatterns) != 1 {
		t.Errorf("SoftwarePatterns count = %d, want 1", len(list[0].SoftwarePatterns))
	}
	if len(list[0].DefaultPorts) != 1 || list[0].DefaultPorts[0] != 9999 {
		t.Errorf("DefaultPorts = %v, want [9999]", list[0].DefaultPorts)
	}

	// Seed again should not duplicate
	if err := db.SeedShadowAICatalog(entries); err != nil {
		t.Fatalf("SeedShadowAICatalog() second call error = %v", err)
	}
	list2, _ := db.ListShadowAICatalog()
	if len(list2) != 1 {
		t.Errorf("after re-seed, count = %d, want 1", len(list2))
	}
}

func TestGetShadowAICatalogEntry(t *testing.T) {
	db := mustOpen(t)

	entry := &shadowai.CatalogEntry{
		Name: "GetTest", Vendor: "V", Category: shadowai.CategoryLocalLLM,
		SoftwarePatterns: []string{`(?i)gettest`},
		CloudBased:       false,
		BuiltIn:          false,
	}
	id, err := db.InsertShadowAICatalogEntry(entry)
	if err != nil {
		t.Fatalf("InsertShadowAICatalogEntry() error = %v", err)
	}

	got, err := db.GetShadowAICatalogEntry(id)
	if err != nil {
		t.Fatalf("GetShadowAICatalogEntry() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetShadowAICatalogEntry() = nil")
	}
	if got.Name != "GetTest" {
		t.Errorf("Name = %q, want %q", got.Name, "GetTest")
	}

	// Not found
	got2, err := db.GetShadowAICatalogEntry(9999)
	if err != nil {
		t.Fatalf("GetShadowAICatalogEntry(9999) error = %v", err)
	}
	if got2 != nil {
		t.Errorf("GetShadowAICatalogEntry(9999) = %+v, want nil", got2)
	}
}

func TestUpsertShadowAIDiscovery(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	disc := &shadowai.Discovery{
		TenantID:  1,
		AssetID:   10,
		CatalogID: 1,
		ToolName:  "Ollama",
		Category:  shadowai.CategoryLocalLLM,
		Source:    shadowai.SourceOpenPort,
		Evidence:  "open port 11434",
		Status:    shadowai.StatusPendingReview,
		RiskScore: 50,
		Hostname:  "ws01",
		IPAddress: "10.0.0.5",
		FirstSeen: now,
		LastSeen:  now,
	}

	id, isNew, err := db.UpsertShadowAIDiscovery(disc)
	if err != nil {
		t.Fatalf("UpsertShadowAIDiscovery() error = %v", err)
	}
	if !isNew {
		t.Error("first insert should be new")
	}
	if id == 0 {
		t.Error("returned id 0")
	}

	// Upsert same key should update, not create new
	disc.Evidence = "open port 11434 (updated)"
	id2, isNew2, err := db.UpsertShadowAIDiscovery(disc)
	if err != nil {
		t.Fatalf("UpsertShadowAIDiscovery() second call error = %v", err)
	}
	if isNew2 {
		t.Error("second upsert should not be new")
	}
	if id2 != id {
		t.Errorf("upsert returned id %d, want %d", id2, id)
	}
}

func TestListShadowAIDiscoveries(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	for i, status := range []string{shadowai.StatusPendingReview, shadowai.StatusApproved, shadowai.StatusUnauthorized} {
		disc := &shadowai.Discovery{
			TenantID:  1,
			AssetID:   int64(i + 1),
			CatalogID: int64(i + 1),
			ToolName:  "Tool" + status,
			Category:  shadowai.CategoryChatAssistant,
			Source:    shadowai.SourceSoftwareInventory,
			Evidence:  "test",
			Status:    status,
			RiskScore: (i + 1) * 25,
			Hostname:  "ws01",
			IPAddress: "10.0.0.5",
			FirstSeen: now,
			LastSeen:  now,
		}
		if _, _, err := db.UpsertShadowAIDiscovery(disc); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}

	// List all
	all, err := db.ListShadowAIDiscoveries(1)
	if err != nil {
		t.Fatalf("ListShadowAIDiscoveries() error = %v", err)
	}
	if len(all) != 3 {
		t.Errorf("ListShadowAIDiscoveries() count = %d, want 3", len(all))
	}

	// By status
	pending, err := db.ListShadowAIDiscoveriesByStatus(1, shadowai.StatusPendingReview)
	if err != nil {
		t.Fatalf("ListShadowAIDiscoveriesByStatus() error = %v", err)
	}
	if len(pending) != 1 {
		t.Errorf("pending count = %d, want 1", len(pending))
	}

	// By asset
	byAsset, err := db.ListShadowAIDiscoveriesByAsset(1, 1)
	if err != nil {
		t.Fatalf("ListShadowAIDiscoveriesByAsset() error = %v", err)
	}
	if len(byAsset) != 1 {
		t.Errorf("by asset count = %d, want 1", len(byAsset))
	}
}

func TestGetAndUpdateShadowAIDiscoveryStatus(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	disc := &shadowai.Discovery{
		TenantID:  1,
		AssetID:   1,
		CatalogID: 1,
		ToolName:  "Test",
		Category:  shadowai.CategoryLocalLLM,
		Source:    shadowai.SourceOpenPort,
		Evidence:  "test",
		Status:    shadowai.StatusPendingReview,
		RiskScore: 40,
		Hostname:  "ws01",
		IPAddress: "10.0.0.5",
		FirstSeen: now,
		LastSeen:  now,
	}
	id, _, _ := db.UpsertShadowAIDiscovery(disc)

	got, err := db.GetShadowAIDiscovery(id, 1)
	if err != nil {
		t.Fatalf("GetShadowAIDiscovery() error = %v", err)
	}
	if got.Status != shadowai.StatusPendingReview {
		t.Errorf("Status = %q, want %q", got.Status, shadowai.StatusPendingReview)
	}

	if err := db.UpdateShadowAIDiscoveryStatus(id, 1, shadowai.StatusApproved, "admin"); err != nil {
		t.Fatalf("UpdateShadowAIDiscoveryStatus() error = %v", err)
	}

	got2, _ := db.GetShadowAIDiscovery(id, 1)
	if got2.Status != shadowai.StatusApproved {
		t.Errorf("Status after update = %q, want %q", got2.Status, shadowai.StatusApproved)
	}
	if got2.AcknowledgedBy != "admin" {
		t.Errorf("AcknowledgedBy = %q, want %q", got2.AcknowledgedBy, "admin")
	}

	// Not found
	notFound, err := db.GetShadowAIDiscovery(9999, 1)
	if err != nil {
		t.Fatalf("GetShadowAIDiscovery(9999) error = %v", err)
	}
	if notFound != nil {
		t.Errorf("GetShadowAIDiscovery(9999) = %+v, want nil", notFound)
	}
}

func TestShadowAIStats(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	entries := []struct {
		assetID   int64
		catalogID int64
		tool      string
		status    string
		score     int
	}{
		{1, 1, "ChatGPT", shadowai.StatusUnauthorized, 75},
		{1, 2, "Ollama", shadowai.StatusApproved, 30},
		{2, 1, "ChatGPT", shadowai.StatusPendingReview, 60},
		{2, 3, "Cursor", shadowai.StatusUnauthorized, 80},
	}

	for _, e := range entries {
		disc := &shadowai.Discovery{
			TenantID: 1, AssetID: e.assetID, CatalogID: e.catalogID,
			ToolName: e.tool, Category: shadowai.CategoryChatAssistant,
			Source: shadowai.SourceSoftwareInventory, Evidence: "test",
			Status: e.status, RiskScore: e.score,
			Hostname: "ws", IPAddress: "10.0.0.1",
			FirstSeen: now, LastSeen: now,
		}
		if _, _, err := db.UpsertShadowAIDiscovery(disc); err != nil {
			t.Fatalf("insert: %v", err)
		}
	}

	stats, err := db.ShadowAIStats(1)
	if err != nil {
		t.Fatalf("ShadowAIStats() error = %v", err)
	}
	if stats.TotalDiscoveries != 4 {
		t.Errorf("TotalDiscoveries = %d, want 4", stats.TotalDiscoveries)
	}
	if stats.Unauthorized != 2 {
		t.Errorf("Unauthorized = %d, want 2", stats.Unauthorized)
	}
	if stats.Approved != 1 {
		t.Errorf("Approved = %d, want 1", stats.Approved)
	}
	if stats.PendingReview != 1 {
		t.Errorf("PendingReview = %d, want 1", stats.PendingReview)
	}
	if stats.HighRisk != 3 {
		t.Errorf("HighRisk = %d, want 3", stats.HighRisk)
	}
	if stats.CriticalRisk != 2 {
		t.Errorf("CriticalRisk = %d, want 2", stats.CriticalRisk)
	}
	if stats.UniqueTools != 3 {
		t.Errorf("UniqueTools = %d, want 3", stats.UniqueTools)
	}
	if stats.AssetsWithAI != 2 {
		t.Errorf("AssetsWithAI = %d, want 2", stats.AssetsWithAI)
	}
}

func TestShadowAIPolicyCRUD(t *testing.T) {
	db := mustOpen(t)

	p := &shadowai.Policy{
		TenantID:  1,
		CatalogID: 5,
		Category:  shadowai.CategoryCodingAssist,
		ToolName:  "GitHub Copilot",
		Action:    "approve",
		AutoAlert: true,
		CreatedBy: "admin",
	}

	id, err := db.InsertShadowAIPolicy(p)
	if err != nil {
		t.Fatalf("InsertShadowAIPolicy() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertShadowAIPolicy() returned id 0")
	}

	got, err := db.GetShadowAIPolicy(id)
	if err != nil {
		t.Fatalf("GetShadowAIPolicy() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetShadowAIPolicy() = nil")
	}
	if got.Action != "approve" {
		t.Errorf("Action = %q, want %q", got.Action, "approve")
	}
	if !got.AutoAlert {
		t.Error("AutoAlert = false, want true")
	}

	// Update
	if err := db.UpdateShadowAIPolicy(id, "block", 90, false); err != nil {
		t.Fatalf("UpdateShadowAIPolicy() error = %v", err)
	}
	got2, _ := db.GetShadowAIPolicy(id)
	if got2.Action != "block" {
		t.Errorf("Action after update = %q, want %q", got2.Action, "block")
	}
	if got2.RiskOverride != 90 {
		t.Errorf("RiskOverride = %d, want 90", got2.RiskOverride)
	}

	// List
	list, err := db.ListShadowAIPolicies(1)
	if err != nil {
		t.Fatalf("ListShadowAIPolicies() error = %v", err)
	}
	if len(list) != 1 {
		t.Errorf("ListShadowAIPolicies() count = %d, want 1", len(list))
	}

	// Delete
	if err := db.DeleteShadowAIPolicy(id, 1); err != nil {
		t.Fatalf("DeleteShadowAIPolicy() error = %v", err)
	}
	deleted, _ := db.GetShadowAIPolicy(id)
	if deleted != nil {
		t.Error("policy should be deleted")
	}
}
