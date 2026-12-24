package store

import (
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func TestThreatFeedCRUD(t *testing.T) {
	db := mustOpen(t)

	// Insert.
	id, err := db.InsertThreatFeed(1, "abuse-ch", "ip_list", "https://abuse.ch/feed", "abuse.ch blocklist", 60)
	if err != nil {
		t.Fatalf("InsertThreatFeed() error = %v", err)
	}
	if id == 0 {
		t.Error("InsertThreatFeed() returned id 0")
	}

	// Get.
	feed, err := db.GetThreatFeed(id, 1)
	if err != nil {
		t.Fatalf("GetThreatFeed() error = %v", err)
	}
	if feed.Name != "abuse-ch" {
		t.Errorf("feed.Name = %q, want %q", feed.Name, "abuse-ch")
	}
	if feed.FeedType != "ip_list" {
		t.Errorf("feed.FeedType = %q, want %q", feed.FeedType, "ip_list")
	}
	if !feed.Enabled {
		t.Error("feed.Enabled = false, want true")
	}

	// List.
	feeds, err := db.ListThreatFeeds(1)
	if err != nil {
		t.Fatalf("ListThreatFeeds() error = %v", err)
	}
	if len(feeds) != 1 {
		t.Errorf("ListThreatFeeds() count = %d, want 1", len(feeds))
	}

	// ListEnabled.
	enabled, err := db.ListEnabledThreatFeeds(1)
	if err != nil {
		t.Fatalf("ListEnabledThreatFeeds() error = %v", err)
	}
	if len(enabled) != 1 {
		t.Errorf("ListEnabledThreatFeeds() count = %d, want 1", len(enabled))
	}

	// UpdateLastPoll.
	now := time.Now()
	if err := db.UpdateThreatFeedLastPoll(id, now, 42); err != nil {
		t.Fatalf("UpdateThreatFeedLastPoll() error = %v", err)
	}
	feed, _ = db.GetThreatFeed(id, 1)
	if feed.IOCCount != 42 {
		t.Errorf("feed.IOCCount = %d, want 42", feed.IOCCount)
	}

	// Delete.
	if err := db.DeleteThreatFeed(id, 1); err != nil {
		t.Fatalf("DeleteThreatFeed() error = %v", err)
	}
	feeds, _ = db.ListThreatFeeds(1)
	if len(feeds) != 0 {
		t.Errorf("ListThreatFeeds() after delete count = %d, want 0", len(feeds))
	}
}

func TestThreatIOCCRUDAndDedup(t *testing.T) {
	db := mustOpen(t)

	// Insert.
	id1, err := db.InsertThreatIOC(1, "ip", "203.0.113.50", "abuse-ch", "high", "[]", "[]", "[]", 0.9)
	if err != nil {
		t.Fatalf("InsertThreatIOC() error = %v", err)
	}
	if id1 == 0 {
		t.Error("InsertThreatIOC() returned id 0")
	}

	// Dedup: same type+value should return existing ID.
	id2, err := db.InsertThreatIOC(1, "ip", "203.0.113.50", "other-source", "critical", "[]", "[]", "[]", 0.5)
	if err != nil {
		t.Fatalf("InsertThreatIOC() dedup error = %v", err)
	}
	if id2 != id1 {
		t.Errorf("InsertThreatIOC() dedup id = %d, want %d", id2, id1)
	}

	// Get.
	ioc, err := db.GetThreatIOC(id1, 1)
	if err != nil {
		t.Fatalf("GetThreatIOC() error = %v", err)
	}
	if ioc.Value != "203.0.113.50" {
		t.Errorf("ioc.Value = %q, want %q", ioc.Value, "203.0.113.50")
	}

	// Lookup by value.
	found, err := db.LookupThreatIOCByValue(1, "ip", "203.0.113.50")
	if err != nil {
		t.Fatalf("LookupThreatIOCByValue() error = %v", err)
	}
	if found == nil {
		t.Fatal("LookupThreatIOCByValue() = nil, want result")
	}

	// Lookup not found.
	notFound, err := db.LookupThreatIOCByValue(1, "ip", "1.2.3.4")
	if err != nil {
		t.Fatalf("LookupThreatIOCByValue() error = %v", err)
	}
	if notFound != nil {
		t.Error("LookupThreatIOCByValue() expected nil for missing IOC")
	}

	// Deactivate.
	if err := db.DeactivateThreatIOC(id1); err != nil {
		t.Fatalf("DeactivateThreatIOC() error = %v", err)
	}
	deactivated, _ := db.GetThreatIOC(id1, 1)
	if deactivated.Active {
		t.Error("ioc.Active = true after deactivation, want false")
	}

	// Deactivated IOC should not be found by LookupByValue.
	notActive, _ := db.LookupThreatIOCByValue(1, "ip", "203.0.113.50")
	if notActive != nil {
		t.Error("LookupThreatIOCByValue() found deactivated IOC, want nil")
	}
}

func TestSearchThreatIOCs(t *testing.T) {
	db := mustOpen(t)

	db.InsertThreatIOC(1, "ip", "1.2.3.4", "source-a", "high", "[]", "[]", "[]", 0.8)
	db.InsertThreatIOC(1, "ip", "5.6.7.8", "source-b", "medium", "[]", "[]", "[]", 0.5)
	db.InsertThreatIOC(1, "domain", "evil.com", "source-a", "high", "[]", "[]", "[]", 0.9)

	// Search by type.
	ips, err := db.SearchThreatIOCs(1, "ip", "", "", false, 100)
	if err != nil {
		t.Fatalf("SearchThreatIOCs(type=ip) error = %v", err)
	}
	if len(ips) != 2 {
		t.Errorf("SearchThreatIOCs(type=ip) count = %d, want 2", len(ips))
	}

	// Search by source.
	fromA, err := db.SearchThreatIOCs(1, "", "source-a", "", false, 100)
	if err != nil {
		t.Fatalf("SearchThreatIOCs(source=source-a) error = %v", err)
	}
	if len(fromA) != 2 {
		t.Errorf("SearchThreatIOCs(source=source-a) count = %d, want 2", len(fromA))
	}

	// Search by severity.
	highSev, err := db.SearchThreatIOCs(1, "", "", "high", false, 100)
	if err != nil {
		t.Fatalf("SearchThreatIOCs(severity=high) error = %v", err)
	}
	if len(highSev) != 2 {
		t.Errorf("SearchThreatIOCs(severity=high) count = %d, want 2", len(highSev))
	}

	// Search with limit.
	limited, err := db.SearchThreatIOCs(1, "", "", "", false, 1)
	if err != nil {
		t.Fatalf("SearchThreatIOCs(limit=1) error = %v", err)
	}
	if len(limited) != 1 {
		t.Errorf("SearchThreatIOCs(limit=1) count = %d, want 1", len(limited))
	}
}

func TestThreatIOCStats(t *testing.T) {
	db := mustOpen(t)

	db.InsertThreatIOC(1, "ip", "1.2.3.4", "test", "high", "[]", "[]", "[]", 0.8)
	db.InsertThreatIOC(1, "domain", "evil.com", "test", "high", "[]", "[]", "[]", 0.9)
	db.InsertThreatIOC(1, "ip", "5.6.7.8", "test", "medium", "[]", "[]", "[]", 0.5)

	// Deactivate one.
	db.DeactivateThreatIOC(1)

	total, active, byType, err := db.ThreatIOCStats(1)
	if err != nil {
		t.Fatalf("ThreatIOCStats() error = %v", err)
	}
	if total != 3 {
		t.Errorf("total = %d, want 3", total)
	}
	if active != 2 {
		t.Errorf("active = %d, want 2", active)
	}
	if byType["ip"] != 2 {
		t.Errorf("byType[ip] = %d, want 2", byType["ip"])
	}
	if byType["domain"] != 1 {
		t.Errorf("byType[domain] = %d, want 1", byType["domain"])
	}
}

func TestThreatIOCStats_IncludesGlobalIOCs(t *testing.T) {
	db := mustOpen(t)

	// Insert into threat_iocs (tenant-scoped, from threatintel poll).
	db.InsertThreatIOC(1, "ip", "1.2.3.4", "mandiant", "high", "[]", "[]", "[]", 0.8)

	// Insert into iocs (global, from vuln sync-* feeds).
	db.UpsertIOC(&model.IOC{Type: "ip", Value: "10.0.0.1", Source: "talos", Severity: "medium", Active: true})
	db.UpsertIOC(&model.IOC{Type: "domain", Value: "evil.com", Source: "dfir", Severity: "high", Active: true})
	db.UpsertIOC(&model.IOC{Type: "hash", Value: "abc123", Source: "unit42", Severity: "medium", Active: true})

	total, active, byType, err := db.ThreatIOCStats(1)
	if err != nil {
		t.Fatalf("ThreatIOCStats() error = %v", err)
	}
	// 1 threat_ioc + 3 global iocs = 4 total.
	if total != 4 {
		t.Errorf("total = %d, want 4", total)
	}
	if active != 4 {
		t.Errorf("active = %d, want 4", active)
	}
	// 1 threat_ioc ip + 1 global ip = 2 ips.
	if byType["ip"] != 2 {
		t.Errorf("byType[ip] = %d, want 2", byType["ip"])
	}
	if byType["domain"] != 1 {
		t.Errorf("byType[domain] = %d, want 1", byType["domain"])
	}
	if byType["hash"] != 1 {
		t.Errorf("byType[hash] = %d, want 1", byType["hash"])
	}
}
