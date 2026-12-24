package threatintel

import (
	"testing"

	"github.com/saintzeroday/zds-core/store"
)

func mustOpenDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:) failed: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func seedIOC(t *testing.T, db *store.DB, tenantID int64, iocType, value, source, severity string) int64 {
	t.Helper()
	id, err := db.InsertThreatIOC(tenantID, iocType, value, source, severity, "[]", "[]", "[]", 0.8)
	if err != nil {
		t.Fatalf("InsertThreatIOC(%q, %q) error = %v", iocType, value, err)
	}
	return id
}

func TestMatchSingle(t *testing.T) {
	db := mustOpenDB(t)
	seedIOC(t, db, 1, IOCTypeIP, "203.0.113.50", "abuse-ch", "high")

	m := NewMatcher(db)
	results, err := m.Match(1, IOCTypeIP, "203.0.113.50")
	if err != nil {
		t.Fatalf("Match() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("Match() returned %d results, want 1", len(results))
	}
	if results[0].Value != "203.0.113.50" {
		t.Errorf("Match() value = %q, want %q", results[0].Value, "203.0.113.50")
	}
}

func TestMatchNormalize(t *testing.T) {
	db := mustOpenDB(t)
	seedIOC(t, db, 1, IOCTypeDomain, "evil.com", "blocklist", "high")

	m := NewMatcher(db)
	results, err := m.Match(1, IOCTypeDomain, " EVIL.COM ")
	if err != nil {
		t.Fatalf("Match() error = %v", err)
	}
	if len(results) != 1 {
		t.Errorf("Match() returned %d results, want 1", len(results))
	}
}

func TestMatchNoResult(t *testing.T) {
	db := mustOpenDB(t)

	m := NewMatcher(db)
	results, err := m.Match(1, IOCTypeIP, "192.168.1.1")
	if err != nil {
		t.Fatalf("Match() error = %v", err)
	}
	if len(results) != 0 {
		t.Errorf("Match() returned %d results, want 0", len(results))
	}
}

func TestBulkMatch(t *testing.T) {
	db := mustOpenDB(t)
	seedIOC(t, db, 1, IOCTypeIP, "10.20.30.40", "c2-list", "critical")
	seedIOC(t, db, 1, IOCTypeDomain, "malware.biz", "blocklist", "high")

	m := NewMatcher(db)
	targets := map[string][]string{
		IOCTypeIP:     {"10.20.30.40", "1.2.3.4"},
		IOCTypeDomain: {"malware.biz", "safe.com"},
	}
	results, err := m.BulkMatch(1, targets)
	if err != nil {
		t.Fatalf("BulkMatch() error = %v", err)
	}
	if len(results) != 2 {
		t.Errorf("BulkMatch() returned %d keys, want 2", len(results))
	}
	if _, ok := results["ip:10.20.30.40"]; !ok {
		t.Error("BulkMatch() missing key ip:10.20.30.40")
	}
	if _, ok := results["domain:malware.biz"]; !ok {
		t.Error("BulkMatch() missing key domain:malware.biz")
	}
}

func TestMatchIPs(t *testing.T) {
	db := mustOpenDB(t)
	seedIOC(t, db, 1, IOCTypeIP, "8.8.8.8", "test", "low")

	m := NewMatcher(db)
	results, err := m.MatchIPs(1, []string{"8.8.8.8", "1.1.1.1"})
	if err != nil {
		t.Fatalf("MatchIPs() error = %v", err)
	}
	if len(results) != 1 {
		t.Errorf("MatchIPs() returned %d results, want 1", len(results))
	}
}

func TestMatchDomains(t *testing.T) {
	db := mustOpenDB(t)
	seedIOC(t, db, 1, IOCTypeDomain, "c2.evil.org", "intel", "critical")

	m := NewMatcher(db)
	results, err := m.MatchDomains(1, []string{"c2.evil.org", "safe.org"})
	if err != nil {
		t.Fatalf("MatchDomains() error = %v", err)
	}
	if len(results) != 1 {
		t.Errorf("MatchDomains() returned %d results, want 1", len(results))
	}
}
