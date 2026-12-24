package store

import (
	"github.com/saintzeroday/zds-core/model"
	"path/filepath"
	"testing"
	"time"
)

func TestAuthenticatedScanRequiresExplicitTenantScopedCollection(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	id, err := db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: "192.0.2.5", FirstSeen: now, LastSeen: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAssetEnrichment("internal", "192.0.2.5", "host", "", "", "", "Windows", "10", ""); err != nil {
		t.Fatal(err)
	}
	asset, err := db.GetAsset(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	if asset.CredentialedScan || !asset.LastAuthenticatedScan.IsZero() {
		t.Fatal("passive enrichment became authenticated")
	}
	if err := db.MarkAssetAuthenticated(id, 2, now); err == nil {
		t.Fatal("wrong tenant accepted")
	}
	if err := db.MarkAssetAuthenticated(id, 1, time.Time{}); err == nil {
		t.Fatal("missing timestamp accepted")
	}
	if err := db.MarkAssetAuthenticated(id, 1, now); err != nil {
		t.Fatal(err)
	}
	asset, err = db.GetAsset(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !asset.CredentialedScan || !asset.LastAuthenticatedScan.Equal(now) {
		t.Fatalf("authenticated scan missing: %+v", asset)
	}
}

func TestEnrichmentUpdatesStayWithinTenant(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "tenants.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tid, err := db.InsertTenant(&model.Tenant{Name: "Synthetic", Slug: "synthetic", EnrollSecret: "synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	later := now.Add(time.Hour)
	id, err := db.InsertAsset(&model.Asset{TenantID: tid, Context: "internal", IPAddress: "192.0.2.8", Hostname: "original", FirstSeen: now, LastSeen: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateLastSeen("internal", "192.0.2.8", later); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAssetEnrichment("internal", "192.0.2.8", "wrong", "", "", "", "wrong", "", ""); err != nil {
		t.Fatal(err)
	}
	a, err := db.GetAsset(id, tid)
	if err != nil {
		t.Fatal(err)
	}
	if a.Hostname != "original" || !a.LastSeen.Equal(now) {
		t.Fatal("default tenant updated another tenant")
	}
	if err := db.UpdateLastSeen("internal", "192.0.2.8", later, tid); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAssetEnrichment("internal", "192.0.2.8", "correct", "", "", "", "Windows", "10", "1", tid); err != nil {
		t.Fatal(err)
	}
	a, err = db.GetAsset(id, tid)
	if err != nil {
		t.Fatal(err)
	}
	if a.Hostname != "correct" || a.OSFamily != "Windows" {
		t.Fatal("scoped enrichment missing")
	}
}
