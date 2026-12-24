package store

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func mustOpen(t *testing.T) *DB {
	t.Helper()
	db, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:) failed: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// --- Schema migration tests ---

func TestSchemaVersion(t *testing.T) {
	db := mustOpen(t)
	v, err := db.SchemaVersion()
	if err != nil {
		t.Fatalf("SchemaVersion() error = %v", err)
	}
	if v != LatestSchemaVersion() {
		t.Errorf("SchemaVersion() = %d, want 44", v)
	}
}

func TestDefaultTenantExists(t *testing.T) {
	db := mustOpen(t)
	tenant, err := db.GetTenant(1)
	if err != nil {
		t.Fatalf("GetTenant(1) error = %v", err)
	}
	if tenant == nil {
		t.Fatal("GetTenant(1) = nil, want default tenant")
	}
	if tenant.Slug != "default" {
		t.Errorf("default tenant slug = %q, want %q", tenant.Slug, "default")
	}
}

// --- Asset tests ---

func TestInsertAndGetAsset(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	tests := []struct {
		name    string
		asset   model.Asset
		wantIP  string
		wantCtx string
	}{
		{
			name: "basic internal asset",
			asset: model.Asset{
				Context:   "internal",
				IPAddress: "10.0.0.1",
				Hostname:  "workstation-01",
				FirstSeen: now,
				LastSeen:  now,
			},
			wantIP:  "10.0.0.1",
			wantCtx: "internal",
		},
		{
			name: "external asset with fqdn",
			asset: model.Asset{
				Context:   "external",
				IPAddress: "203.0.113.50",
				Hostname:  "web-01",
				FQDN:      "web-01.example.com",
				FirstSeen: now,
				LastSeen:  now,
			},
			wantIP:  "203.0.113.50",
			wantCtx: "external",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, err := db.InsertAsset(&tt.asset)
			if err != nil {
				t.Fatalf("InsertAsset() error = %v", err)
			}
			if id == 0 {
				t.Error("InsertAsset() returned id 0, want non-zero")
			}

			got, err := db.GetAssetByIP(tt.wantCtx, tt.wantIP)
			if err != nil {
				t.Fatalf("GetAssetByIP() error = %v", err)
			}
			if got == nil {
				t.Fatal("GetAssetByIP() returned nil, want asset")
			}
			if got.IPAddress != tt.wantIP {
				t.Errorf("GetAssetByIP().IPAddress = %q, want %q", got.IPAddress, tt.wantIP)
			}
			if got.Context != tt.wantCtx {
				t.Errorf("GetAssetByIP().Context = %q, want %q", got.Context, tt.wantCtx)
			}
			if got.TenantID != 1 {
				t.Errorf("GetAssetByIP().TenantID = %d, want 1", got.TenantID)
			}
		})
	}
}

func TestAssetExpandedFields(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	a := model.Asset{
		TenantID:         1,
		Context:          "internal",
		IPAddress:        "10.0.0.5",
		MACAddress:       "AA:BB:CC:DD:EE:FF",
		Hostname:         "dc-01",
		AssetType:        "server",
		Criticality:      "critical",
		IsInternetFacing: false,
		NetworkZone:      "internal",
		EOLDate:          "2027-01-15",
		LifecycleStatus:  "active",
		InScopeCMMC:      true,
		AssetCategory:    "cui",
		Tags:             "dc,windows",
		FirstSeen:        now,
		LastSeen:         now,
	}

	id, err := db.InsertAsset(&a)
	if err != nil {
		t.Fatalf("InsertAsset() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertAsset() returned id 0")
	}

	got, err := db.GetAssetByIP("internal", "10.0.0.5")
	if err != nil {
		t.Fatalf("GetAssetByIP() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetAssetByIP() = nil")
	}

	if got.MACAddress != "AA:BB:CC:DD:EE:FF" {
		t.Errorf("MACAddress = %q, want %q", got.MACAddress, "AA:BB:CC:DD:EE:FF")
	}
	if got.AssetType != "server" {
		t.Errorf("AssetType = %q, want %q", got.AssetType, "server")
	}
	if got.Criticality != "critical" {
		t.Errorf("Criticality = %q, want %q", got.Criticality, "critical")
	}
	if got.IsInternetFacing {
		t.Error("IsInternetFacing = true, want false")
	}
	if got.EOLDate != "2027-01-15" {
		t.Errorf("EOLDate = %q, want %q", got.EOLDate, "2027-01-15")
	}
	if !got.InScopeCMMC {
		t.Error("InScopeCMMC = false, want true")
	}
	if got.Tags != "dc,windows" {
		t.Errorf("Tags = %q, want %q", got.Tags, "dc,windows")
	}
}

func TestGetAssetByIP_NotFound(t *testing.T) {
	db := mustOpen(t)
	got, err := db.GetAssetByIP("internal", "192.168.1.1")
	if err != nil {
		t.Fatalf("GetAssetByIP() error = %v", err)
	}
	if got != nil {
		t.Errorf("GetAssetByIP() = %v, want nil for non-existent asset", got)
	}
}

func TestGetAssetIDsByIPBatchesAndDeduplicates(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()
	ips := make([]string, 0, 501)
	want := make(map[string]int64, 501)
	for i := 0; i < 501; i++ {
		ip := fmt.Sprintf("10.0.%d.%d", i/254, i%254+1)
		id, err := db.InsertAsset(&model.Asset{TenantID: 1, Context: "internal", IPAddress: ip, FirstSeen: now, LastSeen: now})
		if err != nil {
			t.Fatalf("InsertAsset(%s): %v", ip, err)
		}
		ips = append(ips, ip)
		want[ip] = id
	}
	ips = append(ips, ips[0], ips[0])

	got, err := db.GetAssetIDsByIP("internal", ips, 1)
	if err != nil {
		t.Fatalf("GetAssetIDsByIP: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("got %d asset IDs, want %d", len(got), len(want))
	}
	for ip, id := range want {
		if got[ip] != id {
			t.Errorf("ID for %s = %d, want %d", ip, got[ip], id)
		}
	}
	if _, err := db.GetAssetIDsByIP("internal", ips, 0); err == nil {
		t.Fatal("GetAssetIDsByIP accepted a non-positive tenant")
	}
}

func TestListAssets(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	for _, ip := range []string{"10.0.0.3", "10.0.0.1", "10.0.0.2"} {
		_, err := db.InsertAsset(&model.Asset{
			Context: "internal", IPAddress: ip, FirstSeen: now, LastSeen: now,
		})
		if err != nil {
			t.Fatalf("InsertAsset(%s) error = %v", ip, err)
		}
	}

	assets, err := db.ListAssets("internal")
	if err != nil {
		t.Fatalf("ListAssets() error = %v", err)
	}
	if len(assets) != 3 {
		t.Fatalf("ListAssets() returned %d assets, want 3", len(assets))
	}
	if assets[0].IPAddress != "10.0.0.1" {
		t.Errorf("ListAssets()[0].IPAddress = %q, want %q", assets[0].IPAddress, "10.0.0.1")
	}
}

func TestUpdateLastSeen(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)
	later := now.Add(time.Hour)

	_, err := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})
	if err != nil {
		t.Fatalf("InsertAsset() error = %v", err)
	}

	if err := db.UpdateLastSeen("internal", "10.0.0.1", later); err != nil {
		t.Fatalf("UpdateLastSeen() error = %v", err)
	}

	got, err := db.GetAssetByIP("internal", "10.0.0.1")
	if err != nil {
		t.Fatalf("GetAssetByIP() error = %v", err)
	}
	if !got.LastSeen.Truncate(time.Second).Equal(later) {
		t.Errorf("LastSeen = %v, want %v", got.LastSeen, later)
	}
}

func TestDuplicateContextIP(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	a := &model.Asset{Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now}
	_, err := db.InsertAsset(a)
	if err != nil {
		t.Fatalf("first InsertAsset() error = %v", err)
	}

	_, err = db.InsertAsset(a)
	if err == nil {
		t.Error("second InsertAsset() with same context+ip should fail, got nil")
	}
}

// --- ScanRun tests ---

func TestInsertAndGetScanRun(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	sr := &model.ScanRun{
		Tool:      "nmap",
		Target:    "10.0.0.0/24",
		StartTime: now,
		Status:    "running",
	}
	id, err := db.InsertScanRun(sr)
	if err != nil {
		t.Fatalf("InsertScanRun() error = %v", err)
	}

	sr.ID = id
	sr.EndTime = now.Add(30 * time.Second)
	sr.Status = "completed"
	sr.ArtifactPaths = "runs/scan-001.xml"

	if err := db.UpdateScanRun(sr); err != nil {
		t.Fatalf("UpdateScanRun() error = %v", err)
	}

	got, err := db.GetScanRun(id, 1)
	if err != nil {
		t.Fatalf("GetScanRun() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetScanRun() returned nil")
	}
	if got.Status != "completed" {
		t.Errorf("GetScanRun().Status = %q, want %q", got.Status, "completed")
	}
	if got.ArtifactPaths != "runs/scan-001.xml" {
		t.Errorf("GetScanRun().ArtifactPaths = %q, want %q", got.ArtifactPaths, "runs/scan-001.xml")
	}
}

// --- Finding tests ---

func TestInsertAndListFindings(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, err := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})
	if err != nil {
		t.Fatalf("InsertAsset() error = %v", err)
	}

	findings := []model.Finding{
		{
			AssetID: assetID, Scanner: "nmap", Category: "discovery",
			Title: "host alive", Severity: "info", DiscoveredAt: now, State: "open",
		},
		{
			AssetID: assetID, Scanner: "nmap", Category: "port",
			Title: "port 22 open", Severity: "low", DiscoveredAt: now.Add(time.Second), State: "open",
		},
	}

	for i, f := range findings {
		id, err := db.InsertFinding(&f)
		if err != nil {
			t.Fatalf("InsertFinding(%d) error = %v", i, err)
		}
		if id == 0 {
			t.Errorf("InsertFinding(%d) returned id 0", i)
		}
	}

	got, err := db.ListFindingsByAsset(assetID)
	if err != nil {
		t.Fatalf("ListFindingsByAsset() error = %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("ListFindingsByAsset() returned %d findings, want 2", len(got))
	}
	if got[0].Title != "port 22 open" {
		t.Errorf("ListFindingsByAsset()[0].Title = %q, want %q", got[0].Title, "port 22 open")
	}
}

func TestFindingExpandedFields(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, err := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})
	if err != nil {
		t.Fatalf("InsertAsset() error = %v", err)
	}

	f := model.Finding{
		TenantID:        1,
		AssetID:         assetID,
		Scanner:         "nessus",
		Category:        "vulnerability",
		Title:           "Apache Log4j RCE",
		Severity:        "critical",
		CVEID:           "CVE-2021-44228",
		CWEID:           "CWE-502",
		CVSSBaseScore:   10.0,
		CVSSBaseVector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
		EPSSScore:       0.97565,
		EPSSPercentile:  0.99990,
		InKEV:           true,
		KEVDueDate:      "2021-12-24",
		ExploitAvail:    true,
		ExploitMaturity: "weaponized",
		Port:            8080,
		Protocol:        "tcp",
		Service:         "http",
		FingerprintHash: "abc123def456",
		State:           model.StateOpen,
		DiscoveredAt:    now,
	}

	id, err := db.InsertFinding(&f)
	if err != nil {
		t.Fatalf("InsertFinding() error = %v", err)
	}

	got, err := db.GetFinding(id, 1)
	if err != nil {
		t.Fatalf("GetFinding(%d) error = %v", id, err)
	}
	if got == nil {
		t.Fatal("GetFinding() = nil")
	}

	if got.CVEID != "CVE-2021-44228" {
		t.Errorf("CVEID = %q, want %q", got.CVEID, "CVE-2021-44228")
	}
	if got.CVSSBaseScore != 10.0 {
		t.Errorf("CVSSBaseScore = %v, want 10.0", got.CVSSBaseScore)
	}
	if got.EPSSScore != 0.97565 {
		t.Errorf("EPSSScore = %v, want 0.97565", got.EPSSScore)
	}
	if !got.InKEV {
		t.Error("InKEV = false, want true")
	}
	if got.Port != 8080 {
		t.Errorf("Port = %d, want 8080", got.Port)
	}
	if got.FingerprintHash != "abc123def456" {
		t.Errorf("FingerprintHash = %q, want %q", got.FingerprintHash, "abc123def456")
	}
}

func TestUpsertFinding_NewAndUpdate(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})

	fp := model.Fingerprint("nmap", assetID, "10.0.0.1:22/tcp", "ssh")

	f := model.Finding{
		AssetID:         assetID,
		Scanner:         "nmap",
		Category:        "port",
		Title:           "22/tcp ssh",
		Severity:        "info",
		FingerprintHash: fp,
		DiscoveredAt:    now,
	}

	// First upsert — should create
	id1, created, err := db.UpsertFinding(&f)
	if err != nil {
		t.Fatalf("first UpsertFinding() error = %v", err)
	}
	if !created {
		t.Error("first UpsertFinding() created = false, want true")
	}
	if id1 == 0 {
		t.Error("first UpsertFinding() id = 0")
	}

	// Second upsert with same fingerprint — should update
	f.Severity = "low"
	f.Evidence = "updated evidence"
	id2, created, err := db.UpsertFinding(&f)
	if err != nil {
		t.Fatalf("second UpsertFinding() error = %v", err)
	}
	if created {
		t.Error("second UpsertFinding() created = true, want false")
	}
	if id2 != id1 {
		t.Errorf("second UpsertFinding() id = %d, want %d", id2, id1)
	}

	// Verify the update took effect
	got, err := db.GetFinding(id1, 1)
	if err != nil {
		t.Fatalf("GetFinding() error = %v", err)
	}
	if got.Severity != "low" {
		t.Errorf("severity after upsert = %q, want %q", got.Severity, "low")
	}
	if got.Evidence != "updated evidence" {
		t.Errorf("evidence after upsert = %q, want %q", got.Evidence, "updated evidence")
	}
}

func TestUpdateFindingState(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})

	id, _ := db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nmap", Category: "port",
		Title: "22/tcp ssh", Severity: "info", DiscoveredAt: now, State: model.StateOpen,
	})

	tests := []struct {
		name      string
		newState  string
		wantState string
	}{
		{"open to in_remediation", model.StateInRemediation, model.StateInRemediation},
		{"in_remediation to remediated", model.StateRemediated, model.StateRemediated},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := db.UpdateFindingState(id, tt.newState); err != nil {
				t.Fatalf("UpdateFindingState() error = %v", err)
			}
			got, err := db.GetFinding(id, 1)
			if err != nil {
				t.Fatalf("GetFinding() error = %v", err)
			}
			if got.State != tt.wantState {
				t.Errorf("state = %q, want %q", got.State, tt.wantState)
			}
		})
	}
}

func TestListFindingsByTenant(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})

	for i := 0; i < 3; i++ {
		db.InsertFinding(&model.Finding{
			TenantID: 1, AssetID: assetID, Scanner: "nmap", Category: "port",
			Title: "finding", Severity: "info", DiscoveredAt: now, State: model.StateOpen,
		})
	}

	findings, err := db.ListFindingsByTenant(1)
	if err != nil {
		t.Fatalf("ListFindingsByTenant() error = %v", err)
	}
	if len(findings) != 3 {
		t.Errorf("ListFindingsByTenant() returned %d, want 3", len(findings))
	}
}

// --- Tenant tests ---

func TestInsertAndGetTenant(t *testing.T) {
	db := mustOpen(t)

	tenant := &model.Tenant{
		Name:            "Acme Corp",
		Slug:            "acme-corp",
		Frameworks:      "cmmc,nist-171",
		CriticalSLADays: 7,
		HighSLADays:     14,
		MediumSLADays:   30,
		LowSLADays:      90,
	}

	id, err := db.InsertTenant(tenant)
	if err != nil {
		t.Fatalf("InsertTenant() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertTenant() returned id 0")
	}

	got, err := db.GetTenant(id)
	if err != nil {
		t.Fatalf("GetTenant() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetTenant() = nil")
	}
	if got.Name != "Acme Corp" {
		t.Errorf("Name = %q, want %q", got.Name, "Acme Corp")
	}
	if got.Slug != "acme-corp" {
		t.Errorf("Slug = %q, want %q", got.Slug, "acme-corp")
	}
	if got.CriticalSLADays != 7 {
		t.Errorf("CriticalSLADays = %d, want 7", got.CriticalSLADays)
	}
}

func TestGetTenantBySlug(t *testing.T) {
	db := mustOpen(t)

	got, err := db.GetTenantBySlug("default")
	if err != nil {
		t.Fatalf("GetTenantBySlug() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetTenantBySlug('default') = nil")
	}
	if got.ID != 1 {
		t.Errorf("default tenant ID = %d, want 1", got.ID)
	}
}

func TestListTenants(t *testing.T) {
	db := mustOpen(t)

	db.InsertTenant(&model.Tenant{Name: "Beta Corp", Slug: "beta-corp"})
	db.InsertTenant(&model.Tenant{Name: "Alpha Corp", Slug: "alpha-corp"})

	tenants, err := db.ListTenants()
	if err != nil {
		t.Fatalf("ListTenants() error = %v", err)
	}
	// default + alpha + beta = 3, sorted by name
	if len(tenants) != 3 {
		t.Fatalf("ListTenants() returned %d, want 3", len(tenants))
	}
	if tenants[0].Slug != "alpha-corp" {
		t.Errorf("first tenant slug = %q, want %q", tenants[0].Slug, "alpha-corp")
	}
}

func TestDuplicateTenantSlug(t *testing.T) {
	db := mustOpen(t)
	_, err := db.InsertTenant(&model.Tenant{Name: "Test", Slug: "default"})
	if err == nil {
		t.Error("inserting tenant with duplicate slug should fail")
	}
}

// --- Vulnerability tests ---

func TestInsertAndGetVulnerability(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	v := &model.Vulnerability{
		CVEID:           "CVE-2021-44228",
		CWEIDs:          "CWE-502,CWE-400",
		Title:           "Apache Log4j Remote Code Execution",
		Description:     "Log4j allows JNDI lookups that can be exploited",
		PublishedAt:     now,
		CVSSv3Score:     10.0,
		CVSSv3Vector:    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
		EPSSScore:       0.97565,
		InKEV:           true,
		KEVDateAdded:    "2021-12-10",
		KEVDueDate:      "2021-12-24",
		ExploitAvail:    true,
		ExploitMaturity: "weaponized",
		Source:          "nvd",
	}

	id, err := db.InsertVulnerability(v)
	if err != nil {
		t.Fatalf("InsertVulnerability() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertVulnerability() returned id 0")
	}

	got, err := db.GetVulnerability(id)
	if err != nil {
		t.Fatalf("GetVulnerability() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetVulnerability() = nil")
	}
	if got.CVEID != "CVE-2021-44228" {
		t.Errorf("CVEID = %q, want %q", got.CVEID, "CVE-2021-44228")
	}
	if got.CVSSv3Score != 10.0 {
		t.Errorf("CVSSv3Score = %v, want 10.0", got.CVSSv3Score)
	}
	if !got.InKEV {
		t.Error("InKEV = false, want true")
	}
}

func TestGetVulnerabilityByCVE(t *testing.T) {
	db := mustOpen(t)

	db.InsertVulnerability(&model.Vulnerability{
		CVEID: "CVE-2023-12345", Title: "Test Vuln", Source: "nvd",
	})

	got, err := db.GetVulnerabilityByCVE("CVE-2023-12345")
	if err != nil {
		t.Fatalf("GetVulnerabilityByCVE() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetVulnerabilityByCVE() = nil")
	}
	if got.Title != "Test Vuln" {
		t.Errorf("Title = %q, want %q", got.Title, "Test Vuln")
	}
}

func TestGetVulnerabilityByCVE_NotFound(t *testing.T) {
	db := mustOpen(t)
	got, err := db.GetVulnerabilityByCVE("CVE-9999-99999")
	if err != nil {
		t.Fatalf("GetVulnerabilityByCVE() error = %v", err)
	}
	if got != nil {
		t.Errorf("GetVulnerabilityByCVE() = %v, want nil", got)
	}
}

func TestUpsertVulnerability(t *testing.T) {
	db := mustOpen(t)

	v := &model.Vulnerability{
		CVEID: "CVE-2024-00001", Title: "Original Title", CVSSv3Score: 7.5, Source: "nvd",
	}

	id1, err := db.UpsertVulnerability(v)
	if err != nil {
		t.Fatalf("first UpsertVulnerability() error = %v", err)
	}

	// Update with new data
	v.Title = "Updated Title"
	v.EPSSScore = 0.5
	v.InKEV = true
	id2, err := db.UpsertVulnerability(v)
	if err != nil {
		t.Fatalf("second UpsertVulnerability() error = %v", err)
	}
	if id2 != id1 {
		t.Errorf("second UpsertVulnerability() id = %d, want %d", id2, id1)
	}

	got, _ := db.GetVulnerability(id1)
	if got.Title != "Updated Title" {
		t.Errorf("Title = %q, want %q", got.Title, "Updated Title")
	}
	if got.EPSSScore != 0.5 {
		t.Errorf("EPSSScore = %v, want 0.5", got.EPSSScore)
	}
	if !got.InKEV {
		t.Error("InKEV = false, want true after upsert")
	}
}

func TestListKEVVulnerabilities(t *testing.T) {
	db := mustOpen(t)

	db.InsertVulnerability(&model.Vulnerability{CVEID: "CVE-2024-001", InKEV: true, EPSSScore: 0.9, Source: "nvd"})
	db.InsertVulnerability(&model.Vulnerability{CVEID: "CVE-2024-002", InKEV: false, EPSSScore: 0.3, Source: "nvd"})
	db.InsertVulnerability(&model.Vulnerability{CVEID: "CVE-2024-003", InKEV: true, EPSSScore: 0.5, Source: "nvd"})

	kevs, err := db.ListKEVVulnerabilities()
	if err != nil {
		t.Fatalf("ListKEVVulnerabilities() error = %v", err)
	}
	if len(kevs) != 2 {
		t.Fatalf("ListKEVVulnerabilities() returned %d, want 2", len(kevs))
	}
	// Should be sorted by EPSS desc
	if kevs[0].CVEID != "CVE-2024-001" {
		t.Errorf("first KEV = %q, want CVE-2024-001 (highest EPSS)", kevs[0].CVEID)
	}
}

// --- Source-specific vulnerability update tests ---

func TestUpdateKEVFields_ExistingVuln(t *testing.T) {
	db := mustOpen(t)

	db.InsertVulnerability(&model.Vulnerability{
		CVEID: "CVE-2024-00001", Title: "Test", CVSSv3Score: 9.8, Source: "nvd",
	})

	if err := db.UpdateKEVFields("CVE-2024-00001", "2024-01-15", "2024-02-05"); err != nil {
		t.Fatalf("UpdateKEVFields() error = %v", err)
	}

	got, _ := db.GetVulnerabilityByCVE("CVE-2024-00001")
	if !got.InKEV {
		t.Error("InKEV = false, want true")
	}
	if got.KEVDateAdded != "2024-01-15" {
		t.Errorf("KEVDateAdded = %q, want %q", got.KEVDateAdded, "2024-01-15")
	}
	if got.KEVDueDate != "2024-02-05" {
		t.Errorf("KEVDueDate = %q, want %q", got.KEVDueDate, "2024-02-05")
	}
	if !got.ExploitAvail {
		t.Error("ExploitAvail = false, want true")
	}
	if got.ExploitMaturity != "weaponized" {
		t.Errorf("ExploitMaturity = %q, want %q", got.ExploitMaturity, "weaponized")
	}
	// CVSS should NOT be zeroed out
	if got.CVSSv3Score != 9.8 {
		t.Errorf("CVSSv3Score = %v, want 9.8 (should not be overwritten)", got.CVSSv3Score)
	}
}

func TestUpdateKEVFields_CreateStub(t *testing.T) {
	db := mustOpen(t)

	if err := db.UpdateKEVFields("CVE-2024-99999", "2024-03-01", "2024-03-22"); err != nil {
		t.Fatalf("UpdateKEVFields() error = %v", err)
	}

	got, _ := db.GetVulnerabilityByCVE("CVE-2024-99999")
	if got == nil {
		t.Fatal("expected stub record to be created")
	}
	if !got.InKEV {
		t.Error("InKEV = false, want true")
	}
	if got.Source != "kev" {
		t.Errorf("Source = %q, want %q", got.Source, "kev")
	}
}

func TestUpdateEPSS_Existing(t *testing.T) {
	db := mustOpen(t)

	db.InsertVulnerability(&model.Vulnerability{
		CVEID: "CVE-2024-00001", CVSSv3Score: 9.8, Source: "nvd",
	})

	updated, err := db.UpdateEPSS("CVE-2024-00001", 0.87654, 0.95123)
	if err != nil {
		t.Fatalf("UpdateEPSS() error = %v", err)
	}
	if !updated {
		t.Error("UpdateEPSS() = false, want true")
	}

	got, _ := db.GetVulnerabilityByCVE("CVE-2024-00001")
	if got.EPSSScore != 0.87654 {
		t.Errorf("EPSSScore = %v, want 0.87654", got.EPSSScore)
	}
	if got.EPSSPercentile != 0.95123 {
		t.Errorf("EPSSPercentile = %v, want 0.95123", got.EPSSPercentile)
	}
	// CVSS should NOT be zeroed out
	if got.CVSSv3Score != 9.8 {
		t.Errorf("CVSSv3Score = %v, want 9.8 (should not be overwritten)", got.CVSSv3Score)
	}
}

func TestUpdateEPSS_NotFound(t *testing.T) {
	db := mustOpen(t)

	updated, err := db.UpdateEPSS("CVE-9999-99999", 0.5, 0.5)
	if err != nil {
		t.Fatalf("UpdateEPSS() error = %v", err)
	}
	if updated {
		t.Error("UpdateEPSS() = true for non-existent CVE, want false")
	}
}

func TestMergeVulnrichment(t *testing.T) {
	db := mustOpen(t)

	db.InsertVulnerability(&model.Vulnerability{
		CVEID: "CVE-2024-00001", Title: "Original", CVSSv3Score: 7.5, Source: "nvd",
	})

	merged, err := db.MergeVulnrichment(&model.Vulnerability{
		CVEID:       "CVE-2024-00001",
		CWEIDs:      "CWE-79",
		Description: "enriched description",
		// CVSSv3Score intentionally 0 — should NOT overwrite
	})
	if err != nil {
		t.Fatalf("MergeVulnrichment() error = %v", err)
	}
	if !merged {
		t.Error("MergeVulnrichment() = false, want true")
	}

	got, _ := db.GetVulnerabilityByCVE("CVE-2024-00001")
	if got.CWEIDs != "CWE-79" {
		t.Errorf("CWEIDs = %q, want %q", got.CWEIDs, "CWE-79")
	}
	if got.Description != "enriched description" {
		t.Errorf("Description = %q, want %q", got.Description, "enriched description")
	}
	if got.CVSSv3Score != 7.5 {
		t.Errorf("CVSSv3Score = %v, want 7.5 (should not be zeroed)", got.CVSSv3Score)
	}
	if got.Title != "Original" {
		t.Errorf("Title = %q, want %q (empty string should not overwrite)", got.Title, "Original")
	}
}

func TestMergeVulnrichment_NotFound(t *testing.T) {
	db := mustOpen(t)

	merged, err := db.MergeVulnrichment(&model.Vulnerability{CVEID: "CVE-9999-99999"})
	if err != nil {
		t.Fatalf("MergeVulnrichment() error = %v", err)
	}
	if merged {
		t.Error("MergeVulnrichment() = true for non-existent CVE, want false")
	}
}

func TestListVulnerabilitiesByCVEIDs(t *testing.T) {
	db := mustOpen(t)

	db.InsertVulnerability(&model.Vulnerability{CVEID: "CVE-2024-001", Source: "nvd"})
	db.InsertVulnerability(&model.Vulnerability{CVEID: "CVE-2024-002", Source: "nvd"})
	db.InsertVulnerability(&model.Vulnerability{CVEID: "CVE-2024-003", Source: "nvd"})

	vulns, err := db.ListVulnerabilitiesByCVEIDs([]string{"CVE-2024-001", "CVE-2024-003", "CVE-2024-999"})
	if err != nil {
		t.Fatalf("ListVulnerabilitiesByCVEIDs() error = %v", err)
	}
	if len(vulns) != 2 {
		t.Errorf("ListVulnerabilitiesByCVEIDs() returned %d, want 2", len(vulns))
	}
}

func TestListVulnerabilitiesByCVEIDs_Empty(t *testing.T) {
	db := mustOpen(t)

	vulns, err := db.ListVulnerabilitiesByCVEIDs(nil)
	if err != nil {
		t.Fatalf("ListVulnerabilitiesByCVEIDs(nil) error = %v", err)
	}
	if vulns != nil {
		t.Errorf("ListVulnerabilitiesByCVEIDs(nil) = %v, want nil", vulns)
	}
}

func TestListFindingCVEIDs(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})

	db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nessus", Category: "vulnerability",
		Title: "vuln1", Severity: "high", CVEID: "CVE-2024-001",
		DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nessus", Category: "vulnerability",
		Title: "vuln2", Severity: "high", CVEID: "CVE-2024-001", // duplicate
		DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nessus", Category: "vulnerability",
		Title: "vuln3", Severity: "medium", CVEID: "CVE-2024-002",
		DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nmap", Category: "port",
		Title: "port 22", Severity: "info", // no CVE
		DiscoveredAt: now, State: model.StateOpen,
	})

	ids, err := db.ListFindingCVEIDs()
	if err != nil {
		t.Fatalf("ListFindingCVEIDs() error = %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("ListFindingCVEIDs() returned %d, want 2 distinct", len(ids))
	}
	if ids[0] != "CVE-2024-001" {
		t.Errorf("ids[0] = %q, want %q", ids[0], "CVE-2024-001")
	}
}

func TestUpdateFindingVulnData(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})

	// Two findings with same CVE
	db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nessus", Category: "vulnerability",
		Title: "vuln1", Severity: "high", CVEID: "CVE-2024-001",
		DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nessus", Category: "vulnerability",
		Title: "vuln2", Severity: "high", CVEID: "CVE-2024-001",
		DiscoveredAt: now, State: model.StateOpen,
	})

	vulnID, _ := db.InsertVulnerability(&model.Vulnerability{
		CVEID: "CVE-2024-001", CVSSv3Score: 9.8, EPSSScore: 0.95, InKEV: true,
		KEVDueDate: "2024-03-01", ExploitAvail: true, ExploitMaturity: "weaponized",
		Source: "nvd",
	})

	v, _ := db.GetVulnerability(vulnID)
	updated, err := db.UpdateFindingVulnData(v)
	if err != nil {
		t.Fatalf("UpdateFindingVulnData() error = %v", err)
	}
	if updated != 2 {
		t.Errorf("UpdateFindingVulnData() updated %d, want 2", updated)
	}

	// Verify propagation
	findings, _ := db.ListFindingsByAsset(assetID)
	for _, f := range findings {
		if f.CVEID != "CVE-2024-001" {
			continue
		}
		if f.CVSSBaseScore != 9.8 {
			t.Errorf("finding CVSSBaseScore = %v, want 9.8", f.CVSSBaseScore)
		}
		if f.EPSSScore != 0.95 {
			t.Errorf("finding EPSSScore = %v, want 0.95", f.EPSSScore)
		}
		if !f.InKEV {
			t.Error("finding InKEV = false, want true")
		}
		if f.VulnerabilityID != vulnID {
			t.Errorf("finding VulnerabilityID = %d, want %d", f.VulnerabilityID, vulnID)
		}
	}
}

// --- Software tests ---

func TestInsertAndListSoftware(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})

	sw := &model.Software{
		AssetID:      assetID,
		Name:         "Google Chrome",
		Vendor:       "Google LLC",
		Version:      "122.0.6261.112",
		SoftwareType: "application",
		Source:       "winrm",
		FirstSeenAt:  now,
		LastSeenAt:   now,
	}

	id, err := db.InsertSoftware(sw)
	if err != nil {
		t.Fatalf("InsertSoftware() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertSoftware() returned id 0")
	}

	list, err := db.ListSoftwareByAsset(assetID)
	if err != nil {
		t.Fatalf("ListSoftwareByAsset() error = %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("ListSoftwareByAsset() returned %d, want 1", len(list))
	}
	if list[0].Name != "Google Chrome" {
		t.Errorf("Name = %q, want %q", list[0].Name, "Google Chrome")
	}
	if list[0].TenantID != 1 {
		t.Errorf("TenantID = %d, want 1", list[0].TenantID)
	}
}

func TestUpsertSoftware(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})

	sw := &model.Software{
		AssetID: assetID, Name: "Chrome", Version: "122.0", Source: "winrm",
		FirstSeenAt: now, LastSeenAt: now,
	}

	id1, created, err := db.UpsertSoftware(sw)
	if err != nil {
		t.Fatalf("first UpsertSoftware() error = %v", err)
	}
	if !created {
		t.Error("first UpsertSoftware() created = false, want true")
	}

	// Upsert same name+version — should update
	sw.Vendor = "Google LLC"
	sw.CPE23 = "cpe:2.3:a:google:chrome:122.0:*:*:*:*:*:*:*"
	id2, created, err := db.UpsertSoftware(sw)
	if err != nil {
		t.Fatalf("second UpsertSoftware() error = %v", err)
	}
	if created {
		t.Error("second UpsertSoftware() created = true, want false")
	}
	if id2 != id1 {
		t.Errorf("second UpsertSoftware() id = %d, want %d", id2, id1)
	}
}

func TestUpdateSoftwareEOLDate(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})

	id, _ := db.InsertSoftware(&model.Software{
		AssetID: assetID, Name: "Chrome", Version: "121.0", Source: "winrm",
		FirstSeenAt: now, LastSeenAt: now,
	})

	if err := db.UpdateSoftwareEOLDate(id, "2024-02-20", ""); err != nil {
		t.Fatalf("UpdateSoftwareEOLDate() error = %v", err)
	}

	list, _ := db.ListSoftwareByAsset(assetID)
	if list[0].EOLDate != "2024-02-20" {
		t.Errorf("EOLDate = %q, want %q", list[0].EOLDate, "2024-02-20")
	}
}

func TestListEOLSoftwareWithAssets(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", Hostname: "ws-01",
		FirstSeen: now, LastSeen: now,
	})

	// EOL software (past date)
	id1, _ := db.InsertSoftware(&model.Software{
		AssetID: assetID, Name: "Chrome", Version: "121.0", Source: "winrm",
		FirstSeenAt: now, LastSeenAt: now,
	})
	db.UpdateSoftwareEOLDate(id1, "2024-01-01", "")

	// Current software (future date)
	id2, _ := db.InsertSoftware(&model.Software{
		AssetID: assetID, Name: "Firefox", Version: "133.0", Source: "winrm",
		FirstSeenAt: now, LastSeenAt: now,
	})
	db.UpdateSoftwareEOLDate(id2, "2099-12-31", "")

	// No EOL date
	db.InsertSoftware(&model.Software{
		AssetID: assetID, Name: "Notepad++", Version: "8.0", Source: "winrm",
		FirstSeenAt: now, LastSeenAt: now,
	})

	rows, err := db.ListEOLSoftwareWithAssets()
	if err != nil {
		t.Fatalf("ListEOLSoftwareWithAssets() error = %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("ListEOLSoftwareWithAssets() returned %d, want 1", len(rows))
	}
	if rows[0].SoftwareName != "Chrome" {
		t.Errorf("SoftwareName = %q, want %q", rows[0].SoftwareName, "Chrome")
	}
	if rows[0].AssetIP != "10.0.0.1" {
		t.Errorf("AssetIP = %q, want %q", rows[0].AssetIP, "10.0.0.1")
	}
	if rows[0].AssetHostname != "ws-01" {
		t.Errorf("AssetHostname = %q, want %q", rows[0].AssetHostname, "ws-01")
	}
}

func TestUpdateAssetLifecycleStatus(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})

	if err := db.UpdateAssetLifecycleStatus(assetID, "eol"); err != nil {
		t.Fatalf("UpdateAssetLifecycleStatus() error = %v", err)
	}

	got, _ := db.GetAssetByIP("internal", "10.0.0.1")
	if got.LifecycleStatus != "eol" {
		t.Errorf("LifecycleStatus = %q, want %q", got.LifecycleStatus, "eol")
	}
}

func TestListSoftwareByTenant(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})

	db.InsertSoftware(&model.Software{
		AssetID: assetID, Name: "Chrome", Version: "122", Source: "winrm",
		FirstSeenAt: now, LastSeenAt: now,
	})
	db.InsertSoftware(&model.Software{
		AssetID: assetID, Name: "Firefox", Version: "115", Source: "winrm",
		FirstSeenAt: now, LastSeenAt: now,
	})

	list, err := db.ListSoftwareByTenant(1)
	if err != nil {
		t.Fatalf("ListSoftwareByTenant() error = %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("ListSoftwareByTenant() returned %d, want 2", len(list))
	}
}

// --- Report query tests ---

func TestCountFindingsBySeverity(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})

	db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nmap", Category: "port",
		Title: "f1", Severity: "critical", DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nmap", Category: "port",
		Title: "f2", Severity: "critical", DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nmap", Category: "port",
		Title: "f3", Severity: "high", DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nmap", Category: "port",
		Title: "f4", Severity: "medium", DiscoveredAt: now, State: model.StateRemediated,
	})

	counts, err := db.CountFindingsBySeverity(1)
	if err != nil {
		t.Fatalf("CountFindingsBySeverity() error = %v", err)
	}
	if counts.Critical != 2 {
		t.Errorf("Critical = %d, want 2", counts.Critical)
	}
	if counts.High != 1 {
		t.Errorf("High = %d, want 1", counts.High)
	}
	if counts.Total != 3 {
		t.Errorf("Total = %d, want 3 (excludes remediated)", counts.Total)
	}
}

func TestCountAssetsByContext(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	for _, ip := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		db.InsertAsset(&model.Asset{Context: "internal", IPAddress: ip, FirstSeen: now, LastSeen: now})
	}
	db.InsertAsset(&model.Asset{Context: "external", IPAddress: "203.0.113.1", FirstSeen: now, LastSeen: now})

	internal, external, err := db.CountAssetsByContext(1)
	if err != nil {
		t.Fatalf("CountAssetsByContext() error = %v", err)
	}
	if internal != 3 {
		t.Errorf("internal = %d, want 3", internal)
	}
	if external != 1 {
		t.Errorf("external = %d, want 1", external)
	}
}

func TestListAssetSummaries(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	a1, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", Hostname: "srv-01",
		FirstSeen: now, LastSeen: now,
	})
	a2, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.2", Hostname: "srv-02",
		FirstSeen: now, LastSeen: now,
	})

	db.InsertFinding(&model.Finding{
		AssetID: a1, Scanner: "nmap", Category: "port",
		Title: "f1", Severity: "critical", DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: a1, Scanner: "nmap", Category: "port",
		Title: "f2", Severity: "high", DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: a2, Scanner: "nmap", Category: "port",
		Title: "f3", Severity: "low", DiscoveredAt: now, State: model.StateOpen,
	})

	rows, err := db.ListAssetSummaries(1, "")
	if err != nil {
		t.Fatalf("ListAssetSummaries() error = %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("ListAssetSummaries() returned %d, want 2", len(rows))
	}
	// Ordered by finding count DESC, so a1 (2 findings) first
	if rows[0].IPAddress != "10.0.0.1" {
		t.Errorf("first asset IP = %q, want 10.0.0.1", rows[0].IPAddress)
	}
	if rows[0].Critical != 1 {
		t.Errorf("first asset Critical = %d, want 1", rows[0].Critical)
	}
	if rows[0].Total != 2 {
		t.Errorf("first asset Total = %d, want 2", rows[0].Total)
	}
}

func TestListAssetSummaries_ContextFilter(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	db.InsertAsset(&model.Asset{Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now})
	db.InsertAsset(&model.Asset{Context: "external", IPAddress: "203.0.113.1", FirstSeen: now, LastSeen: now})

	rows, err := db.ListAssetSummaries(1, "internal")
	if err != nil {
		t.Fatalf("ListAssetSummaries(internal) error = %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("ListAssetSummaries(internal) returned %d, want 1", len(rows))
	}
	if rows[0].Context != "internal" {
		t.Errorf("Context = %q, want internal", rows[0].Context)
	}
}

func TestTopAssetsByFindings(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	a1, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})
	a2, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.2", FirstSeen: now, LastSeen: now,
	})

	// a2 gets more findings
	db.InsertFinding(&model.Finding{
		AssetID: a1, Scanner: "nmap", Category: "port",
		Title: "f1", Severity: "info", DiscoveredAt: now, State: model.StateOpen,
	})
	for i := 0; i < 3; i++ {
		db.InsertFinding(&model.Finding{
			AssetID: a2, Scanner: "nmap", Category: "port",
			Title: fmt.Sprintf("f%d", i+2), Severity: "high", DiscoveredAt: now, State: model.StateOpen,
		})
	}

	top, err := db.TopAssetsByFindings(1, 1)
	if err != nil {
		t.Fatalf("TopAssetsByFindings() error = %v", err)
	}
	if len(top) != 1 {
		t.Fatalf("TopAssetsByFindings(limit=1) returned %d, want 1", len(top))
	}
	if top[0].IPAddress != "10.0.0.2" {
		t.Errorf("top asset IP = %q, want 10.0.0.2", top[0].IPAddress)
	}
	if top[0].Total != 3 {
		t.Errorf("top asset Total = %d, want 3", top[0].Total)
	}
}

func TestListFindingsFiltered(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	a1, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", Hostname: "srv-01",
		FirstSeen: now, LastSeen: now,
	})
	a2, _ := db.InsertAsset(&model.Asset{
		Context: "external", IPAddress: "203.0.113.1", Hostname: "web-01",
		FirstSeen: now, LastSeen: now,
	})

	db.InsertFinding(&model.Finding{
		AssetID: a1, Scanner: "nmap", Category: "port",
		Title: "22/tcp ssh", Severity: "info", DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: a1, Scanner: "nessus", Category: "vulnerability",
		Title: "Log4j RCE", Severity: "critical", CVEID: "CVE-2021-44228",
		DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: a2, Scanner: "nmap", Category: "port",
		Title: "80/tcp http", Severity: "low", DiscoveredAt: now, State: model.StateOpen,
	})

	// Filter by severity
	rows, err := db.ListFindingsFiltered(1, "", "critical", "", "")
	if err != nil {
		t.Fatalf("ListFindingsFiltered(severity=critical) error = %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("severity=critical returned %d, want 1", len(rows))
	}
	if rows[0].Finding.CVEID != "CVE-2021-44228" {
		t.Errorf("CVEID = %q, want CVE-2021-44228", rows[0].Finding.CVEID)
	}
	if rows[0].AssetIP != "10.0.0.1" {
		t.Errorf("AssetIP = %q, want 10.0.0.1", rows[0].AssetIP)
	}

	// Filter by context
	rows, err = db.ListFindingsFiltered(1, "external", "", "", "")
	if err != nil {
		t.Fatalf("ListFindingsFiltered(context=external) error = %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("context=external returned %d, want 1", len(rows))
	}
	if rows[0].AssetContext != "external" {
		t.Errorf("AssetContext = %q, want external", rows[0].AssetContext)
	}

	// Filter by asset IP
	rows, err = db.ListFindingsFiltered(1, "", "", "10.0.0.1", "")
	if err != nil {
		t.Fatalf("ListFindingsFiltered(asset-ip=10.0.0.1) error = %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("asset-ip=10.0.0.1 returned %d, want 2", len(rows))
	}
}

func TestListFindingsFiltered_SortOrder(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})

	db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nmap", Category: "port",
		Title: "info-finding", Severity: "info", DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nmap", Category: "port",
		Title: "critical-finding", Severity: "critical", DiscoveredAt: now, State: model.StateOpen,
	})

	rows, err := db.ListFindingsFiltered(1, "", "", "", "")
	if err != nil {
		t.Fatalf("ListFindingsFiltered() error = %v", err)
	}
	if len(rows) < 2 {
		t.Fatalf("returned %d, want >= 2", len(rows))
	}
	// Critical should come before info
	if rows[0].Finding.Severity != "critical" {
		t.Errorf("first finding severity = %q, want critical (sorted by severity)", rows[0].Finding.Severity)
	}
}

func TestGetComplianceStats(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	a1, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})
	a2, _ := db.InsertAsset(&model.Asset{
		Context: "external", IPAddress: "203.0.113.1", IsInternetFacing: true,
		FirstSeen: now, LastSeen: now,
	})

	// Software (one EOL)
	id1, _ := db.InsertSoftware(&model.Software{
		AssetID: a1, Name: "Chrome", Version: "121", Source: "winrm",
		FirstSeenAt: now, LastSeenAt: now,
	})
	db.UpdateSoftwareEOLDate(id1, "2024-01-01", "")
	db.InsertSoftware(&model.Software{
		AssetID: a1, Name: "Firefox", Version: "133", Source: "winrm",
		FirstSeenAt: now, LastSeenAt: now,
	})

	// Findings
	db.InsertFinding(&model.Finding{
		AssetID: a1, Scanner: "nessus", Category: "vulnerability",
		Title: "vuln1", Severity: "critical", DiscoveredAt: now, State: model.StateOpen,
	})
	db.InsertFinding(&model.Finding{
		AssetID: a1, Scanner: "nessus", Category: "vulnerability",
		Title: "vuln2", Severity: "high", DiscoveredAt: now, State: model.StateOpen,
		AssignedTo: "admin",
	})
	db.InsertFinding(&model.Finding{
		AssetID: a2, Scanner: "nmap", Category: "port",
		Title: "vuln3", Severity: "critical", InKEV: true,
		DiscoveredAt: now, State: model.StateOpen,
	})

	stats, err := db.GetComplianceStats(1)
	if err != nil {
		t.Fatalf("GetComplianceStats() error = %v", err)
	}
	if stats.TotalAssets != 2 {
		t.Errorf("TotalAssets = %d, want 2", stats.TotalAssets)
	}
	if stats.InternalAssets != 1 {
		t.Errorf("InternalAssets = %d, want 1", stats.InternalAssets)
	}
	if stats.ExternalAssets != 1 {
		t.Errorf("ExternalAssets = %d, want 1", stats.ExternalAssets)
	}
	if stats.TotalSoftware != 2 {
		t.Errorf("TotalSoftware = %d, want 2", stats.TotalSoftware)
	}
	if stats.EOLSoftware != 1 {
		t.Errorf("EOLSoftware = %d, want 1", stats.EOLSoftware)
	}
	if stats.OpenCritical != 2 {
		t.Errorf("OpenCritical = %d, want 2", stats.OpenCritical)
	}
	if stats.OpenHigh != 1 {
		t.Errorf("OpenHigh = %d, want 1", stats.OpenHigh)
	}
	if stats.KEVOpenFindings != 1 {
		t.Errorf("KEVOpenFindings = %d, want 1", stats.KEVOpenFindings)
	}
	if stats.ExternalCriticalHigh != 1 {
		t.Errorf("ExternalCriticalHigh = %d, want 1", stats.ExternalCriticalHigh)
	}
	// 2 critical unassigned (vuln1 + vuln3), 0 high unassigned (vuln2 has assigned_to)
	if stats.UnassignedCritHigh != 2 {
		t.Errorf("UnassignedCritHigh = %d, want 2", stats.UnassignedCritHigh)
	}
}

func TestGetComplianceStats_Empty(t *testing.T) {
	db := mustOpen(t)

	stats, err := db.GetComplianceStats(1)
	if err != nil {
		t.Fatalf("GetComplianceStats() error = %v", err)
	}
	if stats.TotalAssets != 0 {
		t.Errorf("TotalAssets = %d, want 0", stats.TotalAssets)
	}
	if stats.OpenCritical != 0 {
		t.Errorf("OpenCritical = %d, want 0", stats.OpenCritical)
	}
}

// --- IOC tests ---

func TestInsertIOC(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	tests := []struct {
		name    string
		ioc     model.IOC
		wantErr bool
	}{
		{
			name: "ip indicator",
			ioc: model.IOC{
				Type: "ip", Value: "203.0.113.50", Source: "unit42",
				Severity: "high", FirstSeen: now, LastSeen: now, Active: true,
			},
		},
		{
			name: "domain indicator",
			ioc: model.IOC{
				Type: "domain", Value: "evil.example.com", Source: "mandiant",
				Severity: "medium", FirstSeen: now, LastSeen: now, Active: true,
			},
		},
		{
			name: "hash indicator",
			ioc: model.IOC{
				Type: "hash", Value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
				Source: "unit42", Severity: "high", FirstSeen: now, LastSeen: now, Active: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, err := db.InsertIOC(&tt.ioc)
			if (err != nil) != tt.wantErr {
				t.Fatalf("InsertIOC() error = %v, wantErr %v", err, tt.wantErr)
			}
			if id == 0 {
				t.Error("InsertIOC() returned id 0")
			}
		})
	}
}

func TestInsertIOC_DuplicateReturnsError(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	ioc := &model.IOC{
		Type: "ip", Value: "198.51.100.25", Source: "unit42",
		Severity: "high", FirstSeen: now, LastSeen: now, Active: true,
	}
	_, err := db.InsertIOC(ioc)
	if err != nil {
		t.Fatalf("first InsertIOC() error = %v", err)
	}

	_, err = db.InsertIOC(ioc)
	if err == nil {
		t.Error("second InsertIOC() with same type+value should return error")
	}
}

func TestUpsertIOC_Insert(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	ioc := &model.IOC{
		Type: "ip", Value: "203.0.113.50", Source: "unit42",
		Severity: "high", FirstSeen: now, LastSeen: now, Active: true,
	}
	id, err := db.UpsertIOC(ioc)
	if err != nil {
		t.Fatalf("UpsertIOC() error = %v", err)
	}
	if id == 0 {
		t.Error("UpsertIOC() returned id 0")
	}

	// Verify stored
	iocs, err := db.ListIOCsByType("ip")
	if err != nil {
		t.Fatalf("ListIOCsByType() error = %v", err)
	}
	if len(iocs) != 1 {
		t.Fatalf("ListIOCsByType(ip) = %d, want 1", len(iocs))
	}
	if iocs[0].Value != "203.0.113.50" {
		t.Errorf("Value = %q, want %q", iocs[0].Value, "203.0.113.50")
	}
}

func TestUpsertIOC_UpdateLastSeen(t *testing.T) {
	db := mustOpen(t)
	early := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	late := time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)

	ioc := &model.IOC{
		Type: "domain", Value: "evil.example.com", Source: "unit42",
		Severity: "medium", FirstSeen: early, LastSeen: early,
		Tags: "apt", Active: true,
	}
	id1, err := db.UpsertIOC(ioc)
	if err != nil {
		t.Fatalf("first UpsertIOC() error = %v", err)
	}

	// Upsert same IOC — should update LastSeen
	ioc.LastSeen = late
	ioc.Tags = "c2"
	id2, err := db.UpsertIOC(ioc)
	if err != nil {
		t.Fatalf("second UpsertIOC() error = %v", err)
	}
	if id2 != id1 {
		t.Errorf("second UpsertIOC() id = %d, want %d", id2, id1)
	}

	iocs, _ := db.ListIOCsByType("domain")
	if len(iocs) != 1 {
		t.Fatalf("ListIOCsByType(domain) = %d, want 1", len(iocs))
	}
	if iocs[0].Tags != "apt,c2" {
		t.Errorf("Tags = %q, want %q", iocs[0].Tags, "apt,c2")
	}
}

func TestUpsertIOC_QuarantineRemainsInactive(t *testing.T) {
	db := mustOpen(t)

	quarantined := &model.IOC{
		Type: "ip", Value: "127.0.0.1", Source: "blocklist",
		Severity: "high", Tags: "blocklist,quarantined", Active: false,
	}
	if _, err := db.UpsertIOC(quarantined); err != nil {
		t.Fatalf("first quarantined UpsertIOC() error = %v", err)
	}
	if got := mustGetIOC(t, db, "127.0.0.1").Active; got {
		t.Fatal("quarantined IOC active after first import, want inactive")
	}

	// A repeated import must not reactivate the safety-held row.
	quarantined.LastSeen = time.Now()
	if _, err := db.UpsertIOC(quarantined); err != nil {
		t.Fatalf("second quarantined UpsertIOC() error = %v", err)
	}
	if got := mustGetIOC(t, db, "127.0.0.1").Active; got {
		t.Fatal("quarantined IOC active after repeated import, want inactive")
	}
}

func TestUpsertIOC_ExistingQuarantineCannotBeReactivated(t *testing.T) {
	db := mustOpen(t)

	if _, err := db.InsertIOC(&model.IOC{
		Type: "ip", Value: "10.0.0.1", Source: "review",
		Severity: "high", Tags: "blocklist,quarantined", Active: false,
	}); err != nil {
		t.Fatalf("InsertIOC() error = %v", err)
	}

	// Even an active duplicate cannot override an existing quarantine tag.
	if _, err := db.UpsertIOC(&model.IOC{
		Type: "ip", Value: "10.0.0.1", Source: "other-feed",
		Severity: "high", Tags: "blocklist", Active: true,
	}); err != nil {
		t.Fatalf("duplicate UpsertIOC() error = %v", err)
	}
	if got := mustGetIOC(t, db, "10.0.0.1").Active; got {
		t.Fatal("existing quarantined IOC reactivated by duplicate import")
	}
}

func TestUpsertIOC_ActiveDuplicateRemainsActive(t *testing.T) {
	db := mustOpen(t)

	if _, err := db.UpsertIOC(&model.IOC{
		Type: "ip", Value: "203.0.113.50", Source: "blocklist",
		Severity: "high", Tags: "blocklist", Active: true,
	}); err != nil {
		t.Fatalf("first active UpsertIOC() error = %v", err)
	}
	if _, err := db.UpsertIOC(&model.IOC{
		Type: "ip", Value: "203.0.113.50", Source: "blocklist",
		Severity: "high", Tags: "blocklist", Active: true,
	}); err != nil {
		t.Fatalf("second active UpsertIOC() error = %v", err)
	}
	if got := mustGetIOC(t, db, "203.0.113.50").Active; !got {
		t.Fatal("legitimate active IOC became inactive after duplicate import")
	}
}

func mustGetIOC(t *testing.T, db *DB, value string) model.IOC {
	t.Helper()
	iocs, err := db.ListIOCsByType("ip")
	if err != nil {
		t.Fatalf("ListIOCsByType() error = %v", err)
	}
	for _, ioc := range iocs {
		if ioc.Value == value {
			return ioc
		}
	}
	t.Fatalf("IOC %q not found", value)
	return model.IOC{}
}

func TestListIOCsByType(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	db.InsertIOC(&model.IOC{Type: "ip", Value: "1.2.3.4", Source: "unit42", Severity: "high", FirstSeen: now, LastSeen: now, Active: true})
	db.InsertIOC(&model.IOC{Type: "ip", Value: "5.6.7.8", Source: "unit42", Severity: "high", FirstSeen: now, LastSeen: now, Active: true})
	db.InsertIOC(&model.IOC{Type: "domain", Value: "bad.com", Source: "unit42", Severity: "high", FirstSeen: now, LastSeen: now, Active: true})

	ips, err := db.ListIOCsByType("ip")
	if err != nil {
		t.Fatalf("ListIOCsByType(ip) error = %v", err)
	}
	if len(ips) != 2 {
		t.Errorf("ListIOCsByType(ip) = %d, want 2", len(ips))
	}

	domains, err := db.ListIOCsByType("domain")
	if err != nil {
		t.Fatalf("ListIOCsByType(domain) error = %v", err)
	}
	if len(domains) != 1 {
		t.Errorf("ListIOCsByType(domain) = %d, want 1", len(domains))
	}
}

func TestListIOCsBySource(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	db.InsertIOC(&model.IOC{Type: "ip", Value: "1.2.3.4", Source: "unit42", Severity: "high", FirstSeen: now, LastSeen: now, Active: true})
	db.InsertIOC(&model.IOC{Type: "ip", Value: "5.6.7.8", Source: "mandiant", Severity: "high", FirstSeen: now, LastSeen: now, Active: true})
	db.InsertIOC(&model.IOC{Type: "domain", Value: "bad.com", Source: "unit42", Severity: "high", FirstSeen: now, LastSeen: now, Active: true})

	unit42, err := db.ListIOCsBySource("unit42")
	if err != nil {
		t.Fatalf("ListIOCsBySource(unit42) error = %v", err)
	}
	if len(unit42) != 2 {
		t.Errorf("ListIOCsBySource(unit42) = %d, want 2", len(unit42))
	}

	mandiant, err := db.ListIOCsBySource("mandiant")
	if err != nil {
		t.Fatalf("ListIOCsBySource(mandiant) error = %v", err)
	}
	if len(mandiant) != 1 {
		t.Errorf("ListIOCsBySource(mandiant) = %d, want 1", len(mandiant))
	}
}

func TestSearchIOCs(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	db.InsertIOC(&model.IOC{Type: "ip", Value: "203.0.113.50", Source: "unit42", Severity: "high", FirstSeen: now, LastSeen: now, Active: true})
	db.InsertIOC(&model.IOC{Type: "ip", Value: "203.0.113.51", Source: "unit42", Severity: "high", FirstSeen: now, LastSeen: now, Active: true})
	db.InsertIOC(&model.IOC{Type: "domain", Value: "evil.example.com", Source: "unit42", Severity: "high", FirstSeen: now, LastSeen: now, Active: true})

	tests := []struct {
		name  string
		query string
		want  int
	}{
		{"partial ip match", "203.0.113", 2},
		{"exact domain", "evil.example.com", 1},
		{"no match", "192.168.1", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results, err := db.SearchIOCs(tt.query)
			if err != nil {
				t.Fatalf("SearchIOCs(%q) error = %v", tt.query, err)
			}
			if len(results) != tt.want {
				t.Errorf("SearchIOCs(%q) = %d, want %d", tt.query, len(results), tt.want)
			}
		})
	}
}

func TestDeleteExpiredIOCs(t *testing.T) {
	db := mustOpen(t)
	old := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)
	recent := time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)

	db.InsertIOC(&model.IOC{Type: "ip", Value: "1.2.3.4", Source: "unit42", Severity: "high", FirstSeen: old, LastSeen: old, Active: true})
	db.InsertIOC(&model.IOC{Type: "ip", Value: "5.6.7.8", Source: "unit42", Severity: "high", FirstSeen: recent, LastSeen: recent, Active: true})

	cutoff := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	deleted, err := db.DeleteExpiredIOCs(cutoff)
	if err != nil {
		t.Fatalf("DeleteExpiredIOCs() error = %v", err)
	}
	if deleted != 1 {
		t.Errorf("DeleteExpiredIOCs() = %d, want 1", deleted)
	}

	remaining, _ := db.ListIOCsByType("ip")
	if len(remaining) != 1 {
		t.Errorf("remaining IOCs = %d, want 1", len(remaining))
	}
	if remaining[0].Value != "5.6.7.8" {
		t.Errorf("remaining IOC value = %q, want %q", remaining[0].Value, "5.6.7.8")
	}
}

// --- IOC matching tests ---

func TestMatchFindingsAgainstIOCs(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	// Create assets
	a1, err := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", Hostname: "srv-01",
		FQDN: "srv-01.example.com", FirstSeen: now, LastSeen: now,
	})
	if err != nil {
		t.Fatalf("InsertAsset() error = %v", err)
	}
	a2, err := db.InsertAsset(&model.Asset{
		Context: "external", IPAddress: "203.0.113.50", Hostname: "web-01",
		FirstSeen: now, LastSeen: now,
	})
	if err != nil {
		t.Fatalf("InsertAsset() error = %v", err)
	}

	// Create findings
	f1, err := db.InsertFinding(&model.Finding{
		AssetID: a1, Scanner: "nmap", Category: "port",
		Title: "22/tcp ssh", Severity: "info",
		DiscoveredAt: now, State: model.StateOpen,
	})
	if err != nil {
		t.Fatalf("InsertFinding() error = %v", err)
	}
	f2, err := db.InsertFinding(&model.Finding{
		AssetID: a2, Scanner: "nessus", Category: "vulnerability",
		Title: "Log4j RCE", Severity: "critical", CVEID: "CVE-2021-44228",
		DiscoveredAt: now, State: model.StateOpen,
	})
	if err != nil {
		t.Fatalf("InsertFinding() error = %v", err)
	}
	_, err = db.InsertFinding(&model.Finding{
		AssetID: a1, Scanner: "nmap", Category: "port",
		Title: "80/tcp http", Severity: "low",
		DiscoveredAt: now, State: model.StateOpen,
	})
	if err != nil {
		t.Fatalf("InsertFinding() error = %v", err)
	}

	// Create IOCs
	_, err = db.InsertIOC(&model.IOC{
		Type: "ip", Value: "203.0.113.50", Source: "unit42",
		Severity: "high", FirstSeen: now, LastSeen: now, Active: true,
	})
	if err != nil {
		t.Fatalf("InsertIOC(ip) error = %v", err)
	}
	_, err = db.InsertIOC(&model.IOC{
		Type: "hash", Value: "CVE-2021-44228", Source: "mandiant",
		Severity: "critical", FirstSeen: now, LastSeen: now, Active: true,
		Tags: "log4shell,CVE-2021-44228",
	})
	if err != nil {
		t.Fatalf("InsertIOC(hash) error = %v", err)
	}
	_, err = db.InsertIOC(&model.IOC{
		Type: "domain", Value: "srv-01.example.com", Source: "talos",
		Severity: "medium", FirstSeen: now, LastSeen: now, Active: true,
	})
	if err != nil {
		t.Fatalf("InsertIOC(domain) error = %v", err)
	}

	matches, err := db.MatchFindingsAgainstIOCs(1)
	if err != nil {
		t.Fatalf("MatchFindingsAgainstIOCs(1) error = %v", err)
	}

	// Verify we got matches
	if len(matches) == 0 {
		t.Fatal("MatchFindingsAgainstIOCs(1) returned 0 matches, want > 0")
	}

	// Check for IP match on asset 203.0.113.50
	var foundIPMatch bool
	for _, m := range matches {
		if m.MatchType == "ip" && m.AssetIP == "203.0.113.50" && m.FindingID == f2 {
			foundIPMatch = true
			if m.IOC.Source != "unit42" {
				t.Errorf("IP match IOC source = %q, want %q", m.IOC.Source, "unit42")
			}
		}
	}
	if !foundIPMatch {
		t.Error("no IP match found for 203.0.113.50")
	}

	// Check for CVE match (CVE-2021-44228 in IOC tags)
	var foundCVEMatch bool
	for _, m := range matches {
		if m.MatchType == "cve" && m.FindingID == f2 {
			foundCVEMatch = true
		}
	}
	if !foundCVEMatch {
		t.Error("no CVE match found for CVE-2021-44228")
	}

	// Check for domain match on srv-01.example.com
	var foundDomainMatch bool
	for _, m := range matches {
		if m.MatchType == "domain" && m.FindingID == f1 {
			foundDomainMatch = true
			if m.IOC.Value != "srv-01.example.com" {
				t.Errorf("domain match IOC value = %q, want %q", m.IOC.Value, "srv-01.example.com")
			}
		}
	}
	if !foundDomainMatch {
		t.Error("no domain match found for srv-01.example.com")
	}
}

func TestTagFindingIOCMatch(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	assetID, err := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.1", FirstSeen: now, LastSeen: now,
	})
	if err != nil {
		t.Fatalf("InsertAsset() error = %v", err)
	}

	fID, err := db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nmap", Category: "port",
		Title: "22/tcp ssh", Severity: "info",
		DiscoveredAt: now, State: model.StateOpen,
	})
	if err != nil {
		t.Fatalf("InsertFinding() error = %v", err)
	}

	// Tag once
	if err := db.TagFindingIOCMatch(fID, "unit42"); err != nil {
		t.Fatalf("TagFindingIOCMatch() error = %v", err)
	}

	got, err := db.GetFinding(fID, 1)
	if err != nil {
		t.Fatalf("GetFinding() error = %v", err)
	}
	if got.Evidence != "ioc-match:unit42" {
		t.Errorf("evidence after first tag = %q, want %q", got.Evidence, "ioc-match:unit42")
	}

	// Tag again with different source — should append
	if err := db.TagFindingIOCMatch(fID, "mandiant"); err != nil {
		t.Fatalf("second TagFindingIOCMatch() error = %v", err)
	}

	got, err = db.GetFinding(fID, 1)
	if err != nil {
		t.Fatalf("GetFinding() error = %v", err)
	}
	if got.Evidence != "ioc-match:unit42 ioc-match:mandiant" {
		t.Errorf("evidence after second tag = %q, want %q", got.Evidence, "ioc-match:unit42 ioc-match:mandiant")
	}

	// Tag with same source again — should not duplicate
	if err := db.TagFindingIOCMatch(fID, "unit42"); err != nil {
		t.Fatalf("third TagFindingIOCMatch() error = %v", err)
	}

	got, err = db.GetFinding(fID, 1)
	if err != nil {
		t.Fatalf("GetFinding() error = %v", err)
	}
	if got.Evidence != "ioc-match:unit42 ioc-match:mandiant" {
		t.Errorf("evidence after duplicate tag = %q, want %q", got.Evidence, "ioc-match:unit42 ioc-match:mandiant")
	}
}

func TestMatchFindingsNoMatches(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	// Create asset and finding but no matching IOCs
	assetID, err := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "192.168.1.1", FirstSeen: now, LastSeen: now,
	})
	if err != nil {
		t.Fatalf("InsertAsset() error = %v", err)
	}

	_, err = db.InsertFinding(&model.Finding{
		AssetID: assetID, Scanner: "nmap", Category: "port",
		Title: "22/tcp ssh", Severity: "info",
		DiscoveredAt: now, State: model.StateOpen,
	})
	if err != nil {
		t.Fatalf("InsertFinding() error = %v", err)
	}

	// Insert IOCs that don't match
	_, err = db.InsertIOC(&model.IOC{
		Type: "ip", Value: "10.10.10.10", Source: "unit42",
		Severity: "high", FirstSeen: now, LastSeen: now, Active: true,
	})
	if err != nil {
		t.Fatalf("InsertIOC() error = %v", err)
	}

	matches, err := db.MatchFindingsAgainstIOCs(1)
	if err != nil {
		t.Fatalf("MatchFindingsAgainstIOCs(1) error = %v", err)
	}
	if len(matches) != 0 {
		t.Errorf("MatchFindingsAgainstIOCs(1) = %d matches, want 0", len(matches))
	}
}

// --- Tenant tests (additional) ---

func TestTenantCreate(t *testing.T) {
	db := mustOpen(t)

	tenant := &model.Tenant{
		Name:            "Test Corp",
		Slug:            "test-corp",
		Frameworks:      "cmmc,nist-171",
		CriticalSLADays: 10,
		HighSLADays:     20,
		MediumSLADays:   60,
		LowSLADays:      120,
	}

	id, err := db.InsertTenant(tenant)
	if err != nil {
		t.Fatalf("InsertTenant() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertTenant() returned id 0")
	}

	got, err := db.GetTenant(id)
	if err != nil {
		t.Fatalf("GetTenant(%d) error = %v", id, err)
	}
	if got == nil {
		t.Fatalf("GetTenant(%d) = nil", id)
	}
	if got.Name != "Test Corp" {
		t.Errorf("Name = %q, want %q", got.Name, "Test Corp")
	}
	if got.Slug != "test-corp" {
		t.Errorf("Slug = %q, want %q", got.Slug, "test-corp")
	}
	if got.Frameworks != "cmmc,nist-171" {
		t.Errorf("Frameworks = %q, want %q", got.Frameworks, "cmmc,nist-171")
	}
	if got.CriticalSLADays != 10 {
		t.Errorf("CriticalSLADays = %d, want 10", got.CriticalSLADays)
	}
	if got.HighSLADays != 20 {
		t.Errorf("HighSLADays = %d, want 20", got.HighSLADays)
	}
	if got.MediumSLADays != 60 {
		t.Errorf("MediumSLADays = %d, want 60", got.MediumSLADays)
	}
	if got.LowSLADays != 120 {
		t.Errorf("LowSLADays = %d, want 120", got.LowSLADays)
	}
}

// --- SLA breach tests ---

func TestSLABreaches(t *testing.T) {
	db := mustOpen(t)

	// Create a tenant with short SLAs for testing
	tenantID, err := db.InsertTenant(&model.Tenant{
		Name:            "SLA Test",
		Slug:            "sla-test",
		CriticalSLADays: 5,
		HighSLADays:     10,
		MediumSLADays:   30,
		LowSLADays:      90,
	})
	if err != nil {
		t.Fatalf("InsertTenant() error = %v", err)
	}

	// Use a past time to simulate old findings
	oldDate := time.Now().Add(-60 * 24 * time.Hour)   // 60 days ago
	recentDate := time.Now().Add(-2 * 24 * time.Hour) // 2 days ago

	assetID, err := db.InsertAsset(&model.Asset{
		TenantID: tenantID,
		Context:  "internal", IPAddress: "10.0.0.50", FirstSeen: oldDate, LastSeen: oldDate,
	})
	if err != nil {
		t.Fatalf("InsertAsset() error = %v", err)
	}

	// Critical finding from 60 days ago (SLA=5 days) — should breach
	_, err = db.InsertFinding(&model.Finding{
		TenantID: tenantID, AssetID: assetID, Scanner: "nessus",
		Category: "vulnerability", Title: "old critical vuln",
		Severity: "critical", DiscoveredAt: oldDate, State: model.StateOpen,
	})
	if err != nil {
		t.Fatalf("InsertFinding(critical) error = %v", err)
	}

	// High finding from 60 days ago (SLA=10 days) — should breach
	_, err = db.InsertFinding(&model.Finding{
		TenantID: tenantID, AssetID: assetID, Scanner: "nessus",
		Category: "vulnerability", Title: "old high vuln",
		Severity: "high", DiscoveredAt: oldDate, State: model.StateOpen,
	})
	if err != nil {
		t.Fatalf("InsertFinding(high) error = %v", err)
	}

	// Critical finding from 2 days ago (SLA=5 days) — should NOT breach
	_, err = db.InsertFinding(&model.Finding{
		TenantID: tenantID, AssetID: assetID, Scanner: "nessus",
		Category: "vulnerability", Title: "recent critical vuln",
		Severity: "critical", DiscoveredAt: recentDate, State: model.StateOpen,
	})
	if err != nil {
		t.Fatalf("InsertFinding(recent critical) error = %v", err)
	}

	// Info finding from 60 days ago — should NOT breach (no SLA for info)
	_, err = db.InsertFinding(&model.Finding{
		TenantID: tenantID, AssetID: assetID, Scanner: "nmap",
		Category: "discovery", Title: "host alive",
		Severity: "info", DiscoveredAt: oldDate, State: model.StateOpen,
	})
	if err != nil {
		t.Fatalf("InsertFinding(info) error = %v", err)
	}

	breaches, err := db.ListSLABreaches(tenantID)
	if err != nil {
		t.Fatalf("ListSLABreaches(%d) error = %v", tenantID, err)
	}

	if len(breaches) != 2 {
		t.Fatalf("ListSLABreaches(%d) returned %d, want 2", tenantID, len(breaches))
	}

	// Verify breach details
	for _, b := range breaches {
		if b.DaysOpen <= b.SLADays {
			t.Errorf("breach %q: DaysOpen(%d) <= SLADays(%d), not a valid breach",
				b.Title, b.DaysOpen, b.SLADays)
		}
		if b.OverdueBy != b.DaysOpen-b.SLADays {
			t.Errorf("breach %q: OverdueBy = %d, want %d",
				b.Title, b.OverdueBy, b.DaysOpen-b.SLADays)
		}
	}

	// Check that critical breach has correct SLA
	var foundCritical bool
	for _, b := range breaches {
		if b.Severity == "critical" {
			foundCritical = true
			if b.SLADays != 5 {
				t.Errorf("critical breach SLADays = %d, want 5", b.SLADays)
			}
		}
	}
	if !foundCritical {
		t.Error("no critical severity breach found")
	}
}

func TestSLABreaches_NoBreaches(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	// Default tenant has generous SLA (15/30/90/180)
	assetID, _ := db.InsertAsset(&model.Asset{
		Context: "internal", IPAddress: "10.0.0.99", FirstSeen: now, LastSeen: now,
	})

	// Recent finding that hasn't breached SLA
	db.InsertFinding(&model.Finding{
		TenantID: 1, AssetID: assetID, Scanner: "nmap",
		Category: "port", Title: "22/tcp ssh", Severity: "low",
		DiscoveredAt: now, State: model.StateOpen,
	})

	breaches, err := db.ListSLABreaches(1)
	if err != nil {
		t.Fatalf("ListSLABreaches(1) error = %v", err)
	}
	if len(breaches) != 0 {
		t.Errorf("ListSLABreaches(1) = %d, want 0 (no breaches expected)", len(breaches))
	}
}

func TestOpenCreatesOwnerOnlyFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes; Windows uses ACLs")
	}
	dir := filepath.Join(t.TempDir(), "data")
	path := filepath.Join(dir, "zds-core.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer db.Close()
	if _, err := db.conn.Exec(`CREATE TABLE IF NOT EXISTS perm_probe (x INTEGER); INSERT INTO perm_probe VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	checks := map[string]os.FileMode{dir: 0o700, path: 0o600}
	for _, side := range []string{path + "-wal", path + "-shm"} {
		if _, err := os.Stat(side); err == nil {
			checks[side] = 0o600
		}
	}
	for p, want := range checks {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s mode = %o, want %o", filepath.Base(p), got, want)
		}
	}
}

func TestOpenTightensExistingDatabase(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes; Windows uses ACLs")
	}
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatalf("reopen error = %v", err)
	}
	defer db.Close()
	fi, _ := os.Stat(path)
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Errorf("legacy db mode after Open = %o, want 600", got)
	}
}
