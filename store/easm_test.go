package store

import (
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/easm"
)

func TestInsertAndGetExternalAsset(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	asset := &easm.ExternalAsset{
		TenantID:    1,
		Type:        easm.AssetSubdomain,
		Value:       "api.example.com",
		Hostname:    "api",
		IPAddress:   "203.0.113.10",
		Port:        443,
		Protocol:    "tcp",
		Service:     "nginx",
		Version:     "1.24.0",
		Source:      easm.SourceDNSEnumeration,
		RiskLevel:   easm.RiskLow,
		RiskScore:   25,
		RiskFactors: []string{"no linked internal asset"},
		FirstSeen:   now,
		LastSeen:    now,
		IsNew:       true,
		Tags:        []string{"web", "api"},
	}

	id, err := db.InsertExternalAsset(asset)
	if err != nil {
		t.Fatalf("InsertExternalAsset() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertExternalAsset() returned id 0")
	}

	got, err := db.GetExternalAsset(id, 1)
	if err != nil {
		t.Fatalf("GetExternalAsset() error = %v", err)
	}
	if got == nil {
		t.Fatal("GetExternalAsset() = nil")
	}
	if got.Value != "api.example.com" {
		t.Errorf("Value = %q, want %q", got.Value, "api.example.com")
	}
	if got.Type != easm.AssetSubdomain {
		t.Errorf("Type = %q, want %q", got.Type, easm.AssetSubdomain)
	}
	if !got.IsNew {
		t.Error("IsNew = false, want true")
	}
	if got.RiskScore != 25 {
		t.Errorf("RiskScore = %d, want 25", got.RiskScore)
	}
	if len(got.Tags) != 2 {
		t.Errorf("Tags count = %d, want 2", len(got.Tags))
	}
	if len(got.RiskFactors) != 1 {
		t.Errorf("RiskFactors count = %d, want 1", len(got.RiskFactors))
	}
}

func TestGetExternalAsset_NotFound(t *testing.T) {
	db := mustOpen(t)
	got, err := db.GetExternalAsset(999, 1)
	if err != nil {
		t.Fatalf("GetExternalAsset(999) error = %v", err)
	}
	if got != nil {
		t.Errorf("GetExternalAsset(999) = %+v, want nil", got)
	}
}

func TestListExternalAssets(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	for i := 0; i < 3; i++ {
		_, err := db.InsertExternalAsset(&easm.ExternalAsset{
			TenantID:  1,
			Type:      easm.AssetOpenPort,
			Value:     "port-" + string(rune('0'+i)),
			FirstSeen: now,
			LastSeen:  now,
		})
		if err != nil {
			t.Fatalf("InsertExternalAsset() error = %v", err)
		}
	}

	assets, err := db.ListExternalAssets(1)
	if err != nil {
		t.Fatalf("ListExternalAssets() error = %v", err)
	}
	if len(assets) != 3 {
		t.Errorf("ListExternalAssets() count = %d, want 3", len(assets))
	}
}

func TestListExternalAssetsByType(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, Type: easm.AssetSubdomain, Value: "a", FirstSeen: now, LastSeen: now})
	db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, Type: easm.AssetOpenPort, Value: "b", FirstSeen: now, LastSeen: now})
	db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, Type: easm.AssetSubdomain, Value: "c", FirstSeen: now, LastSeen: now})

	assets, err := db.ListExternalAssetsByType(1, easm.AssetSubdomain)
	if err != nil {
		t.Fatalf("ListExternalAssetsByType() error = %v", err)
	}
	if len(assets) != 2 {
		t.Errorf("ListExternalAssetsByType(subdomain) count = %d, want 2", len(assets))
	}
}

func TestListExternalAssetsByRisk(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, Type: easm.AssetOpenPort, Value: "a", RiskLevel: "high", FirstSeen: now, LastSeen: now})
	db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, Type: easm.AssetOpenPort, Value: "b", RiskLevel: "low", FirstSeen: now, LastSeen: now})

	assets, err := db.ListExternalAssetsByRisk(1, "high")
	if err != nil {
		t.Fatalf("ListExternalAssetsByRisk() error = %v", err)
	}
	if len(assets) != 1 {
		t.Errorf("ListExternalAssetsByRisk(high) count = %d, want 1", len(assets))
	}
}

func TestDeleteExternalAsset(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	id, _ := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, Type: easm.AssetOpenPort, Value: "x", FirstSeen: now, LastSeen: now})
	if err := db.DeleteExternalAsset(id, 1); err != nil {
		t.Fatalf("DeleteExternalAsset() error = %v", err)
	}

	got, _ := db.GetExternalAsset(id, 1)
	if got != nil {
		t.Error("asset still exists after delete")
	}
}

func TestUpdateExternalAssetRisk(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	id, _ := db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, Type: easm.AssetOpenPort, Value: "x", FirstSeen: now, LastSeen: now})
	factors := []string{"open database port", "no linked internal asset"}
	if err := db.UpdateExternalAssetRisk(id, 1, 40, "medium", factors); err != nil {
		t.Fatalf("UpdateExternalAssetRisk() error = %v", err)
	}

	got, _ := db.GetExternalAsset(id, 1)
	if got.RiskScore != 40 {
		t.Errorf("RiskScore = %d, want 40", got.RiskScore)
	}
	if got.RiskLevel != "medium" {
		t.Errorf("RiskLevel = %q, want %q", got.RiskLevel, "medium")
	}
}

// --- Certificate tests ---

func TestInsertAndListCertificates(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	cert := &easm.Certificate{
		TenantID:     1,
		Subject:      "CN=example.com",
		Issuer:       "CN=Let's Encrypt Authority X3",
		SANs:         []string{"example.com", "www.example.com"},
		NotBefore:    now.Add(-90 * 24 * time.Hour),
		NotAfter:     now.Add(275 * 24 * time.Hour),
		SerialNumber: "ABC123",
		Source:       easm.SourceCertificateTransparency,
		DiscoveredAt: now,
	}

	id, err := db.InsertCertificate(cert)
	if err != nil {
		t.Fatalf("InsertCertificate() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertCertificate() returned id 0")
	}

	certs, err := db.ListCertificates(1)
	if err != nil {
		t.Fatalf("ListCertificates() error = %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("ListCertificates() count = %d, want 1", len(certs))
	}
	if certs[0].Subject != "CN=example.com" {
		t.Errorf("Subject = %q, want %q", certs[0].Subject, "CN=example.com")
	}
	if len(certs[0].SANs) != 2 {
		t.Errorf("SANs count = %d, want 2", len(certs[0].SANs))
	}
}

func TestExpiringCertificates(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	// Expiring in 10 days
	db.InsertCertificate(&easm.Certificate{
		TenantID:  1,
		Subject:   "CN=expiring.com",
		NotBefore: now.Add(-355 * 24 * time.Hour),
		NotAfter:  now.Add(10 * 24 * time.Hour),
	})

	// Expiring in 60 days (should not match 30-day query)
	db.InsertCertificate(&easm.Certificate{
		TenantID:  1,
		Subject:   "CN=healthy.com",
		NotBefore: now.Add(-305 * 24 * time.Hour),
		NotAfter:  now.Add(60 * 24 * time.Hour),
	})

	certs, err := db.ExpiringCertificates(1, 30)
	if err != nil {
		t.Fatalf("ExpiringCertificates() error = %v", err)
	}
	if len(certs) != 1 {
		t.Errorf("ExpiringCertificates(30) count = %d, want 1", len(certs))
	}
}

// --- Subdomain tests ---

func TestInsertAndListSubdomains(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	sub := &easm.SubdomainRecord{
		TenantID:   1,
		Domain:     "example.com",
		Subdomain:  "api.example.com",
		RecordType: "A",
		Value:      "203.0.113.10",
		Source:     easm.SourceDNSEnumeration,
		IsActive:   true,
		FirstSeen:  now,
		LastSeen:   now,
	}

	id, err := db.InsertSubdomain(sub)
	if err != nil {
		t.Fatalf("InsertSubdomain() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertSubdomain() returned id 0")
	}

	subs, err := db.ListSubdomains(1)
	if err != nil {
		t.Fatalf("ListSubdomains() error = %v", err)
	}
	if len(subs) != 1 {
		t.Fatalf("ListSubdomains() count = %d, want 1", len(subs))
	}
	if subs[0].Subdomain != "api.example.com" {
		t.Errorf("Subdomain = %q, want %q", subs[0].Subdomain, "api.example.com")
	}
	if !subs[0].IsActive {
		t.Error("IsActive = false, want true")
	}
}

func TestListSubdomainsByDomain(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	db.InsertSubdomain(&easm.SubdomainRecord{TenantID: 1, Domain: "example.com", Subdomain: "a.example.com", FirstSeen: now, LastSeen: now})
	db.InsertSubdomain(&easm.SubdomainRecord{TenantID: 1, Domain: "other.com", Subdomain: "b.other.com", FirstSeen: now, LastSeen: now})
	db.InsertSubdomain(&easm.SubdomainRecord{TenantID: 1, Domain: "example.com", Subdomain: "c.example.com", FirstSeen: now, LastSeen: now})

	subs, err := db.ListSubdomainsByDomain(1, "example.com")
	if err != nil {
		t.Fatalf("ListSubdomainsByDomain() error = %v", err)
	}
	if len(subs) != 2 {
		t.Errorf("ListSubdomainsByDomain(example.com) count = %d, want 2", len(subs))
	}
}

// --- EASM Scan tests ---

func TestInsertAndListEASMScans(t *testing.T) {
	db := mustOpen(t)
	now := time.Now().Truncate(time.Second)

	scan := &easm.ScanResult{
		TenantID:  1,
		ScanType:  "full",
		Target:    "example.com",
		Status:    "completed",
		Assets:    10,
		Certs:     3,
		Subs:      15,
		StartedAt: now,
		EndedAt:   now.Add(5 * time.Minute),
	}

	id, err := db.InsertEASMScan(scan)
	if err != nil {
		t.Fatalf("InsertEASMScan() error = %v", err)
	}
	if id == 0 {
		t.Fatal("InsertEASMScan() returned id 0")
	}

	scans, err := db.ListEASMScans(1)
	if err != nil {
		t.Fatalf("ListEASMScans() error = %v", err)
	}
	if len(scans) != 1 {
		t.Fatalf("ListEASMScans() count = %d, want 1", len(scans))
	}
	if scans[0].Assets != 10 {
		t.Errorf("Assets = %d, want 10", scans[0].Assets)
	}
}

// --- Stats tests ---

func TestExternalAssetStats(t *testing.T) {
	db := mustOpen(t)
	now := time.Now()

	db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, Type: easm.AssetOpenPort, Value: "a", RiskLevel: "critical", IsNew: true, FirstSeen: now, LastSeen: now})
	db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, Type: easm.AssetOpenPort, Value: "b", RiskLevel: "high", FirstSeen: now, LastSeen: now})
	db.InsertExternalAsset(&easm.ExternalAsset{TenantID: 1, Type: easm.AssetOpenPort, Value: "c", RiskLevel: "low", FirstSeen: now, LastSeen: now})

	db.InsertCertificate(&easm.Certificate{TenantID: 1, Subject: "CN=exp", NotBefore: now, NotAfter: now.Add(-1 * time.Hour), IsExpired: true})
	db.InsertSubdomain(&easm.SubdomainRecord{TenantID: 1, Domain: "example.com", Subdomain: "a", FirstSeen: now, LastSeen: now})

	stats, err := db.ExternalAssetStats(1)
	if err != nil {
		t.Fatalf("ExternalAssetStats() error = %v", err)
	}
	if stats.TotalAssets != 3 {
		t.Errorf("TotalAssets = %d, want 3", stats.TotalAssets)
	}
	if stats.NewAssets != 1 {
		t.Errorf("NewAssets = %d, want 1", stats.NewAssets)
	}
	if stats.CriticalRisk != 1 {
		t.Errorf("CriticalRisk = %d, want 1", stats.CriticalRisk)
	}
	if stats.TotalCerts != 1 {
		t.Errorf("TotalCerts = %d, want 1", stats.TotalCerts)
	}
	if stats.ExpiredCerts != 1 {
		t.Errorf("ExpiredCerts = %d, want 1", stats.ExpiredCerts)
	}
	if stats.TotalSubdomains != 1 {
		t.Errorf("TotalSubdomains = %d, want 1", stats.TotalSubdomains)
	}
}
