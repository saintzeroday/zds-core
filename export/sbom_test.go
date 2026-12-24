package export

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func TestGenerateSBOM_Basic(t *testing.T) {
	now := time.Now()
	software := []model.Software{
		{
			ID: 1, AssetID: 10, Name: "Google Chrome", Vendor: "Google LLC",
			Version: "122.0.6261.112", SoftwareType: "application",
			CPE23: "cpe:2.3:a:google:chrome:122.0.6261.112:*:*:*:*:*:*:*",
			Source: "winrm", FirstSeenAt: now, LastSeenAt: now,
		},
		{
			ID: 2, AssetID: 10, Name: "Python", Vendor: "PSF",
			Version: "3.12.9", SoftwareType: "application",
			PURL: "pkg:generic/python@3.12.9", EOLDate: "2028-10-01",
			Source: "winrm", FirstSeenAt: now, LastSeenAt: now,
		},
	}
	assets := map[int64]AssetInfo{
		10: {ID: 10, IPAddress: "10.0.0.1", Hostname: "dc-01", Context: "internal"},
	}

	bom := GenerateSBOM(software, assets)

	if bom.BOMFormat != "CycloneDX" {
		t.Errorf("BOMFormat = %q, want CycloneDX", bom.BOMFormat)
	}
	if bom.SpecVersion != "1.4" {
		t.Errorf("SpecVersion = %q, want 1.4", bom.SpecVersion)
	}
	if bom.Version != 1 {
		t.Errorf("Version = %d, want 1", bom.Version)
	}
	if len(bom.Components) != 2 {
		t.Fatalf("Components = %d, want 2", len(bom.Components))
	}

	// Check Chrome component
	chrome := bom.Components[0]
	if chrome.Name != "Google Chrome" {
		t.Errorf("comp[0].Name = %q, want Google Chrome", chrome.Name)
	}
	if chrome.CPE != "cpe:2.3:a:google:chrome:122.0.6261.112:*:*:*:*:*:*:*" {
		t.Errorf("comp[0].CPE = %q, want CPE23", chrome.CPE)
	}
	if chrome.Type != "application" {
		t.Errorf("comp[0].Type = %q, want application", chrome.Type)
	}

	// Check Python component with PURL
	python := bom.Components[1]
	if python.PURL != "pkg:generic/python@3.12.9" {
		t.Errorf("comp[1].PURL = %q, want PURL", python.PURL)
	}
	if python.BOMRef != "pkg:generic/python@3.12.9" {
		t.Errorf("comp[1].BOMRef = %q, want PURL as BOMRef", python.BOMRef)
	}
}

func TestGenerateSBOM_Properties(t *testing.T) {
	software := []model.Software{
		{
			ID: 1, AssetID: 10, Name: "Chrome", Version: "122",
			Vendor: "Google", EOLDate: "2024-05-21", Source: "winrm",
			SoftwareType: "application",
			FirstSeenAt: time.Now(), LastSeenAt: time.Now(),
		},
	}
	assets := map[int64]AssetInfo{
		10: {ID: 10, IPAddress: "10.0.0.1", Hostname: "srv-01", Context: "internal"},
	}

	bom := GenerateSBOM(software, assets)
	props := bom.Components[0].Properties

	propMap := make(map[string]string)
	for _, p := range props {
		propMap[p.Name] = p.Value
	}

	if propMap["zds:asset-ip"] != "10.0.0.1" {
		t.Errorf("asset-ip property = %q, want 10.0.0.1", propMap["zds:asset-ip"])
	}
	if propMap["zds:asset-hostname"] != "srv-01" {
		t.Errorf("asset-hostname = %q, want srv-01", propMap["zds:asset-hostname"])
	}
	if propMap["zds:eol-date"] != "2024-05-21" {
		t.Errorf("eol-date = %q, want 2024-05-21", propMap["zds:eol-date"])
	}
	if propMap["zds:vendor"] != "Google" {
		t.Errorf("vendor = %q, want Google", propMap["zds:vendor"])
	}
}

func TestGenerateSBOM_Empty(t *testing.T) {
	bom := GenerateSBOM(nil, nil)
	if bom.BOMFormat != "CycloneDX" {
		t.Errorf("BOMFormat = %q, want CycloneDX", bom.BOMFormat)
	}
	if bom.Components != nil {
		t.Errorf("Components = %v, want nil for empty input", bom.Components)
	}
}

func TestGenerateSBOM_SoftwareTypes(t *testing.T) {
	tests := []struct {
		swType  string
		wantCDX string
	}{
		{"application", "application"},
		{"os", "operating-system"},
		{"library", "library"},
		{"firmware", "firmware"},
		{"driver", "device-driver"},
		{"", "application"},
	}

	for _, tt := range tests {
		t.Run(tt.swType, func(t *testing.T) {
			sw := []model.Software{{
				ID: 1, Name: "test", Version: "1.0", SoftwareType: tt.swType,
				FirstSeenAt: time.Now(), LastSeenAt: time.Now(),
			}}
			bom := GenerateSBOM(sw, nil)
			if bom.Components[0].Type != tt.wantCDX {
				t.Errorf("type %q → %q, want %q", tt.swType, bom.Components[0].Type, tt.wantCDX)
			}
		})
	}
}

func TestGenerateSBOM_ValidJSON(t *testing.T) {
	software := []model.Software{
		{
			ID: 1, AssetID: 10, Name: "Chrome", Version: "122",
			SoftwareType: "application",
			FirstSeenAt: time.Now(), LastSeenAt: time.Now(),
		},
	}
	assets := map[int64]AssetInfo{
		10: {ID: 10, IPAddress: "10.0.0.1", Context: "internal"},
	}

	bom := GenerateSBOM(software, assets)
	data, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if len(data) == 0 {
		t.Error("json.Marshal() produced empty output")
	}

	// Verify round-trip
	var parsed CycloneDXBOM
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if parsed.BOMFormat != "CycloneDX" {
		t.Errorf("round-trip BOMFormat = %q, want CycloneDX", parsed.BOMFormat)
	}
}

func TestGenerateSBOM_SerialNumber(t *testing.T) {
	bom := GenerateSBOM(nil, nil)
	if len(bom.SerialNumber) < 40 {
		t.Errorf("SerialNumber too short: %q", bom.SerialNumber)
	}
	if bom.SerialNumber[:9] != "urn:uuid:" {
		t.Errorf("SerialNumber prefix = %q, want urn:uuid:", bom.SerialNumber[:9])
	}
}
