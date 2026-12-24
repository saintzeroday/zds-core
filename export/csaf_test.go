package export

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

func TestGenerateCSAF_Basic(t *testing.T) {
	vulns := []model.Vulnerability{
		{
			ID: 1, CVEID: "CVE-2021-44228", Title: "Apache Log4j RCE",
			Description: "Remote code execution via JNDI",
			CVSSv3Score: 10.0, CVSSv3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			InKEV: true, ExploitMaturity: "weaponized",
			EPSSScore: 0.97565, EPSSPercentile: 0.99990,
		},
	}
	findings := []FindingWithAsset{
		{
			Finding: model.Finding{AssetID: 10, CVEID: "CVE-2021-44228"},
			AssetIP: "10.0.0.1",
		},
	}
	assets := map[int64]AssetInfo{
		10: {ID: 10, IPAddress: "10.0.0.1", Hostname: "dc-01", Context: "internal"},
	}

	doc := GenerateCSAF(vulns, findings, assets)

	if doc.Document.CSAFVersion != "2.0" {
		t.Errorf("CSAFVersion = %q, want 2.0", doc.Document.CSAFVersion)
	}
	if doc.Document.Category != "csaf_vex" {
		t.Errorf("Category = %q, want csaf_vex", doc.Document.Category)
	}
	if len(doc.Vulnerabilities) != 1 {
		t.Fatalf("Vulnerabilities = %d, want 1", len(doc.Vulnerabilities))
	}

	vuln := doc.Vulnerabilities[0]
	if vuln.CVE != "CVE-2021-44228" {
		t.Errorf("CVE = %q, want CVE-2021-44228", vuln.CVE)
	}
	if vuln.Title != "Apache Log4j RCE" {
		t.Errorf("Title = %q, want Apache Log4j RCE", vuln.Title)
	}
}

func TestGenerateCSAF_ProductTree(t *testing.T) {
	assets := map[int64]AssetInfo{
		10: {ID: 10, IPAddress: "10.0.0.1", Hostname: "dc-01"},
		20: {ID: 20, IPAddress: "10.0.0.2", Hostname: ""},
	}
	doc := GenerateCSAF(nil, nil, assets)

	if len(doc.ProductTree.Branches) != 2 {
		t.Fatalf("Branches = %d, want 2", len(doc.ProductTree.Branches))
	}

	// Check that assets with hostnames get formatted names
	foundDC := false
	for _, b := range doc.ProductTree.Branches {
		if b.Product != nil && b.Product.Name == "10.0.0.1" {
			foundDC = true
			if b.Name != "10.0.0.1 (dc-01)" {
				t.Errorf("branch name = %q, want '10.0.0.1 (dc-01)'", b.Name)
			}
		}
	}
	if !foundDC {
		t.Error("did not find product for 10.0.0.1")
	}
}

func TestGenerateCSAF_Scores(t *testing.T) {
	vulns := []model.Vulnerability{
		{
			CVEID: "CVE-2024-00001", CVSSv3Score: 9.8,
			CVSSv3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		},
	}
	findings := []FindingWithAsset{
		{Finding: model.Finding{AssetID: 10, CVEID: "CVE-2024-00001"}},
	}
	assets := map[int64]AssetInfo{
		10: {ID: 10, IPAddress: "10.0.0.1"},
	}

	doc := GenerateCSAF(vulns, findings, assets)
	if len(doc.Vulnerabilities[0].Scores) != 1 {
		t.Fatalf("Scores = %d, want 1", len(doc.Vulnerabilities[0].Scores))
	}
	score := doc.Vulnerabilities[0].Scores[0]
	if score.CVSSV3.BaseScore != 9.8 {
		t.Errorf("BaseScore = %v, want 9.8", score.CVSSV3.BaseScore)
	}
	if len(score.Products) != 1 {
		t.Errorf("Products = %d, want 1", len(score.Products))
	}
}

func TestGenerateCSAF_Threats(t *testing.T) {
	vulns := []model.Vulnerability{
		{
			CVEID: "CVE-2024-00001", InKEV: true,
			ExploitMaturity: "weaponized", EPSSScore: 0.95,
		},
	}
	findings := []FindingWithAsset{
		{Finding: model.Finding{AssetID: 10, CVEID: "CVE-2024-00001"}},
	}
	assets := map[int64]AssetInfo{10: {ID: 10, IPAddress: "10.0.0.1"}}

	doc := GenerateCSAF(vulns, findings, assets)
	threats := doc.Vulnerabilities[0].Threats
	// Should have: KEV + exploit_maturity + EPSS
	if len(threats) != 3 {
		t.Fatalf("Threats = %d, want 3", len(threats))
	}
}

func TestGenerateCSAF_NoVulns(t *testing.T) {
	doc := GenerateCSAF(nil, nil, nil)
	if doc.Document.CSAFVersion != "2.0" {
		t.Errorf("CSAFVersion = %q, want 2.0", doc.Document.CSAFVersion)
	}
	if doc.Vulnerabilities != nil {
		t.Errorf("Vulnerabilities = %v, want nil", doc.Vulnerabilities)
	}
}

func TestGenerateCSAF_AffectedProducts(t *testing.T) {
	vulns := []model.Vulnerability{
		{CVEID: "CVE-2024-00001", CVSSv3Score: 7.5},
	}
	// Same CVE on two assets
	findings := []FindingWithAsset{
		{Finding: model.Finding{AssetID: 10, CVEID: "CVE-2024-00001"}},
		{Finding: model.Finding{AssetID: 20, CVEID: "CVE-2024-00001"}},
	}
	assets := map[int64]AssetInfo{
		10: {ID: 10, IPAddress: "10.0.0.1"},
		20: {ID: 20, IPAddress: "10.0.0.2"},
	}

	doc := GenerateCSAF(vulns, findings, assets)
	affected := doc.Vulnerabilities[0].ProductStatus.KnownAffected
	if len(affected) != 2 {
		t.Errorf("KnownAffected = %d, want 2", len(affected))
	}
}

func TestGenerateCSAF_DedupProducts(t *testing.T) {
	vulns := []model.Vulnerability{{CVEID: "CVE-2024-00001"}}
	// Duplicate finding for same asset+CVE
	findings := []FindingWithAsset{
		{Finding: model.Finding{AssetID: 10, CVEID: "CVE-2024-00001"}},
		{Finding: model.Finding{AssetID: 10, CVEID: "CVE-2024-00001"}},
	}
	assets := map[int64]AssetInfo{10: {ID: 10, IPAddress: "10.0.0.1"}}

	doc := GenerateCSAF(vulns, findings, assets)
	affected := doc.Vulnerabilities[0].ProductStatus.KnownAffected
	if len(affected) != 1 {
		t.Errorf("KnownAffected = %d, want 1 (deduped)", len(affected))
	}
}

func TestGenerateCSAF_ValidJSON(t *testing.T) {
	now := time.Now()
	vulns := []model.Vulnerability{
		{CVEID: "CVE-2024-00001", Title: "Test", PublishedAt: now},
	}
	doc := GenerateCSAF(vulns, nil, nil)

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if len(data) == 0 {
		t.Error("json.Marshal() produced empty output")
	}

	var parsed CSAFDocument
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if parsed.Document.CSAFVersion != "2.0" {
		t.Errorf("round-trip CSAFVersion = %q, want 2.0", parsed.Document.CSAFVersion)
	}
}
