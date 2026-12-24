package appsec

import (
	"strings"
	"testing"
)

const testSARIF = `{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "semgrep",
          "rules": [
            {
              "id": "sql-injection",
              "properties": {
                "cwe": "CWE-89"
              }
            },
            {
              "id": "xss-reflected",
              "properties": {
                "tags": ["CWE-79", "security"]
              }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "sql-injection",
          "level": "error",
          "message": { "text": "SQL injection via string concatenation" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/db.go" },
                "region": { "startLine": 42, "endLine": 45 }
              }
            }
          ]
        },
        {
          "ruleId": "xss-reflected",
          "level": "warning",
          "message": { "text": "Reflected XSS in template" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/handler.go" },
                "region": { "startLine": 18, "endLine": 18 }
              }
            }
          ]
        }
      ]
    }
  ]
}`

const testSARIFEmpty = `{
  "version": "2.1.0",
  "runs": []
}`

const testCycloneDX = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.4",
  "components": [
    {
      "type": "library",
      "name": "express",
      "version": "4.18.2",
      "purl": "pkg:npm/express@4.18.2",
      "licenses": [{ "license": { "id": "MIT" } }]
    },
    {
      "type": "library",
      "name": "lodash",
      "version": "4.17.21",
      "purl": "pkg:npm/lodash@4.17.21",
      "licenses": [{ "license": { "id": "MIT" } }]
    },
    {
      "type": "library",
      "name": "requests",
      "version": "2.31.0",
      "purl": "pkg:pypi/requests@2.31.0",
      "licenses": [{ "license": { "id": "Apache-2.0" } }]
    }
  ]
}`

const testSPDX = `{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {
      "name": "django",
      "versionInfo": "4.2.7",
      "downloadLocation": "https://pypi.org/project/Django/4.2.7/",
      "licenseConcluded": "BSD-3-Clause"
    },
    {
      "name": "flask",
      "versionInfo": "3.0.0",
      "downloadLocation": "https://pypi.org/project/Flask/3.0.0/",
      "licenseConcluded": "BSD-3-Clause"
    }
  ]
}`

func TestParseSARIF(t *testing.T) {
	findings, err := ParseSARIF([]byte(testSARIF))
	if err != nil {
		t.Fatalf("ParseSARIF() error = %v", err)
	}
	if got := len(findings); got != 2 {
		t.Fatalf("ParseSARIF() returned %d findings, want 2", got)
	}

	tests := []struct {
		name     string
		idx      int
		tool     string
		severity string
		file     string
		line     int
		ruleID   string
		cweID    string
	}{
		{
			name:     "sql injection",
			idx:      0,
			tool:     "semgrep",
			severity: "high",
			file:     "src/db.go",
			line:     42,
			ruleID:   "sql-injection",
			cweID:    "CWE-89",
		},
		{
			name:     "xss reflected",
			idx:      1,
			tool:     "semgrep",
			severity: "medium",
			file:     "src/handler.go",
			line:     18,
			ruleID:   "xss-reflected",
			cweID:    "CWE-79",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := findings[tt.idx]
			if f.Tool != tt.tool {
				t.Errorf("findings[%d].Tool = %q, want %q", tt.idx, f.Tool, tt.tool)
			}
			if f.Severity != tt.severity {
				t.Errorf("findings[%d].Severity = %q, want %q", tt.idx, f.Severity, tt.severity)
			}
			if f.FilePath != tt.file {
				t.Errorf("findings[%d].FilePath = %q, want %q", tt.idx, f.FilePath, tt.file)
			}
			if f.LineNumber != tt.line {
				t.Errorf("findings[%d].LineNumber = %d, want %d", tt.idx, f.LineNumber, tt.line)
			}
			if f.RuleID != tt.ruleID {
				t.Errorf("findings[%d].RuleID = %q, want %q", tt.idx, f.RuleID, tt.ruleID)
			}
			if f.CWEID != tt.cweID {
				t.Errorf("findings[%d].CWEID = %q, want %q", tt.idx, f.CWEID, tt.cweID)
			}
			if f.Fingerprint == "" {
				t.Errorf("findings[%d].Fingerprint is empty", tt.idx)
			}
			if f.State != "open" {
				t.Errorf("findings[%d].State = %q, want %q", tt.idx, f.State, "open")
			}
		})
	}
}

func TestParseSARIFEmpty(t *testing.T) {
	findings, err := ParseSARIF([]byte(testSARIFEmpty))
	if err != nil {
		t.Fatalf("ParseSARIF() error = %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("ParseSARIF(empty) = %d findings, want 0", len(findings))
	}
}

func TestDefaultSecretRules(t *testing.T) {
	rules := DefaultSecretRules()
	if got := len(rules); got != 10 {
		t.Errorf("DefaultSecretRules() returned %d rules, want 10", got)
	}
}

func TestScanContentAWSKey(t *testing.T) {
	content := []byte(`config := map[string]string{
		"access_key": "AKIAIOSFODNN7EXAMPLE",
	}`)
	rules := DefaultSecretRules()
	findings, err := ScanContent(content, "config.go", rules)
	if err != nil {
		t.Fatalf("ScanContent() error = %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("ScanContent() found no secrets, want at least 1")
	}

	found := false
	for _, f := range findings {
		if f.RuleID == "aws-access-key" {
			found = true
			if f.Severity != "critical" {
				t.Errorf("AWS key severity = %q, want %q", f.Severity, "critical")
			}
			if f.FilePath != "config.go" {
				t.Errorf("FilePath = %q, want %q", f.FilePath, "config.go")
			}
			if !strings.HasPrefix(f.Match, "AKIA") {
				t.Errorf("Match should start with AKIA, got %q", f.Match)
			}
			if !strings.Contains(f.Match, "****") {
				t.Errorf("Match should be redacted, got %q", f.Match)
			}
		}
	}
	if !found {
		t.Error("ScanContent() did not detect aws-access-key rule")
	}
}

func TestScanContentPrivateKey(t *testing.T) {
	content := []byte("-----BEGIN RSA PRIVATE KEY-----\nMIIEpA...\n-----END RSA PRIVATE KEY-----")
	rules := DefaultSecretRules()
	findings, err := ScanContent(content, "key.pem", rules)
	if err != nil {
		t.Fatalf("ScanContent() error = %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("ScanContent() found no secrets, want at least 1")
	}

	found := false
	for _, f := range findings {
		if f.RuleID == "private-key" {
			found = true
			if f.Severity != "critical" {
				t.Errorf("Private key severity = %q, want %q", f.Severity, "critical")
			}
		}
	}
	if !found {
		t.Error("ScanContent() did not detect private-key rule")
	}
}

func TestScanContentGitHubToken(t *testing.T) {
	content := []byte(`token := "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijkl"`)
	rules := DefaultSecretRules()
	findings, err := ScanContent(content, "auth.go", rules)
	if err != nil {
		t.Fatalf("ScanContent() error = %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("ScanContent() found no secrets, want at least 1")
	}

	found := false
	for _, f := range findings {
		if f.RuleID == "github-token" {
			found = true
			if f.Severity != "high" {
				t.Errorf("GitHub token severity = %q, want %q", f.Severity, "high")
			}
		}
	}
	if !found {
		t.Error("ScanContent() did not detect github-token rule")
	}
}

func TestScanContentClean(t *testing.T) {
	content := []byte("package main\n\nfunc main() {\n\tfmt.Println(\"hello world\")\n}")
	rules := DefaultSecretRules()
	findings, err := ScanContent(content, "main.go", rules)
	if err != nil {
		t.Fatalf("ScanContent() error = %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("ScanContent(clean) = %d findings, want 0", len(findings))
	}
}

func TestShannonEntropy(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantMin float64
		wantMax float64
	}{
		{
			name:    "high entropy random string",
			input:   "aB3$kL9!mN2@pQ5#rT8&",
			wantMin: 3.5,
			wantMax: 5.0,
		},
		{
			name:    "low entropy repeated",
			input:   "aaaa",
			wantMin: 0.0,
			wantMax: 0.01,
		},
		{
			name:    "empty string",
			input:   "",
			wantMin: 0.0,
			wantMax: 0.01,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ShannonEntropy(tt.input)
			if got < tt.wantMin || got > tt.wantMax {
				t.Errorf("ShannonEntropy(%q) = %f, want between %f and %f", tt.input, got, tt.wantMin, tt.wantMax)
			}
		})
	}
}

func TestRedactSecret(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "normal length",
			input: "AKIAIOSFODNN7EXAMPLE",
			want:  "AKIA****************",
		},
		{
			name:  "short string",
			input: "abc",
			want:  "***",
		},
		{
			name:  "exactly 4",
			input: "abcd",
			want:  "****",
		},
		{
			name:  "5 chars",
			input: "abcde",
			want:  "abcd*",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := RedactSecret(tt.input)
			if got != tt.want {
				t.Errorf("RedactSecret(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestParseCycloneDXSBOM(t *testing.T) {
	components, err := ParseCycloneDXSBOM([]byte(testCycloneDX))
	if err != nil {
		t.Fatalf("ParseCycloneDXSBOM() error = %v", err)
	}
	if got := len(components); got != 3 {
		t.Fatalf("ParseCycloneDXSBOM() returned %d components, want 3", got)
	}

	tests := []struct {
		name    string
		idx     int
		cName   string
		version string
		license string
		pkgMgr  string
	}{
		{"express", 0, "express", "4.18.2", "MIT", "npm"},
		{"lodash", 1, "lodash", "4.17.21", "MIT", "npm"},
		{"requests", 2, "requests", "2.31.0", "Apache-2.0", "pip"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := components[tt.idx]
			if c.Name != tt.cName {
				t.Errorf("components[%d].Name = %q, want %q", tt.idx, c.Name, tt.cName)
			}
			if c.Version != tt.version {
				t.Errorf("components[%d].Version = %q, want %q", tt.idx, c.Version, tt.version)
			}
			if c.License != tt.license {
				t.Errorf("components[%d].License = %q, want %q", tt.idx, c.License, tt.license)
			}
			if c.PackageManager != tt.pkgMgr {
				t.Errorf("components[%d].PackageManager = %q, want %q", tt.idx, c.PackageManager, tt.pkgMgr)
			}
		})
	}
}

func TestParseSPDXSBOM(t *testing.T) {
	components, err := ParseSPDXSBOM([]byte(testSPDX))
	if err != nil {
		t.Fatalf("ParseSPDXSBOM() error = %v", err)
	}
	if got := len(components); got != 2 {
		t.Fatalf("ParseSPDXSBOM() returned %d components, want 2", got)
	}

	if components[0].Name != "django" {
		t.Errorf("components[0].Name = %q, want %q", components[0].Name, "django")
	}
	if components[0].Version != "4.2.7" {
		t.Errorf("components[0].Version = %q, want %q", components[0].Version, "4.2.7")
	}
	if components[1].Name != "flask" {
		t.Errorf("components[1].Name = %q, want %q", components[1].Name, "flask")
	}
}

func TestComponentSummary(t *testing.T) {
	components := []SBOMComponent{
		{PackageManager: "npm"},
		{PackageManager: "npm"},
		{PackageManager: "pip"},
		{PackageManager: ""},
	}

	summary := ComponentSummary(components)
	if summary["npm"] != 2 {
		t.Errorf("summary[npm] = %d, want 2", summary["npm"])
	}
	if summary["pip"] != 1 {
		t.Errorf("summary[pip] = %d, want 1", summary["pip"])
	}
	if summary["unknown"] != 1 {
		t.Errorf("summary[unknown] = %d, want 1", summary["unknown"])
	}
}

func TestLicenseRisk(t *testing.T) {
	tests := []struct {
		name    string
		license string
		want    string
	}{
		{"MIT", "MIT", "low"},
		{"Apache", "Apache-2.0", "low"},
		{"BSD", "BSD-3-Clause", "low"},
		{"GPL", "GPL-3.0", "high"},
		{"LGPL", "LGPL-2.1", "medium"},
		{"unknown", "Proprietary", "critical"},
		{"empty", "", "critical"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := LicenseRisk(tt.license)
			if got != tt.want {
				t.Errorf("LicenseRisk(%q) = %q, want %q", tt.license, got, tt.want)
			}
		})
	}
}
