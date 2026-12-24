package report

import (
	"bytes"
	"github.com/go-pdf/fpdf"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/saintzeroday/zds-core/store"
)

func TestComputeRiskScore(t *testing.T) {
	tests := []struct {
		name string
		sev  *store.SeverityCounts
		cs   *store.ComplianceStats
		want int
	}{
		{
			name: "zero",
			sev:  &store.SeverityCounts{},
			cs:   &store.ComplianceStats{},
			want: 0,
		},
		{
			name: "critical only",
			sev:  &store.SeverityCounts{Critical: 3},
			cs:   &store.ComplianceStats{},
			want: 60,
		},
		{
			name: "caps at 100",
			sev:  &store.SeverityCounts{Critical: 10, High: 10},
			cs:   &store.ComplianceStats{KEVOpenFindings: 5},
			want: 100,
		},
		{
			name: "mixed",
			sev:  &store.SeverityCounts{High: 2, Medium: 5, Low: 3},
			cs:   &store.ComplianceStats{},
			want: 38,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ComputeRiskScore(tt.sev, tt.cs)
			if got != tt.want {
				t.Errorf("ComputeRiskScore() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestGeneratePDF(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "test-report.pdf")

	data := &ReportData{
		TenantName:  "Acme Corp",
		GeneratedAt: time.Date(2026, 3, 9, 12, 0, 0, 0, time.UTC),
		SeverityCounts: &store.SeverityCounts{
			Critical: 5,
			High:     12,
			Medium:   30,
			Low:      8,
			Info:     15,
			Total:    70,
		},
		InternalAssets: 42,
		ExternalAssets: 8,
		TopAssets: []store.AssetSummaryRow{
			{
				AssetID: 1, Context: "internal", IPAddress: "10.0.0.15",
				Hostname: "dc01.corp.local", OSFamily: "Windows Server",
				Critical: 3, High: 5, Medium: 10, Total: 18,
			},
			{
				AssetID: 2, Context: "external", IPAddress: "203.0.113.50",
				Hostname: "web01", OSFamily: "Ubuntu",
				Critical: 2, High: 7, Medium: 4, Total: 13,
			},
			{
				AssetID: 3, Context: "internal", IPAddress: "10.0.0.20",
				Hostname: "", OSFamily: "Windows 10",
				Critical: 0, High: 0, Medium: 6, Total: 6,
			},
		},
		Findings: []store.FindingRow{
			{
				Finding: model.Finding{
					Title:         "Apache Log4j Remote Code Execution (CVE-2021-44228)",
					Severity:      "critical",
					CVEID:         "CVE-2021-44228",
					CVSSBaseScore: 10.0,
					State:         "open",
				},
				AssetIP: "10.0.0.15",
			},
			{
				Finding: model.Finding{
					Title:         "OpenSSH Server CBC Mode Ciphers Enabled",
					Severity:      "medium",
					CVEID:         "",
					CVSSBaseScore: 0,
					State:         "open",
				},
				AssetIP: "203.0.113.50",
			},
			{
				Finding: model.Finding{
					Title:         "TLS 1.0 Enabled",
					Severity:      "high",
					CVEID:         "",
					CVSSBaseScore: 7.5,
					State:         "open",
				},
				AssetIP: "10.0.0.15",
			},
		},
		ComplianceStats: &store.ComplianceStats{
			TotalAssets:          50,
			InternalAssets:       42,
			ExternalAssets:       8,
			AssetsWithFindings:   35,
			TotalSoftware:        320,
			EOLSoftware:          12,
			OpenCritical:         5,
			OpenHigh:             12,
			KEVOpenFindings:      2,
			ExternalCriticalHigh: 4,
			UnassignedCritHigh:   7,
		},
		SLABreaches: 3,
		RiskScore:   78,
	}

	if err := GeneratePDF(data, out); err != nil {
		t.Fatalf("GeneratePDF() error = %v", err)
	}

	// Verify file exists and is non-empty
	info, err := os.Stat(out)
	if err != nil {
		t.Fatalf("output file not found: %v", err)
	}
	if info.Size() == 0 {
		t.Error("output file is empty")
	}

	// Verify PDF magic bytes
	f, err := os.Open(out)
	if err != nil {
		t.Fatalf("failed to open output: %v", err)
	}
	defer f.Close()

	magic := make([]byte, 4)
	n, err := f.Read(magic)
	if err != nil {
		t.Fatalf("failed to read magic bytes: %v", err)
	}
	if n < 4 || string(magic) != "%PDF" {
		t.Errorf("file does not start with %%PDF magic bytes, got %q", string(magic[:n]))
	}

	t.Logf("PDF generated: %s (%d bytes)", out, info.Size())
}

func TestGeneratePDF_EmptyData(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "empty-report.pdf")

	data := &ReportData{
		TenantName:      "Empty Org",
		GeneratedAt:     time.Now(),
		SeverityCounts:  &store.SeverityCounts{},
		ComplianceStats: &store.ComplianceStats{},
	}

	if err := GeneratePDF(data, out); err != nil {
		t.Fatalf("GeneratePDF() error = %v", err)
	}

	info, err := os.Stat(out)
	if err != nil {
		t.Fatalf("output file not found: %v", err)
	}
	if info.Size() == 0 {
		t.Error("output file is empty")
	}
}

func TestRiskLabel(t *testing.T) {
	tests := []struct {
		score int
		label string
	}{
		{0, "LOW"},
		{24, "LOW"},
		{25, "MEDIUM"},
		{49, "MEDIUM"},
		{50, "HIGH"},
		{69, "HIGH"},
		{70, "CRITICAL"},
		{100, "CRITICAL"},
	}

	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			got, _ := riskLabel(tt.score)
			if got != tt.label {
				t.Errorf("riskLabel(%d) = %q, want %q", tt.score, got, tt.label)
			}
		})
	}
}

func TestTruncate(t *testing.T) {
	tests := []struct {
		input string
		max   int
		want  string
	}{
		{"short", 10, "short"},
		{"exactly ten", 11, "exactly ten"},
		{"this is a long string that should be truncated", 20, "this is a long st..."},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := truncate(tt.input, tt.max)
			if got != tt.want {
				t.Errorf("truncate(%q, %d) = %q, want %q", tt.input, tt.max, got, tt.want)
			}
		})
	}
}

// Assert rendered PDF text rather than merely checking a message constant. A
// zero score must retain its coverage qualifier in the executive-summary block.
func TestRecordedFindingScorePDFIncludesCoverageLimit(t *testing.T) {
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetCompression(false)
	pdf.AddPage()
	addRiskScoreSection(pdf, &ReportData{SeverityCounts: &store.SeverityCounts{Info: 15, Total: 15}})
	var output bytes.Buffer
	if err := pdf.Output(&output); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"Recorded finding score: 0/100", "Total Open Findings: 15", "This score reflects stored findings only.", "Unassessed controls, hosts, and software have not been proven safe."} {
		if !bytes.Contains(output.Bytes(), []byte(text)) {
			t.Errorf("rendered PDF missing %q", text)
		}
	}
	if bytes.Contains(output.Bytes(), []byte("Risk Score:")) {
		t.Error("unqualified risk score label remains")
	}
}
