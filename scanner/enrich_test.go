package scanner

import (
	"context"
	"github.com/masterzen/winrm"
	"io"
	"os"
	"strings"
	"testing"
)

func TestParseSystemInfo(t *testing.T) {
	data, err := os.ReadFile("../fixtures/winrm_systeminfo.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	info, err := ParseSystemInfo(data)
	if err != nil {
		t.Fatalf("ParseSystemInfo() error = %v", err)
	}

	tests := []struct {
		name string
		got  string
		want string
	}{
		{"OS.Caption", info.OS.Caption, "Microsoft Windows Server 2022 Standard"},
		{"OS.Version", info.OS.Version, "10.0.20348"},
		{"OS.BuildNumber", info.OS.BuildNumber, "20348"},
		{"OS.OSArchitecture", info.OS.OSArchitecture, "64-bit"},
		{"Computer.Name", info.Computer.Name, "DC-01"},
		{"Computer.Domain", info.Computer.Domain, "corp.local"},
		{"Computer.DNSHostName", info.Computer.DNSHostName, "dc-01.corp.local"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("%s = %q, want %q", tt.name, tt.got, tt.want)
			}
		})
	}

	if info.Computer.DomainRole != 5 {
		t.Errorf("Computer.DomainRole = %d, want 5", info.Computer.DomainRole)
	}
}

func TestParseSystemInfo_Invalid(t *testing.T) {
	_, err := ParseSystemInfo([]byte("not json"))
	if err == nil {
		t.Error("ParseSystemInfo() with invalid JSON should return error")
	}
}

func TestParseInstalledPrograms(t *testing.T) {
	data, err := os.ReadFile("../fixtures/winrm_software.json")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	programs, err := ParseInstalledPrograms(data)
	if err != nil {
		t.Fatalf("ParseInstalledPrograms() error = %v", err)
	}

	// Fixture has 7 entries, 1 has empty DisplayName → 6 valid
	if len(programs) != 6 {
		t.Fatalf("ParseInstalledPrograms() returned %d programs, want 6", len(programs))
	}

	tests := []struct {
		name        string
		index       int
		wantName    string
		wantVersion string
		wantPub     string
	}{
		{"vcredist", 0, "Microsoft Visual C++ 2019 X64 Minimum Runtime - 14.29.30139", "14.29.30139", "Microsoft Corporation"},
		{"chrome", 1, "Google Chrome", "122.0.6261.112", "Google LLC"},
		{"7zip", 3, "7-Zip 23.01 (x64)", "23.01", "Igor Pavlov"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := programs[tt.index]
			if p.DisplayName != tt.wantName {
				t.Errorf("programs[%d].DisplayName = %q, want %q", tt.index, p.DisplayName, tt.wantName)
			}
			if p.DisplayVersion != tt.wantVersion {
				t.Errorf("programs[%d].DisplayVersion = %q, want %q", tt.index, p.DisplayVersion, tt.wantVersion)
			}
			if p.Publisher != tt.wantPub {
				t.Errorf("programs[%d].Publisher = %q, want %q", tt.index, p.Publisher, tt.wantPub)
			}
		})
	}
}

func TestParseInstalledPrograms_Empty(t *testing.T) {
	programs, err := ParseInstalledPrograms([]byte("[]"))
	if err != nil {
		t.Fatalf("ParseInstalledPrograms() error = %v", err)
	}
	if len(programs) != 0 {
		t.Errorf("ParseInstalledPrograms([]) returned %d programs, want 0", len(programs))
	}
}

func TestParseInstalledPrograms_Invalid(t *testing.T) {
	_, err := ParseInstalledPrograms([]byte("not json"))
	if err == nil {
		t.Error("ParseInstalledPrograms() with invalid JSON should return error")
	}
}

func TestEnrichmentToAssetFields(t *testing.T) {
	tests := []struct {
		name    string
		role    int
		wantEnv string
	}{
		{"primary DC", 5, "domain"},
		{"backup DC", 4, "domain"},
		{"member server", 3, "domain"},
		{"member workstation", 1, "domain"},
		{"standalone workstation", 0, "standalone"},
		{"standalone server", 2, "standalone"},
		{"unknown role", 99, "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := &SystemInfo{
				OS: OSInfo{
					Caption:     "Windows Server 2022",
					Version:     "10.0.20348",
					BuildNumber: "20348",
				},
				Computer: ComputerInfo{
					Name:        "TEST-HOST",
					Domain:      "corp.local",
					DomainRole:  tt.role,
					DNSHostName: "test-host.corp.local",
				},
			}

			hostname, fqdn, environment, domainName, osFamily, osVersion, osBuild := EnrichmentToAssetFields(info)

			if hostname != "TEST-HOST" {
				t.Errorf("hostname = %q, want %q", hostname, "TEST-HOST")
			}
			if fqdn != "test-host.corp.local" {
				t.Errorf("fqdn = %q, want %q", fqdn, "test-host.corp.local")
			}
			if environment != tt.wantEnv {
				t.Errorf("environment = %q, want %q", environment, tt.wantEnv)
			}
			if domainName != "corp.local" {
				t.Errorf("domainName = %q, want %q", domainName, "corp.local")
			}
			if osFamily != "Windows Server 2022" {
				t.Errorf("osFamily = %q, want %q", osFamily, "Windows Server 2022")
			}
			if osVersion != "10.0.20348" {
				t.Errorf("osVersion = %q, want %q", osVersion, "10.0.20348")
			}
			if osBuild != "20348" {
				t.Errorf("osBuild = %q, want %q", osBuild, "20348")
			}
		})
	}
}

func TestProgramsToFindings(t *testing.T) {
	programs := []InstalledProgram{
		{DisplayName: "Google Chrome", DisplayVersion: "122.0.6261.112", Publisher: "Google LLC"},
		{DisplayName: "7-Zip 23.01 (x64)", DisplayVersion: "23.01", Publisher: "Igor Pavlov"},
	}

	findings := ProgramsToFindings(programs)

	if len(findings) != 2 {
		t.Fatalf("ProgramsToFindings() returned %d findings, want 2", len(findings))
	}

	tests := []struct {
		name         string
		index        int
		wantScanner  string
		wantCategory string
		wantTitle    string
		wantSeverity string
		wantState    string
	}{
		{"chrome", 0, "winrm", "software", "Google Chrome 122.0.6261.112", "info", "open"},
		{"7zip", 1, "winrm", "software", "7-Zip 23.01 (x64) 23.01", "info", "open"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := findings[tt.index]
			if f.Scanner != tt.wantScanner {
				t.Errorf("findings[%d].Scanner = %q, want %q", tt.index, f.Scanner, tt.wantScanner)
			}
			if f.Category != tt.wantCategory {
				t.Errorf("findings[%d].Category = %q, want %q", tt.index, f.Category, tt.wantCategory)
			}
			if f.Title != tt.wantTitle {
				t.Errorf("findings[%d].Title = %q, want %q", tt.index, f.Title, tt.wantTitle)
			}
			if f.Severity != tt.wantSeverity {
				t.Errorf("findings[%d].Severity = %q, want %q", tt.index, f.Severity, tt.wantSeverity)
			}
			if f.State != tt.wantState {
				t.Errorf("findings[%d].State = %q, want %q", tt.index, f.State, tt.wantState)
			}
		})
	}

	// Verify evidence format includes publisher
	if findings[0].Evidence != "Google LLC \u2014 Google Chrome 122.0.6261.112" {
		t.Errorf("findings[0].Evidence = %q, want %q", findings[0].Evidence, "Google LLC \u2014 Google Chrome 122.0.6261.112")
	}
}

func TestProgramsToFindings_NoVersion(t *testing.T) {
	programs := []InstalledProgram{
		{DisplayName: "Some Tool", Publisher: "Vendor"},
	}

	findings := ProgramsToFindings(programs)
	if len(findings) != 1 {
		t.Fatalf("ProgramsToFindings() returned %d findings, want 1", len(findings))
	}
	if findings[0].Title != "Some Tool" {
		t.Errorf("Title = %q, want %q", findings[0].Title, "Some Tool")
	}
}

func TestParseSystemInfoRejectsMissingInventory(t *testing.T) {
	for _, input := range []string{`null`, `{}`, `{"os":{"Caption":"Windows"},"computer":{"Name":"DC01"}}`} {
		if _, err := ParseSystemInfo([]byte(input)); err == nil {
			t.Errorf("accepted missing inventory: %s", input)
		}
	}
}

func TestInstalledProgramsPowerShellCardinality(t *testing.T) {
	for _, tc := range []struct {
		input string
		count int
		fail  bool
	}{
		{`[]`, 0, false},
		{`{"DisplayName":"Example","DisplayVersion":"1"}`, 1, false},
		{`[{"DisplayName":"Example"},{"DisplayName":"Second"}]`, 2, false},
		{`null`, 0, true}, {``, 0, true}, {`{}`, 0, true}, {`[null]`, 0, true}, {`[{}]`, 0, true},
	} {
		programs, err := ParseInstalledPrograms([]byte(tc.input))
		if (err != nil) != tc.fail || len(programs) != tc.count {
			t.Errorf("input %q: count=%d err=%v", tc.input, len(programs), err)
		}
	}
}

type fakePowerShellResult struct {
	code           int
	stdout, stderr string
}

func (f fakePowerShellResult) RunWithContext(_ context.Context, _ string, out, errOut io.Writer) (int, error) {
	io.WriteString(out, f.stdout)
	io.WriteString(errOut, f.stderr)
	return f.code, nil
}
func TestRunPSRejectsFailedCommands(t *testing.T) {
	for _, result := range []fakePowerShellResult{{code: 1, stdout: `{}`}, {stderr: "sensitive remote diagnostics"}} {
		out, err := runPS(context.Background(), result, "test")
		if err == nil || out != nil {
			t.Fatal("failed command accepted")
		}
		if strings.Contains(err.Error(), "sensitive") {
			t.Fatal("remote diagnostics leaked")
		}
	}
	out, err := runPS(context.Background(), fakePowerShellResult{stdout: `[]`}, "test")
	if err != nil || string(out) != `[]` {
		t.Fatalf("success: %s %v", out, err)
	}
}
func TestWinRMAuthenticationDoesNotMutateDefaults(t *testing.T) {
	endpoint := winrm.NewEndpoint("127.0.0.1", 5985, false, false, nil, nil, nil, 0)
	original := winrm.DefaultParameters.TransportDecorator
	for i := 0; i < 8; i++ {
		t.Run("client", func(t *testing.T) {
			t.Parallel()
			ntlm, err := newWinRMClient(endpoint, "synthetic", "synthetic", true)
			if err != nil || ntlm.TransportDecorator == nil {
				t.Fatalf("NTLM client: %v", err)
			}
			basic, err := newWinRMClient(endpoint, "synthetic", "synthetic", false)
			if err != nil || basic.TransportDecorator != nil {
				t.Fatalf("Basic client: %v", err)
			}
			if (winrm.DefaultParameters.TransportDecorator == nil) != (original == nil) {
				t.Error("shared defaults changed")
			}
		})
	}
}
func TestEnrichmentQualifiesDomainHostname(t *testing.T) {
	info := &SystemInfo{Computer: ComputerInfo{Name: "WS02", DNSHostName: "ws02", Domain: "example.test", DomainRole: 1}}
	_, fqdn, _, _, _, _, _ := EnrichmentToAssetFields(info)
	if fqdn != "ws02.example.test" {
		t.Fatalf("fqdn=%q", fqdn)
	}
	info.Computer.DomainRole = 0
	_, fqdn, _, _, _, _, _ = EnrichmentToAssetFields(info)
	if fqdn != "ws02" {
		t.Fatalf("standalone fqdn=%q", fqdn)
	}
}

type excessivePSOutput struct{ stderr bool }

func (f excessivePSOutput) RunWithContext(ctx context.Context, _ string, out, errOut io.Writer) (int, error) {
	stream := out
	limit := 16 << 20
	if f.stderr {
		stream = errOut
		limit = 1 << 20
	}
	chunk := []byte(strings.Repeat("x", 4096))
	for sent := 0; sent <= limit; sent += len(chunk) {
		if _, err := io.Copy(stream, strings.NewReader(string(chunk))); err != nil {
			return 0, err
		}
	}
	return 0, nil
}
func TestRunPSBoundsRemoteOutput(t *testing.T) {
	for _, stderr := range []bool{false, true} {
		out, err := runPS(context.Background(), excessivePSOutput{stderr: stderr}, "synthetic")
		if err == nil || out != nil || !strings.Contains(err.Error(), "collection limit") {
			t.Fatalf("unbounded output accepted: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := boundedPSOutput{limit: 5, cancel: cancel}
	n, err := b.Write([]byte("123456789"))
	if n != 5 || err == nil || ctx.Err() == nil || b.Len() != 5 {
		t.Fatal("overflow did not bound output and cancel command")
	}
}
