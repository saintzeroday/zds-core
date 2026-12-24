// enrich.go implements Windows host enrichment over WinRM (PowerShell remoting).
//
// Enrichment collects two data sets from Windows machines:
//  1. System info (OS caption, version, build, hostname, domain, domain role)
//     via Get-CimInstance Win32_OperatingSystem + Win32_ComputerSystem
//  2. Installed software via registry Uninstall keys (NOT Win32_Product which is
//     30x slower and triggers MSI reconfiguration)
//
// Connection strategy:
//   - Default: HTTPS port 5986 with NTLM authentication
//   - Fallback: if NTLM returns 401, retries with Basic auth
//   - HTTP port 5985 available via useHTTPS=false (insecure, for lab environments)
//   - 120-second timeout on the WinRM context to prevent hanging connections
//
// The PowerShell commands use Get-CimInstance (not deprecated Get-WmiObject)
// because CIM operates natively over WinRM while WMI uses DCOM.
//
// DomainRole mapping: 0=standalone workstation, 1=member workstation,
// 2=standalone server, 3=member server, 4=backup DC, 5=primary DC
package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/masterzen/winrm"
)

// SystemInfo holds the combined output from Win32_OperatingSystem and
// Win32_ComputerSystem CIM queries.
type SystemInfo struct {
	OS       OSInfo       `json:"os"`
	Computer ComputerInfo `json:"computer"`
}

// OSInfo holds fields from Get-CimInstance Win32_OperatingSystem.
type OSInfo struct {
	Caption        string `json:"Caption"`
	Version        string `json:"Version"`
	BuildNumber    string `json:"BuildNumber"`
	OSArchitecture string `json:"OSArchitecture"`
}

// ComputerInfo holds fields from Get-CimInstance Win32_ComputerSystem.
//
// DomainRole values:
//
//	0 = Standalone Workstation
//	1 = Member Workstation
//	2 = Standalone Server
//	3 = Member Server
//	4 = Backup Domain Controller
//	5 = Primary Domain Controller
type ComputerInfo struct {
	Name        string `json:"Name"`
	Domain      string `json:"Domain"`
	DomainRole  int    `json:"DomainRole"`
	DNSHostName string `json:"DNSHostName"`
}

// InstalledProgram represents a single entry from the Windows registry
// Uninstall keys (both native and WOW6432Node paths).
type InstalledProgram struct {
	DisplayName    string `json:"DisplayName"`
	DisplayVersion string `json:"DisplayVersion"`
	Publisher      string `json:"Publisher"`
}

// ParseSystemInfo unmarshals the combined CIM JSON output into a SystemInfo struct.
func ParseSystemInfo(data []byte) (*SystemInfo, error) {
	var info SystemInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("parsing system info json: %w", err)
	}
	if strings.TrimSpace(info.OS.Caption) == "" || strings.TrimSpace(info.OS.Version) == "" || strings.TrimSpace(info.OS.BuildNumber) == "" || strings.TrimSpace(info.Computer.Name) == "" {
		return nil, fmt.Errorf("system info is missing required OS or computer fields")
	}
	return &info, nil
}

// ParseInstalledPrograms unmarshals a JSON array of installed programs.
// Entries with an empty DisplayName are skipped.
func ParseInstalledPrograms(data []byte) ([]InstalledProgram, error) {
	var raw []InstalledProgram
	data = bytes.TrimSpace(data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return nil, fmt.Errorf("installed programs inventory is missing; expected an explicit array")
	}
	if data[0] == '{' {
		var single InstalledProgram
		if err := json.Unmarshal(data, &single); err != nil {
			return nil, fmt.Errorf("parsing installed program json: %w", err)
		}
		if strings.TrimSpace(single.DisplayName) == "" {
			return nil, fmt.Errorf("installed program is missing DisplayName")
		}
		raw = []InstalledProgram{single}
	} else if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parsing installed programs json: %w", err)
	}

	if len(raw) > 0 {
		named := false
		for _, p := range raw {
			if strings.TrimSpace(p.DisplayName) != "" {
				named = true
				break
			}
		}
		if !named {
			return nil, fmt.Errorf("installed programs inventory contains no named records")
		}
	}
	programs := make([]InstalledProgram, 0, len(raw))
	for _, p := range raw {
		if p.DisplayName != "" {
			programs = append(programs, p)
		}
	}
	return programs, nil
}

// EnrichmentToAssetFields maps SystemInfo to the flat fields used by
// store.UpdateAssetEnrichment.
func EnrichmentToAssetFields(info *SystemInfo) (hostname, fqdn, environment, domainName, osFamily, osVersion, osBuild string) {
	hostname = info.Computer.Name
	fqdn = info.Computer.DNSHostName
	domainName = info.Computer.Domain
	osFamily = info.OS.Caption
	osVersion = info.OS.Version
	osBuild = info.OS.BuildNumber

	switch info.Computer.DomainRole {
	case 1, 3, 4, 5:
		// Member workstation, member server, backup DC, primary DC
		environment = "domain"
		if fqdn != "" && !strings.Contains(fqdn, ".") && domainName != "" {
			fqdn += "." + domainName
		}
	case 0:
		environment = "standalone"
	case 2:
		environment = "standalone"
	default:
		environment = "unknown"
	}

	return
}

// ProgramsToFindings converts installed programs to Finding records.
// Each program produces one informational finding with scanner="winrm"
// and category="software".
func ProgramsToFindings(programs []InstalledProgram) []model.Finding {
	now := time.Now()
	findings := make([]model.Finding, 0, len(programs))

	for _, p := range programs {
		title := p.DisplayName
		if p.DisplayVersion != "" {
			title += " " + p.DisplayVersion
		}

		evidence := p.DisplayName
		if p.DisplayVersion != "" {
			evidence = p.Publisher + " \u2014 " + p.DisplayName + " " + p.DisplayVersion
		}

		findings = append(findings, model.Finding{
			Scanner:      "winrm",
			Category:     "software",
			Title:        title,
			Severity:     "info",
			Evidence:     evidence,
			DiscoveredAt: now,
			State:        "open",
		})
	}

	return findings
}

// PowerShell commands executed over WinRM.
//
// systemInfoPS uses Get-CimInstance (not Get-WmiObject) because CIM
// operates over WinRM natively while WMI uses DCOM. Get-WmiObject is
// deprecated since PowerShell 3.0.
const systemInfoPS = `$ErrorActionPreference = "Stop"; $os = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture; $computer = Get-CimInstance Win32_ComputerSystem | Select-Object Name, Domain, DomainRole, DNSHostName; @{os=$os; computer=$computer} | ConvertTo-Json -Depth 3`

// softwarePS queries all four registry Uninstall paths to capture both
// 64-bit and 32-bit (WOW6432Node) programs, plus per-user installs.
// This avoids Win32_Product which triggers MSI reconfiguration and is
// 30x slower. See: https://xkln.net/blog/please-stop-using-win32product-to-find-installed-software-alternatives-inside/
const softwarePS = `$ErrorActionPreference = "Stop"; $paths = @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"); $apps = @(); foreach ($path in $paths) { if (Test-Path -LiteralPath $path -ErrorAction Stop) { $apps += Get-ChildItem -LiteralPath $path -ErrorAction Stop | Get-ItemProperty -ErrorAction Stop } }; ConvertTo-Json -InputObject @($apps | Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher | Sort-Object DisplayName -Unique)`

// RunEnrichment connects to a Windows host over WinRM (HTTPS/5986 by default,
// or HTTP/5985 when useHTTPS is false), runs PowerShell commands for system
// info and installed software, saves raw JSON artifacts, and returns the parsed results.
func RunEnrichment(target, user, password string, useHTTPS bool) (*model.ScanRun, *SystemInfo, []InstalledProgram, error) {
	return RunEnrichmentContext(context.Background(), target, user, password, useHTTPS)
}

// RunEnrichmentContext performs WinRM enrichment until it completes, its
// bounded timeout expires, or the caller cancels ctx.
func RunEnrichmentContext(parent context.Context, target, user, password string, useHTTPS bool) (*model.ScanRun, *SystemInfo, []InstalledProgram, error) {
	if parent == nil {
		return nil, nil, nil, fmt.Errorf("enrichment context is required")
	}
	if err := parent.Err(); err != nil {
		return nil, nil, nil, err
	}
	runsDir := ArtifactsDir
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		return nil, nil, nil, fmt.Errorf("creating runs directory: %w", err)
	}

	sr := &model.ScanRun{
		Tool:      "winrm",
		Target:    target,
		StartTime: time.Now(),
		Status:    "running",
	}

	// Connect to WinRM — try NTLM first, fall back to Basic on 401
	port := 5986
	if !useHTTPS {
		port = 5985
	}
	endpoint := winrm.NewEndpoint(target, port, useHTTPS, false, nil, nil, nil, 0)

	client, err := newWinRMClient(endpoint, user, password, true)
	if err != nil {
		sr.EndTime = time.Now()
		sr.Status = "failed"
		return sr, nil, nil, fmt.Errorf("creating winrm client: %w", err)
	}

	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()

	// Collect system info — retry with Basic auth on 401
	sysInfoRaw, err := runPS(ctx, client, systemInfoPS)
	if err != nil && strings.Contains(err.Error(), "401") {
		client, err = newWinRMClient(endpoint, user, password, false)
		if err != nil {
			sr.EndTime = time.Now()
			sr.Status = "failed"
			return sr, nil, nil, fmt.Errorf("creating winrm client: %w", err)
		}
		sysInfoRaw, err = runPS(ctx, client, systemInfoPS)
	}
	if err != nil {
		sr.EndTime = time.Now()
		sr.Status = "failed"
		return sr, nil, nil, fmt.Errorf("collecting system info: %w", err)
	}

	// Collect installed software
	softwareRaw, err := runPS(ctx, client, softwarePS)
	if err != nil {
		sr.EndTime = time.Now()
		sr.Status = "failed"
		return sr, nil, nil, fmt.Errorf("collecting installed software: %w", err)
	}

	sr.EndTime = time.Now()
	sr.Status = "failed" // Parsing and evidence writes must succeed before completion.

	artifactDir, err := os.MkdirTemp(runsDir, "enrich_")
	if err != nil {
		return sr, nil, nil, fmt.Errorf("creating enrichment artifact directory: %w", err)
	}
	sysPath := filepath.Join(artifactDir, "systeminfo.json")
	swPath := filepath.Join(artifactDir, "software.json")

	if err := os.WriteFile(sysPath, sysInfoRaw, 0o600); err != nil {
		return sr, nil, nil, fmt.Errorf("saving systeminfo artifact: %w", err)
	}
	if err := os.WriteFile(swPath, softwareRaw, 0o600); err != nil {
		return sr, nil, nil, fmt.Errorf("saving software artifact: %w", err)
	}
	sr.ArtifactPaths = sysPath + "," + swPath

	// Parse results
	sysInfo, err := ParseSystemInfo(sysInfoRaw)
	if err != nil {
		return sr, nil, nil, err
	}

	programs, err := ParseInstalledPrograms(softwareRaw)
	if err != nil {
		return sr, nil, nil, err
	}

	sr.Status = "completed"
	return sr, sysInfo, programs, nil
}

// runPS executes a PowerShell command over WinRM and returns stdout bytes.
// newWinRMClient creates a WinRM client. When useNTLM is true it uses NTLM
// auth (preferred for domain-joined machines). When false it uses Basic auth
// (works when only Basic + SPNEGO are enabled on the target).
func newWinRMClient(endpoint *winrm.Endpoint, user, password string, useNTLM bool) (*winrm.Client, error) {
	params := *winrm.DefaultParameters
	params.TransportDecorator = nil
	if useNTLM {
		params.TransportDecorator = func() winrm.Transporter { return &winrm.ClientNTLM{} }
	}
	return winrm.NewClientWithParameters(endpoint, user, password, &params)
}

type powershellRunner interface {
	RunWithContext(context.Context, string, io.Writer, io.Writer) (int, error)
}

func runPS(ctx context.Context, client powershellRunner, psCmd string) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stdout := boundedPSOutput{limit: 16 << 20, cancel: cancel}
	stderr := boundedPSOutput{limit: 1 << 20, cancel: cancel}
	encoded := winrm.Powershell(psCmd)
	exitCode, err := client.RunWithContext(ctx, encoded, &stdout, &stderr)
	if stdout.exceeded || stderr.exceeded {
		return nil, fmt.Errorf("powershell output exceeds collection limit")
	}
	if err != nil {
		return nil, fmt.Errorf("winrm command failed: %w", err)
	}
	if exitCode != 0 {
		return nil, fmt.Errorf("powershell command exited with code %d", exitCode)
	}
	if stderr.Len() > 0 {
		return nil, fmt.Errorf("powershell command wrote an error stream")
	}
	return stdout.Bytes(), nil
}

// Each stream is written by its own WinRM copy goroutine, and RunWithContext
// joins those goroutines before runPS reads the bounded results.
type boundedPSOutput struct {
	buffer   bytes.Buffer
	limit    int
	exceeded bool
	cancel   context.CancelFunc
}

func (b *boundedPSOutput) Write(p []byte) (int, error) {
	remaining := b.limit - b.Len()
	if len(p) > remaining {
		n, _ := b.buffer.Write(p[:remaining])
		b.exceeded = true
		b.cancel()
		return n, fmt.Errorf("powershell output exceeds collection limit")
	}
	return b.buffer.Write(p)
}

func (b *boundedPSOutput) Len() int      { return b.buffer.Len() }
func (b *boundedPSOutput) Bytes() []byte { return b.buffer.Bytes() }
