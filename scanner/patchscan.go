package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/model"
	"github.com/masterzen/winrm"
)

// MissingUpdate represents a Windows update that is not yet installed,
// returned by the WUA COM API via PowerShell.
type MissingUpdate struct {
	Title       string `json:"Title"`
	KBArticleID string `json:"KBArticleID"`
	Severity    string `json:"Severity"`
	Categories  string `json:"Categories"`
	CVEs        string `json:"CVEs"`
	Reboot      bool   `json:"Reboot"`
	Size        int64  `json:"Size"`
	ReleaseDate string `json:"ReleaseDate"`
	IsDownloaded bool  `json:"IsDownloaded"`
}

// InstalledUpdate represents a Windows hotfix from Get-HotFix.
type InstalledUpdate struct {
	HotFixID    string `json:"HotFixID"`
	Description string `json:"Description"`
	InstalledOn string `json:"InstalledOn"`
}

// PatchScanResult holds the combined output from a patch scan.
type PatchScanResult struct {
	Missing   []MissingUpdate   `json:"missing"`
	Installed []InstalledUpdate `json:"installed"`
}

const missingUpdatesPS = `try {
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
$updates = @()
foreach ($u in $result.Updates) {
    $kb = ""
    if ($u.KBArticleIDs.Count -gt 0) { $kb = "KB" + $u.KBArticleIDs.Item(0) }
    $cats = @()
    foreach ($c in $u.Categories) { $cats += $c.Name }
    $cves = @()
    foreach ($c in $u.CveIDs) { $cves += $c }
    $updates += @{
        Title = $u.Title
        KBArticleID = $kb
        Severity = if ($u.MsrcSeverity) { $u.MsrcSeverity } else { "Unspecified" }
        Categories = ($cats -join ",")
        CVEs = ($cves -join ",")
        Reboot = [bool]$u.RebootRequired
        Size = $u.MaxDownloadSize
        ReleaseDate = if ($u.LastDeploymentChangeTime) { $u.LastDeploymentChangeTime.ToString("yyyy-MM-dd") } else { "" }
        IsDownloaded = [bool]$u.IsDownloaded
    }
}
$updates | ConvertTo-Json -Depth 3
} catch { Write-Output "[]" }`

const installedUpdatesPS = `Get-HotFix | Select-Object @{N='HotFixID';E={$_.HotFixID}}, @{N='Description';E={$_.Description}}, @{N='InstalledOn';E={if($_.InstalledOn){$_.InstalledOn.ToString("yyyy-MM-dd")}else{""}}} | ConvertTo-Json`

// ParseMissingUpdates unmarshals the WUA COM JSON output.
func ParseMissingUpdates(data []byte) ([]MissingUpdate, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	// PowerShell returns a single object (not array) when only 1 result
	if !strings.HasPrefix(trimmed, "[") {
		var single MissingUpdate
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			return nil, fmt.Errorf("parsing missing updates: %w", err)
		}
		return []MissingUpdate{single}, nil
	}
	var updates []MissingUpdate
	if err := json.Unmarshal([]byte(trimmed), &updates); err != nil {
		return nil, fmt.Errorf("parsing missing updates: %w", err)
	}
	return updates, nil
}

// ParseInstalledUpdates unmarshals the Get-HotFix JSON output.
func ParseInstalledUpdates(data []byte) ([]InstalledUpdate, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		var single InstalledUpdate
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			return nil, fmt.Errorf("parsing installed updates: %w", err)
		}
		return []InstalledUpdate{single}, nil
	}
	var updates []InstalledUpdate
	if err := json.Unmarshal([]byte(trimmed), &updates); err != nil {
		return nil, fmt.Errorf("parsing installed updates: %w", err)
	}
	return updates, nil
}

// MissingUpdatesToPatchEntries converts WUA missing updates to PatchEntry records.
func MissingUpdatesToPatchEntries(updates []MissingUpdate, tenantID int64) []model.PatchEntry {
	entries := make([]model.PatchEntry, 0, len(updates))
	for _, u := range updates {
		sev := mapMsrcSeverity(u.Severity)
		cat := categorizePatch(u.Categories)
		entries = append(entries, model.PatchEntry{
			TenantID:       tenantID,
			PackageName:    u.Title,
			Vendor:         "Microsoft",
			OS:             "windows",
			Category:       cat,
			Severity:       sev,
			CVEs:           u.CVEs,
			KBArticle:      u.KBArticleID,
			ReleaseDate:    u.ReleaseDate,
			RebootRequired: u.Reboot,
			Status:         "available",
		})
	}
	return entries
}

func mapMsrcSeverity(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "critical"
	case "important":
		return "high"
	case "moderate":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

func categorizePatch(categories string) string {
	lower := strings.ToLower(categories)
	if strings.Contains(lower, "driver") {
		return "driver"
	}
	if strings.Contains(lower, "security") || strings.Contains(lower, "critical") || strings.Contains(lower, "update") {
		return "os"
	}
	return "third_party"
}

// RunPatchScan connects to a Windows host via WinRM and queries for missing
// and installed patches using the Windows Update Agent COM API.
func RunPatchScan(target, user, password string, useHTTPS bool) (*model.ScanRun, *PatchScanResult, error) {
	runsDir := ArtifactsDir
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("creating runs directory: %w", err)
	}

	sr := &model.ScanRun{
		Tool:      "winrm-patch",
		Target:    target,
		StartTime: time.Now(),
		Status:    "running",
	}

	port := 5986
	if !useHTTPS {
		port = 5985
	}
	endpoint := winrm.NewEndpoint(target, port, useHTTPS, false, nil, nil, nil, 0)

	client, err := newWinRMClient(endpoint, user, password, true)
	if err != nil {
		sr.EndTime = time.Now()
		sr.Status = "failed"
		return sr, nil, fmt.Errorf("creating winrm client: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()

	// Query missing updates via WUA COM
	missingRaw, err := runPS(ctx, client, missingUpdatesPS)
	if err != nil && strings.Contains(err.Error(), "401") {
		client, err = newWinRMClient(endpoint, user, password, false)
		if err != nil {
			sr.EndTime = time.Now()
			sr.Status = "failed"
			return sr, nil, fmt.Errorf("creating winrm client (basic auth): %w", err)
		}
		missingRaw, err = runPS(ctx, client, missingUpdatesPS)
	}
	if err != nil {
		sr.EndTime = time.Now()
		sr.Status = "failed"
		return sr, nil, fmt.Errorf("querying missing updates: %w", err)
	}

	// Query installed hotfixes
	installedRaw, err := runPS(ctx, client, installedUpdatesPS)
	if err != nil {
		sr.EndTime = time.Now()
		sr.Status = "failed"
		return sr, nil, fmt.Errorf("querying installed updates: %w", err)
	}

	sr.EndTime = time.Now()
	sr.Status = "completed"

	// Save artifacts
	ts := time.Now().Unix()
	missingPath := filepath.Join(runsDir, fmt.Sprintf("patchscan_%d_missing.json", ts))
	installedPath := filepath.Join(runsDir, fmt.Sprintf("patchscan_%d_installed.json", ts))

	if err := os.WriteFile(missingPath, missingRaw, 0o600); err != nil {
		return sr, nil, fmt.Errorf("saving missing patches artifact: %w", err)
	}
	if err := os.WriteFile(installedPath, installedRaw, 0o600); err != nil {
		return sr, nil, fmt.Errorf("saving installed patches artifact: %w", err)
	}
	sr.ArtifactPaths = missingPath + "," + installedPath

	missing, err := ParseMissingUpdates(missingRaw)
	if err != nil {
		return sr, nil, err
	}

	installed, err := ParseInstalledUpdates(installedRaw)
	if err != nil {
		return sr, nil, err
	}

	return sr, &PatchScanResult{Missing: missing, Installed: installed}, nil
}

// InstallUpdatePS returns a PowerShell script that installs a specific KB update.
// WUA Download/Install/AcceptEula require SYSTEM context, so this creates a
// scheduled task that runs as SYSTEM, executes the install, then cleans up.
func InstallUpdatePS(kbArticle string) string {
	kb := strings.TrimPrefix(kbArticle, "KB")
	return fmt.Sprintf(`$taskName = "ZDS-PatchInstall-%s"
$scriptBlock = @'
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and Type='Software'")
$toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $result.Updates) {
    foreach ($k in $u.KBArticleIDs) {
        if ($k -eq "%s") {
            $u.AcceptEula()
            $toInstall.Add($u) | Out-Null
        }
    }
}
$out = @{}
if ($toInstall.Count -eq 0) {
    $out = @{Status="not_found"; Message="KB%s not found in pending updates"; ResultCode=0; RebootRequired=$false}
} else {
    $dl = $session.CreateUpdateDownloader()
    $dl.Updates = $toInstall
    $dl.Download() | Out-Null
    $inst = $session.CreateUpdateInstaller()
    $inst.Updates = $toInstall
    $ir = $inst.Install()
    $reboot = (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
    $out = @{
        Status = if ($ir.ResultCode -eq 2) {"installed"} else {"failed"}
        ResultCode = $ir.ResultCode
        RebootRequired = $reboot
        Message = "Installed " + $toInstall.Count.ToString() + " update(s)"
    }
}
$out | ConvertTo-Json | Out-File "C:\Windows\Temp\zds-patch-result.json" -Force
'@
$scriptPath = "C:\Windows\Temp\zds-patch-install.ps1"
$scriptBlock | Out-File $scriptPath -Force -Encoding UTF8
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File $scriptPath"
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
$timeout = 1800
$elapsed = 0
while ($elapsed -lt $timeout) {
    Start-Sleep -Seconds 5
    $elapsed += 5
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($task.State -eq "Ready") { break }
}
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
if (Test-Path "C:\Windows\Temp\zds-patch-result.json") {
    Get-Content "C:\Windows\Temp\zds-patch-result.json" -Raw
    Remove-Item "C:\Windows\Temp\zds-patch-result.json" -Force -ErrorAction SilentlyContinue
} else {
    @{Status="failed"; Message="Install task did not produce result"; ResultCode=-1; RebootRequired=$false} | ConvertTo-Json
}
Remove-Item $scriptPath -Force -ErrorAction SilentlyContinue`, kb, kb, kb)
}

// PatchInstallResult holds the result of a remote patch installation.
type PatchInstallResult struct {
	Status         string `json:"Status"`
	ResultCode     int    `json:"ResultCode"`
	RebootRequired bool   `json:"RebootRequired"`
	Message        string `json:"Message"`
}

// ParseInstallResult unmarshals the install script output.
func ParseInstallResult(data []byte) (*PatchInstallResult, error) {
	var r PatchInstallResult
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("parsing install result: %w", err)
	}
	return &r, nil
}

// RunPatchInstall connects to a Windows host via WinRM and installs
// a specific KB update using the WUA COM API.
func RunPatchInstall(target, user, password string, useHTTPS bool, kbArticle string) (*model.ScanRun, *PatchInstallResult, error) {
	sr := &model.ScanRun{
		Tool:      "winrm-patch-install",
		Target:    target,
		StartTime: time.Now(),
		Status:    "running",
	}

	port := 5986
	if !useHTTPS {
		port = 5985
	}
	endpoint := winrm.NewEndpoint(target, port, useHTTPS, false, nil, nil, nil, 0)

	client, err := newWinRMClient(endpoint, user, password, true)
	if err != nil {
		sr.EndTime = time.Now()
		sr.Status = "failed"
		return sr, nil, fmt.Errorf("creating winrm client: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1800*time.Second)
	defer cancel()

	raw, err := runPS(ctx, client, InstallUpdatePS(kbArticle))
	if err != nil && strings.Contains(err.Error(), "401") {
		client, err = newWinRMClient(endpoint, user, password, false)
		if err != nil {
			sr.EndTime = time.Now()
			sr.Status = "failed"
			return sr, nil, fmt.Errorf("creating winrm client (basic auth): %w", err)
		}
		raw, err = runPS(ctx, client, InstallUpdatePS(kbArticle))
	}
	if err != nil {
		sr.EndTime = time.Now()
		sr.Status = "failed"
		return sr, nil, fmt.Errorf("installing update: %w", err)
	}

	sr.EndTime = time.Now()
	sr.Status = "completed"

	result, err := ParseInstallResult(raw)
	if err != nil {
		return sr, nil, err
	}

	return sr, result, nil
}
