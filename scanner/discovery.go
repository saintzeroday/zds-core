// Package scanner performs active network reconnaissance: host discovery and
// port/service scanning via nmap, and credentialed Windows enrichment over
// WinRM. It is the front of the pipeline (discover → scan → enrich → normalize →
// store) and produces model.Asset and model.Finding records.
//
// The package is organized by capability, each following a strict parser/runner
// split:
//
//   - discovery.go — nmap -sn host discovery (ParseDiscoveryXML / RunDiscovery)
//   - portscan.go  — nmap -sV service detection (ParseServiceXML / RunPortScan)
//   - enrich.go    — WinRM OS + installed-software collection (Windows only)
//   - patchscan.go — missing Windows updates via WUA over WinRM
//   - ad*.go       — the "SaintKnight" Active Directory security scanner: 32
//     LDAP-based checks across 6 categories with a 0-100 posture score
//
// In every module the ParseXxx functions are pure and unit-tested against XML/JSON
// fixtures; the RunXxx functions shell out to the tool, persist the raw artifact
// under runs/ for the audit trail, then parse it.
//
// SECURITY invariant: all RunXxx entry points validate target/ports/context with
// strict allowlist regexes (see portscan.go) BEFORE building exec.Command args —
// this is the command-injection chokepoint. Do not bypass validateTarget /
// validatePorts / validateContext when adding new runners.
//
// Where to look if it breaks: empty results from a live scan → confirm nmap/WinRM
// reachability and check the saved artifact in runs/; parse errors → the relevant
// ParseXxx and its fixtures; "invalid target/ports" → the validators in portscan.go.
//
// ---
//
// discovery.go implements host discovery using nmap -sn (ping scan).
//
// Two layers:
//   - ParseDiscoveryXML: pure function that parses nmap XML into model.Asset structs.
//     Only returns hosts with status="up" and a valid IP address. Testable with
//     fixture data (see fixtures/nmap_discovery_*.xml).
//   - RunDiscovery: executes nmap, saves the XML artifact to runs/, and parses results.
//     Target is validated before execution to prevent command injection.
//
// Artifact storage: all nmap XML output is saved to a uniquely created file in
// runs/ for audit trail and integrity verification (Merkle tree support via scan_runs.merkle_root).
package scanner

import (
	"context"
	"encoding/xml"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// nmapRun represents the top-level nmap XML output.
type nmapRun struct {
	XMLName xml.Name   `xml:"nmaprun"`
	Hosts   []nmapHost `xml:"host"`
}

type nmapHost struct {
	Status    nmapStatus    `xml:"status"`
	Addresses []nmapAddress `xml:"address"`
	Hostnames nmapHostnames `xml:"hostnames"`
}

type nmapStatus struct {
	State string `xml:"state,attr"`
}

type nmapAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapHostnames struct {
	Names []nmapHostname `xml:"hostname"`
}

type nmapHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

// ParseDiscoveryXML parses nmap -sn XML output into Asset structs.
func ParseDiscoveryXML(data []byte, context string) ([]model.Asset, error) {
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("parsing nmap xml: %w", err)
	}

	now := time.Now()
	var assets []model.Asset

	for _, host := range run.Hosts {
		if host.Status.State != "up" {
			continue
		}

		a := model.Asset{
			Context:   context,
			FirstSeen: now,
			LastSeen:  now,
		}

		for _, addr := range host.Addresses {
			if addr.AddrType == "ipv4" || addr.AddrType == "ipv6" {
				a.IPAddress = addr.Addr
			}
		}

		if a.IPAddress == "" {
			continue
		}

		if len(host.Hostnames.Names) > 0 {
			a.Hostname = host.Hostnames.Names[0].Name
		}

		assets = append(assets, a)
	}

	return assets, nil
}

// RunDiscovery executes nmap -sn against the target and returns discovered assets.
// If noPing is true, adds -Pn to skip host discovery (for hosts that block ICMP).
func RunDiscovery(target, scanContext string, noPing ...bool) (*model.ScanRun, []model.Asset, error) {
	return RunDiscoveryContext(context.Background(), target, scanContext, noPing...)
}

// RunDiscoveryContext runs host discovery until it completes or ctx is cancelled.
func RunDiscoveryContext(ctx context.Context, target, context string, noPing ...bool) (*model.ScanRun, []model.Asset, error) {
	if ctx == nil {
		return nil, nil, fmt.Errorf("scan context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := validateTarget(target); err != nil {
		return nil, nil, fmt.Errorf("invalid target: %w", err)
	}
	if err := validateContext(context); err != nil {
		return nil, nil, fmt.Errorf("invalid context: %w", err)
	}
	// Fall back automatically to the built-in pure-Go TCP discovery scanner
	// when nmap is not installed on the host so standalone executables work
	// out of the box on Windows, macOS, and Linux.
	if _, err := exec.LookPath("nmap"); err != nil {
		return runNativeDiscoveryContext(ctx, target, context)
	}

	runsDir := ArtifactsDir
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("creating runs directory: %w", err)
	}

	artifact, err := os.CreateTemp(runsDir, fmt.Sprintf("discovery_%s_*.xml", context))
	if err != nil {
		return nil, nil, fmt.Errorf("creating discovery artifact: %w", err)
	}
	artifactPath := artifact.Name()
	if err := artifact.Close(); err != nil {
		_ = os.Remove(artifactPath)
		return nil, nil, fmt.Errorf("closing discovery artifact: %w", err)
	}

	sr := &model.ScanRun{
		Tool:      "nmap",
		Target:    target,
		StartTime: time.Now(),
		Status:    "running",
	}

	args := []string{"-sn", "-oX", artifactPath}
	if len(noPing) > 0 && noPing[0] {
		args = append(args, "-Pn")
	}
	args = append(args, target)
	cmd := exec.CommandContext(ctx, "nmap", args...)
	output, err := cmd.CombinedOutput()
	sr.EndTime = time.Now()

	if err != nil {
		sr.Status = "failed"
		return sr, nil, fmt.Errorf("nmap execution failed: %w\noutput: %s", err, output)
	}

	sr.Status = "completed"
	sr.ArtifactPaths = artifactPath

	data, err := os.ReadFile(artifactPath)
	if err != nil {
		return sr, nil, fmt.Errorf("reading nmap output: %w", err)
	}

	assets, err := ParseDiscoveryXML(data, context)
	if err != nil {
		return sr, nil, err
	}
	// Warn if a full subnet (including network .0 and broadcast .255) came back live,
	// which is a common artifact of Docker Desktop's virtual network returning synthetic TCP RSTs.
	if len(assets) >= 64 {
		hasZero, hasBcast := false, false
		for _, a := range assets {
			if strings.HasSuffix(a.IPAddress, ".0") {
				hasZero = true
			} else if strings.HasSuffix(a.IPAddress, ".255") {
				hasBcast = true
			}
		}
		if hasZero && hasBcast {
			log.Printf("[!] discovery warning for %s: %d addresses (including .0 and .255) responded live; if running inside Docker Desktop, run discovery natively on the host for accurate results", target, len(assets))
		}
	}

	return sr, assets, nil
}
