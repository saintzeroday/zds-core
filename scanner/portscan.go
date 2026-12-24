// portscan.go implements service detection using nmap -sV.
//
// Two layers:
//   - ParseServiceXML: pure function that parses nmap -sV XML into PortScanResult
//     structs (asset + port findings). Only includes open ports.
//   - RunPortScan: executes nmap, saves XML artifact, and parses results.
//
// SECURITY: Target and port inputs are validated with strict regexes before being
// passed to exec.Command. This prevents command injection since nmap arguments
// could be crafted to execute arbitrary commands (e.g. "--script=...").
// validateTarget rejects strings starting with "-" and containing shell metacharacters.
// validatePorts allows only digits, commas, and hyphens.
//
// Finding title format: "portid/protocol service product version"
// Example: "443/tcp https nginx 1.18.0"
package scanner

import (
	"context"
	"encoding/xml"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/model"
)

// validTargetRe matches IP addresses, CIDR ranges, and hostnames only.
// SECURITY: Prevents command injection via nmap arguments.
var validTargetRe = regexp.MustCompile(`^[a-zA-Z0-9.\-:/]+$`)

// validPortsRe matches port specifications like "22", "80,443", "1-1024".
var validPortsRe = regexp.MustCompile(`^[0-9,\-]+$`)

// validContextRe matches alphanumeric strings with hyphens and underscores only.
// SECURITY: prevents path injection via the artifact filename context parameter.
var validContextRe = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// validateContext checks that a scan context string is safe for use in filenames.
func validateContext(ctx string) error {
	if ctx == "" {
		return fmt.Errorf("context is required")
	}
	if !validContextRe.MatchString(ctx) {
		return fmt.Errorf("context must contain only alphanumeric characters, hyphens, and underscores")
	}
	return nil
}

// validateTarget checks that a scan target is a valid IP, CIDR, or hostname.
// Returns an error if the target contains shell metacharacters or nmap flags.
func validateTarget(target string) error {
	if target == "" {
		return fmt.Errorf("target is required")
	}
	if strings.HasPrefix(target, "-") {
		return fmt.Errorf("target must not start with a dash")
	}
	if !validTargetRe.MatchString(target) {
		return fmt.Errorf("target contains invalid characters")
	}
	// Try parsing as IP, CIDR, or accept as hostname.
	if net.ParseIP(target) != nil {
		return nil
	}
	if _, _, err := net.ParseCIDR(target); err == nil {
		return nil
	}
	// Allow hostnames (already character-validated above).
	return nil
}

// validatePorts checks that a port specification contains only digits, commas, and hyphens.
func validatePorts(ports string) error {
	if ports == "" {
		return nil
	}
	if !validPortsRe.MatchString(ports) {
		return fmt.Errorf("ports contains invalid characters")
	}
	return nil
}

// PortScanResult groups an asset with its discovered port/service findings.
type PortScanResult struct {
	Asset    model.Asset
	Findings []model.Finding
}

// Service scan XML structs — extends the discovery structs with port data.
type svcNmapRun struct {
	XMLName xml.Name      `xml:"nmaprun"`
	Hosts   []svcNmapHost `xml:"host"`
}

type svcNmapHost struct {
	Status    nmapStatus    `xml:"status"`
	Addresses []nmapAddress `xml:"address"`
	Hostnames nmapHostnames `xml:"hostnames"`
	Ports     svcNmapPorts  `xml:"ports"`
}

type svcNmapPorts struct {
	Ports []svcNmapPort `xml:"port"`
}

type svcNmapPort struct {
	Protocol string        `xml:"protocol,attr"`
	PortID   string        `xml:"portid,attr"`
	State    nmapPortState `xml:"state"`
	Service  nmapService   `xml:"service"`
}

type nmapPortState struct {
	State string `xml:"state,attr"`
}

type nmapService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
}

// ParseServiceXML parses nmap -sV XML output into PortScanResult structs.
func ParseServiceXML(data []byte, context string) ([]PortScanResult, error) {
	var run svcNmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("parsing nmap xml: %w", err)
	}

	now := time.Now()
	var results []PortScanResult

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

		var findings []model.Finding
		for _, port := range host.Ports.Ports {
			if port.State.State != "open" {
				continue
			}

			title := buildServiceTitle(port)
			portNum := 0
			if v, err := fmt.Sscanf(port.PortID, "%d", &portNum); err != nil || v != 1 {
				portNum = 0
			}

			findings = append(findings, model.Finding{
				Scanner:      "nmap",
				Category:     "port",
				Title:        title,
				Severity:     "info",
				Evidence:     title,
				Port:         portNum,
				Protocol:     port.Protocol,
				Service:      port.Service.Name,
				DiscoveredAt: now,
				State:        "open",
			})
		}

		results = append(results, PortScanResult{
			Asset:    a,
			Findings: findings,
		})
	}

	return results, nil
}

func buildServiceTitle(port svcNmapPort) string {
	parts := []string{port.PortID + "/" + port.Protocol}
	if port.Service.Name != "" {
		parts = append(parts, port.Service.Name)
	}
	if port.Service.Product != "" {
		parts = append(parts, port.Service.Product)
	}
	if port.Service.Version != "" {
		parts = append(parts, port.Service.Version)
	}
	return strings.Join(parts, " ")
}

// RunPortScan executes nmap -sV against the target and returns discovered services.
// If noPing is true, adds -Pn to skip host discovery (for hosts that block ICMP).
func RunPortScan(target, scanContext string, ports string, noPing ...bool) (*model.ScanRun, []PortScanResult, error) {
	return RunPortScanContext(context.Background(), target, scanContext, ports, noPing...)
}

// RunPortScanContext runs service detection until it completes or ctx is cancelled.
func RunPortScanContext(ctx context.Context, target, context string, ports string, noPing ...bool) (*model.ScanRun, []PortScanResult, error) {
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
	if err := validatePorts(ports); err != nil {
		return nil, nil, fmt.Errorf("invalid ports: %w", err)
	}
	// Fall back automatically to the built-in pure-Go TCP port & banner scanner
	// when nmap is not installed on the host so standalone executables work
	// out of the box on Windows, macOS, and Linux.
	if _, err := exec.LookPath("nmap"); err != nil {
		return runNativePortScanContext(ctx, target, context, ports)
	}

	runsDir := ArtifactsDir
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("creating runs directory: %w", err)
	}

	artifact, err := os.CreateTemp(runsDir, fmt.Sprintf("portscan_%s_*.xml", context))
	if err != nil {
		return nil, nil, fmt.Errorf("creating port scan artifact: %w", err)
	}
	artifactPath := artifact.Name()
	if err := artifact.Close(); err != nil {
		_ = os.Remove(artifactPath)
		return nil, nil, fmt.Errorf("closing port scan artifact: %w", err)
	}

	sr := &model.ScanRun{
		Tool:      "nmap",
		Target:    target,
		StartTime: time.Now(),
		Status:    "running",
	}

	args := []string{"-sV", "-oX", artifactPath}
	if len(noPing) > 0 && noPing[0] {
		args = append(args, "-Pn")
	}
	if ports != "" {
		args = append(args, "-p", ports)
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

	results, err := ParseServiceXML(data, context)
	if err != nil {
		return sr, nil, err
	}

	return sr, results, nil
}
