//go:build darwin

package main

import (
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/agent"
)

// collectSystemInfo gathers a system snapshot from macOS command-line tools
// (sw_vers, sysctl) plus the Go runtime. macOS has no /proc, so every value
// comes from a documented CLI or stdlib call.
func collectSystemInfo() (*agent.SystemInfo, error) {
	hostname, _ := os.Hostname()

	info := &agent.SystemInfo{
		Hostname:     hostname,
		IPAddress:    primaryIP(),
		OSFamily:     "darwin",
		OSVersion:    swVers("-productVersion"),
		OSBuild:      swVers("-buildVersion"),
		Architecture: runtime.GOARCH,
		CPUCores:     runtime.NumCPU(),
	}

	// Total physical memory (bytes -> MB).
	if out, err := exec.Command("sysctl", "-n", "hw.memsize").Output(); err == nil {
		if b, perr := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); perr == nil {
			info.TotalMemoryMB = b / (1024 * 1024)
		}
	}

	// Boot time -> "Ns ago" to match the Linux agent's LastBoot format.
	if out, err := exec.Command("sysctl", "-n", "kern.boottime").Output(); err == nil {
		info.LastBoot = parseDarwinBootTime(string(out), time.Now().Unix())
	}

	return info, nil
}

// collectSoftware lists installed applications via system_profiler's JSON
// output, which is stable and includes name, version, and source.
func collectSoftware() ([]agent.SoftwareItem, error) {
	out, err := exec.Command("system_profiler", "SPApplicationsDataType", "-json").Output()
	if err != nil {
		// Don't fail the whole cycle if the profiler is slow/unavailable.
		return nil, nil
	}
	return parseSystemProfilerApps(out), nil
}

// collectOpenPorts lists listening TCP/UDP ports via lsof (the same tool the
// connection collector uses), attributing each to its owning PID.
func collectOpenPorts() ([]agent.OpenPort, error) {
	out, err := exec.Command("lsof", "-nP", "-i", "-FpcnPT").Output()
	if err != nil && len(out) == 0 {
		return nil, nil
	}
	return parseLsofListening(string(out)), nil
}

// collectServices lists launchd jobs via launchctl, mapping a live PID to a
// "running" status.
func collectServices() ([]agent.ServiceInfo, error) {
	out, err := exec.Command("launchctl", "list").Output()
	if err != nil {
		return nil, nil
	}
	return parseLaunchctlList(string(out)), nil
}

// collectPatches returns nothing on macOS: it has no KB-style patch IDs. Patch
// level is conveyed by OSVersion + OSBuild in the system snapshot, matching how
// the Linux agent handles this.
func collectPatches() ([]agent.InstalledPatch, error) {
	return nil, nil
}

// swVers runs `sw_vers <flag>` and returns the trimmed single-line result.
func swVers(flag string) string {
	out, err := exec.Command("sw_vers", flag).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
