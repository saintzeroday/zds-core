//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"github.com/saintzeroday/zds-core/agent"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

func collectSystemInfo() (*agent.SystemInfo, error) {
	hostname, _ := os.Hostname()

	ip := primaryIP()

	osVersion := windowsVersion()

	var memStatus memoryStatusEx
	memStatus.Length = uint32(unsafe.Sizeof(memStatus))
	globalMemoryStatusEx(&memStatus)

	info := &agent.SystemInfo{
		Hostname:      hostname,
		IPAddress:     ip,
		OSFamily:      "windows",
		OSVersion:     osVersion,
		OSBuild:       windowsBuild(),
		Architecture:  runtime.GOARCH,
		Domain:        windowsDomain(),
		TotalMemoryMB: int64(memStatus.TotalPhys / (1024 * 1024)),
		CPUCores:      runtime.NumCPU(),
		LastBoot:      lastBootTime(),
	}

	// Disk info for C:
	var freeBytesAvailable, totalBytes, totalFreeBytes uint64
	cDrive, _ := windows.UTF16PtrFromString(`C:\`)
	if err := windows.GetDiskFreeSpaceEx(cDrive, &freeBytesAvailable, &totalBytes, &totalFreeBytes); err == nil {
		info.DiskTotalGB = int64(totalBytes / (1024 * 1024 * 1024))
		info.DiskFreeGB = int64(totalFreeBytes / (1024 * 1024 * 1024))
	}

	return info, nil
}

func collectSoftware() ([]agent.SoftwareItem, error) {
	var items []agent.SoftwareItem

	// Read from both 64-bit and 32-bit registry paths
	paths := []struct {
		root registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
	}

	seen := make(map[string]bool)
	for _, p := range paths {
		k, err := registry.OpenKey(p.root, p.path, registry.READ)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()

		for _, name := range names {
			subKey, err := registry.OpenKey(p.root, p.path+`\`+name, registry.READ)
			if err != nil {
				continue
			}

			displayName, _, _ := subKey.GetStringValue("DisplayName")
			displayVersion, _, _ := subKey.GetStringValue("DisplayVersion")
			publisher, _, _ := subKey.GetStringValue("Publisher")
			subKey.Close()

			if displayName == "" {
				continue
			}
			key := displayName + "|" + displayVersion
			if seen[key] {
				continue
			}
			seen[key] = true

			items = append(items, agent.SoftwareItem{
				Name:    displayName,
				Version: displayVersion,
				Vendor:  publisher,
			})
		}
	}

	return items, nil
}

func collectOpenPorts() ([]agent.OpenPort, error) {
	// Use netstat to get listening ports
	out, err := exec.Command("netstat", "-ano", "-p", "tcp").Output()
	if err != nil {
		return nil, fmt.Errorf("netstat: %w", err)
	}

	var ports []agent.OpenPort
	seen := make(map[int]bool)

	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "LISTENING") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}

		// Parse local address (e.g. 0.0.0.0:445 or [::]:445)
		localAddr := fields[1]
		lastColon := strings.LastIndex(localAddr, ":")
		if lastColon < 0 {
			continue
		}
		portStr := localAddr[lastColon+1:]
		port, err := strconv.Atoi(portStr)
		if err != nil || seen[port] || isDynamicPort(port) {
			continue
		}
		seen[port] = true

		bindAddr := localAddr[:lastColon]
		pid, _ := strconv.Atoi(fields[len(fields)-1])

		ports = append(ports, agent.OpenPort{
			Port:     port,
			Protocol: "tcp",
			PID:      pid,
			BindAddr: bindAddr,
		})
	}

	// Also grab UDP listeners
	outUDP, err := exec.Command("netstat", "-ano", "-p", "udp").Output()
	if err == nil {
		seenUDP := make(map[int]bool)
		for _, line := range strings.Split(string(outUDP), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "  UDP") && !strings.HasPrefix(line, "UDP") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			localAddr := fields[1]
			lastColon := strings.LastIndex(localAddr, ":")
			if lastColon < 0 {
				continue
			}
			portStr := localAddr[lastColon+1:]
			port, err := strconv.Atoi(portStr)
			if err != nil || seenUDP[port] || isDynamicPort(port) {
				continue
			}
			seenUDP[port] = true
			pid, _ := strconv.Atoi(fields[len(fields)-1])

			ports = append(ports, agent.OpenPort{
				Port:     port,
				Protocol: "udp",
				PID:      pid,
			})
		}
	}

	return ports, nil
}

func collectServices() ([]agent.ServiceInfo, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("connecting to service manager: %w", err)
	}
	defer m.Disconnect()

	names, err := m.ListServices()
	if err != nil {
		return nil, fmt.Errorf("listing services: %w", err)
	}

	var services []agent.ServiceInfo
	for _, name := range names {
		s, err := m.OpenService(name)
		if err != nil {
			continue
		}

		cfg, err := s.Config()
		if err != nil {
			s.Close()
			continue
		}

		status, err := s.Query()
		if err != nil {
			s.Close()
			continue
		}
		s.Close()

		statusStr := "stopped"
		switch status.State {
		case windows.SERVICE_RUNNING:
			statusStr = "running"
		case windows.SERVICE_PAUSED:
			statusStr = "paused"
		case windows.SERVICE_START_PENDING:
			statusStr = "start_pending"
		case windows.SERVICE_STOP_PENDING:
			statusStr = "stop_pending"
		}

		startType := "manual"
		switch cfg.StartType {
		case mgr.StartAutomatic:
			startType = "automatic"
		case mgr.StartDisabled:
			startType = "disabled"
		}

		services = append(services, agent.ServiceInfo{
			Name:        name,
			DisplayName: cfg.DisplayName,
			Status:      statusStr,
			StartType:   startType,
			PID:         int(status.ProcessId),
		})
	}

	return services, nil
}

func collectPatches() ([]agent.InstalledPatch, error) {
	// Installed hotfixes via CIM (Win32_QuickFixEngineering). wmic was removed
	// from Windows 11 24H2 and Windows Server 2025+, so the collector uses
	// PowerShell/CIM, which is present on every supported Windows release.
	// Emit one pipe-delimited line per hotfix: HotFixID|Description|InstalledOn.
	out, err := psOutput(`Get-CimInstance Win32_QuickFixEngineering | ForEach-Object { "$($_.HotFixID)|$($_.Description)|$($_.InstalledOn)" }`)
	if err != nil {
		return nil, fmt.Errorf("query hotfixes: %w", err)
	}

	var patches []agent.InstalledPatch
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "|", 3)
		kbID := strings.TrimSpace(fields[0])
		if kbID == "" || kbID == "HotFixID" {
			continue
		}
		p := agent.InstalledPatch{KBID: kbID}
		if len(fields) > 1 {
			p.Title = strings.TrimSpace(fields[1])
		}
		if len(fields) > 2 {
			p.InstalledOn = strings.TrimSpace(fields[2])
		}
		patches = append(patches, p)
	}

	return patches, nil
}

// psOutput runs a PowerShell command non-interactively and returns its stdout.
// Used for the few collectors that have no native Go/registry equivalent, in
// place of the removed wmic utility.
func psOutput(command string) (string, error) {
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", command).Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// --- Windows helpers ---

func windowsVersion() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.READ)
	if err != nil {
		return "unknown"
	}
	defer k.Close()

	productName, _, _ := k.GetStringValue("ProductName")
	if productName == "" {
		return "unknown"
	}
	return productName
}

func windowsBuild() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.READ)
	if err != nil {
		return ""
	}
	defer k.Close()

	build, _, _ := k.GetStringValue("CurrentBuildNumber")
	ubr, _, err := k.GetIntegerValue("UBR")
	if err == nil && build != "" {
		return fmt.Sprintf("%s.%d", build, ubr)
	}
	return build
}

func windowsDomain() string {
	out, err := psOutput(`(Get-CimInstance Win32_ComputerSystem).Domain`)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func lastBootTime() string {
	out, err := psOutput(`(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString("o")`)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// memoryStatusEx for GlobalMemoryStatusEx
type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

var (
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
)

func globalMemoryStatusEx(ms *memoryStatusEx) {
	procGlobalMemStatusEx.Call(uintptr(unsafe.Pointer(ms)))
}
