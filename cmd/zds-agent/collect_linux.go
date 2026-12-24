//go:build linux

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/saintzeroday/zds-core/agent"
)

func collectSystemInfo() (*agent.SystemInfo, error) {
	hostname, _ := os.Hostname()
	ip := primaryIP()

	info := &agent.SystemInfo{
		Hostname:     hostname,
		IPAddress:    ip,
		OSFamily:     "linux",
		OSVersion:    linuxVersion(),
		Architecture: runtime.GOARCH,
		CPUCores:     runtime.NumCPU(),
		Domain:       linuxDomain(),
	}

	// Memory from /proc/meminfo
	if f, err := os.Open("/proc/meminfo"); err == nil {
		defer f.Close()
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					kb, _ := strconv.ParseInt(fields[1], 10, 64)
					info.TotalMemoryMB = kb / 1024
				}
			}
		}
	}

	// Uptime
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			info.LastBoot = fields[0] + "s ago"
		}
	}

	return info, nil
}

func collectSoftware() ([]agent.SoftwareItem, error) {
	// Try rpm first, then dpkg
	var items []agent.SoftwareItem

	if out, err := exec.Command("rpm", "-qa", "--queryformat", "%{NAME}|%{VERSION}|%{VENDOR}\n").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.SplitN(line, "|", 3)
			if len(parts) < 2 || parts[0] == "" {
				continue
			}
			vendor := ""
			if len(parts) == 3 {
				vendor = parts[2]
			}
			items = append(items, agent.SoftwareItem{
				Name:    parts[0],
				Version: parts[1],
				Vendor:  vendor,
			})
		}
		return items, nil
	}

	if out, err := exec.Command("dpkg-query", "-W", "-f", "${Package}|${Version}\n").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.SplitN(line, "|", 2)
			if len(parts) < 2 || parts[0] == "" {
				continue
			}
			items = append(items, agent.SoftwareItem{
				Name:    parts[0],
				Version: parts[1],
			})
		}
		return items, nil
	}

	return items, nil
}

func collectOpenPorts() ([]agent.OpenPort, error) {
	var ports []agent.OpenPort
	seen := make(map[int]bool)

	// Parse /proc/net/tcp for listening sockets
	for _, proto := range []struct {
		file string
		name string
	}{
		{"/proc/net/tcp", "tcp"},
		{"/proc/net/tcp6", "tcp"},
		{"/proc/net/udp", "udp"},
		{"/proc/net/udp6", "udp"},
	} {
		f, err := os.Open(proto.file)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Scan() // skip header
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 {
				continue
			}
			// State 0A = LISTEN for TCP
			if proto.name == "tcp" && fields[3] != "0A" {
				continue
			}
			localAddr := fields[1]
			colonIdx := strings.LastIndex(localAddr, ":")
			if colonIdx < 0 {
				continue
			}
			portHex := localAddr[colonIdx+1:]
			port64, err := strconv.ParseInt(portHex, 16, 32)
			if err != nil {
				continue
			}
			port := int(port64)
			if isDynamicPort(port) {
				continue
			}
			key := port*10 + len(proto.name)
			if seen[key] {
				continue
			}
			seen[key] = true

			ports = append(ports, agent.OpenPort{
				Port:     port,
				Protocol: proto.name,
			})
		}
		f.Close()
	}

	return ports, nil
}

func collectServices() ([]agent.ServiceInfo, error) {
	out, err := exec.Command("systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager").Output()
	if err != nil {
		return nil, fmt.Errorf("systemctl: %w", err)
	}

	var services []agent.ServiceInfo
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		name := strings.TrimSuffix(fields[0], ".service")
		status := "stopped"
		if fields[3] == "running" {
			status = "running"
		}
		services = append(services, agent.ServiceInfo{
			Name:   name,
			Status: status,
		})
	}

	return services, nil
}

func collectPatches() ([]agent.InstalledPatch, error) {
	// Linux doesn't have KB-style patches; return empty
	return nil, nil
}

func linuxVersion() string {
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
			}
		}
	}
	return "linux"
}

func linuxDomain() string {
	if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "domain ") {
				return strings.TrimSpace(strings.TrimPrefix(line, "domain "))
			}
		}
	}
	return ""
}
