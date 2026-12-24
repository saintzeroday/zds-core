package main

// Pure parsers for the macOS collectors. They live in a build-tag-free file so
// the fiddly output-parsing logic can be unit tested on any host; the darwin
// collectors (collect_darwin.go) supply the real command output.

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/saintzeroday/zds-core/agent"
)

// parseDarwinBootTime turns the output of `sysctl -n kern.boottime` into the
// "Ns ago" form the Linux agent uses. The output looks like:
//
//	{ sec = 1712345600, usec = 123456 } Tue Apr  5 12:00:00 2024
//
// It extracts the sec value and reports elapsed seconds since then.
func parseDarwinBootTime(out string, nowUnix int64) string {
	i := strings.Index(out, "sec =")
	if i < 0 {
		return ""
	}
	rest := out[i+len("sec ="):]
	// Read up to the next comma or closing brace.
	end := strings.IndexAny(rest, ",}")
	if end < 0 {
		return ""
	}
	secStr := strings.TrimSpace(rest[:end])
	boot, err := strconv.ParseInt(secStr, 10, 64)
	if err != nil {
		return ""
	}
	uptime := nowUnix - boot
	if uptime < 0 {
		uptime = 0
	}
	return strconv.FormatInt(uptime, 10) + "s ago"
}

// spApplications mirrors the slice of apps in `system_profiler
// SPApplicationsDataType -json` output.
type spApplications struct {
	Apps []struct {
		Name         string `json:"_name"`
		Version      string `json:"version"`
		ObtainedFrom string `json:"obtained_from"`
	} `json:"SPApplicationsDataType"`
}

// parseSystemProfilerApps extracts installed applications from system_profiler
// JSON. Apps without a name are skipped.
func parseSystemProfilerApps(jsonOut []byte) []agent.SoftwareItem {
	var data spApplications
	if err := json.Unmarshal(jsonOut, &data); err != nil {
		return nil
	}
	items := make([]agent.SoftwareItem, 0, len(data.Apps))
	for _, a := range data.Apps {
		if a.Name == "" {
			continue
		}
		items = append(items, agent.SoftwareItem{
			Name:    a.Name,
			Version: a.Version,
			Vendor:  a.ObtainedFrom,
		})
	}
	return items
}

// parseLaunchctlList parses `launchctl list` output (PID, Status, Label columns)
// into services. A numeric PID column means the job is running.
func parseLaunchctlList(out string) []agent.ServiceInfo {
	var services []agent.ServiceInfo
	for i, line := range strings.Split(out, "\n") {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue // header / blank
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		status := "stopped"
		svc := agent.ServiceInfo{Name: fields[2], Status: status}
		if err == nil && pid > 0 {
			svc.Status = "running"
			svc.PID = pid
		}
		services = append(services, svc)
	}
	return services
}

// parseLsofListening extracts listening sockets from `lsof -nP -i -FpcnPT`
// field output. TCP sockets are included only in the LISTEN state; UDP sockets
// (connectionless) are always included. Each port is reported once per
// protocol, attributed to its owning PID.
func parseLsofListening(out string) []agent.OpenPort {
	var ports []agent.OpenPort
	seen := make(map[string]bool)

	var curPID int
	var curCmd string
	var proto, state, name string

	flush := func() {
		defer func() { proto, state, name = "", "", "" }()
		if name == "" || proto == "" {
			return
		}
		if proto == "tcp" && state != "LISTEN" {
			return
		}
		bindAddr, port, ok := splitHostPort(name)
		if !ok || isDynamicPort(port) {
			return
		}
		key := proto + ":" + strconv.Itoa(port)
		if seen[key] {
			return
		}
		seen[key] = true
		ports = append(ports, agent.OpenPort{
			Port:     port,
			Protocol: proto,
			Process:  curCmd,
			PID:      curPID,
			BindAddr: bindAddr,
		})
	}

	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		tag, val := line[0], line[1:]
		switch tag {
		case 'p':
			flush()
			curPID, _ = strconv.Atoi(val)
		case 'c':
			curCmd = val
		case 'f':
			flush()
		case 'P':
			proto = strings.ToLower(val)
		case 'T':
			if s, ok := strings.CutPrefix(val, "ST="); ok {
				state = s
			}
		case 'n':
			name = val
		}
	}
	flush()
	return ports
}

// splitHostPort splits an lsof socket name ("*:22", "127.0.0.1:8080",
// "[::1]:80") into its bind address and numeric port. A non-numeric port
// (e.g. the "*" in a UDP "*:*") yields ok=false.
func splitHostPort(name string) (host string, port int, ok bool) {
	idx := strings.LastIndex(name, ":")
	if idx < 0 {
		return "", 0, false
	}
	host = name[:idx]
	p, err := strconv.Atoi(name[idx+1:])
	if err != nil {
		return "", 0, false
	}
	return host, p, true
}
