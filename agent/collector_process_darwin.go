//go:build darwin

package agent

import (
	"fmt"
	"os/exec"
	"strings"
)

// psProcessReader enumerates processes by parsing ps(1). macOS has no /proc, and
// the native sysctl(KERN_PROC_ALL) path requires version-sensitive kinfo_proc
// struct parsing; ps is the stable, documented interface and macOS agents are a
// lower priority than Windows/Linux. Two ps calls are joined on PID so the full
// argument vector (which contains spaces) is parsed independently of the
// space-delimited pid/user/comm columns.
type psProcessReader struct{}

func defaultProcessReader() ProcessReader {
	return &psProcessReader{}
}

func (r *psProcessReader) ReadProcesses() ([]ProcessInfo, error) {
	// pid, user, and command name (comm may itself contain spaces for app
	// bundles, so it is taken as the remainder after the first two columns).
	out, err := exec.Command("ps", "-axww", "-o", "pid=,user=,comm=").Output()
	if err != nil {
		return nil, fmt.Errorf("ps process list: %w", err)
	}

	// pid -> full argument vector, parsed separately for the same reason.
	args := psArgsByPID()

	var procs []ProcessInfo
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid := fields[0]
		procs = append(procs, ProcessInfo{
			PID:     pid,
			User:    fields[1],
			Name:    strings.Join(fields[2:], " "),
			CmdLine: args[pid],
		})
	}
	return procs, nil
}

// psArgsByPID returns each PID's full command line. A failure here is non-fatal:
// the caller still reports pid/user/name without arguments.
func psArgsByPID() map[string]string {
	out, err := exec.Command("ps", "-axww", "-o", "pid=,args=").Output()
	if err != nil {
		return nil
	}
	m := make(map[string]string)
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		line = strings.TrimLeft(line, " ")
		pid, rest, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		m[pid] = strings.TrimSpace(rest)
	}
	return m
}
