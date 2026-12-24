//go:build linux

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// procReader reads process information from /proc on Linux.
type procReader struct{}

func defaultProcessReader() ProcessReader {
	return &procReader{}
}

// ReadProcesses enumerates running processes by reading /proc.
func (r *procReader) ReadProcesses() ([]ProcessInfo, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("reading /proc: %w", err)
	}

	var procs []ProcessInfo
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		// Only numeric directories are PIDs.
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}

		pi := ProcessInfo{PID: name}

		// Read comm for process name.
		if data, err := os.ReadFile(filepath.Join("/proc", name, "comm")); err == nil {
			pi.Name = strings.TrimSpace(string(data))
		}

		// Read cmdline.
		if data, err := os.ReadFile(filepath.Join("/proc", name, "cmdline")); err == nil {
			// cmdline uses null bytes as separators.
			pi.CmdLine = strings.ReplaceAll(strings.TrimRight(string(data), "\x00"), "\x00", " ")
		}

		// Read status for user info.
		if data, err := os.ReadFile(filepath.Join("/proc", name, "status")); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "Uid:") {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						pi.User = fields[1]
					}
					break
				}
			}
		}

		procs = append(procs, pi)
	}

	return procs, nil
}
