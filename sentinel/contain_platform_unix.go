//go:build !windows

package sentinel

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func verifyDirOwner(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	wantUID := uint32(os.Geteuid())
	if st.Uid != wantUID {
		return fmt.Errorf("quarantine directory %q owned by uid %d, want %d", path, st.Uid, wantUID)
	}
	return nil
}

func defaultQuarantineVaultDir() string {
	if os.Geteuid() == 0 {
		return filepath.Join("/var/lib/zds", "quarantine")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".zds", "quarantine")
	}
	return filepath.Join("/var/lib/zds", "quarantine")
}

func inspectProcessMeta(pid int) (name, exePath, startTime string, err error) {
	if runtime.GOOS == "linux" {
		if link, rErr := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); rErr == nil {
			exePath = link
		}
	}
	out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "comm=,lstart=").Output()
	if err != nil {
		return "", exePath, "", fmt.Errorf("process %d not found or unreadable: %w", pid, err)
	}
	line := strings.TrimSpace(string(out))
	if line == "" {
		return "", exePath, "", fmt.Errorf("process %d not running", pid)
	}
	fields := strings.Fields(line)
	if len(fields) > 0 {
		name = filepath.Base(fields[0])
	}
	if len(fields) > 1 {
		startTime = strings.Join(fields[1:], " ")
	}
	return name, exePath, startTime, nil
}

func terminateProcessVerified(pid int, expectedName, expectedPath, expectedStart string) error {
	if expectedName != "" || expectedPath != "" || expectedStart != "" {
		name, exePath, startTime, err := inspectProcessMeta(pid)
		if err != nil {
			return err
		}
		if expectedName != "" && !strings.EqualFold(filepath.Base(expectedName), name) {
			return fmt.Errorf("pid %d process name %q does not match expected %q", pid, name, expectedName)
		}
		if expectedPath != "" && exePath != "" && filepath.Clean(exePath) != filepath.Clean(expectedPath) {
			return fmt.Errorf("pid %d executable %q does not match expected %q", pid, exePath, expectedPath)
		}
		if expectedStart != "" && startTime != "" && strings.TrimSpace(startTime) != strings.TrimSpace(expectedStart) {
			return fmt.Errorf("pid %d start time %q does not match expected %q", pid, startTime, expectedStart)
		}
	}

	proc, err := os.FindProcess(pid)
	if err != nil {
		return fmt.Errorf("find process %d: %w", pid, err)
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("terminate pid %d: %w", pid, err)
	}

	// Verify the process actually exited before reporting EvidenceVerified.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		err := proc.Signal(syscall.Signal(0))
		if err != nil {
			if err == os.ErrProcessDone || err == syscall.ESRCH {
				return nil
			}
			// EPERM means it is still alive under another UID.
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("pid %d did not exit after SIGTERM", pid)
}
