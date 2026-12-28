//go:build windows

package sentinel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func verifyDirOwner(_ string, _ os.FileInfo) error {
	return nil
}

func defaultQuarantineVaultDir() string {
	if pd := strings.TrimSpace(os.Getenv("ProgramData")); pd != "" {
		return filepath.Join(pd, "ZDS", "quarantine")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".zds", "quarantine")
	}
	return filepath.Join(`C:\ProgramData`, "ZDS", "quarantine")
}

func terminateProcessVerified(pid int, _, _, _ string) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return fmt.Errorf("find process %d: %w", pid, err)
	}
	// Go does not support SIGTERM on Windows; use Kill (TerminateProcess).
	if err := proc.Kill(); err != nil {
		return fmt.Errorf("terminate pid %d: %w", pid, err)
	}
	_, _ = proc.Wait()
	return nil
}
