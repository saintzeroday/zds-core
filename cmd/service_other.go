//go:build !windows

package cmd

import "fmt"

// runAsService is a no-op off Windows: the server always runs in the foreground
// (managed by systemd, a container runtime, etc.), so the caller proceeds to the
// foreground signal loop.
func runAsService(_ *serverRuntime) bool {
	return false
}

func installService() error {
	return fmt.Errorf("service install is only supported on Windows")
}

func uninstallService() error {
	return fmt.Errorf("service uninstall is only supported on Windows")
}
