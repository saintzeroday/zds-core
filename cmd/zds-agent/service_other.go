//go:build !windows

package main

import "fmt"

func runAsService(_ *Agent) bool {
	return false
}

func installService() error {
	return fmt.Errorf("service install is only supported on Windows")
}

func uninstallService() error {
	return fmt.Errorf("service uninstall is only supported on Windows")
}
