package scanner

import (
	"fmt"
	"os/exec"
)

// ArtifactsDir is the base directory where scan tools write their raw output
// (nmap XML, WinRM JSON, etc.). It defaults to "runs" relative to the working
// directory for simple CLI use, but the CLI sets it to an absolute path under
// the data directory at startup (see cmd.rootCmd PersistentPreRun) so a service
// installed in a read-only location still has a writable artifacts location.
var ArtifactsDir = "runs"

// requireTool returns a clear, actionable error when an external scanner binary
// is not on PATH, instead of the opaque "executable file not found in %PATH%"
// that exec returns. nmap, in particular, is not installed by default on
// Windows, so scans must fail with guidance rather than a cryptic message.
func requireTool(name, installHint string) error {
	if _, err := exec.LookPath(name); err != nil {
		return fmt.Errorf("%s not found on PATH — install it to run this scan (%s)", name, installHint)
	}
	return nil
}

const nmapInstallHint = "Windows: https://nmap.org/download.html and ensure nmap.exe is on PATH; Linux: apt/dnf install nmap; macOS: brew install nmap"
