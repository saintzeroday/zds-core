//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package main

import "os/exec"

// CommandContext cancels the immediate process. Process-tree cleanup on these
// platforms needs its own qualification; no native Windows guarantee is made.
func configureTaskCommand(cmd *exec.Cmd) {}
