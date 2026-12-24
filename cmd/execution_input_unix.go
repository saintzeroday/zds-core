//go:build linux || darwin

package cmd

import (
	"os"
	"syscall"
)

func openExecutionInput(path string) (*os.File, error) {
	// A FIFO must not block before the regular-file check. Preserve the existing
	// operator-facing support for symlinks to ordinary JSON files.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
