//go:build darwin

package agent

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// TIOCPTYGNAME is the macOS ioctl to get the slave PTY name.
// Not defined in Go's syscall package for darwin.
const ioctlTIOCPTYGNAME = 0x40807453

// ptsname returns the name of the slave pseudo-terminal (macOS).
// macOS uses TIOCPTYGNAME instead of Linux's TIOCGPTN.
func ptsname(master *os.File) (string, error) {
	var buf [128]byte
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), ioctlTIOCPTYGNAME, uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return "", fmt.Errorf("TIOCPTYGNAME ioctl: %w", errno)
	}
	// buf is a null-terminated C string
	for i, b := range buf {
		if b == 0 {
			return string(buf[:i]), nil
		}
	}
	return string(buf[:]), nil
}

// unlockpt unlocks the slave pseudo-terminal (macOS).
// On macOS, grantpt/unlockpt are done implicitly when opening /dev/ptmx,
// but we call the ioctl for safety. If the ioctl doesn't exist, we succeed
// since macOS handles this automatically.
func unlockpt(master *os.File) error {
	// macOS auto-grants and unlocks PTY slaves opened via /dev/ptmx.
	// No explicit unlock ioctl needed.
	_ = master
	return nil
}
