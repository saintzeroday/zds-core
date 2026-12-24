//go:build linux

package agent

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// ptsname returns the name of the slave pseudo-terminal (Linux).
func ptsname(master *os.File) (string, error) {
	var n uint32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n)))
	if errno != 0 {
		return "", fmt.Errorf("TIOCGPTN ioctl: %w", errno)
	}
	return fmt.Sprintf("/dev/pts/%d", n), nil
}

// unlockpt unlocks the slave pseudo-terminal (Linux).
func unlockpt(master *os.File) error {
	var unlock int32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock)))
	if errno != 0 {
		return fmt.Errorf("TIOCSPTLCK ioctl: %w", errno)
	}
	return nil
}
