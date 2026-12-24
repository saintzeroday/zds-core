//go:build linux || darwin

package execution

import (
	"os"
	"syscall"
)

func ownedByCurrentUser(info os.FileInfo) bool {
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == os.Geteuid()
}
