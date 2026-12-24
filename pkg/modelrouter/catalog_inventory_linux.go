//go:build linux

package modelrouter

import (
	"fmt"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// openat2 provides atomic no-symlink traversal, including every ancestor. There
// is deliberately no weaker fallback for old kernels or restrictive sandboxes.
func inventoryPathFD(dir *os.File, name string, extra uint64) (*os.File, error) {
	fd, err := unix.Openat2(int(dir.Fd()), name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | extra})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "inventory"), nil
}

func inventoryRootMatches(name string, expected os.FileInfo) bool {
	base, err := os.OpenRoot("/")
	if err != nil {
		return false
	}
	defer base.Close()
	dir, err := base.Open(".")
	if err != nil {
		return false
	}
	defer dir.Close()
	f, err := inventoryPathFD(dir, strings.TrimPrefix(name, "/"), 0)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	return err == nil && info.IsDir() && os.SameFile(expected, info)
}

func inventoryOpen(dir *os.File, name string) (*os.File, error) {
	// O_PATH does not activate devices or block on FIFOs. Pin and classify the inode
	// before opening it for reading. The only followed link is our own procfs fd,
	// never a caller/catalog path. /proc must be the trusted kernel procfs mount.
	pinned, err := inventoryPathFD(dir, name, unix.RESOLVE_NO_XDEV)
	if err != nil {
		return nil, err
	}
	defer pinned.Close()
	info, err := pinned.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("inventory requires regular file")
	}
	f, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", pinned.Fd()))
	if err != nil {
		return nil, err
	}
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		f.Close()
		return nil, fmt.Errorf("inventory file changed")
	}
	return f, nil
}

func inventorySameFile(a, b os.FileInfo) bool {
	if !os.SameFile(a, b) || a.Size() != b.Size() || a.Mode() != b.Mode() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && x.Ctim == y.Ctim
}
