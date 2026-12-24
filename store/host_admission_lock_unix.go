//go:build linux || darwin

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func hostPrivateFile(info os.FileInfo) bool {
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == os.Geteuid() && info.Mode().Perm()&0077 == 0
}
func openHostLockRoot(path string) (*os.Root, error) {
	for current := path; ; current = filepath.Dir(current) {
		fi, err := os.Lstat(current)
		if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("host lock directory must have real directory components")
		}
		if current == path && !hostPrivateFile(fi) {
			return nil, fmt.Errorf("host lock directory must be private and owned by current user")
		}
		if current == filepath.Dir(current) {
			break
		}
	}
	return os.OpenRoot(path)
}
func hostOwnerLock(root *os.Root, id string, create bool) (*os.File, error) {
	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE | os.O_EXCL
	} else {
		info, err := root.Lstat(id)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || !hostPrivateFile(info) {
			return nil, fmt.Errorf("invalid host owner lock")
		}
	}
	f, err := root.OpenFile(id, flags, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !hostPrivateFile(info) {
		f.Close()
		return nil, fmt.Errorf("invalid host owner lock")
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, ErrReservationOwned
		}
		return nil, err
	}
	return f, nil
}

func hostFileIdentity(f *os.File) (string, error) {
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("host lock identity unavailable")
	}
	return fmt.Sprintf("%d:%d", st.Dev, st.Ino), nil
}
func hostRootIdentity(root *os.Root) (string, error) {
	f, err := root.Open(".")
	if err != nil {
		return "", err
	}
	defer f.Close()
	return hostFileIdentity(f)
}

func hostDatabaseIdentity(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", fmt.Errorf("host admission database path must be canonical")
	}
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("host admission database path must not contain aliases")
		}
		if current == path && (!info.Mode().IsRegular() || !hostPrivateFile(info)) {
			return "", fmt.Errorf("host admission database must be private and owned by current user")
		}
		if current != path && !info.IsDir() {
			return "", fmt.Errorf("invalid host admission database parent")
		}
		if current == filepath.Dir(current) {
			break
		}
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	return hostFileIdentity(file)
}
