//go:build linux

package auth

import (
	"errors"
	"os"
	"syscall"
)

// Creation is atomic: checking existence before acquiring the lock could race
// another first owner that dies before its initial snapshot is persisted.
func lockLocalKeys(root *os.Root) (func(), bool, error) {
	f, err := root.OpenFile("issuer.lock", os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	existed := errors.Is(err, os.ErrExist)
	if existed {
		info, statErr := root.Lstat("issuer.lock")
		if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return nil, true, errors.New("invalid key lock")
		}
		f, err = root.OpenFile("issuer.lock", os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	}
	if err != nil {
		return nil, existed, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, existed, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, existed, nil
}
