//go:build linux

package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// A kernel-held per-run lock covers dispatch as well as state writes. Process
// death releases it; a second process cannot replay a live attempt. The database
// canonical pathname makes independent DB handles use the same lock.
func (db *DB) LockRepairRun(ctx context.Context, tenant int64, id string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var seq int
	var name, file string
	if err := db.conn.QueryRowContext(ctx, "PRAGMA database_list").Scan(&seq, &name, &file); err != nil {
		return nil, err
	}
	if file == "" {
		return nil, fmt.Errorf("repair execution requires a file-backed database")
	}
	file, err := filepath.EvalSymlinks(file)
	if err != nil {
		return nil, err
	}
	dir := file + ".repair-locks"
	if err = os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("repair lock directory must be private")
	}
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%d:%s", tenant, id))))
	fd, err := syscall.Open(filepath.Join(dir, key), syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "repair-lock")
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("repair run already active")
	}
	return func() { _ = syscall.Flock(fd, syscall.LOCK_UN); _ = f.Close() }, nil
}
