//go:build !windows

package cmd

import "syscall"

func freeDiskBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// installedServiceArgs is Windows-only.
func installedServiceArgs() (string, bool) { return "", false }
