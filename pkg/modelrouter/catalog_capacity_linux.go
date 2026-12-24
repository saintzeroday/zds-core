//go:build linux

package modelrouter

import (
	"fmt"
	"math"

	"golang.org/x/sys/unix"
)

func catalogFreeSpace(destination string) (int64, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(destination, &stat); err != nil {
		return 0, fmt.Errorf("cannot measure archive free space")
	}
	if stat.Bsize <= 0 || stat.Bavail > uint64(math.MaxInt64)/uint64(stat.Bsize) {
		return 0, fmt.Errorf("invalid or overflowing free space")
	}
	return int64(stat.Bavail) * stat.Bsize, nil
}
