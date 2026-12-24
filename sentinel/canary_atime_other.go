//go:build !darwin && !linux

package sentinel

import (
	"os"
	"time"
)

func fileAccessTime(os.FileInfo) time.Time {
	return time.Time{}
}
