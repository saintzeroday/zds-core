//go:build !linux

package modelrouter

import (
	"fmt"
	"os"
)

func inventoryRootMatches(string, os.FileInfo) bool { return false }
func inventoryOpen(*os.File, string) (*os.File, error) {
	return nil, fmt.Errorf("catalog inventory requires linux openat2 and procfs")
}
func inventorySameFile(os.FileInfo, os.FileInfo) bool { return false }
