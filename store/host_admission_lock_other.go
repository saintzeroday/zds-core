//go:build !linux && !darwin

package store

import (
	"fmt"
	"os"
)

func openHostLockRoot(string) (*os.Root, error) {
	return nil, fmt.Errorf("host admission owner locks unsupported on this platform")
}
func hostOwnerLock(*os.Root, string, bool) (*os.File, error) {
	return nil, fmt.Errorf("host admission owner locks unsupported on this platform")
}

func hostFileIdentity(*os.File) (string, error) {
	return "", fmt.Errorf("host admission owner locks unsupported on this platform")
}
func hostRootIdentity(*os.Root) (string, error) {
	return "", fmt.Errorf("host admission owner locks unsupported on this platform")
}

func hostDatabaseIdentity(string) (string, error) {
	return "", fmt.Errorf("host admission owner locks unsupported on this platform")
}
