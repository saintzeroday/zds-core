//go:build !windows

package secfile

import "os"

func restrictDir(path string) error { return os.Chmod(path, 0o700) }

func restrictFile(path string) error { return os.Chmod(path, 0o600) }
