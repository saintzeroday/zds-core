//go:build !linux && !darwin

package execution

import "os"

func ownedByCurrentUser(os.FileInfo) bool { return false }
