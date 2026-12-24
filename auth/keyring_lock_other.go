//go:build !linux

package auth

import (
	"errors"
	"os"
)

func lockLocalKeys(*os.Root) (func(), bool, error) {
	return nil, false, errors.New("local test key backend requires linux")
}
