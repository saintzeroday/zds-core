//go:build !linux

package modelrouter

import "fmt"

func catalogFreeSpace(string) (int64, error) {
	return 0, fmt.Errorf("live catalog capacity measurement is supported only on linux")
}
