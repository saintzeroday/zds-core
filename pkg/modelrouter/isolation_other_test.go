//go:build !linux

package modelrouter

import (
	"errors"
	"testing"
)

func TestIsolatedRuntimeUnsupportedPlatformFailsClosed(t *testing.T) {
	p, err := NewIsolatedProcessProvider(IsolatedProcessConfig{Executable: "unused", ModelFile: "unused", ModelID: "synthetic"})
	if p != nil || !errors.Is(err, ErrIsolatedRuntime) {
		t.Fatal("unsupported platform accepted isolated runtime")
	}
}
