//go:build linux || darwin

package cmd

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestExecutionProtocolInputFIFOIsNonblocking(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fixture-fifo")
	if err := syscall.Mkfifo(p, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { var value map[string]string; _, err := readExecutionProtocolJSON(p, 100, &value); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO admitted")
		}
	case <-time.After(time.Second):
		fd, err := syscall.Open(p, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			syscall.Close(fd)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		t.Fatal("FIFO open blocked")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
}
