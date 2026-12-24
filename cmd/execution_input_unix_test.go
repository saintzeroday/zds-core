//go:build linux || darwin

package cmd

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestExecutionInputRejectsFIFOWithoutWaitingForWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-fifo")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var value map[string]string
		done <- readExecutionJSON(path, 100, &value)
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO accepted")
		}
	case <-time.After(time.Second):
		// Unblock the regression fixture so it cannot leave a reader behind.
		fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
		if err == nil {
			syscall.Close(fd)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("regression fixture reader did not terminate")
		}
		t.Fatal("opening FIFO waited for a writer")
	}
}

func TestExecutionInputPreservesRegularFileSymlink(t *testing.T) {
	root := t.TempDir()
	path, link := filepath.Join(root, "source.json"), filepath.Join(root, "link.json")
	if err := os.WriteFile(path, []byte(`{"name":"synthetic"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	var value map[string]string
	if err := readExecutionJSON(link, 100, &value); err != nil || value["name"] != "synthetic" {
		t.Fatalf("legacy symlink support changed: %+v %v", value, err)
	}
}
