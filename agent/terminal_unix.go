//go:build !windows

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

// ptyHandle holds Unix PTY file descriptors and the child process.
type ptyHandle struct {
	master *os.File
	slave  *os.File //lint:ignore U1000 part of the unwired agent terminal framework (see Product Completion backlog)
	cmd    *exec.Cmd
}

// NewTerminalSession creates a terminal session with the default shell.
// On Linux/Mac it prefers /bin/bash, falling back to /bin/sh or /bin/zsh.
func NewTerminalSession(cols, rows int) (*TerminalSession, error) {
	shell := "/bin/bash"
	if _, err := os.Stat(shell); err != nil {
		shell = "/bin/zsh"
		if _, err := os.Stat(shell); err != nil {
			shell = "/bin/sh"
			if _, err := os.Stat(shell); err != nil {
				return nil, fmt.Errorf("no suitable shell found")
			}
		}
	}
	return &TerminalSession{
		shell: shell,
		cols:  cols,
		rows:  rows,
	}, nil
}

// openPTY opens a pty/tty pair via /dev/ptmx.
func openPTY() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("opening /dev/ptmx: %w", err)
	}

	slaveName, err := ptsname(master)
	if err != nil {
		master.Close()
		return nil, nil, fmt.Errorf("ptsname: %w", err)
	}

	if err := unlockpt(master); err != nil {
		master.Close()
		return nil, nil, fmt.Errorf("unlockpt: %w", err)
	}

	slave, err = os.OpenFile(slaveName, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return nil, nil, fmt.Errorf("opening slave %s: %w", slaveName, err)
	}

	return master, slave, nil
}

// Start starts the PTY process.
func (t *TerminalSession) Start() error {
	master, slave, err := openPTY()
	if err != nil {
		return fmt.Errorf("opening pty: %w", err)
	}

	if err := setWinSize(master, t.cols, t.rows); err != nil {
		master.Close()
		slave.Close()
		return fmt.Errorf("setting window size: %w", err)
	}

	cmd := exec.Command(t.shell)
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}

	if err := cmd.Start(); err != nil {
		master.Close()
		slave.Close()
		return fmt.Errorf("starting shell: %w", err)
	}

	slave.Close()

	t.pty.master = master
	t.pty.cmd = cmd
	return nil
}

// Read reads output from the PTY.
func (t *TerminalSession) Read(buf []byte) (int, error) {
	if t.pty.master == nil {
		return 0, fmt.Errorf("pty not started")
	}
	return t.pty.master.Read(buf)
}

// Write writes input to the PTY.
func (t *TerminalSession) Write(data []byte) (int, error) {
	if t.pty.master == nil {
		return 0, fmt.Errorf("pty not started")
	}
	return t.pty.master.Write(data)
}

// Resize changes the PTY window size.
func (t *TerminalSession) Resize(cols, rows int) error {
	if t.pty.master == nil {
		return fmt.Errorf("pty not started")
	}
	t.cols = cols
	t.rows = rows
	return setWinSize(t.pty.master, cols, rows)
}

// Close closes the PTY and kills the child process.
func (t *TerminalSession) Close() error {
	if t.pty.cmd != nil && t.pty.cmd.Process != nil {
		_ = t.pty.cmd.Process.Kill()
		_ = t.pty.cmd.Wait()
	}
	if t.pty.master != nil {
		return t.pty.master.Close()
	}
	return nil
}

// winsize is the ioctl structure for TIOCSWINSZ.
type winsize struct {
	Rows uint16
	Cols uint16
	X    uint16
	Y    uint16
}

func setWinSize(f *os.File, cols, rows int) error {
	ws := winsize{
		Rows: uint16(rows),
		Cols: uint16(cols),
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		syscall.TIOCSWINSZ,
		uintptr(unsafe.Pointer(&ws)),
	)
	if errno != 0 {
		return fmt.Errorf("TIOCSWINSZ ioctl: %w", errno)
	}
	return nil
}
