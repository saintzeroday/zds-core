package agent

// TerminalSession manages a PTY-based terminal session.
// The actual PTY implementation is platform-specific; see
// terminal_unix.go and terminal_windows.go.
type TerminalSession struct {
	shell string // path to shell binary
	cols  int
	rows  int

	// platform-specific fields are embedded via the ptyHandle type
	// defined in the platform build-tagged files.
	pty ptyHandle
}
