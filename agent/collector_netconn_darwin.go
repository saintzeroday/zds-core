//go:build darwin

package agent

import (
	"fmt"
	"os/exec"
)

// lsofNetReader reads active connections by parsing lsof(8) field output. macOS
// exposes no /proc/net, and lsof is the standard PID-attributed source for open
// sockets — so, like the Windows reader, connections here carry their owning
// PID. macOS agents are a lower priority than Windows/Linux.
type lsofNetReader struct{}

func defaultNetConnReader() NetConnReader {
	return &lsofNetReader{}
}

func (r *lsofNetReader) ReadConnections() ([]NetConnection, error) {
	// -n/-P: no DNS/port-name resolution (fast, stable). -i: internet sockets.
	// -F pcnPT: machine-readable field output — p(pid) c(command) n(name)
	// P(protocol) T(TCP state).
	out, err := exec.Command("lsof", "-nP", "-i", "-FpcnPT").Output()
	if err != nil {
		// lsof exits non-zero when some handles are unreadable but still prints
		// the readable ones; only treat a total absence of output as an error.
		if len(out) == 0 {
			return nil, fmt.Errorf("lsof connections: %w", err)
		}
	}
	return parseLsof(string(out)), nil
}
