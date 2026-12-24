package agent

import (
	"net"
	"strings"
)

// This file holds the pure, platform-independent decoding logic for the network
// connection collectors. The Windows reader produces IPv4/port DWORDs that need
// byte-order decoding; the macOS reader produces lsof field output that needs
// parsing. Keeping these functions free of build constraints lets them be unit
// tested on any host (the syscall/exec wiring that feeds them lives in the
// platform-tagged files).

// winTCPStates maps MIB_TCP_STATE values to the same human-readable names the
// Linux reader emits, so downstream consumers see one vocabulary across OSes.
var winTCPStates = map[uint32]string{
	1:  "CLOSED",
	2:  "LISTEN",
	3:  "SYN_SENT",
	4:  "SYN_RECV",
	5:  "ESTABLISHED",
	6:  "FIN_WAIT1",
	7:  "FIN_WAIT2",
	8:  "CLOSE_WAIT",
	9:  "CLOSING",
	10: "LAST_ACK",
	11: "TIME_WAIT",
	12: "DELETE_TCB",
}

// ipv4 renders a network-byte-order IPv4 DWORD (as stored by the Windows MIB
// tables) as dotted-quad. The DWORD's low byte is the first octet.
func ipv4(addr uint32) string {
	return net.IPv4(byte(addr), byte(addr>>8), byte(addr>>16), byte(addr>>24)).String()
}

// decodePort converts a port DWORD (port held in network byte order in the low
// 16 bits, as the Windows MIB tables store it) to a host-order uint16.
func decodePort(p uint32) uint16 {
	return uint16(p&0xff)<<8 | uint16((p>>8)&0xff)
}

// netConnAccum holds the fields of the socket lsof is currently describing.
type netConnAccum struct {
	proto string
	state string
	name  string
}

// parseLsof walks lsof -F output. Fields arrive one per line, each prefixed by a
// type character; a 'p' line begins a process and an 'f' line begins a file
// (socket). Per-file fields (protocol, state, name) accumulate until the next
// file/process boundary, where a completed connection is flushed.
func parseLsof(out string) []NetConnection {
	var conns []NetConnection
	var curPID string
	var f netConnAccum

	flush := func() {
		if f.name == "" {
			return
		}
		local, remote, _ := strings.Cut(f.name, "->")
		conns = append(conns, NetConnection{
			Protocol:   f.proto,
			LocalAddr:  local,
			RemoteAddr: remote,
			State:      f.state,
			PID:        curPID,
		})
		f = netConnAccum{}
	}

	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		tag, val := line[0], line[1:]
		switch tag {
		case 'p': // new process: close out any pending file first
			flush()
			curPID = val
		case 'f': // new file/socket boundary
			flush()
		case 'P':
			f.proto = strings.ToLower(val) // "TCP"/"UDP" -> "tcp"/"udp"
		case 'T':
			if state, ok := strings.CutPrefix(val, "ST="); ok {
				f.state = state
			}
		case 'n':
			f.name = val
		}
	}
	flush()
	return conns
}
