//go:build linux

package agent

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strings"
)

// procNetReader reads network connections from /proc/net on Linux.
type procNetReader struct{}

func defaultNetConnReader() NetConnReader {
	return &procNetReader{}
}

// tcpStates maps the hex state value from /proc/net/tcp to a human-readable name.
var tcpStates = map[string]string{
	"01": "ESTABLISHED",
	"02": "SYN_SENT",
	"03": "SYN_RECV",
	"04": "FIN_WAIT1",
	"05": "FIN_WAIT2",
	"06": "TIME_WAIT",
	"07": "CLOSE",
	"08": "CLOSE_WAIT",
	"09": "LAST_ACK",
	"0A": "LISTEN",
	"0B": "CLOSING",
}

// ReadConnections enumerates TCP/UDP connections by reading /proc/net.
func (r *procNetReader) ReadConnections() ([]NetConnection, error) {
	var conns []NetConnection

	tcpConns, _ := parseProcNet("/proc/net/tcp", "tcp")
	conns = append(conns, tcpConns...)

	udpConns, _ := parseProcNet("/proc/net/udp", "udp")
	conns = append(conns, udpConns...)

	return conns, nil
}

func parseProcNet(path, protocol string) ([]NetConnection, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 2 {
		return nil, nil
	}

	var conns []NetConnection
	for _, line := range lines[1:] { // skip header
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		localAddr := parseHexAddr(fields[1])
		remoteAddr := parseHexAddr(fields[2])
		state := fields[3]
		if s, ok := tcpStates[state]; ok {
			state = s
		}

		var pid string
		if len(fields) >= 8 {
			// inode is at index 9, but PID requires /proc/*/fd lookup
			// which is expensive — skip for now
			pid = ""
		}

		conns = append(conns, NetConnection{
			Protocol:   protocol,
			LocalAddr:  localAddr,
			RemoteAddr: remoteAddr,
			State:      state,
			PID:        pid,
		})
	}

	return conns, nil
}

// parseHexAddr converts a hex-encoded address:port (e.g., "0100007F:1F90") to "127.0.0.1:8080".
func parseHexAddr(s string) string {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return s
	}

	hexIP := parts[0]
	hexPort := parts[1]

	if len(hexIP) != 8 {
		return s
	}

	ipBytes, err := hex.DecodeString(hexIP)
	if err != nil || len(ipBytes) != 4 {
		return s
	}

	// /proc/net/tcp stores IP in little-endian.
	ip := net.IPv4(ipBytes[3], ipBytes[2], ipBytes[1], ipBytes[0])

	var port uint16
	if _, err := fmt.Sscanf(hexPort, "%X", &port); err != nil {
		return s
	}

	return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
}
