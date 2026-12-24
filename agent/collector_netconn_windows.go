//go:build windows

package agent

import (
	"fmt"
	"net"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// iphlpapiNetReader reads active connections via the IP Helper API. Unlike the
// Linux /proc/net reader, GetExtendedTcpTable/GetExtendedUdpTable attribute each
// connection to its owning PID, so connections here carry process ownership.
//
// Scope: IPv4 (AF_INET) TCP and UDP. IPv6 uses a different table class and row
// layout (16-byte addresses) and is a deliberate follow-up, not silently mixed
// in — see the Windows rollout plan.
type iphlpapiNetReader struct{}

func defaultNetConnReader() NetConnReader {
	return &iphlpapiNetReader{}
}

var (
	modIPHlpAPI            = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCPTab  = modIPHlpAPI.NewProc("GetExtendedTcpTable")
	procGetExtendedUDPTab  = modIPHlpAPI.NewProc("GetExtendedUdpTable")
)

const (
	afInet              = 2 // AF_INET
	tcpTableOwnerPIDAll = 5 // TCP_TABLE_OWNER_PID_ALL
	udpTableOwnerPID    = 1 // UDP_TABLE_OWNER_PID
)

// mibTCPRowOwnerPID mirrors MIB_TCPROW_OWNER_PID. All fields are DWORDs; the
// address fields are IPv4 in network byte order and the port fields hold the
// port in network byte order in their low 16 bits.
type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

// mibUDPRowOwnerPID mirrors MIB_UDPROW_OWNER_PID (UDP is connectionless, so it
// has no remote endpoint or state).
type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

func (r *iphlpapiNetReader) ReadConnections() ([]NetConnection, error) {
	conns := make([]NetConnection, 0)

	tcp, err := readTCPTable()
	if err != nil {
		return nil, err
	}
	conns = append(conns, tcp...)

	udp, err := readUDPTable()
	if err != nil {
		return nil, err
	}
	conns = append(conns, udp...)

	return conns, nil
}

func readTCPTable() ([]NetConnection, error) {
	buf, err := queryTable(procGetExtendedTCPTab, tcpTableOwnerPIDAll)
	if err != nil {
		return nil, fmt.Errorf("GetExtendedTcpTable: %w", err)
	}
	if len(buf) < 4 {
		return nil, nil
	}

	n := *(*uint32)(unsafe.Pointer(&buf[0]))
	if n == 0 {
		return nil, nil
	}
	rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), int(n))

	conns := make([]NetConnection, 0, n)
	for i := range rows {
		row := rows[i]
		state := winTCPStates[row.State]
		conns = append(conns, NetConnection{
			Protocol:   "tcp",
			LocalAddr:  net.JoinHostPort(ipv4(row.LocalAddr), strconv.Itoa(int(decodePort(row.LocalPort)))),
			RemoteAddr: net.JoinHostPort(ipv4(row.RemoteAddr), strconv.Itoa(int(decodePort(row.RemotePort)))),
			State:      state,
			PID:        strconv.FormatUint(uint64(row.OwningPID), 10),
		})
	}
	return conns, nil
}

func readUDPTable() ([]NetConnection, error) {
	buf, err := queryTable(procGetExtendedUDPTab, udpTableOwnerPID)
	if err != nil {
		return nil, fmt.Errorf("GetExtendedUdpTable: %w", err)
	}
	if len(buf) < 4 {
		return nil, nil
	}

	n := *(*uint32)(unsafe.Pointer(&buf[0]))
	if n == 0 {
		return nil, nil
	}
	rows := unsafe.Slice((*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[4])), int(n))

	conns := make([]NetConnection, 0, n)
	for i := range rows {
		row := rows[i]
		conns = append(conns, NetConnection{
			Protocol:  "udp",
			LocalAddr: net.JoinHostPort(ipv4(row.LocalAddr), strconv.Itoa(int(decodePort(row.LocalPort)))),
			PID:       strconv.FormatUint(uint64(row.OwningPID), 10),
		})
	}
	return conns, nil
}

// queryTable calls a GetExtended*Table function twice: once with a nil buffer to
// learn the required size, then with a buffer of that size. The size can grow
// between the two calls (connections open/close constantly), so it loops a few
// times on ERROR_INSUFFICIENT_BUFFER before giving up.
func queryTable(proc *windows.LazyProc, tableClass uintptr) ([]byte, error) {
	const errInsufficientBuffer = 122 // ERROR_INSUFFICIENT_BUFFER
	var size uint32

	for attempts := 0; attempts < 5; attempts++ {
		var first uintptr
		if size > 0 {
			buf := make([]byte, size)
			first = uintptr(unsafe.Pointer(&buf[0]))
			ret, _, _ := proc.Call(first, uintptr(unsafe.Pointer(&size)), 0, afInet, tableClass, 0)
			switch ret {
			case 0: // NO_ERROR
				return buf, nil
			case errInsufficientBuffer:
				continue // grew; retry with the new size
			default:
				return nil, fmt.Errorf("table query failed: %d", ret)
			}
		}
		// Sizing call: nil buffer, expect ERROR_INSUFFICIENT_BUFFER with size set.
		ret, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tableClass, 0)
		if ret == 0 {
			return nil, nil // no entries
		}
		if ret != errInsufficientBuffer {
			return nil, fmt.Errorf("table sizing failed: %d", ret)
		}
	}
	return nil, fmt.Errorf("table size kept growing after retries")
}
