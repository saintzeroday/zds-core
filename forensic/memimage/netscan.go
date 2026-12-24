package memimage

import (
	"fmt"
	"sort"
)

// netscan.go pool-scans the image for TCP/UDP endpoint objects and recovers each
// one's owning process and connection state — the corroboration pass for
// EDRSilencer: a silenced EDR process shows outbound TCP endpoints stuck in
// SYN_SENT (WFP blocks the connect() at ALE_AUTH_CONNECT, so the handshake never
// completes). It is a weaker, transient signal than the registry filter carve, so
// it confirms active impact rather than standing alone.
//
// The network structs (_TCP_ENDPOINT, _TCP_LISTENER, _UDP_ENDPOINT) are not in the
// kernel PDB; they come from a tcpip-derived symbol table (a Volatility netscan-*
// ISF) attached via LoadNetworkISF. Owner pointers are followed into _EPROCESS
// using the kernel symbols already loaded. Without the tcpip table the pass
// reports itself unavailable instead of guessing offsets.

// tcpStates maps the internal tcpip TCB state numbering to names (not the 1-based
// MIB numbering). 10 and 11 are unused.
var tcpStates = map[uint32]string{
	0: "CLOSED", 1: "LISTENING", 2: "SYN_SENT", 3: "SYN_RCVD", 4: "ESTABLISHED",
	5: "FIN_WAIT1", 6: "FIN_WAIT2", 7: "CLOSE_WAIT", 8: "CLOSING", 9: "LAST_ACK",
	12: "TIME_WAIT", 13: "DELETE_TCB",
}

func tcpStateName(s uint32) string {
	if n, ok := tcpStates[s]; ok {
		return n
	}
	return fmt.Sprintf("STATE_%d", s)
}

// BuildNumber reads the Windows build number from the image (the NtBuildNumber
// kernel global, whose low 16 bits carry the build). This selects the matching
// bundled netscan/services symbol table.
func (img *Image) BuildNumber() (uint32, error) {
	off, err := img.isf.Symbol("NtBuildNumber")
	if err != nil {
		return 0, err
	}
	v, err := img.readU32(img.KernelDTB, img.KernelBase+off)
	if err != nil {
		return 0, err
	}
	b := v & 0xFFFF
	if b < 2600 || b > 60000 {
		return 0, fmt.Errorf("implausible build number %d", b)
	}
	return b, nil
}

// NetEndpoint is one recovered network endpoint.
type NetEndpoint struct {
	Proto      string // "TCPv4/6" (endpoint), "TCP" (listener), "UDP"
	State      string // TCP connection state (endpoints only)
	LocalPort  uint16
	RemotePort uint16
	PID        uint64
	Process    string
	ObjectPhys uint64
}

// netOffsets are the tcpip struct offsets resolved from the auxiliary ISF.
type netOffsets struct {
	teOwner, teState, teLocalPort, teRemotePort int
	tlOwner, tlPort                             int
	ueOwner, uePort                             int
	teOK, tlOK, ueOK                            bool
}

// auxOff resolves struct.field from an ISF, reporting presence rather than error.
func auxOff(isf *ISF, s, f string) (int, bool) {
	v, err := isf.Off(s, f)
	if err != nil {
		return 0, false
	}
	return v, true
}

// firstAuxOff returns the offset of the first field name that resolves (struct
// field names drift across Windows builds; try the known aliases).
func firstAuxOff(isf *ISF, s string, fields ...string) (int, bool) {
	for _, f := range fields {
		if v, ok := auxOff(isf, s, f); ok {
			return v, true
		}
	}
	return 0, false
}

func (img *Image) loadNetOffsets() (*netOffsets, error) {
	if img.netISF == nil {
		return nil, fmt.Errorf("no tcpip symbol table loaded (LoadNetworkISF): netscan unavailable")
	}
	n := &netOffsets{}
	if o, ok := firstAuxOff(img.netISF, "_TCP_ENDPOINT", "Owner", "OwningProcess"); ok {
		s, okS := firstAuxOff(img.netISF, "_TCP_ENDPOINT", "State")
		lp, okL := firstAuxOff(img.netISF, "_TCP_ENDPOINT", "LocalPort")
		rp, okR := firstAuxOff(img.netISF, "_TCP_ENDPOINT", "RemotePort")
		if okS && okL && okR {
			n.teOwner, n.teState, n.teLocalPort, n.teRemotePort = o, s, lp, rp
			n.teOK = true
		}
	}
	if o, ok := firstAuxOff(img.netISF, "_TCP_LISTENER", "Owner", "OwningProcess"); ok {
		if p, okP := firstAuxOff(img.netISF, "_TCP_LISTENER", "Port", "LocalPort"); okP {
			n.tlOwner, n.tlPort = o, p
			n.tlOK = true
		}
	}
	if o, ok := firstAuxOff(img.netISF, "_UDP_ENDPOINT", "Owner", "OwningProcess"); ok {
		if p, okP := firstAuxOff(img.netISF, "_UDP_ENDPOINT", "Port", "LocalPort"); okP {
			n.ueOwner, n.uePort = o, p
			n.ueOK = true
		}
	}
	if !n.teOK && !n.tlOK && !n.ueOK {
		return nil, fmt.Errorf("tcpip symbol table has no usable endpoint structs: netscan unavailable")
	}
	return n, nil
}

// ScanNetEndpoints pool-scans for TCP/UDP endpoints. It parses TCP endpoints with
// the loaded symbol table when that table actually matches the build; otherwise it
// falls back to auto-discovering the Owner/State layout from the endpoint objects
// themselves, so netscan works on builds with no bundled table (no symbols needed).
// Listeners/UDP still require a symbol table (no strong auto-discovery anchor).
func (img *Image) ScanNetEndpoints() ([]NetEndpoint, error) {
	var no *netOffsets
	if img.netISF != nil {
		no, _ = img.loadNetOffsets()
	}
	var out []NetEndpoint

	// TCP endpoints: symbol-table offsets if they actually parse, else discovery.
	tcpHits := img.ScanPoolTag([4]byte{'T', 'c', 'p', 'E'})
	var tcp []NetEndpoint
	if no != nil && no.teOK {
		for _, h := range tcpHits {
			if ep, ok := img.readTCPEndpoint(no, h.ObjectOff); ok {
				tcp = append(tcp, ep)
			}
		}
	}
	if len(tcp) == 0 && len(tcpHits) > 0 {
		if oOff, sOff, ok := img.DiscoverTCPLayout(tcpHits); ok {
			for _, h := range tcpHits {
				if ep, ok := img.readTCPDiscovered(h.ObjectOff, oOff, sOff); ok {
					tcp = append(tcp, ep)
				}
			}
		}
	}
	out = append(out, tcp...)

	if no != nil && no.tlOK {
		for _, h := range img.ScanPoolTag([4]byte{'T', 'c', 'p', 'L'}) {
			if ep, ok := img.readOwnerPort(no.tlOwner, no.tlPort, h.ObjectOff, "TCP", ""); ok {
				out = append(out, ep)
			}
		}
	}
	if no != nil && no.ueOK {
		for _, h := range img.ScanPoolTag([4]byte{'U', 'd', 'p', 'A'}) {
			if ep, ok := img.readOwnerPort(no.ueOwner, no.uePort, h.ObjectOff, "UDP", ""); ok {
				out = append(out, ep)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no endpoints recovered (no matching symbol table and auto-discovery found none)")
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].PID != out[j].PID {
			return out[i].PID < out[j].PID
		}
		return out[i].LocalPort < out[j].LocalPort
	})
	return out, nil
}

// readTCPDiscovered parses a _TCP_ENDPOINT using auto-discovered Owner/State
// offsets (ports are not discovered, so they read 0 — state + owning process are
// what the EDRSilencer corroboration needs).
func (img *Image) readTCPDiscovered(objOff uint64, ownerOff, stateOff int) (NetEndpoint, bool) {
	state, err := img.readFileU32(objOff + uint64(stateOff))
	if err != nil {
		return NetEndpoint{}, false
	}
	if _, known := tcpStates[state]; !known {
		return NetEndpoint{}, false
	}
	pid, name, ok := img.ownerProcess(objOff + uint64(ownerOff))
	if !ok {
		return NetEndpoint{}, false
	}
	return NetEndpoint{
		Proto: "TCP", State: tcpStateName(state),
		PID: pid, Process: name, ObjectPhys: objOff,
	}, true
}

// readTCPEndpoint parses a _TCP_ENDPOINT at a file offset (the pooled object body).
func (img *Image) readTCPEndpoint(no *netOffsets, objOff uint64) (NetEndpoint, bool) {
	state, err := img.readFileU32(objOff + uint64(no.teState))
	if err != nil {
		return NetEndpoint{}, false
	}
	if _, known := tcpStates[state]; !known {
		return NetEndpoint{}, false // reject noise: implausible state
	}
	pid, name, ok := img.ownerProcess(objOff + uint64(no.teOwner))
	if !ok {
		return NetEndpoint{}, false
	}
	lp, _ := img.readFileU16BE(objOff + uint64(no.teLocalPort))
	rp, _ := img.readFileU16BE(objOff + uint64(no.teRemotePort))
	return NetEndpoint{
		Proto: "TCP", State: tcpStateName(state),
		LocalPort: lp, RemotePort: rp,
		PID: pid, Process: name, ObjectPhys: objOff,
	}, true
}

// readOwnerPort parses the shared owner+port shape of listeners / UDP endpoints.
func (img *Image) readOwnerPort(ownerOff, portOff int, objOff uint64, proto, state string) (NetEndpoint, bool) {
	pid, name, ok := img.ownerProcess(objOff + uint64(ownerOff))
	if !ok {
		return NetEndpoint{}, false
	}
	lp, _ := img.readFileU16BE(objOff + uint64(portOff))
	return NetEndpoint{
		Proto: proto, State: state, LocalPort: lp,
		PID: pid, Process: name, ObjectPhys: objOff,
	}, true
}

// ownerProcess reads an owner pointer (stored in the object, read in file space)
// and follows it — as a kernel virtual address — into the _EPROCESS it references,
// returning the PID and image name.
func (img *Image) ownerProcess(ownerPtrFileOff uint64) (uint64, string, bool) {
	ownerVA, err := img.readFileU64(ownerPtrFileOff)
	if err != nil {
		return 0, "", false
	}
	return img.ownerAtVA(ownerVA)
}

// ownerAtVA validates a kernel VA as an _EPROCESS and returns its PID and name.
func (img *Image) ownerAtVA(ownerVA uint64) (uint64, string, bool) {
	if ownerVA < 0xFFFF000000000000 {
		return 0, "", false // owner must be a kernel VA
	}
	pid, err := img.L.ReadVirtU64(img.KernelDTB, ownerVA+uint64(img.off.pid))
	if err != nil || pid == 0 || pid > 500000 || pid%4 != 0 {
		return 0, "", false
	}
	name := img.readName(ownerVA)
	if !isPrintableName(name) {
		return 0, "", false
	}
	return pid, name, true
}

// DiscoverTCPLayout derives the _TCP_ENDPOINT Owner and State field offsets from
// live sample objects, for builds with no matching symbol table. It votes across
// the sampled endpoints: the Owner offset is the 8-aligned slot that resolves to a
// valid _EPROCESS in the most samples; the State offset is the 4-aligned slot that
// holds a valid TCP-state enum value across those same samples with real variety.
// Returns ok=false unless both win by a strong majority — better no netscan than a
// guessed layout.
func (img *Image) DiscoverTCPLayout(hits []PoolHit) (ownerOff, stateOff int, ok bool) {
	const window = 0x400
	var samples [][]byte
	for _, h := range hits {
		if b, err := img.L.readAt(h.ObjectOff, window); err == nil {
			samples = append(samples, b)
		}
	}
	if len(samples) < 8 {
		return 0, 0, false
	}
	// Owner: most-voted 8-aligned slot resolving to a valid _EPROCESS.
	bestOwner, ownerVotes := -1, 0
	for o := 0; o+8 <= window; o += 8 {
		votes := 0
		for _, b := range samples {
			if _, _, okp := img.ownerAtVA(le64(b[o:])); okp {
				votes++
			}
		}
		if votes > ownerVotes {
			bestOwner, ownerVotes = o, votes
		}
	}
	// Require the owner slot to resolve in a clear majority of samples.
	if bestOwner < 0 || ownerVotes*2 < len(samples) {
		return 0, 0, false
	}
	// Keep only samples with a valid owner at bestOwner — genuine endpoints.
	var valid [][]byte
	for _, b := range samples {
		if _, _, okp := img.ownerAtVA(le64(b[bestOwner:])); okp {
			valid = append(valid, b)
		}
	}
	// State: 4-aligned slot whose value is a known TCP state in every valid sample,
	// with at least two distinct states seen (rejecting all-zero/constant slots).
	bestState := -1
	for s := 0; s+4 <= window; s += 4 {
		seen := map[uint32]bool{}
		allValid := true
		for _, b := range valid {
			v := le32(b[s:])
			if _, known := tcpStates[v]; !known {
				allValid = false
				break
			}
			seen[v] = true
		}
		if allValid && len(seen) >= 2 {
			bestState = s
			break
		}
	}
	if bestState < 0 {
		return 0, 0, false
	}
	return bestOwner, bestState, true
}

// --- file-space read helpers (object bodies live at file offsets) -----------

func (img *Image) readFileU64(off uint64) (uint64, error) {
	b, err := img.L.readAt(off, 8)
	if err != nil {
		return 0, err
	}
	return le64(b), nil
}

func (img *Image) readFileU32(off uint64) (uint32, error) {
	b, err := img.L.readAt(off, 4)
	if err != nil {
		return 0, err
	}
	return le32(b), nil
}

// readFileU16BE reads a big-endian (network-order) uint16 — TCP/UDP ports.
func (img *Image) readFileU16BE(off uint64) (uint16, error) {
	b, err := img.L.readAt(off, 2)
	if err != nil {
		return 0, err
	}
	return uint16(b[0])<<8 | uint16(b[1]), nil
}
