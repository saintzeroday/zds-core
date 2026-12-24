package memimage

import (
	"fmt"
	"sort"
)

// svcscan.go recovers the Windows service table by scanning services.exe memory
// for the "serH" service-record tag, then reading each _SERVICE_RECORD. For the
// EDRSilencer walkthrough its job is small but specific: locate the svchost.exe
// PID hosting the BFE (Base Filtering Engine) service — the process whose memory
// holds the live WFP filter state — so an analyst can pivot from the registry
// finding to the running enforcer.
//
// _SERVICE_HEADER / _SERVICE_RECORD are not in the kernel PDB; they come from a
// services symbol table (a Volatility services-* ISF) attached via
// LoadServicesISF. Without it this pass reports itself unavailable.

// service state / type values (Win32 service constants).
var serviceStates = map[uint32]string{
	1: "STOPPED", 2: "START_PENDING", 3: "STOP_PENDING", 4: "RUNNING",
	5: "CONTINUE_PENDING", 6: "PAUSE_PENDING", 7: "PAUSED",
}

func serviceStateName(s uint32) string {
	if n, ok := serviceStates[s]; ok {
		return n
	}
	return fmt.Sprintf("STATE_%d", s)
}

// Service is one recovered service record.
type Service struct {
	Name        string
	DisplayName string
	State       string
	Type        uint32
	PID         uint64 // hosting process (0 if not a running process service)
	BinaryPath  string
}

// svcOffsets are the service struct offsets resolved from the auxiliary ISF.
type svcOffsets struct {
	hdrRecord int // _SERVICE_HEADER.ServiceRecord (pointer)

	recName    int // _SERVICE_RECORD.ServiceName (pointer, wchar*)
	recDisplay int // _SERVICE_RECORD.DisplayName (pointer, wchar*)
	recState   int // _SERVICE_RECORD.State
	recType    int // _SERVICE_RECORD.Type
	recProcess int // _SERVICE_RECORD.ServiceProcess (pointer, _SERVICE_PROCESS*)

	spPID    int // _SERVICE_PROCESS.ProcessId
	spBinary int // _SERVICE_PROCESS.BinaryPath (pointer, wchar*)

	ok bool
}

func (img *Image) loadSvcOffsets() (*svcOffsets, error) {
	if img.svcISF == nil {
		return nil, fmt.Errorf("no services symbol table loaded (LoadServicesISF): svcscan unavailable")
	}
	s := &svcOffsets{}
	var missing bool
	req := func(st, f string, aliases ...string) int {
		v, ok := firstAuxOff(img.svcISF, st, append([]string{f}, aliases...)...)
		if !ok {
			missing = true
		}
		return v
	}
	s.hdrRecord = req("_SERVICE_HEADER", "ServiceRecord")
	s.recName = req("_SERVICE_RECORD", "ServiceName")
	s.recDisplay = req("_SERVICE_RECORD", "DisplayName")
	s.recState = req("_SERVICE_RECORD", "State")
	s.recType = req("_SERVICE_RECORD", "Type")
	s.recProcess = req("_SERVICE_RECORD", "ServiceProcess")
	s.spPID = req("_SERVICE_PROCESS", "ProcessId")
	s.spBinary = req("_SERVICE_PROCESS", "BinaryPath")
	if missing {
		return nil, fmt.Errorf("services symbol table missing required fields: svcscan unavailable")
	}
	s.ok = true
	return s, nil
}

// ScanServices recovers the service table from services.exe. Requires a services ISF.
func (img *Image) ScanServices() ([]Service, error) {
	so, err := img.loadSvcOffsets()
	if err != nil {
		return nil, err
	}
	procs, err := img.FindProcesses("services.exe")
	if err != nil || len(procs) == 0 {
		return nil, fmt.Errorf("services.exe not found: %v", err)
	}
	svc := procs[0]

	seenRec := map[uint64]bool{}
	byName := map[string]Service{}
	tag := []byte{'s', 'e', 'r', 'H'}
	for _, v := range img.Vads(svc) {
		for _, hitVA := range img.scanVirtTag(svc.DTB, v.Start, v.End, tag) {
			recPtr, err := img.L.ReadVirtU64(svc.DTB, hitVA+uint64(so.hdrRecord))
			if err != nil || recPtr == 0 || seenRec[recPtr] {
				continue
			}
			seenRec[recPtr] = true
			if s, ok := img.readServiceRecord(so, svc.DTB, recPtr); ok && s.Name != "" {
				byName[toLowerASCII(s.Name)] = s
			}
		}
	}
	out := make([]Service, 0, len(byName))
	for _, s := range byName {
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// FindServiceHostPID returns the hosting PID of the named service (e.g. "BFE").
func (img *Image) FindServiceHostPID(name string) (uint64, error) {
	svcs, err := img.ScanServices()
	if err != nil {
		return 0, err
	}
	for _, s := range svcs {
		if equalFold(s.Name, name) {
			if s.PID == 0 {
				return 0, fmt.Errorf("service %s found but not hosted in a running process", name)
			}
			return s.PID, nil
		}
	}
	return 0, fmt.Errorf("service %s not found", name)
}

func (img *Image) readServiceRecord(so *svcOffsets, dtb, recVA uint64) (Service, bool) {
	s := Service{
		Name:        img.readCStringUTF16(dtb, ptrOrZero(img, dtb, recVA+uint64(so.recName)), 256),
		DisplayName: img.readCStringUTF16(dtb, ptrOrZero(img, dtb, recVA+uint64(so.recDisplay)), 256),
	}
	if st, err := img.readU32(dtb, recVA+uint64(so.recState)); err == nil {
		s.State = serviceStateName(st)
	}
	if ty, err := img.readU32(dtb, recVA+uint64(so.recType)); err == nil {
		s.Type = ty
	}
	// ServiceProcess is present only for running process-hosted services.
	if spVA, err := img.L.ReadVirtU64(dtb, recVA+uint64(so.recProcess)); err == nil && spVA != 0 {
		if pid, err := img.readU32(dtb, spVA+uint64(so.spPID)); err == nil {
			s.PID = uint64(pid)
		}
		s.BinaryPath = img.readCStringUTF16(dtb, ptrOrZero(img, dtb, spVA+uint64(so.spBinary)), 512)
	}
	return s, true
}

// ptrOrZero reads a pointer field, returning 0 on error.
func ptrOrZero(img *Image, dtb, va uint64) uint64 {
	p, err := img.L.ReadVirtU64(dtb, va)
	if err != nil {
		return 0
	}
	return p
}

// scanVirtTag scans a process virtual range [start,end) for a tag, returning the
// virtual addresses of matches. It reads a page at a time: ReadVirt fails a whole
// read if any page in it is paged out, so scanning page-granular means a single
// non-resident page only costs that page, not the surrounding megabyte (where the
// service records actually live). A tag straddling a page boundary is caught by
// carrying the previous page's trailing bytes. Bounded so a huge VAD can't run away.
func (img *Image) scanVirtTag(dtb, start, end uint64, tag []byte) []uint64 {
	const maxRange = 1 << 30 // 1 GiB
	if end <= start {
		return nil
	}
	if end-start > maxRange {
		end = start + maxRange
	}
	tail := len(tag) - 1
	var hits []uint64
	var carry []byte // last `tail` bytes of the previous resident page
	var carryVA uint64
	for va := start; va < end; va += 0x1000 {
		page, err := img.L.ReadVirt(dtb, va, 0x1000)
		if err != nil {
			carry = nil
			continue
		}
		// Straddle: a tag split across the previous page's tail and this page's head.
		if carry != nil {
			comb := append(append([]byte{}, carry...), page[:tail]...)
			if i := indexBytes(comb, tag); i >= 0 {
				hits = append(hits, carryVA+0x1000-uint64(len(carry))+uint64(i))
			}
		}
		for off := 0; ; {
			i := indexBytes(page[off:], tag)
			if i < 0 {
				break
			}
			hits = append(hits, va+uint64(off+i))
			off += i + 1
		}
		carry = page[0x1000-tail:]
		carryVA = va
	}
	return hits
}

// readCStringUTF16 reads a null-terminated UTF-16LE string from a process space.
// Service names, display names, and binary paths are ASCII in practice; a decoded
// run with non-printable/non-ASCII content means the pointer was not a real string
// (e.g. a driver service with no hosting-process BinaryPath), so it is rejected
// rather than printed as mojibake.
func (img *Image) readCStringUTF16(dtb, va uint64, maxChars int) string {
	if va == 0 {
		return ""
	}
	raw, err := img.L.ReadVirt(dtb, va, maxChars*2)
	if err != nil {
		// Try a shorter read in case the tail is not resident.
		raw, err = img.L.ReadVirt(dtb, va, 64)
		if err != nil {
			return ""
		}
	}
	s := utf16leToString(raw)
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return "" // not a genuine ASCII string
		}
	}
	return s
}

// indexBytes is a tiny bytes.Index without importing bytes in every file.
func indexBytes(hay, needle []byte) int {
	if len(needle) == 0 || len(hay) < len(needle) {
		return -1
	}
	for i := 0; i+len(needle) <= len(hay); i++ {
		if hay[i] == needle[0] {
			match := true
			for j := 1; j < len(needle); j++ {
				if hay[i+j] != needle[j] {
					match = false
					break
				}
			}
			if match {
				return i
			}
		}
	}
	return -1
}
