package memimage

import (
	"fmt"
)

// offsets caches the struct member offsets this engine needs, resolved once from
// the ISF so the hot paths are plain integer math.
type offsets struct {
	psActiveHead uint64 // PsActiveProcessHead, offset from kernel base
	pid          int    // _EPROCESS.UniqueProcessId
	ppid         int    // _EPROCESS.InheritedFromUniqueProcessId
	links        int    // _EPROCESS.ActiveProcessLinks (LIST_ENTRY)
	name         int    // _EPROCESS.ImageFileName (UCHAR[15])
	dtb          int    // _EPROCESS.Pcb.DirectoryTableBase
	peb          int    // _EPROCESS.Peb
	vadRoot      int    // _EPROCESS.VadRoot
	threadHead   int    // _EPROCESS.ThreadListHead

	// user-space module walk (_PEB / _PEB_LDR_DATA / _LDR_DATA_TABLE_ENTRY)
	pebLdr     int // _PEB.Ldr
	inLoad     int // _PEB_LDR_DATA.InLoadOrderModuleList
	inMem      int // _PEB_LDR_DATA.InMemoryOrderModuleList
	inInit     int // _PEB_LDR_DATA.InInitializationOrderModuleList
	ldrInLoad  int // _LDR_DATA_TABLE_ENTRY.InLoadOrderLinks
	ldrInMem   int // _LDR_DATA_TABLE_ENTRY.InMemoryOrderLinks
	ldrInInit  int // _LDR_DATA_TABLE_ENTRY.InInitializationOrderLinks
	ldrDllBase int // _LDR_DATA_TABLE_ENTRY.DllBase
	ldrSize    int // _LDR_DATA_TABLE_ENTRY.SizeOfImage
	ldrFull    int // _LDR_DATA_TABLE_ENTRY.FullDllName (_UNICODE_STRING)
	ldrBase    int // _LDR_DATA_TABLE_ENTRY.BaseDllName (_UNICODE_STRING)
	usLen      int // _UNICODE_STRING.Length
	usBuf      int // _UNICODE_STRING.Buffer

	// VAD -> backing file name
	vadSubsection int // _MMVAD.Subsection
	subControlA   int // _SUBSECTION.ControlArea
	caFilePointer int // _CONTROL_AREA.FilePointer (_EX_FAST_REF)
	foFileName    int // _FILE_OBJECT.FileName (_UNICODE_STRING)
}

func loadOffsets(isf *ISF) (*offsets, error) {
	o := &offsets{}
	var err error
	get := func(s, f string) int {
		if err != nil {
			return 0
		}
		var v int
		v, err = isf.Off(s, f)
		return v
	}
	o.psActiveHead, err = isf.Symbol("PsActiveProcessHead")
	if err != nil {
		return nil, err
	}
	o.pid = get("_EPROCESS", "UniqueProcessId")
	o.ppid = get("_EPROCESS", "InheritedFromUniqueProcessId")
	o.links = get("_EPROCESS", "ActiveProcessLinks")
	o.name = get("_EPROCESS", "ImageFileName")
	o.peb = get("_EPROCESS", "Peb")
	o.vadRoot = get("_EPROCESS", "VadRoot")
	o.threadHead = get("_EPROCESS", "ThreadListHead")
	pcb := get("_EPROCESS", "Pcb")
	dtbInKproc := get("_KPROCESS", "DirectoryTableBase")
	o.dtb = pcb + dtbInKproc

	o.pebLdr = get("_PEB", "Ldr")
	o.inLoad = get("_PEB_LDR_DATA", "InLoadOrderModuleList")
	o.inMem = get("_PEB_LDR_DATA", "InMemoryOrderModuleList")
	o.inInit = get("_PEB_LDR_DATA", "InInitializationOrderModuleList")
	o.ldrInLoad = get("_LDR_DATA_TABLE_ENTRY", "InLoadOrderLinks")
	o.ldrInMem = get("_LDR_DATA_TABLE_ENTRY", "InMemoryOrderLinks")
	o.ldrInInit = get("_LDR_DATA_TABLE_ENTRY", "InInitializationOrderLinks")
	o.ldrDllBase = get("_LDR_DATA_TABLE_ENTRY", "DllBase")
	o.ldrSize = get("_LDR_DATA_TABLE_ENTRY", "SizeOfImage")
	o.ldrFull = get("_LDR_DATA_TABLE_ENTRY", "FullDllName")
	o.ldrBase = get("_LDR_DATA_TABLE_ENTRY", "BaseDllName")
	o.usLen = get("_UNICODE_STRING", "Length")
	o.usBuf = get("_UNICODE_STRING", "Buffer")

	o.vadSubsection = get("_MMVAD", "Subsection")
	o.subControlA = get("_SUBSECTION", "ControlArea")
	o.caFilePointer = get("_CONTROL_AREA", "FilePointer")
	o.foFileName = get("_FILE_OBJECT", "FileName")

	if err != nil {
		return nil, err
	}
	return o, nil
}

// Process is one enumerated process.
type Process struct {
	PID     uint64
	PPID    uint64
	Name    string
	EprocVA uint64
	DTB     uint64 // this process's user address space CR3
	PebVA   uint64
	VadRoot uint64
}

// Image ties a physical layer to resolved symbols and the kernel address space.
type Image struct {
	L          *Layer
	isf        *ISF
	off        *offsets
	regOff     *regOffsets // registry offsets, loaded lazily
	netISF     *ISF        // auxiliary tcpip symbol table for netscan (optional)
	svcISF     *ISF        // auxiliary services symbol table for svcscan (optional)
	KernelDTB  uint64
	KernelBase uint64
}

// LoadNetworkISF attaches a tcpip-derived symbol table (a Volatility netscan-*
// ISF) so ScanNetEndpoints can resolve the network struct offsets. Optional; the
// netscan pass degrades gracefully when it is absent.
func (img *Image) LoadNetworkISF(path string) error {
	isf, err := LoadISF(path)
	if err != nil {
		return err
	}
	img.netISF = isf
	return nil
}

// LoadServicesISF attaches a services symbol table (a Volatility services-* ISF)
// so ScanServices can resolve the service-record struct offsets. Optional.
func (img *Image) LoadServicesISF(path string) error {
	isf, err := LoadISF(path)
	if err != nil {
		return err
	}
	img.svcISF = isf
	return nil
}

// Open bootstraps an image: find the DTB (low stub), then the kernel base
// (self-validated against the process list). No external tool, no hardcoded
// build offsets. dtbOverride / kbaseOverride (0 = auto) allow forcing values.
func Open(imagePath, isfPath string, dtbOverride, kbaseOverride uint64) (*Image, error) {
	l, err := OpenLayer(imagePath)
	if err != nil {
		return nil, err
	}
	isf, err := LoadISF(isfPath)
	if err != nil {
		l.Close()
		return nil, err
	}
	off, err := loadOffsets(isf)
	if err != nil {
		l.Close()
		return nil, err
	}
	img := &Image{L: l, isf: isf, off: off}

	img.KernelDTB = dtbOverride
	if img.KernelDTB == 0 {
		img.KernelDTB, err = l.FindDTB()
		if err != nil {
			if l.dtbHint != 0 {
				img.KernelDTB = l.dtbHint // crash-dump header DirectoryTableBase
			} else {
				l.Close()
				return nil, err
			}
		}
	}

	img.KernelBase = kbaseOverride
	if img.KernelBase != 0 {
		if !img.validateKernelBase(img.KernelBase) {
			l.Close()
			return nil, fmt.Errorf("supplied kernel base %#x does not validate", kbaseOverride)
		}
	} else {
		img.KernelBase, err = img.findKernelBase()
		if err != nil {
			l.Close()
			return nil, err
		}
	}
	return img, nil
}

func (img *Image) Close() error { return img.L.Close() }

// findKernelBase scans 2 MiB-aligned kernel virtual space for the ntoskrnl PE and
// accepts the first candidate whose PsActiveProcessHead yields a sane process
// list. Kernel base is 2 MiB-aligned under KASLR, so this is a bounded walk over
// present pages, not a byte scan.
func (img *Image) findKernelBase() (uint64, error) {
	const (
		start = 0xFFFFF80000000000
		end   = 0xFFFFF81000000000
		step  = 0x200000
	)
	for va := uint64(start); va < end; va += step {
		b, err := img.L.ReadVirt(img.KernelDTB, va, 2)
		if err != nil {
			continue // not present
		}
		if b[0] != 'M' || b[1] != 'Z' {
			continue
		}
		if img.validateKernelBase(va) {
			return va, nil
		}
	}
	return 0, fmt.Errorf("kernel base not found in kernel VA scan")
}

// validateKernelBase checks that treating cand as the kernel base makes
// PsActiveProcessHead point at a plausible first process.
func (img *Image) validateKernelBase(cand uint64) bool {
	headVA := cand + img.off.psActiveHead
	flink, err := img.L.ReadVirtU64(img.KernelDTB, headVA)
	if err != nil || flink == 0 {
		return false
	}
	eproc := flink - uint64(img.off.links)
	pid, err := img.L.ReadVirtU64(img.KernelDTB, eproc+uint64(img.off.pid))
	if err != nil {
		return false
	}
	if pid == 0 || pid > 500000 || pid%4 != 0 {
		return false
	}
	name := img.readName(eproc)
	return isPrintableName(name)
}

// readName reads the 15-byte ImageFileName of an EPROCESS (kernel space).
func (img *Image) readName(eprocVA uint64) string {
	b, err := img.L.ReadVirt(img.KernelDTB, eprocVA+uint64(img.off.name), 15)
	if err != nil {
		return ""
	}
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	return string(b[:n])
}

// Processes walks the circular ActiveProcessLinks list from PsActiveProcessHead.
func (img *Image) Processes() ([]Process, error) {
	procs, err := img.ProcessesChecked()
	if len(procs) > 0 {
		return procs, nil
	} // retain historical partial-list behavior
	return procs, err
}

// ProcessesChecked returns usable records together with coverage errors from
// incomplete or corrupt lists. Analysis must not equate a partial list to clean.
func (img *Image) ProcessesChecked() ([]Process, error) {
	headVA := img.KernelBase + img.off.psActiveHead
	if headVA < img.KernelBase {
		return nil, fmt.Errorf("process list head address overflows")
	}
	var procs []Process
	seen := map[uint64]bool{}
	curr, err := img.L.ReadVirtU64(img.KernelDTB, headVA)
	if err != nil {
		return nil, fmt.Errorf("read list head: %w", err)
	}
	var coverageErr error
	invalid := 0
	for curr != headVA {
		if curr == 0 || img.off.links < 0 || curr < uint64(img.off.links) {
			coverageErr = fmt.Errorf("invalid process list pointer")
			break
		}
		if seen[curr] {
			coverageErr = fmt.Errorf("process list cycle misses head")
			break
		}
		if len(seen) >= 100000 {
			coverageErr = fmt.Errorf("process list node limit reached")
			break
		}
		seen[curr] = true
		eproc := curr - uint64(img.off.links)

		readFailed := false
		read := func(off int) uint64 {
			addr := eproc + uint64(off)
			if off < 0 || addr < eproc {
				readFailed = true
				return 0
			}
			v, err := img.L.ReadVirtU64(img.KernelDTB, addr)
			if err != nil {
				readFailed = true
			}
			return v
		}
		pid := read(img.off.pid)
		ppid := read(img.off.ppid)
		dtb := read(img.off.dtb)
		peb := read(img.off.peb)
		name := img.readName(eproc)

		if !readFailed && pid <= 500000 && isPrintableName(name) {
			procs = append(procs, Process{
				PID:     pid,
				PPID:    ppid,
				Name:    name,
				EprocVA: eproc,
				DTB:     dtb & pteFrameMask,
				PebVA:   peb,
				VadRoot: eproc + uint64(img.off.vadRoot),
			})
		} else {
			invalid++
		}
		next, err := img.L.ReadVirtU64(img.KernelDTB, curr)
		if err != nil {
			coverageErr = fmt.Errorf("read process list link: %w", err)
			break
		}
		curr = next
	}
	if len(procs) == 0 {
		return nil, fmt.Errorf("no processes enumerated")
	}
	if invalid > 0 {
		return procs, fmt.Errorf("process enumeration incomplete: %d unreadable or invalid records; traversal error: %v", invalid, coverageErr)
	}
	if coverageErr != nil {
		return procs, coverageErr
	}
	return procs, nil
}

// FindProcesses returns processes whose name case-insensitively equals any of
// the given names.
func (img *Image) FindProcesses(names ...string) ([]Process, error) {
	all, err := img.Processes()
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[toLowerASCII(n)] = true
	}
	var out []Process
	for _, p := range all {
		if want[toLowerASCII(p.Name)] {
			out = append(out, p)
		}
	}
	return out, nil
}

func isPrintableName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func toLowerASCII(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 32
		}
	}
	return string(b)
}
