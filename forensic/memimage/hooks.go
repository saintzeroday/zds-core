package memimage

import "fmt"

// ntdll syscall-stub inspection. A clean x64 Nt* stub begins with
//
//	4C 8B D1        mov r10, rcx
//	B8 <ssn> 00 00  mov eax, <syscall number>
//
// A userland EDR (or SylantStrike, or a beacon's own hooks) replaces the head
// with an inline detour: E9/E8 rel32, EB rel8, FF25 [rip], or 68<addr>C3
// push/ret. Finding such a detour whose target lands in a specific module names
// the hooking DLL — the direct answer to "what is hooking this process".
//
// Sensitive functions an EDR / injector cares about most:
var sensitiveNtFuncs = []string{
	"NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtReadVirtualMemory",
	"NtAllocateVirtualMemory", "NtCreateThreadEx", "NtQueueApcThread",
	"NtMapViewOfSection", "NtOpenProcess", "NtResumeThread", "NtSetContextThread",
}

// HookState classifies a stub.
type HookState int

const (
	StubClean   HookState = iota // canonical mov r10,rcx; mov eax,ssn
	StubHooked                   // inline detour at the head
	StubUnknown                  // could not read / unrecognized
)

func (h HookState) String() string {
	switch h {
	case StubClean:
		return "clean"
	case StubHooked:
		return "HOOKED"
	default:
		return "unknown"
	}
}

// StubReport is one inspected function.
type StubReport struct {
	Func       string
	VA         uint64
	State      HookState
	FirstBytes []byte
	Target     uint64 // resolved detour target when computable
	TargetMod  string // module owning Target, if identifiable
}

// classifyStub inspects the first bytes of a function prologue.
func classifyStub(b []byte, va uint64) (HookState, uint64) {
	if len(b) < 5 {
		return StubUnknown, 0
	}
	// Clean x64 syscall stub: 4C 8B D1 B8 ...
	if b[0] == 0x4C && b[1] == 0x8B && b[2] == 0xD1 && b[3] == 0xB8 {
		return StubClean, 0
	}
	switch {
	case b[0] == 0xE9: // jmp rel32
		rel := int32(le32(b[1:5]))
		return StubHooked, va + 5 + uint64(int64(rel))
	case b[0] == 0xE8: // call rel32
		rel := int32(le32(b[1:5]))
		return StubHooked, va + 5 + uint64(int64(rel))
	case b[0] == 0xEB: // jmp rel8
		rel := int8(b[1])
		return StubHooked, va + 2 + uint64(int64(rel))
	case b[0] == 0xFF && b[1] == 0x25: // jmp [rip+rel32]
		return StubHooked, 0 // target is behind an indirect pointer; flag only
	case b[0] == 0x68 && len(b) >= 6 && b[5] == 0xC3: // push imm32; ret
		return StubHooked, uint64(le32(b[1:5]))
	}
	return StubUnknown, 0
}

// FindModule returns the module named name (case-insensitive) in process p, or
// ok=false. Uses the resident module list.
func (img *Image) FindModule(p Process, name string) (Module, bool) {
	for _, m := range img.Modules(p) {
		if toLowerASCII(m.BaseName) == toLowerASCII(name) {
			return m, true
		}
	}
	return Module{}, false
}

// NtdllBase locates ntdll's base+size from any process whose module list is
// resident (ntdll maps at the same VA in every process for a given boot, so this
// value is reusable for processes whose own PEB is paged out).
func (img *Image) NtdllBase() (base, size uint64, err error) {
	procs, err := img.Processes()
	if err != nil {
		return 0, 0, err
	}
	for _, p := range procs {
		if m, ok := img.FindModule(p, "ntdll.dll"); ok {
			return m.Base, m.Size, nil
		}
	}
	return 0, 0, fmt.Errorf("ntdll.dll not found in any resident module list")
}

// exportVAs parses ntdll's PE export table (read from the given address space)
// and returns VAs for the requested export names.
func (img *Image) exportVAs(dtb, ntdllBase uint64, names []string) (map[string]uint64, error) {
	hdr, err := img.L.ReadVirt(dtb, ntdllBase, 0x400)
	if err != nil {
		return nil, fmt.Errorf("read PE header: %w", err)
	}
	if len(hdr) < 0x40 || hdr[0] != 'M' || hdr[1] != 'Z' {
		return nil, fmt.Errorf("no MZ at ntdll base")
	}
	peOff := uint64(le32(hdr[0x3C:]))
	// Optional header magic at peOff+0x18 must be 0x20b (PE32+).
	oh, err := img.L.ReadVirt(dtb, ntdllBase+peOff, 0x108)
	if err != nil {
		return nil, err
	}
	// Data directory[0] (export) sits at optional-header offset 0x70 for PE32+.
	expRVA := uint64(le32(oh[0x18+0x70:]))
	if expRVA == 0 {
		return nil, fmt.Errorf("no export directory")
	}
	exp, err := img.L.ReadVirt(dtb, ntdllBase+expRVA, 40)
	if err != nil {
		return nil, err
	}
	numNames := uint64(le32(exp[24:]))
	addrRVA := uint64(le32(exp[28:]))    // AddressOfFunctions
	namesRVA := uint64(le32(exp[32:]))   // AddressOfNames
	ordinalRVA := uint64(le32(exp[36:])) // AddressOfNameOrdinals

	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	out := map[string]uint64{}
	for i := uint64(0); i < numNames && len(out) < len(names); i++ {
		nameRVA, err := img.L.ReadVirtU64Trunc(dtb, ntdllBase+namesRVA+i*4, 4)
		if err != nil {
			continue
		}
		fname := img.readCStr(dtb, ntdllBase+nameRVA, 64)
		if !want[fname] {
			continue
		}
		ord, err := img.L.ReadVirtU64Trunc(dtb, ntdllBase+ordinalRVA+i*2, 2)
		if err != nil {
			continue
		}
		funcRVA, err := img.L.ReadVirtU64Trunc(dtb, ntdllBase+addrRVA+ord*4, 4)
		if err != nil {
			continue
		}
		out[fname] = ntdllBase + funcRVA
	}
	return out, nil
}

// readCStr reads an ASCII C-string of at most max bytes.
func (img *Image) readCStr(dtb, va uint64, max int) string {
	b, err := img.L.ReadVirt(dtb, va, max)
	if err != nil {
		return ""
	}
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	return string(b[:n])
}

// InspectNtdllHooks reads the sensitive ntdll stubs in process p and classifies
// each. p's ntdll code pages must be resident (they usually are even when the
// heap is paged). moduleOf, if non-nil, names the module owning a detour target.
func (img *Image) InspectNtdllHooks(p Process, ntdllBase uint64) ([]StubReport, error) {
	vas, err := img.exportVAs(p.DTB, ntdllBase, sensitiveNtFuncs)
	if err != nil {
		return nil, err
	}
	var reports []StubReport
	for _, fn := range sensitiveNtFuncs {
		va, ok := vas[fn]
		if !ok {
			continue
		}
		b, err := img.L.ReadVirt(p.DTB, va, 16)
		if err != nil {
			reports = append(reports, StubReport{Func: fn, VA: va, State: StubUnknown})
			continue
		}
		state, target := classifyStub(b, va)
		reports = append(reports, StubReport{
			Func: fn, VA: va, State: state, FirstBytes: b[:8], Target: target,
			TargetMod: img.moduleContaining(p, target),
		})
	}
	return reports, nil
}

// moduleContaining names the module whose image range contains va (0 if none).
func (img *Image) moduleContaining(p Process, va uint64) string {
	if va == 0 {
		return ""
	}
	for _, m := range img.Modules(p) {
		if va >= m.Base && va < m.Base+m.Size {
			return m.BaseName
		}
	}
	return ""
}
