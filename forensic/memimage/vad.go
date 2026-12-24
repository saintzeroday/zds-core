package memimage

import (
	"errors"
	"fmt"
)

// VAD (Virtual Address Descriptor) tree walk and malfind-style injected-region
// detection. VAD nodes live in kernel space (resident), so this sees a process's
// memory map even when its user heap / PEB is paged out of the capture — the case
// for the injected notepad here. An executable+writable PRIVATE region with no
// backing image is the signature of reflectively-injected shellcode / a beacon.

// vadOffsets are the _MMVAD_SHORT layout fields (resolved from ISF).
type vadOffsets struct {
	root                         int // _EPROCESS.VadRoot -> _RTL_AVL_TREE.Root
	node                         int // embedded _MMVAD_SHORT.VadNode offset
	left, right                  int // _RTL_BALANCED_NODE Left/Right inside VadNode
	startVpn                     int // _MMVAD_SHORT.StartingVpn (u32)
	endVpn                       int // _MMVAD_SHORT.EndingVpn (u32)
	startVpnHigh                 int // u8, -1 if absent
	endVpnHigh                   int // u8, -1 if absent
	protection, private, vadType vadBitField
	size                         int // bounded read size derived from resolved fields
}

type vadBitField struct {
	offset int
	shift  uint
	mask   uint32
}

func (f vadBitField) read(b []byte) int { return int((le32(b[f.offset:]) >> f.shift) & f.mask) }

// protection base types (low 3 bits of the 5-bit VAD protection field).
const (
	protExecute          = 2
	protExecuteRead      = 3
	protReadWrite        = 4
	protWriteCopy        = 5
	protExecuteReadWrite = 6
	protExecuteWriteCopy = 7
)

// Vad is one virtual address descriptor.
type Vad struct {
	Start      uint64
	End        uint64
	Protection int    // 5-bit VAD protection index
	Private    bool   // PrivateMemory flag
	VadType    int    // 0 = VadNone (private), 2 = VadImageMap, ...
	NodeVA     uint64 // kernel VA of the _MMVAD node
	FileName   string // backing file for image-mapped VADs (VadType 2)
}

func (v *Vad) protBase() int { return v.Protection & 7 }

// Executable reports whether the region is executable.
func (v *Vad) Executable() bool {
	b := v.protBase()
	return b == protExecute || b == protExecuteRead || b == protExecuteReadWrite || b == protExecuteWriteCopy
}

// Writable reports whether the region is writable.
func (v *Vad) Writable() bool {
	b := v.protBase()
	return b == protReadWrite || b == protWriteCopy || b == protExecuteReadWrite || b == protExecuteWriteCopy
}

// Injected reports the malfind heuristic: a private, executable region that is
// not backed by a mapped image. RWX (EXECUTE_READWRITE) private memory is the
// high-confidence case; execute-only/execute-read private regions with no image
// backing are also suspect.
func (v *Vad) Injected() bool {
	if !v.Private || v.VadType != 0 { // VadType 0 = VadNone (private, no image)
		return false
	}
	return v.Executable()
}

// ProtString renders the protection as a short label.
func (v *Vad) ProtString() string {
	switch v.protBase() {
	case protExecuteReadWrite:
		return "EXECUTE_READWRITE"
	case protExecuteWriteCopy:
		return "EXECUTE_WRITECOPY"
	case protExecuteRead:
		return "EXECUTE_READ"
	case protExecute:
		return "EXECUTE"
	case protReadWrite:
		return "READWRITE"
	case protWriteCopy:
		return "WRITECOPY"
	case 1:
		return "READONLY"
	default:
		return "NOACCESS"
	}
}

// vadOff resolves each field from the supplied symbols. Missing, malformed,
// or oversized layouts fail closed; there is no assumed build fallback.
func (img *Image) vadOff() (vadOffsets, error) {
	return resolveVadOffsets(img.isf)
}

// VadLayoutStatus reports whether VAD-dependent analysis can run.
func (img *Image) VadLayoutStatus() error {
	_, err := img.vadOff()
	return err
}

func resolveVadOffsets(isf *ISF) (vadOffsets, error) {
	const maxLayoutSize = 64 << 10
	var vo vadOffsets
	if isf == nil {
		return vo, fmt.Errorf("vad layout: no isf")
	}
	var err error
	get := func(name, field string, width int) int {
		if err != nil {
			return 0
		}
		var off int
		off, err = isf.Off(name, field)
		if err != nil {
			return 0
		}
		size := isf.UserTypes[name].Size
		if size <= 0 || size > maxLayoutSize || width <= 0 || off < 0 || off > size-width {
			err = fmt.Errorf("invalid bounds for %s.%s", name, field)
			return 0
		}
		return off
	}
	vo.root = get("_EPROCESS", "VadRoot", 8) + get("_RTL_AVL_TREE", "Root", 8)
	if err == nil && vo.root > isf.UserTypes["_EPROCESS"].Size-8 {
		err = fmt.Errorf("vad root exceeds eprocess bounds")
	}
	vo.node = get("_MMVAD_SHORT", "VadNode", isf.UserTypes["_RTL_BALANCED_NODE"].Size)
	vo.left = vo.node + get("_RTL_BALANCED_NODE", "Left", 8)
	vo.right = vo.node + get("_RTL_BALANCED_NODE", "Right", 8)
	vo.startVpn = get("_MMVAD_SHORT", "StartingVpn", 4)
	vo.endVpn = get("_MMVAD_SHORT", "EndingVpn", 4)
	vo.startVpnHigh, vo.endVpnHigh = -1, -1
	_, startHigh := isf.UserTypes["_MMVAD_SHORT"].Fields["StartingVpnHigh"]
	_, endHigh := isf.UserTypes["_MMVAD_SHORT"].Fields["EndingVpnHigh"]
	if startHigh != endHigh {
		err = fmt.Errorf("vad high vpn fields are incomplete")
	}
	if startHigh && endHigh {
		vo.startVpnHigh = get("_MMVAD_SHORT", "StartingVpnHigh", 1)
		vo.endVpnHigh = get("_MMVAD_SHORT", "EndingVpnHigh", 1)
	}
	unionType := isf.UserTypes["_MMVAD_SHORT"].Fields["u"].Type.Name
	flagsType := isf.UserTypes[unionType].Fields["VadFlags"].Type.Name
	flags := get("_MMVAD_SHORT", "u", isf.UserTypes[unionType].Size) + get(unionType, "VadFlags", isf.UserTypes[flagsType].Size)
	bitfield := func(name string, maxBits int) vadBitField {
		off := get(flagsType, name, 4)
		field := isf.UserTypes[flagsType].Fields[name].Type
		if err != nil {
			return vadBitField{}
		}
		if field.Kind != "bitfield" || field.BitPosition == nil || field.BitLength == nil {
			err = fmt.Errorf("vad flags %s has no bitfield metadata", name)
			return vadBitField{}
		}
		shift, width := *field.BitPosition, *field.BitLength
		if shift < 0 || width <= 0 || width > maxBits || shift > 32-width {
			err = fmt.Errorf("vad flags %s has invalid bit bounds", name)
			return vadBitField{}
		}
		return vadBitField{offset: flags + off, shift: uint(shift), mask: (1 << uint(width)) - 1}
	}
	vo.protection = bitfield("Protection", 5)
	vo.private = bitfield("PrivateMemory", 1)
	vo.vadType = bitfield("VadType", 3)
	if err != nil {
		return vadOffsets{}, fmt.Errorf("resolving vad layout: %w", err)
	}
	for _, field := range [][2]int{{vo.left, 8}, {vo.right, 8}, {vo.startVpn, 4}, {vo.endVpn, 4}, {vo.startVpnHigh, 1}, {vo.endVpnHigh, 1}, {vo.protection.offset, 4}, {vo.private.offset, 4}, {vo.vadType.offset, 4}} {
		if field[0] >= 0 && field[0]+field[1] > vo.size {
			vo.size = field[0] + field[1]
		}
	}
	if vo.size > isf.UserTypes["_MMVAD_SHORT"].Size {
		return vadOffsets{}, fmt.Errorf("vad fields exceed struct bounds")
	}
	return vo, nil
}

// Vads walks a process's VAD tree and returns every descriptor. The nodes are in
// kernel space; reads use the kernel DTB. Call VadsChecked for coverage errors.
func (img *Image) Vads(p Process) []Vad {
	vads, _ := img.VadsChecked(p)
	return vads
}

// VadsChecked returns available descriptors and an error when traversal is
// incomplete. Partial evidence remains usable, but is not a clean result.
func (img *Image) VadsChecked(p Process) ([]Vad, error) {
	return img.walkVads(p, 100000)
}

func (img *Image) walkVads(p Process, nodeLimit int) ([]Vad, error) {
	vo, err := img.vadOff()
	if err != nil {
		return nil, err
	}
	rootPtrVA := p.EprocVA + uint64(vo.root)
	if rootPtrVA < p.EprocVA {
		return nil, fmt.Errorf("vad root address overflows")
	}
	root, err := img.L.ReadVirtU64(img.KernelDTB, rootPtrVA)
	if err != nil {
		return nil, fmt.Errorf("read vad root: %w", err)
	}
	if root == 0 {
		return nil, nil
	}
	var out []Vad
	seen := map[uint64]bool{}
	stack := []uint64{root}
	var unreadable, repeated, invalid int
	limited := false
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if node == 0 {
			continue
		}
		if seen[node] {
			repeated++
			continue
		}
		if node < uint64(vo.node) {
			invalid++
			continue
		}
		if len(seen) >= nodeLimit {
			limited = true
			break
		}
		seen[node] = true
		// Tree links address the embedded balanced node, not necessarily the
		// beginning of _MMVAD_SHORT.
		node -= uint64(vo.node)

		hdr, err := img.L.ReadVirt(img.KernelDTB, node, vo.size)
		if err != nil || len(hdr) < vo.size {
			unreadable++
			continue
		}
		left := le64(hdr[vo.left:])
		right := le64(hdr[vo.right:])
		startVpn := uint64(le32(hdr[vo.startVpn:]))
		endVpn := uint64(le32(hdr[vo.endVpn:]))
		var startHigh, endHigh uint64
		if vo.startVpnHigh >= 0 {
			startHigh = uint64(hdr[vo.startVpnHigh])
		}
		if vo.endVpnHigh >= 0 {
			endHigh = uint64(hdr[vo.endVpnHigh])
		}

		start := ((startHigh << 32) | startVpn) << 12
		end := (((endHigh << 32) | endVpn) + 1) << 12
		stack = append(stack, left, right)
		if end <= start {
			invalid++
			continue
		}

		v := Vad{
			Start:      start,
			End:        end,
			Protection: vo.protection.read(hdr),
			Private:    vo.private.read(hdr) != 0,
			VadType:    vo.vadType.read(hdr),
			NodeVA:     node,
		}
		if v.VadType == 2 { // VadImageMap — resolve backing file
			v.FileName = img.vadFileName(node)
		}
		out = append(out, v)
	}
	if unreadable+repeated+invalid > 0 || limited {
		return out, fmt.Errorf("vad traversal incomplete: %d unreadable nodes, %d repeated nodes, %d invalid nodes, node limit reached=%v", unreadable, repeated, invalid, limited)
	}
	return out, nil
}

// vadFileName resolves an image VAD's backing file via
// _MMVAD.Subsection -> _SUBSECTION.ControlArea -> _CONTROL_AREA.FilePointer
// (_EX_FAST_REF, low bits are the ref count) -> _FILE_OBJECT.FileName. All
// pointers are kernel-space.
func (img *Image) vadFileName(node uint64) string {
	kd := img.KernelDTB
	sub, err := img.L.ReadVirtU64(kd, node+uint64(img.off.vadSubsection))
	if err != nil || sub == 0 {
		return ""
	}
	ca, err := img.L.ReadVirtU64(kd, sub+uint64(img.off.subControlA))
	if err != nil || ca == 0 {
		return ""
	}
	fp, err := img.L.ReadVirtU64(kd, ca+uint64(img.off.caFilePointer))
	if err != nil {
		return ""
	}
	fp &^= 0xF // _EX_FAST_REF: clear the low ref-count bits
	if fp == 0 {
		return ""
	}
	return img.readUnicode(kd, fp+uint64(img.off.foFileName))
}

// MappedImages returns the image-mapped VADs of a process with their backing
// file names.
func (img *Image) MappedImages(p Process) []Vad {
	var out []Vad
	for _, v := range img.Vads(p) {
		if v.VadType == 2 && v.FileName != "" {
			out = append(out, v)
		}
	}
	return out
}

// InjectedRegions returns the process's VADs that look like injected code, each
// annotated with whether the region begins with an MZ header or non-zero bytes
// (empty reservations are filtered out). Region content is read from the
// process's own address space.
func (img *Image) InjectedRegions(p Process) []InjectedRegion {
	regions, _ := img.InjectedRegionsChecked(p)
	return regions
}

// InjectedRegionsChecked preserves positive evidence while reporting missing
// VAD pages or unreadable executable-region samples.
func (img *Image) InjectedRegionsChecked(p Process) ([]InjectedRegion, error) {
	var out []InjectedRegion
	vads, coverageErr := img.VadsChecked(p)
	unreadable := 0
	for _, v := range vads {
		if !v.Injected() {
			continue
		}
		ir := InjectedRegion{Vad: v}
		// Sample the first 64 bytes from the process address space.
		if b, err := img.L.ReadVirt(p.DTB, v.Start, 64); err == nil {
			ir.Resident = true
			ir.HasMZ = len(b) >= 2 && b[0] == 'M' && b[1] == 'Z'
			for _, c := range b {
				if c != 0 {
					ir.NonZero = true
					break
				}
			}
			ir.FirstBytes = b[:min(16, len(b))]
		} else {
			unreadable++
		}
		// Empty resident samples are not findings. Missing samples are counted
		// as incomplete coverage rather than treated as empty reservations.
		if ir.Resident && ir.NonZero {
			out = append(out, ir)
		}
	}
	if unreadable != 0 {
		coverageErr = errors.Join(coverageErr, fmt.Errorf("%d executable-region samples unreadable", unreadable))
	}
	return out, coverageErr
}

// InjectedRegion is a suspicious VAD plus a content sample.
type InjectedRegion struct {
	Vad        Vad
	Resident   bool
	HasMZ      bool
	NonZero    bool
	FirstBytes []byte
}

func le32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
