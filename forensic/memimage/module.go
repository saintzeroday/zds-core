package memimage

import (
	"errors"
	"fmt"
)

// User-space loaded-module analysis: walk the three PEB loader lists
// (InLoad / InMemory / InInit) of a process and flag modules that are present in
// one list but unlinked from another — the classic reflective / manual-map
// injection tell, where the loader entry is spliced out to hide the DLL.

// Module is one loaded image in a process.
type Module struct {
	Base     uint64
	Size     uint64
	BaseName string // e.g. "ntdll.dll"
	FullName string // full path
	// InLoad/InMem/InInit record which loader lists the module appeared in.
	InLoad bool
	InMem  bool
	InInit bool
}

// Unlinked reports deliberate unlinking: a module present in the memory-order
// list but spliced out of the load-order list (or vice versa). The InInit list
// is NOT a signal — the main .exe and some DLLs are legitimately absent from it,
// so keying on it flags every process; and a module seen only via InInit is
// usually a paging artifact of a truncated load/mem walk, not a real splice.
// Requiring disagreement between the two *ordered* lists (InLoad != InMem) is the
// reflective-unlink signature while rejecting those artifacts. Bogus entries
// (zero base / empty name) are filtered by the caller.
func (m *Module) Unlinked() bool {
	if m.Base == 0 || m.BaseName == "" {
		return false
	}
	return m.InLoad != m.InMem
}

// readUnicode reads a _UNICODE_STRING at usVA from address space dtb and returns
// its ASCII-range text (Windows module names are ASCII in practice).
func (img *Image) readUnicode(dtb, usVA uint64) string {
	b, err := img.L.ReadVirt(dtb, usVA, 16)
	if err != nil {
		return ""
	}
	length := uint64(b[img.off.usLen]) | uint64(b[img.off.usLen+1])<<8
	buf := le64(b[img.off.usBuf:])
	if length == 0 || length > 1024 || buf == 0 {
		return ""
	}
	raw, err := img.L.ReadVirt(dtb, buf, int(length))
	if err != nil {
		return ""
	}
	out := make([]byte, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		lo, hi := raw[i], raw[i+1]
		if hi != 0 || lo == 0 {
			continue
		}
		out = append(out, lo)
	}
	return string(out)
}

// ldrListChecked walks one PEB loader list and returns entry base addresses
// keyed by DllBase. headField is the _PEB_LDR_DATA field offset; linkField is
// the matching _LDR_DATA_TABLE_ENTRY link offset (to recover the entry base
// from a link node).
func (img *Image) ldrListChecked(dtb, ldrDataVA uint64, headField, linkField int) (map[uint64]uint64, error) {
	out := map[uint64]uint64{}
	if headField < 0 || linkField < 0 {
		return out, fmt.Errorf("invalid loader list offsets")
	}
	headVA := ldrDataVA + uint64(headField)
	if headVA < ldrDataVA {
		return out, fmt.Errorf("loader list head address overflows")
	}
	curr, err := img.L.ReadVirtU64(dtb, headVA)
	if err != nil {
		return out, fmt.Errorf("read loader list head: %w", err)
	}
	seen := map[uint64]bool{}
	for curr != headVA {
		if curr == 0 || curr < uint64(linkField) {
			return out, fmt.Errorf("invalid loader list pointer")
		}
		if seen[curr] {
			return out, fmt.Errorf("loader list cycle misses head")
		}
		if len(seen) >= 4096 {
			return out, fmt.Errorf("loader list node limit reached")
		}
		seen[curr] = true
		entry := curr - uint64(linkField)
		dllBase, err := img.L.ReadVirtU64(dtb, entry+uint64(img.off.ldrDllBase))
		if err != nil {
			return out, fmt.Errorf("read loader module base: %w", err)
		}
		if dllBase == 0 {
			return out, fmt.Errorf("loader entry has zero module base")
		}
		if _, exists := out[dllBase]; exists {
			return out, fmt.Errorf("duplicate loader module base")
		}
		out[dllBase] = entry
		next, err := img.L.ReadVirtU64(dtb, curr)
		if err != nil {
			return out, fmt.Errorf("read loader link: %w", err)
		}
		curr = next
	}
	return out, nil
}

// Modules returns the loaded modules of a process, merged across the three
// loader lists so unlinking is visible.
func (img *Image) Modules(p Process) []Module {
	modules, _ := img.ModulesChecked(p)
	return modules
}

// ModulesChecked reports incomplete loader lists alongside available modules.
func (img *Image) ModulesChecked(p Process) ([]Module, error) {
	if p.PebVA == 0 {
		return nil, nil // system/kernel processes have no PEB
	}
	ldrData, err := img.L.ReadVirtU64(p.DTB, p.PebVA+uint64(img.off.pebLdr))
	if err != nil {
		return nil, fmt.Errorf("read process loader data: %w", err)
	}
	if ldrData == 0 {
		return nil, fmt.Errorf("process loader data is unavailable")
	}
	load, loadErr := img.ldrListChecked(p.DTB, ldrData, img.off.inLoad, img.off.ldrInLoad)
	mem, memErr := img.ldrListChecked(p.DTB, ldrData, img.off.inMem, img.off.ldrInMem)
	init, initErr := img.ldrListChecked(p.DTB, ldrData, img.off.inInit, img.off.ldrInInit)
	coverageErr := errors.Join(loadErr, memErr, initErr)

	// Union of all DllBases seen in any list.
	bases := map[uint64]uint64{}
	for b, e := range load {
		bases[b] = e
	}
	for b, e := range mem {
		if _, ok := bases[b]; !ok {
			bases[b] = e
		}
	}
	for b, e := range init {
		if _, ok := bases[b]; !ok {
			bases[b] = e
		}
	}

	var mods []Module
	unreadable := 0
	for base, entry := range bases {
		size, sizeErr := img.L.ReadVirtU64(p.DTB, entry+uint64(img.off.ldrSize))
		m := Module{
			Base:     base,
			Size:     size,
			BaseName: img.readUnicode(p.DTB, entry+uint64(img.off.ldrBase)),
			FullName: img.readUnicode(p.DTB, entry+uint64(img.off.ldrFull)),
		}
		if sizeErr != nil || m.BaseName == "" || m.FullName == "" {
			unreadable++
		}
		_, m.InLoad = load[base]
		_, m.InMem = mem[base]
		_, m.InInit = init[base]
		mods = append(mods, m)
	}
	if unreadable > 0 {
		coverageErr = errors.Join(coverageErr, fmt.Errorf("%d module metadata records incomplete", unreadable))
	}
	return mods, coverageErr
}

func le64(b []byte) uint64 {
	if len(b) < 8 {
		return 0
	}
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}
