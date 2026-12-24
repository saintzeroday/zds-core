package memimage

import (
	"encoding/binary"
	"fmt"
	"os"
)

// Layer is a physical-memory image with x64 virtual-address translation. A flat
// raw/lime dump maps physical addresses 1:1 to file offsets (pmap == nil). A
// Windows crash dump (.dmp) stores memory in runs, so pmap translates physical
// addresses to file offsets; unmapped physical reads return an error rather than
// zeroes. Format detection happens in OpenLayer.
type Layer struct {
	f           *os.File
	size        int64
	pmap        []physRun // nil = flat 1:1; else crash-dump physical->file map
	kind        string    // "raw", "crashdump-full"
	dtbHint     uint64    // DirectoryTableBase from a crash-dump header (0 if none)
	mapWarnings []string
}

// Warnings returns acquisition limitations discovered while mapping the image.
func (l *Layer) Warnings() []string { return append([]string(nil), l.mapWarnings...) }

// physRun maps a contiguous physical range to a contiguous file range.
type physRun struct {
	phys uint64 // physical base address
	file uint64 // file offset holding phys
	size uint64 // length in bytes
}

// physical frame masks for x64 page-table entries (bits [51:12], [51:21], [51:30]).
const (
	pteFrameMask = 0x000FFFFFFFFFF000
	pdeBigMask   = 0x000FFFFFFFE00000 // 2 MiB page frame
	pdpteBigMask = 0x000FFFFFC0000000 // 1 GiB page frame
	pagePresent  = 1 << 0
	pageLarge    = 1 << 7
)

// OpenLayer opens a raw physical image.
func OpenLayer(path string) (*Layer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open image: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	l := &Layer{f: f, size: fi.Size(), kind: "raw"}
	// A .dmp may be a flat raw (works as-is) or a Windows crash dump (header +
	// runs). Detect and build the physical map; a non-crashdump stays flat.
	if err := l.detectCrashDump(); err != nil {
		f.Close()
		return nil, err
	}
	return l, nil
}

func (l *Layer) Close() error { return l.f.Close() }
func (l *Layer) Size() int64  { return l.size }

// Kind reports the detected image format ("raw", "crashdump-full", "crashdump-bitmap").
func (l *Layer) Kind() string { return l.kind }

// readAt reads n raw bytes at a file offset (no physical translation). Pool/tag
// scanning and crash-dump header parsing work in file space.
func (l *Layer) readAt(fileOff uint64, n int) ([]byte, error) {
	if n < 0 || l.size < 0 || fileOff > uint64(l.size) || uint64(n) > uint64(l.size)-fileOff {
		return nil, fmt.Errorf("file read %#x+%d out of range (size %#x)", fileOff, n, l.size)
	}
	buf := make([]byte, n)
	if _, err := l.f.ReadAt(buf, int64(fileOff)); err != nil {
		return nil, fmt.Errorf("file read %#x: %w", fileOff, err)
	}
	return buf, nil
}

// physToFile maps a physical address to a file offset, reporting how many bytes
// remain contiguous in the same run.
func (l *Layer) physToFile(pa uint64) (fileOff, runRemain uint64, ok bool) {
	if l.pmap == nil {
		if l.size < 0 || pa >= uint64(l.size) {
			return 0, 0, false
		}
		return pa, uint64(l.size) - pa, true
	}
	// Runs are sorted by phys; a linear scan is fine (run counts are small).
	for _, r := range l.pmap {
		if pa >= r.phys && pa < r.phys+r.size {
			off := pa - r.phys
			return r.file + off, r.size - off, true
		}
	}
	return 0, 0, false
}

// ReadPhys reads n bytes at physical address pa, translating through the crash
// dump run map when present. A read never spans a run gap (callers page-split).
func (l *Layer) ReadPhys(pa uint64, n int) ([]byte, error) {
	fileOff, remain, ok := l.physToFile(pa)
	if !ok {
		return nil, fmt.Errorf("phys %#x not present in image", pa)
	}
	if uint64(n) > remain {
		return nil, fmt.Errorf("phys read %#x+%d spans a run boundary", pa, n)
	}
	return l.readAt(fileOff, n)
}

// readPhysU64 reads a little-endian uint64 at a physical address.
func (l *Layer) readPhysU64(pa uint64) (uint64, error) {
	b, err := l.ReadPhys(pa, 8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

// Translate walks the 4-level page tables rooted at dtb and returns the physical
// address backing virtual address va, honoring 1 GiB and 2 MiB large pages.
func (l *Layer) Translate(dtb, va uint64) (uint64, error) {
	base := dtb & pteFrameMask
	pml4i := (va >> 39) & 0x1FF
	pdpti := (va >> 30) & 0x1FF
	pdi := (va >> 21) & 0x1FF
	pti := (va >> 12) & 0x1FF

	pml4e, err := l.readPhysU64(base + pml4i*8)
	if err != nil {
		return 0, err
	}
	if pml4e&pagePresent == 0 {
		return 0, fmt.Errorf("va %#x: pml4e not present", va)
	}
	pdpte, err := l.readPhysU64((pml4e & pteFrameMask) + pdpti*8)
	if err != nil {
		return 0, err
	}
	if pdpte&pagePresent == 0 {
		return 0, fmt.Errorf("va %#x: pdpte not present", va)
	}
	if pdpte&pageLarge != 0 { // 1 GiB page
		return (pdpte & pdpteBigMask) | (va & 0x3FFFFFFF), nil
	}
	pde, err := l.readPhysU64((pdpte & pteFrameMask) + pdi*8)
	if err != nil {
		return 0, err
	}
	if pde&pagePresent == 0 {
		return 0, fmt.Errorf("va %#x: pde not present", va)
	}
	if pde&pageLarge != 0 { // 2 MiB page
		return (pde & pdeBigMask) | (va & 0x1FFFFF), nil
	}
	pte, err := l.readPhysU64((pde & pteFrameMask) + pti*8)
	if err != nil {
		return 0, err
	}
	if pte&pagePresent == 0 {
		return 0, fmt.Errorf("va %#x: pte not present", va)
	}
	return (pte & pteFrameMask) | (va & 0xFFF), nil
}

// ReadVirt reads n bytes from virtual address va in the address space dtb,
// crossing page boundaries by translating each page.
func (l *Layer) ReadVirt(dtb, va uint64, n int) ([]byte, error) {
	out := make([]byte, 0, n)
	for len(out) < n {
		pa, err := l.Translate(dtb, va)
		if err != nil {
			return nil, err
		}
		pageRemain := 0x1000 - int(va&0xFFF)
		want := n - len(out)
		if want > pageRemain {
			want = pageRemain
		}
		chunk, err := l.ReadPhys(pa, want)
		if err != nil {
			return nil, err
		}
		out = append(out, chunk...)
		va += uint64(want)
	}
	return out, nil
}

// ReadVirtU64 reads a little-endian uint64 from virtual memory.
func (l *Layer) ReadVirtU64(dtb, va uint64) (uint64, error) {
	b, err := l.ReadVirt(dtb, va, 8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

// ReadVirtU64Trunc reads n (<=8) little-endian bytes as a uint64 — for the 2- and
// 4-byte fields of PE export tables.
func (l *Layer) ReadVirtU64Trunc(dtb, va uint64, n int) (uint64, error) {
	if n <= 0 || n > 8 {
		return 0, fmt.Errorf("bad width %d", n)
	}
	b, err := l.ReadVirt(dtb, va, n)
	if err != nil {
		return 0, err
	}
	var v uint64
	for i := 0; i < n; i++ {
		v |= uint64(b[i]) << (8 * i)
	}
	return v, nil
}

// FindDTB locates the kernel Directory Table Base (CR3) using the processor
// start-block "low stub" that Windows leaves in low physical memory: a page
// whose first qword matches the boot-stub signature, with CR3 at offset 0xA0.
// This needs no symbols, so it bootstraps translation before anything else.
func (l *Layer) FindDTB() (uint64, error) {
	const (
		stubSig  = 0x00000001000600E9
		sigMask  = 0xFFFFFFFFFFFF00FF
		cr3Off   = 0xA0
		lowLimit = 0x100000 // first 1 MiB
	)
	for pa := uint64(0); pa < lowLimit; pa += 0x1000 {
		v, err := l.readPhysU64(pa)
		if err != nil {
			continue // crash-dump low pages may be absent; keep scanning
		}
		if v&sigMask != stubSig {
			continue
		}
		cr3, err := l.readPhysU64(pa + cr3Off)
		if err != nil {
			continue
		}
		cr3 &= pteFrameMask
		if cr3 == 0 {
			continue
		}
		if _, _, ok := l.physToFile(cr3); !ok {
			continue // CR3 must land in mapped physical memory
		}
		// Sanity: the DTB's own PML4 page must be readable and have at least one
		// present higher-half entry (kernel is mapped in the top half).
		if l.looksLikeKernelDTB(cr3) {
			return cr3, nil
		}
	}
	return 0, fmt.Errorf("kernel DTB not found via low stub")
}

// looksLikeKernelDTB checks a candidate CR3 maps kernel space (a present entry
// in the upper half of the PML4, indices 256..511).
func (l *Layer) looksLikeKernelDTB(cr3 uint64) bool {
	base := cr3 & pteFrameMask
	for i := uint64(256); i < 512; i++ {
		e, err := l.readPhysU64(base + i*8)
		if err != nil {
			return false
		}
		if e&pagePresent != 0 {
			return true
		}
	}
	return false
}
