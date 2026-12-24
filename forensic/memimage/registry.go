package memimage

import (
	"fmt"
)

// registry.go is a native Windows registry-hive reader over the raw memory image.
// It walks the kernel's CmpHiveListHead list of _CMHIVE, translates registry cell
// indices to kernel virtual addresses (the 31/21/12-bit decomposition Windows uses
// for its Stable/Volatile bin maps), and reads keys and values. This is what lets
// the EDRSilencer pass reach the BFE registry policy store
// (HKLM\SYSTEM\...\Services\BFE\Parameters\Policy\Persistent), where WFP filter
// blobs are serialized. All registry structs live in the kernel PDB, so this needs
// only the kernel ISF the engine already loads — no extra symbol tables.

// HCELL_NIL marks an absent cell index.
const hcellNil = 0xFFFFFFFF

// key-node / value flags.
const (
	keyCompName   = 0x0020 // _CM_KEY_NODE.Flags: name is 8-bit compressed (ASCII)
	valueCompName = 0x0001 // _CM_KEY_VALUE.Flags: name is 8-bit compressed (ASCII)
	valueInline   = 0x80000000
	bigDataMax    = 0x3fd8 // 16344: values larger than this use _CM_BIG_DATA (hive v>=5)
	bigDataSeg    = 0x3fd8 // per-segment payload of a big-data cell
)

// regOffsets caches the registry struct offsets, resolved once from the ISF.
type regOffsets struct {
	cmpHiveListHead uint64 // symbol, offset from kernel base

	cmHiveList     int // _CMHIVE.HiveList (LIST_ENTRY) — links point here
	cmFileFullPath int // _CMHIVE.FileFullPath (_UNICODE_STRING)
	cmHiveRootPath int // _CMHIVE.HiveRootPath (_UNICODE_STRING)
	// _CMHIVE.Hive (_HHIVE) is inline at offset 0, so HHIVE == CMHIVE.

	hhSignature int // _HHIVE.Signature (0xBEE0BEE0)
	hhBaseBlock int // _HHIVE.BaseBlock (*_HBASE_BLOCK)
	hhStorage   int // _HHIVE.Storage (_DUAL[2])
	hhVersion   int // _HHIVE.Version

	dualSize int // sizeof(_DUAL)
	dualMap  int // _DUAL.Map (*_HMAP_DIRECTORY)

	hmapEntrySize int // sizeof(_HMAP_ENTRY)
	hmapBlockOff  int // _HMAP_ENTRY.BlockOffset
	hmapPermBin   int // _HMAP_ENTRY.PermanentBinAddress

	hbRootCell int // _HBASE_BLOCK.RootCell

	knFlags       int // _CM_KEY_NODE.Flags
	knSubKeyLists int // _CM_KEY_NODE.SubKeyLists (ulong[2]: stable, volatile cell idx)
	knValueList   int // _CM_KEY_NODE.ValueList (_CHILD_LIST: Count u32, List u32)
	knNameLength  int // _CM_KEY_NODE.NameLength
	knName        int // _CM_KEY_NODE.Name

	kvNameLength int // _CM_KEY_VALUE.NameLength
	kvDataLength int // _CM_KEY_VALUE.DataLength
	kvData       int // _CM_KEY_VALUE.Data
	kvType       int // _CM_KEY_VALUE.Type
	kvFlags      int // _CM_KEY_VALUE.Flags
	kvName       int // _CM_KEY_VALUE.Name

	kiCount int // _CM_KEY_INDEX.Count
	kiList  int // _CM_KEY_INDEX.List

	bdCount int // _CM_BIG_DATA.Count
	bdList  int // _CM_BIG_DATA.List
}

func loadRegOffsets(isf *ISF) (*regOffsets, error) {
	r := &regOffsets{}
	var err error
	off := func(s, f string) int {
		if err != nil {
			return 0
		}
		var v int
		v, err = isf.Off(s, f)
		return v
	}
	size := func(s string) int {
		if err != nil {
			return 0
		}
		var v int
		v, err = isf.Size(s)
		return v
	}
	r.cmpHiveListHead, err = isf.Symbol("CmpHiveListHead")
	if err != nil {
		return nil, err
	}
	r.cmHiveList = off("_CMHIVE", "HiveList")
	r.cmFileFullPath = off("_CMHIVE", "FileFullPath")
	r.cmHiveRootPath = off("_CMHIVE", "HiveRootPath")

	r.hhSignature = off("_HHIVE", "Signature")
	r.hhBaseBlock = off("_HHIVE", "BaseBlock")
	r.hhStorage = off("_HHIVE", "Storage")
	r.hhVersion = off("_HHIVE", "Version")

	r.dualSize = size("_DUAL")
	r.dualMap = off("_DUAL", "Map")

	r.hmapEntrySize = size("_HMAP_ENTRY")
	r.hmapBlockOff = off("_HMAP_ENTRY", "BlockOffset")
	r.hmapPermBin = off("_HMAP_ENTRY", "PermanentBinAddress")

	r.hbRootCell = off("_HBASE_BLOCK", "RootCell")

	r.knFlags = off("_CM_KEY_NODE", "Flags")
	r.knSubKeyLists = off("_CM_KEY_NODE", "SubKeyLists")
	r.knValueList = off("_CM_KEY_NODE", "ValueList")
	r.knNameLength = off("_CM_KEY_NODE", "NameLength")
	r.knName = off("_CM_KEY_NODE", "Name")

	r.kvNameLength = off("_CM_KEY_VALUE", "NameLength")
	r.kvDataLength = off("_CM_KEY_VALUE", "DataLength")
	r.kvData = off("_CM_KEY_VALUE", "Data")
	r.kvType = off("_CM_KEY_VALUE", "Type")
	r.kvFlags = off("_CM_KEY_VALUE", "Flags")
	r.kvName = off("_CM_KEY_VALUE", "Name")

	r.kiCount = off("_CM_KEY_INDEX", "Count")
	r.kiList = off("_CM_KEY_INDEX", "List")

	r.bdCount = off("_CM_BIG_DATA", "Count")
	r.bdList = off("_CM_BIG_DATA", "List")

	if err != nil {
		return nil, err
	}
	return r, nil
}

// reg returns the lazily-loaded registry offsets, caching them on the image.
func (img *Image) reg() (*regOffsets, error) {
	if img.regOff != nil {
		return img.regOff, nil
	}
	ro, err := loadRegOffsets(img.isf)
	if err != nil {
		return nil, err
	}
	img.regOff = ro
	return ro, nil
}

// Hive is one loaded registry hive.
type Hive struct {
	CMHIVE   uint64 // _CMHIVE base (also _HHIVE base — Hive is inline at 0)
	RootCell uint32 // _HBASE_BLOCK.RootCell
	Name     string // HiveRootPath, e.g. \REGISTRY\MACHINE\SYSTEM
	FilePath string // FileFullPath, e.g. \Device\HarddiskVolume3\Windows\System32\config\SYSTEM
	storage  [2]uint64
}

// Hives walks CmpHiveListHead and returns every hive whose _HHIVE signature and
// base block validate.
func (img *Image) Hives() ([]Hive, error) {
	ro, err := img.reg()
	if err != nil {
		return nil, err
	}
	headVA := img.KernelBase + ro.cmpHiveListHead
	var hives []Hive
	seen := map[uint64]bool{}
	curr, err := img.L.ReadVirtU64(img.KernelDTB, headVA)
	if err != nil {
		return nil, fmt.Errorf("read hive list head: %w", err)
	}
	for i := 0; i < 4096 && curr != headVA && curr != 0; i++ {
		if seen[curr] {
			break
		}
		seen[curr] = true
		cmhive := curr - uint64(ro.cmHiveList)
		if h, ok := img.loadHive(ro, cmhive); ok {
			hives = append(hives, h)
		}
		next, err := img.L.ReadVirtU64(img.KernelDTB, curr)
		if err != nil {
			break
		}
		curr = next
	}
	if len(hives) == 0 {
		return nil, fmt.Errorf("no hives enumerated")
	}
	return hives, nil
}

// loadHive validates a _CMHIVE and resolves its root cell and storage maps.
func (img *Image) loadHive(ro *regOffsets, cmhive uint64) (Hive, bool) {
	sig, err := img.readU32(img.KernelDTB, cmhive+uint64(ro.hhSignature))
	if err != nil || sig != 0xBEE0BEE0 {
		return Hive{}, false
	}
	baseBlock, err := img.L.ReadVirtU64(img.KernelDTB, cmhive+uint64(ro.hhBaseBlock))
	if err != nil || baseBlock == 0 {
		return Hive{}, false
	}
	rootCell, err := img.readU32(img.KernelDTB, baseBlock+uint64(ro.hbRootCell))
	if err != nil {
		return Hive{}, false
	}
	h := Hive{
		CMHIVE:   cmhive,
		RootCell: rootCell,
		Name:     img.readUnicode(img.KernelDTB, cmhive+uint64(ro.cmHiveRootPath)),
		FilePath: img.readUnicode(img.KernelDTB, cmhive+uint64(ro.cmFileFullPath)),
	}
	// Cache the two storage (_DUAL) Map pointers.
	for v := 0; v < 2; v++ {
		dual := cmhive + uint64(ro.hhStorage) + uint64(v*ro.dualSize)
		mapPtr, err := img.L.ReadVirtU64(img.KernelDTB, dual+uint64(ro.dualMap))
		if err == nil {
			h.storage[v] = mapPtr
		}
	}
	return h, true
}

// SystemHive returns the machine SYSTEM hive.
func (img *Image) SystemHive() (*Hive, error) {
	hives, err := img.Hives()
	if err != nil {
		return nil, err
	}
	for i := range hives {
		if hiveIsSystem(hives[i]) {
			return &hives[i], nil
		}
	}
	return nil, fmt.Errorf("SYSTEM hive not found among %d hives", len(hives))
}

func hiveIsSystem(h Hive) bool {
	// HiveRootPath is \REGISTRY\MACHINE\SYSTEM for the machine SYSTEM hive.
	if hasSuffixFold(h.Name, "\\SYSTEM") && !hasSuffixFold(h.Name, "SYSTEM32") {
		return true
	}
	return hasSuffixFold(h.FilePath, "\\CONFIG\\SYSTEM")
}

// translateCell resolves a registry cell index to the kernel VA of the cell's
// data (past the 4-byte size prefix). ok=false for HCELL_NIL or unmapped bins.
func (img *Image) translateCell(ro *regOffsets, h *Hive, cell uint32) (uint64, bool) {
	if cell == hcellNil {
		return 0, false
	}
	volatileBit, dirIndex, tableIndex, suboffset := decomposeCellIndex(cell)

	mapDir := h.storage[volatileBit]
	if mapDir == 0 {
		return 0, false
	}
	tablePtr, err := img.L.ReadVirtU64(img.KernelDTB, mapDir+uint64(dirIndex)*8)
	if err != nil || tablePtr == 0 {
		return 0, false
	}
	entryVA := tablePtr + uint64(tableIndex)*uint64(ro.hmapEntrySize)
	blockOffset, err := img.L.ReadVirtU64(img.KernelDTB, entryVA+uint64(ro.hmapBlockOff))
	if err != nil {
		return 0, false
	}
	permBin, err := img.L.ReadVirtU64(img.KernelDTB, entryVA+uint64(ro.hmapPermBin))
	if err != nil {
		return 0, false
	}
	blockVA := (permBin &^ uint64(0xF)) + blockOffset
	// +4 skips the signed cell-size prefix; callers read the cell body directly.
	return blockVA + suboffset + 4, true
}

// decomposeCellIndex splits a 32-bit registry cell index into its storage class
// (Stable=0 / Volatile=1), directory index, table index, and in-bin offset —
// the layout Windows uses to map cells through the hive's _HMAP directory/table.
func decomposeCellIndex(cell uint32) (volatileBit, dirIndex, tableIndex uint32, suboffset uint64) {
	volatileBit = (cell >> 31) & 0x1
	dirIndex = (cell >> 21) & 0x3FF
	tableIndex = (cell >> 12) & 0x1FF
	suboffset = uint64(cell & 0xFFF)
	return
}

// RegKey is a resolved key node.
type RegKey struct {
	NodeVA uint64
}

// GetKey navigates a backslash-free path segment list from the hive root.
func (img *Image) GetKey(h *Hive, path ...string) (*RegKey, error) {
	ro, err := img.reg()
	if err != nil {
		return nil, err
	}
	nodeVA, ok := img.translateCell(ro, h, h.RootCell)
	if !ok {
		return nil, fmt.Errorf("root cell %#x unmapped", h.RootCell)
	}
	for _, seg := range path {
		child, ok := img.findSubkey(ro, h, nodeVA, seg)
		if !ok {
			return nil, fmt.Errorf("subkey %q not found", seg)
		}
		nodeVA = child
	}
	return &RegKey{NodeVA: nodeVA}, nil
}

// findSubkey returns the node VA of the named direct child of nodeVA.
func (img *Image) findSubkey(ro *regOffsets, h *Hive, nodeVA uint64, name string) (uint64, bool) {
	var found uint64
	var ok bool
	img.eachSubkey(ro, h, nodeVA, func(childVA uint64, childName string) bool {
		if equalFold(childName, name) {
			found, ok = childVA, true
			return false
		}
		return true
	})
	return found, ok
}

// eachSubkey invokes fn for every direct child key of nodeVA (both storage
// classes). fn returns false to stop early.
func (img *Image) eachSubkey(ro *regOffsets, h *Hive, nodeVA uint64, fn func(childVA uint64, name string) bool) {
	// SubKeyLists[0]=stable, [1]=volatile cell indices to _CM_KEY_INDEX.
	for i := 0; i < 2; i++ {
		listCell, err := img.readU32(img.KernelDTB, nodeVA+uint64(ro.knSubKeyLists)+uint64(i*4))
		if err != nil || listCell == hcellNil || listCell == 0 {
			continue
		}
		if !img.walkIndex(ro, h, listCell, 0, fn) {
			return
		}
	}
}

// walkIndex expands a subkey index cell (ri/lh/lf/li) into child key nodes,
// recursing through ri roots. Returns false if fn asked to stop.
func (img *Image) walkIndex(ro *regOffsets, h *Hive, cell uint32, depth int, fn func(uint64, string) bool) bool {
	if depth > 16 {
		return true // guard against a cyclic/corrupt index
	}
	va, ok := img.translateCell(ro, h, cell)
	if !ok {
		return true
	}
	sig, err := img.L.ReadVirt(img.KernelDTB, va, 2)
	if err != nil {
		return true
	}
	count, err := img.readU16(img.KernelDTB, va+uint64(ro.kiCount))
	if err != nil {
		return true
	}
	listVA := va + uint64(ro.kiList)
	switch {
	case sig[0] == 'r' && sig[1] == 'i':
		// index root: each entry is a cell index to a further index.
		for j := 0; j < int(count); j++ {
			sub, err := img.readU32(img.KernelDTB, listVA+uint64(j*4))
			if err != nil {
				break
			}
			if !img.walkIndex(ro, h, sub, depth+1, fn) {
				return false
			}
		}
	case sig[0] == 'l' && (sig[1] == 'f' || sig[1] == 'h'):
		// fast/hash leaf: entries are (cell, hash) pairs — stride 2 ulongs.
		for j := 0; j < int(count); j++ {
			sub, err := img.readU32(img.KernelDTB, listVA+uint64(j*8))
			if err != nil {
				break
			}
			if !img.emitKeyNode(ro, h, sub, fn) {
				return false
			}
		}
	case sig[0] == 'l' && sig[1] == 'i':
		// index leaf: entries are bare cell indices — stride 1 ulong.
		for j := 0; j < int(count); j++ {
			sub, err := img.readU32(img.KernelDTB, listVA+uint64(j*4))
			if err != nil {
				break
			}
			if !img.emitKeyNode(ro, h, sub, fn) {
				return false
			}
		}
	default:
		// A lone key node addressed directly.
		return img.emitKeyNode(ro, h, cell, fn)
	}
	return true
}

// emitKeyNode reads a _CM_KEY_NODE cell and passes its VA + name to fn.
func (img *Image) emitKeyNode(ro *regOffsets, h *Hive, cell uint32, fn func(uint64, string) bool) bool {
	va, ok := img.translateCell(ro, h, cell)
	if !ok {
		return true
	}
	sig, err := img.L.ReadVirt(img.KernelDTB, va, 2)
	if err != nil || sig[0] != 'n' || sig[1] != 'k' {
		return true
	}
	name := img.readKeyName(ro, va)
	return fn(va, name)
}

func (img *Image) readKeyName(ro *regOffsets, nodeVA uint64) string {
	flags, _ := img.readU16(img.KernelDTB, nodeVA+uint64(ro.knFlags))
	nlen, _ := img.readU16(img.KernelDTB, nodeVA+uint64(ro.knNameLength))
	if nlen == 0 || nlen > 512 {
		return ""
	}
	raw, err := img.L.ReadVirt(img.KernelDTB, nodeVA+uint64(ro.knName), int(nlen))
	if err != nil {
		return ""
	}
	if flags&keyCompName != 0 {
		return string(raw) // 8-bit compressed (ASCII)
	}
	return utf16leToString(raw)
}

// RegValue is a decoded registry value.
type RegValue struct {
	Name string
	Type uint32
	Data []byte
}

// Values returns all values of a key.
func (img *Image) Values(h *Hive, k *RegKey) ([]RegValue, error) {
	ro, err := img.reg()
	if err != nil {
		return nil, err
	}
	count, err := img.readU32(img.KernelDTB, k.NodeVA+uint64(ro.knValueList))
	if err != nil || count == 0 || count > 0x10000 {
		return nil, nil
	}
	listCell, err := img.readU32(img.KernelDTB, k.NodeVA+uint64(ro.knValueList)+4)
	if err != nil || listCell == hcellNil {
		return nil, nil
	}
	listVA, ok := img.translateCell(ro, h, listCell)
	if !ok {
		return nil, nil
	}
	var out []RegValue
	for i := 0; i < int(count); i++ {
		valCell, err := img.readU32(img.KernelDTB, listVA+uint64(i*4))
		if err != nil || valCell == hcellNil || valCell == 0 {
			continue
		}
		if v, ok := img.readValue(ro, h, valCell); ok {
			out = append(out, v)
		}
	}
	return out, nil
}

func (img *Image) readValue(ro *regOffsets, h *Hive, cell uint32) (RegValue, bool) {
	va, ok := img.translateCell(ro, h, cell)
	if !ok {
		return RegValue{}, false
	}
	sig, err := img.L.ReadVirt(img.KernelDTB, va, 2)
	if err != nil || sig[0] != 'v' || sig[1] != 'k' {
		return RegValue{}, false
	}
	nlen, _ := img.readU16(img.KernelDTB, va+uint64(ro.kvNameLength))
	dataLen, _ := img.readU32(img.KernelDTB, va+uint64(ro.kvDataLength))
	typ, _ := img.readU32(img.KernelDTB, va+uint64(ro.kvType))
	flags, _ := img.readU16(img.KernelDTB, va+uint64(ro.kvFlags))

	var name string
	if nlen > 0 && nlen <= 512 {
		if raw, err := img.L.ReadVirt(img.KernelDTB, va+uint64(ro.kvName), int(nlen)); err == nil {
			if flags&valueCompName != 0 {
				name = string(raw)
			} else {
				name = utf16leToString(raw)
			}
		}
	}
	data := img.readValueData(ro, h, va, dataLen)
	return RegValue{Name: name, Type: typ, Data: data}, true
}

// readValueData resolves a value's payload: inline (<=4 bytes packed in the Data
// field), big-data (segmented), or a direct data cell.
func (img *Image) readValueData(ro *regOffsets, h *Hive, valueVA uint64, dataLen uint32) []byte {
	size := dataLen &^ uint32(valueInline)
	if dataLen&valueInline != 0 {
		// Payload is stored in the 4-byte Data field itself.
		raw, err := img.L.ReadVirt(img.KernelDTB, valueVA+uint64(ro.kvData), 4)
		if err != nil {
			return nil
		}
		if size > 4 {
			size = 4
		}
		return raw[:size]
	}
	if size == 0 {
		return nil
	}
	dataCell, err := img.readU32(img.KernelDTB, valueVA+uint64(ro.kvData))
	if err != nil || dataCell == hcellNil {
		return nil
	}
	if size > bigDataMax {
		return img.readBigData(ro, h, dataCell, size)
	}
	dataVA, ok := img.translateCell(ro, h, dataCell)
	if !ok {
		return nil
	}
	raw, err := img.L.ReadVirt(img.KernelDTB, dataVA, int(size))
	if err != nil {
		return nil
	}
	return raw
}

// readBigData reassembles a value split across multiple cells via _CM_BIG_DATA.
func (img *Image) readBigData(ro *regOffsets, h *Hive, cell uint32, size uint32) []byte {
	va, ok := img.translateCell(ro, h, cell)
	if !ok {
		return nil
	}
	sig, err := img.L.ReadVirt(img.KernelDTB, va, 2)
	if err != nil || sig[0] != 'd' || sig[1] != 'b' {
		return nil
	}
	segCount, _ := img.readU16(img.KernelDTB, va+uint64(ro.bdCount))
	listCell, err := img.readU32(img.KernelDTB, va+uint64(ro.bdList))
	if err != nil || listCell == hcellNil {
		return nil
	}
	listVA, ok := img.translateCell(ro, h, listCell)
	if !ok {
		return nil
	}
	out := make([]byte, 0, size)
	for i := 0; i < int(segCount) && uint32(len(out)) < size; i++ {
		segCell, err := img.readU32(img.KernelDTB, listVA+uint64(i*4))
		if err != nil || segCell == hcellNil {
			break
		}
		segVA, ok := img.translateCell(ro, h, segCell)
		if !ok {
			break
		}
		want := int(size) - len(out)
		if want > bigDataSeg {
			want = bigDataSeg
		}
		seg, err := img.L.ReadVirt(img.KernelDTB, segVA, want)
		if err != nil {
			break
		}
		out = append(out, seg...)
	}
	return out
}

// --- small read helpers -----------------------------------------------------

func (img *Image) readU16(dtb, va uint64) (uint16, error) {
	b, err := img.L.ReadVirt(dtb, va, 2)
	if err != nil {
		return 0, err
	}
	return uint16(b[0]) | uint16(b[1])<<8, nil
}

func (img *Image) readU32(dtb, va uint64) (uint32, error) {
	b, err := img.L.ReadVirt(dtb, va, 4)
	if err != nil {
		return 0, err
	}
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24, nil
}

// --- string helpers ---------------------------------------------------------

// utf16leToString decodes UTF-16LE bytes to a Go string, keeping the printable
// BMP subset (registry names/paths are effectively ASCII-in-UTF-16 in practice).
func utf16leToString(b []byte) string {
	out := make([]rune, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := rune(uint16(b[i]) | uint16(b[i+1])<<8)
		if c == 0 {
			break
		}
		out = append(out, c)
	}
	return string(out)
}

// equalFold is an ASCII case-insensitive string equality.
func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return equalFoldPrefix(a, b, len(a))
}

// hasSuffixFold reports whether s ends with suf, case-insensitively (ASCII).
func hasSuffixFold(s, suf string) bool {
	if len(s) < len(suf) {
		return false
	}
	return equalFoldPrefix(s[len(s)-len(suf):], suf, len(suf))
}

func equalFoldPrefix(a, b string, n int) bool {
	for i := 0; i < n; i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 32
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 32
		}
		if ca != cb {
			return false
		}
	}
	return true
}
