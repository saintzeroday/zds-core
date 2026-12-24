package memimage

import (
	"bytes"
)

// pool.go is a physical-image pool-tag scanner — the primitive netscan and any
// other pool-object enumeration builds on. Windows allocates kernel objects from
// pool with a 16-byte _POOL_HEADER whose PoolTag (a 4-byte ASCII tag, e.g. "TcpE")
// sits at header+0x4. Scanning the raw image for a tag and stepping back to the
// header start recovers the allocation even when the object has been freed or
// unlinked from every live list — the reason pool scanning survives anti-forensics
// that list-walking does not.

// pool header geometry (from _POOL_HEADER: size 16, PoolTag at +0x4).
const (
	poolHeaderSize = 0x10
	poolTagOffset  = 0x4
)

// PoolHit is one pool-tag match, expressed in FILE offsets so it works for both
// flat images (file offset == physical) and crash dumps (where present pages are
// packed and physical != file).
type PoolHit struct {
	HeaderOff uint64 // file offset of the _POOL_HEADER
	ObjectOff uint64 // file offset of the pooled object body (header + 0x10)
}

// ScanPoolTag scans the whole image file for a 4-byte pool tag and returns every
// hit. The object body for a tagless (no _OBJECT_HEADER) nonpaged allocation —
// which is what the network endpoint objects are — begins one pool header past
// the header start. Scanning the file directly finds the tag regardless of the
// physical layout; object fields are then read in file space.
func (img *Image) ScanPoolTag(tag [4]byte) []PoolHit {
	return img.scanPoolTag(tag[:], 0)
}

// scanPoolTag streams the image in overlapping windows so a tag straddling a
// window boundary is still found. maxHits == 0 means unbounded.
func (img *Image) scanPoolTag(tag []byte, maxHits int) []PoolHit {
	const window = 16 << 20 // 16 MiB
	overlap := len(tag) - 1
	var hits []PoolHit
	size := uint64(img.L.Size())
	buf := make([]byte, window)

	var base uint64
	for base < size {
		n := window
		if uint64(n) > size-base {
			n = int(size - base)
		}
		chunk, err := img.L.readAt(base, n)
		if err != nil {
			break
		}
		copy(buf, chunk)
		region := buf[:n]

		off := 0
		for {
			i := bytes.Index(region[off:], tag)
			if i < 0 {
				break
			}
			tagOff := base + uint64(off+i)
			if tagOff >= poolTagOffset {
				headerOff := tagOff - poolTagOffset
				hits = append(hits, PoolHit{
					HeaderOff: headerOff,
					ObjectOff: headerOff + poolHeaderSize,
				})
				if maxHits > 0 && len(hits) >= maxHits {
					return hits
				}
			}
			off += i + 1
		}

		if base+uint64(n) >= size {
			break
		}
		base += uint64(n - overlap)
	}
	return hits
}
