// Package memimage is a pure-Go kernel memory-forensics engine for raw Windows
// x64 physical memory images. It reconstructs enough kernel state to enumerate
// processes, translate virtual addresses, walk loaded modules and VADs, and
// detect the EDR-tampering / injection tradecraft that a byte-level scan
// (forensic/memscan) can only triage. No CGO, no Volatility at runtime.
//
// Symbol offsets are read from a Volatility ISF file (the JSON symbol table
// generated from the kernel PDB) rather than hardcoded, so the engine stays
// correct across Windows builds instead of silently reading the wrong field
// offsets on the next patch level.
//
// Files:
//   - isf.go:     ISF (xz+JSON) symbol/type loader
//   - layer.go:   physical file layer + x64 4-level page-table translation + DTB find
//   - process.go: kernel-base discovery, EPROCESS list walk, per-process spaces
//   - module.go:  PEB LDR module list (loaded DLLs, unlinked detection)
//   - vad.go:     VAD tree walk, injected executable private-region detection
//   - hooks.go:   ntdll export parse + inline/unhook detection
//   - edrhook.go: orchestration + INFECTED/CLEAN verdict
package memimage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/saintzeroday/zds-core/internal/xz"
)

// Symbol-file ingestion budgets, independent of the memory image's size.
// Dictionary capacity is bounded per block by the documented xz vendor patch;
// these are not a ceiling on total process memory or decoding CPU time.
const maxISFBytes int64 = 256 << 20
const maxISFDictBytes = 64 << 20

// ISF is the subset of a Volatility Intermediate Symbol Format file we consume:
// symbol addresses (offsets from the module base) and struct member offsets.
type ISF struct {
	Symbols   map[string]isfSymbol `json:"symbols"`
	UserTypes map[string]isfType   `json:"user_types"`
	Metadata  json.RawMessage      `json:"metadata"`
}

type isfSymbol struct {
	Address uint64 `json:"address"` // offset from module (kernel) base
}

type isfType struct {
	Size   int                 `json:"size"`
	Fields map[string]isfField `json:"fields"`
}

type isfField struct {
	Offset int          `json:"offset"`
	Type   isfFieldType `json:"type"`
}

// The ISF bitfield descriptor supplies layout details that vary by build.
type isfFieldType struct {
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	BitPosition *int   `json:"bit_position"`
	BitLength   *int   `json:"bit_length"`
}

// LoadISF reads an ISF file. It accepts either an xz-compressed .json.xz (as
// Volatility ships them) or a plain .json.
func LoadISF(path string) (*ISF, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open isf: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat isf: %w", err)
	}
	if info.Size() > maxISFBytes {
		return nil, fmt.Errorf("isf file exceeds the %d byte budget", maxISFBytes)
	}
	return decodeISF(f, hasSuffix(path, ".xz"), maxISFBytes)
}

func decodeISF(input io.Reader, compressed bool, maxBytes int64) (*ISF, error) {
	if maxBytes <= 0 || maxBytes > maxISFBytes {
		return nil, fmt.Errorf("invalid isf byte budget")
	}
	encoded, err := io.ReadAll(io.LimitReader(input, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read isf: %w", err)
	}
	if int64(len(encoded)) > maxBytes {
		return nil, fmt.Errorf("isf input exceeds the %d byte budget", maxBytes)
	}
	data := encoded
	if compressed {
		xr, err := (xz.ReaderConfig{MaxDictCap: maxISFDictBytes}).NewReader(bytes.NewReader(encoded))
		if err != nil {
			return nil, fmt.Errorf("xz reader: %w", err)
		}
		data, err = io.ReadAll(io.LimitReader(xr, maxBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read decompressed isf: %w", err)
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("decompressed isf exceeds the %d byte budget", maxBytes)
		}
	}
	var isf ISF
	if err := json.Unmarshal(data, &isf); err != nil {
		return nil, fmt.Errorf("decode isf json: %w", err)
	}
	// The kernel ISF carries both symbols and types; the bundled netscan/services
	// tables are type-only (no symbols). Require types; symbols are optional so the
	// aux tables load too.
	if len(isf.UserTypes) == 0 {
		return nil, fmt.Errorf("isf has no user types")
	}
	return &isf, nil
}

// Symbol returns a symbol's offset from the kernel base, erroring if absent.
func (i *ISF) Symbol(name string) (uint64, error) {
	s, ok := i.Symbols[name]
	if !ok {
		return 0, fmt.Errorf("symbol %q not in isf", name)
	}
	return s.Address, nil
}

// Off returns the byte offset of struct.field, erroring if either is absent.
// Offsets are load-bearing; a wrong one reads garbage, so a miss is a hard error
// rather than a zero.
func (i *ISF) Off(structName, field string) (int, error) {
	t, ok := i.UserTypes[structName]
	if !ok {
		return 0, fmt.Errorf("struct %q not in isf", structName)
	}
	f, ok := t.Fields[field]
	if !ok {
		return 0, fmt.Errorf("field %s.%s not in isf", structName, field)
	}
	return f.Offset, nil
}

// Size returns a struct's size in bytes.
func (i *ISF) Size(structName string) (int, error) {
	t, ok := i.UserTypes[structName]
	if !ok {
		return 0, fmt.Errorf("struct %q not in isf", structName)
	}
	return t.Size, nil
}

func hasSuffix(s, suf string) bool {
	return len(s) >= len(suf) && s[len(s)-len(suf):] == suf
}
