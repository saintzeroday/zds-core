package memimage

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// A deliberately shifted synthetic layout; these are not Windows build offsets.
func vadSafetyISF(t *testing.T) *ISF {
	t.Helper()
	const data = `{"user_types":{
"_EPROCESS":{"size":256,"fields":{"VadRoot":{"offset":64}}},
"_RTL_AVL_TREE":{"size":16,"fields":{"Root":{"offset":8}}},
"_RTL_BALANCED_NODE":{"size":24,"fields":{"Left":{"offset":0},"Right":{"offset":8}}},
"_MMVAD_SHORT":{"size":96,"fields":{"VadNode":{"offset":16},"StartingVpn":{"offset":44},"EndingVpn":{"offset":48},"StartingVpnHigh":{"offset":52},"EndingVpnHigh":{"offset":53},"u":{"offset":72,"type":{"kind":"union","name":"vad_union"}}}},
"vad_union":{"size":8,"fields":{"VadFlags":{"offset":0,"type":{"kind":"struct","name":"vad_flags"}}}},
"vad_flags":{"size":4,"fields":{"Protection":{"offset":0,"type":{"kind":"bitfield","bit_position":10,"bit_length":5}},"PrivateMemory":{"offset":0,"type":{"kind":"bitfield","bit_position":3,"bit_length":1}},"VadType":{"offset":0,"type":{"kind":"bitfield","bit_position":20,"bit_length":3}}}}
}}`
	var isf ISF
	if err := json.Unmarshal([]byte(data), &isf); err != nil {
		t.Fatal(err)
	}
	return &isf
}

func vadSafetyMemory(t *testing.T) []byte {
	t.Helper()
	data := make([]byte, 0xa000)
	// Three page-table levels identity-map the low 2 MiB via a large page.
	binary.LittleEndian.PutUint64(data[0x1000:], 0x2001)
	binary.LittleEndian.PutUint64(data[0x2000:], 0x3001)
	binary.LittleEndian.PutUint64(data[0x3000:], 0x83)
	return data
}

// Build an actual one-process circular EPROCESS list; empty lists are invalid
// for Analyze and must not be used to bypass its enumeration invariant.
func vadSafetyProcessImage(t *testing.T, data []byte, isf *ISF) *Image {
	t.Helper()
	binary.LittleEndian.PutUint64(data[0x4000:], 0x5010)
	binary.LittleEndian.PutUint64(data[0x5010:], 0x4000)
	binary.LittleEndian.PutUint64(data[0x5000:], 4)
	binary.LittleEndian.PutUint64(data[0x5020:], 0x1000)
	copy(data[0x5030:], "synthetic.exe")
	return &Image{L: openBytes(t, data), isf: isf, KernelDTB: 0x1000,
		off: &offsets{psActiveHead: 0x4000, links: 16, pid: 0, ppid: 8, dtb: 32, peb: 40, name: 48, vadRoot: 64}}
}

func TestVadSafety_ShiftedLayoutAndEmbeddedNodes(t *testing.T) {
	data := vadSafetyMemory(t)
	binary.LittleEndian.PutUint64(data[0x5048:], 0x6010) // root is embedded at +16
	binary.LittleEndian.PutUint64(data[0x6010:], 0x7010) // left child
	binary.LittleEndian.PutUint64(data[0x7018:], 0x6010) // cycle: must terminate
	for i, node := range []int{0x6000, 0x7000} {
		binary.LittleEndian.PutUint32(data[node+44:], uint32(8+i))
		binary.LittleEndian.PutUint32(data[node+48:], uint32(8+i))
		binary.LittleEndian.PutUint32(data[node+72:], 6<<10|1<<3)
	}
	data[0x8000] = 0x90
	copy(data[0x9000:], "MZ")
	img := &Image{L: openBytes(t, data), isf: vadSafetyISF(t), KernelDTB: 0x1000}
	p := Process{EprocVA: 0x5000, DTB: 0x1000}
	vads := img.Vads(p)
	if len(vads) != 2 {
		t.Fatalf("Vads() = %+v, want two descriptors", vads)
	}
	for i, vad := range vads {
		if vad.NodeVA != uint64(0x6000+i*0x1000) || vad.Start != uint64(0x8000+i*0x1000) || vad.End != vad.Start+0x1000 || !vad.Injected() {
			t.Errorf("Vads()[%d] = %+v, want shifted private RWX descriptor", i, vad)
		}
	}
	regions := img.InjectedRegions(p)
	if len(regions) != 2 || !regions[1].HasMZ {
		t.Errorf("InjectedRegions() = %+v, want two resident regions, second MZ", regions)
	}
}

func TestVadSafety_InvalidSymbolBounds(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ISF)
	}{
		{"missing struct", func(i *ISF) { delete(i.UserTypes, "_MMVAD_SHORT") }},
		{"missing required member", func(i *ISF) { delete(i.UserTypes["_MMVAD_SHORT"].Fields, "EndingVpn") }},
		{"negative offset", func(i *ISF) { i.UserTypes["_MMVAD_SHORT"].Fields["StartingVpn"] = isfField{Offset: -1} }},
		{"overflow offset", func(i *ISF) { i.UserTypes["_MMVAD_SHORT"].Fields["StartingVpn"] = isfField{Offset: math.MaxInt} }},
		{"beyond struct", func(i *ISF) { i.UserTypes["_MMVAD_SHORT"].Fields["StartingVpn"] = isfField{Offset: 95} }},
		{"one high field missing", func(i *ISF) { delete(i.UserTypes["_MMVAD_SHORT"].Fields, "EndingVpnHigh") }},
		{"missing bitfield metadata", func(i *ISF) { i.UserTypes["vad_flags"].Fields["Protection"] = isfField{Offset: 0} }},
		{"invalid bit shift", func(i *ISF) {
			f := i.UserTypes["vad_flags"].Fields["Protection"]
			v := 31
			f.Type.BitPosition = &v
			i.UserTypes["vad_flags"].Fields["Protection"] = f
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isf := vadSafetyISF(t)
			tt.mutate(isf)
			img := &Image{isf: isf}
			if err := img.VadLayoutStatus(); err == nil {
				t.Error("invalid layout accepted")
			}
			if got := img.Vads(Process{}); got != nil {
				t.Errorf("invalid layout produced %d descriptors", len(got))
			}
		})
	}
}

func TestVadSafety_OptionalHighFields(t *testing.T) {
	isf := vadSafetyISF(t)
	delete(isf.UserTypes["_MMVAD_SHORT"].Fields, "StartingVpnHigh")
	delete(isf.UserTypes["_MMVAD_SHORT"].Fields, "EndingVpnHigh")
	vo, err := resolveVadOffsets(isf)
	if err != nil || vo.startVpnHigh != -1 || vo.endVpnHigh != -1 {
		t.Errorf("legacy layout = %+v, %v", vo, err)
	}
}

func TestVadSafety_HighVPNAndReversedRange(t *testing.T) {
	for _, reversed := range []bool{false, true} {
		data := vadSafetyMemory(t)
		binary.LittleEndian.PutUint64(data[0x5048:], 0x6010)
		binary.LittleEndian.PutUint32(data[0x6000+44:], 8)
		end := uint32(8)
		if reversed {
			end = 7
		}
		binary.LittleEndian.PutUint32(data[0x6000+48:], end)
		data[0x6000+52], data[0x6000+53] = 1, 1
		img := &Image{L: openBytes(t, data), isf: vadSafetyISF(t), KernelDTB: 0x1000}
		vads := img.Vads(Process{EprocVA: 0x5000})
		if reversed {
			if len(vads) != 0 {
				t.Errorf("reversed VPN range returned %+v", vads)
			}
		} else if len(vads) != 1 || vads[0].Start != (1<<44|0x8000) || vads[0].End != (1<<44|0x9000) {
			t.Errorf("high VPN range = %+v", vads)
		}
	}
}

func TestVadSafety_AnalysisWarnsWhenIncomplete(t *testing.T) {
	data := vadSafetyMemory(t)
	img := vadSafetyProcessImage(t, data, &ISF{})
	img.L.mapWarnings = []string{"synthetic truncated acquisition"}
	report, err := img.Analyze(AnalyzeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Warnings) != 3 {
		t.Fatalf("warnings = %v, want acquisition, VAD layout, and unavailable ntdll warnings", report.Warnings)
	}
	var text strings.Builder
	report.WriteText(&text)
	if !strings.Contains(text.String(), "INCOMPLETE") || strings.Contains(text.String(), "CLEAN") {
		t.Errorf("incomplete report claims clean: %s", text.String())
	}
	report.Findings = []Finding{{Kind: "injected_code"}}
	text.Reset()
	report.WriteText(&text)
	if !strings.Contains(text.String(), "INFECTED") || !strings.Contains(text.String(), "WARNING") {
		t.Errorf("positive evidence or warnings omitted: %s", text.String())
	}
}
