package memscan

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeImage writes data to a temp .raw file and returns its path.
func writeImage(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write image: %v", err)
	}
	return path
}

func TestScanImageFindsIndicators(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString(strings.Repeat("\x00", 100))
	buf.WriteString("harmless string here")
	buf.WriteString(strings.Repeat("\x00", 50))
	buf.WriteString("call to VirtualAllocEx then WriteProcessMemory")
	buf.WriteString(strings.Repeat("\x00", 50))
	buf.WriteString("AmsiScanBuffer patch applied")

	path := writeImage(t, "dirty.raw", buf.Bytes())
	report, err := ScanImage(path, Options{})
	if err != nil {
		t.Fatalf("ScanImage returned error: %v", err)
	}

	want := map[string]bool{"remote-alloc": false, "remote-write": false, "amsi-bypass": false}
	for _, f := range report.Findings {
		if _, ok := want[f.Rule]; ok {
			want[f.Rule] = true
		}
	}
	for rule, found := range want {
		if !found {
			t.Errorf("ScanImage did not find indicator %q; findings=%v", rule, report.Findings)
		}
	}
}

func TestScanImageWideStrings(t *testing.T) {
	// UTF-16LE encoding of an injection API name should still be carved+matched.
	var buf bytes.Buffer
	buf.WriteString(strings.Repeat("\x00\x01", 40)) // noise that is not printable-wide
	for _, c := range "CreateRemoteThread" {
		buf.WriteByte(byte(c))
		buf.WriteByte(0x00)
	}
	path := writeImage(t, "wide.raw", buf.Bytes())
	report, err := ScanImage(path, Options{MinStringLen: 4})
	if err != nil {
		t.Fatalf("ScanImage returned error: %v", err)
	}
	var got bool
	for _, f := range report.Findings {
		if f.Rule == "remote-thread" {
			got = true
		}
	}
	if !got {
		t.Errorf("ScanImage did not match wide (UTF-16LE) CreateRemoteThread; findings=%v", report.Findings)
	}
}

func TestScanImageDedupesAcrossWindows(t *testing.T) {
	// A string straddling a window boundary must be reported exactly once.
	r := &Reader{}
	_ = r // window override is exercised via a small window below
	data := make([]byte, 0, 9000)
	data = append(data, bytes.Repeat([]byte{0}, 4090)...)
	data = append(data, []byte("VirtualAllocEx")...)
	data = append(data, bytes.Repeat([]byte{0}, 4090)...)
	path := writeImage(t, "boundary.raw", data)

	rd, err := Open(path, 0)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := rd.SetWindow(4096, 64); err != nil {
		t.Fatalf("set window: %v", err)
	}
	seen := map[string]int{}
	dedupe := map[string]struct{}{}
	err = rd.Each(func(w Window) error {
		for _, cs := range CarveStrings(w, 6) {
			for _, f := range scanString(cs) {
				key := f.Rule
				k2 := f.Rule + "|" + itoa(f.Offset)
				if _, dup := dedupe[k2]; dup {
					continue
				}
				dedupe[k2] = struct{}{}
				seen[key]++
			}
		}
		return nil
	})
	rd.Close()
	if err != nil {
		t.Fatalf("each: %v", err)
	}
	if seen["remote-alloc"] != 1 {
		t.Errorf("remote-alloc counted %d times across windows, want 1", seen["remote-alloc"])
	}
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func TestDiffIsolatesDirtyOnly(t *testing.T) {
	clean := &ScanReport{
		Image: "clean.raw",
		Findings: []Finding{
			{Category: "indicator", Rule: "remote-alloc", Severity: SevMedium, Evidence: "VirtualAllocEx"},
		},
	}
	dirty := &ScanReport{
		Image: "dirty.raw",
		Findings: []Finding{
			{Category: "indicator", Rule: "remote-alloc", Severity: SevMedium, Evidence: "VirtualAllocEx"},
			{Category: "indicator", Rule: "cobaltstrike", Severity: SevCritical, Evidence: "beacon.x64.dll"},
			{Category: "indicator", Rule: "amsi-bypass", Severity: SevHigh, Evidence: "AmsiScanBuffer"},
		},
	}
	d := Diff(clean, dirty)
	if d.Shared != 1 {
		t.Errorf("Diff shared = %d, want 1", d.Shared)
	}
	if len(d.OnlyInDirty) != 2 {
		t.Fatalf("Diff OnlyInDirty = %d findings, want 2: %v", len(d.OnlyInDirty), d.OnlyInDirty)
	}
	if d.OnlyInDirty[0].Rule != "cobaltstrike" {
		t.Errorf("Diff OnlyInDirty[0] = %q, want cobaltstrike (highest severity first)", d.OnlyInDirty[0].Rule)
	}
	if !d.Infected() {
		t.Error("Diff.Infected() = false, want true (dirty has new critical finding)")
	}
}

func TestDiffCleanWhenIdentical(t *testing.T) {
	f := []Finding{{Category: "indicator", Rule: "remote-alloc", Severity: SevMedium, Evidence: "VirtualAllocEx"}}
	clean := &ScanReport{Image: "a.raw", Findings: f}
	dirty := &ScanReport{Image: "b.raw", Findings: f}
	d := Diff(clean, dirty)
	if len(d.OnlyInDirty) != 0 {
		t.Errorf("Diff OnlyInDirty = %d, want 0 for identical images", len(d.OnlyInDirty))
	}
	if d.Infected() {
		t.Error("Diff.Infected() = true, want false for identical images")
	}
}

func TestEntropyRegionDetection(t *testing.T) {
	// A run of high-entropy bytes (a simple LCG stands in for packed data)
	// bracketed by zero padding should produce exactly one region.
	data := make([]byte, 0, 2048)
	data = append(data, bytes.Repeat([]byte{0}, 512)...)
	var x uint32 = 0x12345
	for i := 0; i < 1024; i++ {
		x = x*1664525 + 1013904223
		data = append(data, byte(x>>24))
	}
	data = append(data, bytes.Repeat([]byte{0}, 512)...)

	es := newEntropyScan()
	es.feed(Window{Off: 0, Data: data})
	regions := es.finalize()
	if len(regions) == 0 {
		t.Fatal("entropy scan found no high-entropy region in packed data")
	}
	if regions[0].Entropy < EntropyThreshold {
		t.Errorf("region entropy = %.2f, want >= %.1f", regions[0].Entropy, EntropyThreshold)
	}
}

func TestYaraCompileAndScan(t *testing.T) {
	rule := `rule test_beacon {
		strings:
			$a = "malicious_marker"
			$b = { DE AD BE EF }
		condition:
			any of them
	}`
	rs, err := CompileRules(rule)
	if err != nil {
		t.Fatalf("CompileRules: %v", err)
	}
	data := append([]byte("prefix malicious_marker suffix"), 0xDE, 0xAD, 0xBE, 0xEF)
	scan := rs.NewScan()
	scan.Feed(Window{Off: 0, Data: data})
	hits, warnings := scan.Finalize()
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if len(hits) != 1 {
		t.Fatalf("YARA hits = %d, want 1", len(hits))
	}
	if hits[0].Rule != "test_beacon" {
		t.Errorf("hit rule = %q, want test_beacon", hits[0].Rule)
	}
}

func TestTechniquesSummary(t *testing.T) {
	r := &ScanReport{Findings: []Finding{
		{Rule: "remote-alloc", Attack: []string{"T1055.001"}},
		{Rule: "amsi-bypass", Attack: []string{"T1562.001"}},
		{Rule: "reflective-load", Attack: []string{"T1055.001", "T1620"}},
	}}
	techs := r.Techniques()
	if len(techs) != 3 {
		t.Fatalf("Techniques() = %d, want 3: %v", len(techs), techs)
	}
	if techs[0].ID != "T1055.001" || techs[0].Count != 2 {
		t.Errorf("top technique = %+v, want T1055.001 count 2", techs[0])
	}
	if techs[0].Name == "" {
		t.Error("technique name is empty; techniqueNames table out of sync")
	}
}
