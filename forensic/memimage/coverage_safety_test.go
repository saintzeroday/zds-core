package memimage

import (
	"encoding/binary"
	"math"
	"strings"
	"testing"
)

func TestCoverageSafety_VADTraversalReport(t *testing.T) {
	tests := []struct {
		name, wantWarning string
		prepare           func([]byte)
	}{
		{"unreadable node", "unreadable nodes", func(b []byte) { binary.LittleEndian.PutUint64(b[0x5048:], 0xb010) }},
		{"cycle", "repeated nodes", func(b []byte) {
			binary.LittleEndian.PutUint64(b[0x5048:], 0x6010)
			binary.LittleEndian.PutUint64(b[0x6010:], 0x6010)
		}},
		{"invalid pointer", "invalid nodes", func(b []byte) { binary.LittleEndian.PutUint64(b[0x5048:], 8) }},
		{"missing executable sample", "executable-region samples unreadable", func(b []byte) {
			binary.LittleEndian.PutUint64(b[0x5048:], 0x6010)
			binary.LittleEndian.PutUint32(b[0x6000+44:], 11)
			binary.LittleEndian.PutUint32(b[0x6000+48:], 11)
			binary.LittleEndian.PutUint32(b[0x6000+72:], 6<<10|1<<3)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := vadSafetyMemory(t)
			tt.prepare(data)
			img := vadSafetyProcessImage(t, data, vadSafetyISF(t))
			report, err := img.Analyze(AnalyzeOptions{})
			if err != nil {
				t.Fatal(err)
			}
			warnings := strings.Join(report.Warnings, "\n")
			if !strings.Contains(warnings, "PID 4 injection coverage") || !strings.Contains(warnings, tt.wantWarning) {
				t.Errorf("warnings = %v, want process traversal diagnostic %q", report.Warnings, tt.wantWarning)
			}
			var text strings.Builder
			report.WriteText(&text)
			if !strings.Contains(text.String(), "INCOMPLETE") || strings.Contains(text.String(), "CLEAN") {
				t.Errorf("incomplete traversal got clean report: %s", text.String())
			}
		})
	}
}

func TestCoverageSafety_VADBudgetAndRootReads(t *testing.T) {
	data := vadSafetyMemory(t)
	binary.LittleEndian.PutUint64(data[0x5048:], 0x6010)
	binary.LittleEndian.PutUint64(data[0x6010:], 0x7010)
	img := vadSafetyProcessImage(t, data, vadSafetyISF(t))
	vads, err := img.walkVads(Process{EprocVA: 0x5000}, 1)
	if err == nil || len(vads) != 1 || !strings.Contains(err.Error(), "node limit reached=true") {
		t.Errorf("limited walk = %d records, %v", len(vads), err)
	}
	for _, addr := range []uint64{0xb000, math.MaxUint64 - 8} {
		vads, err := img.VadsChecked(Process{EprocVA: addr})
		if err == nil || len(vads) != 0 {
			t.Errorf("bad root %x = %d records, %v", addr, len(vads), err)
		}
	}
	clean := vadSafetyProcessImage(t, vadSafetyMemory(t), vadSafetyISF(t))
	if vads, err := clean.VadsChecked(Process{EprocVA: 0x5000}); err != nil || len(vads) != 0 {
		t.Errorf("empty valid tree = %d records, %v", len(vads), err)
	}
}

func TestCoverageSafety_ProcessListAndModuleReads(t *testing.T) {
	data := vadSafetyMemory(t)
	img := vadSafetyProcessImage(t, data, vadSafetyISF(t))
	// Override only the synthetic list's second link using a fresh fixture.
	binary.LittleEndian.PutUint64(data[0x5010:], 0x5010)
	img.L = openBytes(t, data)
	procs, err := img.ProcessesChecked()
	if len(procs) != 1 || err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("checked process list = %d, %v", len(procs), err)
	}
	if old, err := img.Processes(); len(old) != 1 || err != nil {
		t.Errorf("compatibility process list = %d, %v", len(old), err)
	}
	report, err := img.Analyze(AnalyzeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(report.Warnings, " "), "process enumeration coverage") {
		t.Errorf("process coverage missing: %v", report.Warnings)
	}
	modules, err := img.ModulesChecked(Process{PebVA: 0xb000, DTB: 0x1000})
	if err == nil || len(modules) != 0 {
		t.Errorf("unreadable PEB = %d modules, %v", len(modules), err)
	}
	if _, err := img.ldrListChecked(0x1000, 0xb000, 0, 0); err == nil {
		t.Error("unreadable loader head accepted")
	}
}

func TestCoverageSafety_BaselineAndWarningsBounded(t *testing.T) {
	img := vadSafetyProcessImage(t, vadSafetyMemory(t), vadSafetyISF(t))
	img.L.mapWarnings = []string{"truncated synthetic acquisition"}
	injections, hooks, err := img.baselineSets()
	if err == nil || len(injections) != 0 || len(hooks) != 0 {
		t.Errorf("incomplete baseline suppression = %v %v %v", injections, hooks, err)
	}
	report := &Report{}
	for i := 0; i < 1000; i++ {
		report.addWarning(strings.Repeat("x", 1000))
	}
	if len(report.Warnings) != 65 || report.Warnings[64] != "additional coverage warnings omitted" {
		t.Fatalf("warning count = %d, want bounded summary", len(report.Warnings))
	}
	if len(report.Warnings[0]) > 515 {
		t.Error("individual warning is unbounded")
	}
}
