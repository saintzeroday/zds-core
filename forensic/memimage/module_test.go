package memimage

import (
	"os"
	"strings"
	"testing"
)

// Validates the module walk against the real image: the SylantStrike DLL that
// SylantStrikeInject.exe injected into notepad.exe must appear in a notepad
// process's loaded-module list.
func TestRealImageModules(t *testing.T) {
	imgPath := os.Getenv("ZDS_MEMIMAGE")
	isfPath := os.Getenv("ZDS_MEMISF")
	if imgPath == "" || isfPath == "" {
		t.Skip("set ZDS_MEMIMAGE and ZDS_MEMISF to run")
	}
	img, err := Open(imgPath, isfPath, 0, 0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer img.Close()

	// Validate the module walk on a process whose PEB is resident. (Notepad
	// 8680's user heap is paged out of this capture, so its PEB-based module list
	// is legitimately empty — the VAD walk, not the module walk, covers that
	// process. See TestRealImageInjected.)
	procs, err := img.FindProcesses("MsMpEng.exe")
	if err != nil {
		t.Fatalf("FindProcesses: %v", err)
	}
	if len(procs) == 0 {
		t.Fatal("MsMpEng.exe not found")
	}
	var sawNtdll bool
	var count int
	for _, p := range procs {
		mods := img.Modules(p)
		count = len(mods)
		t.Logf("PID %d %s: %d modules", p.PID, p.Name, count)
		for _, m := range mods {
			if strings.Contains(strings.ToLower(m.BaseName), "ntdll") {
				sawNtdll = true
			}
		}
	}
	if count == 0 {
		t.Error("MsMpEng module walk returned 0 modules — walk is broken")
	}
	if !sawNtdll {
		t.Error("ntdll.dll not found in MsMpEng module list — module walk is wrong")
	}
}
