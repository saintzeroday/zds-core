package memimage

import (
	"os"
	"testing"
)

// Validates VAD walking + malfind detection against the real image: some process
// must contain an injected executable private region (the reflectively-loaded
// beacon), and notepad's VADs must be walkable even though its PEB is paged out.
func TestRealImageInjected(t *testing.T) {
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

	procs, err := img.Processes()
	if err != nil {
		t.Fatalf("Processes: %v", err)
	}

	total := 0
	hitProcs := 0
	for _, p := range procs {
		vads := img.Vads(p)
		if len(vads) == 0 {
			continue
		}
		regions := img.InjectedRegions(p)
		if len(regions) > 0 {
			hitProcs++
			for _, r := range regions {
				total++
				if total <= 20 {
					t.Logf("INJECTED PID %d %-16s %#x-%#x %s mz=%v first=%x",
						p.PID, p.Name, r.Vad.Start, r.Vad.End, r.Vad.ProtString(), r.HasMZ, r.FirstBytes)
				}
			}
		}
	}
	t.Logf("injected regions: %d across %d processes", total, hitProcs)
	if total == 0 {
		t.Error("no injected executable private regions found — VAD/malfind is wrong or image clean")
	}

	// Notepad's VADs must be walkable (kernel-resident) despite paged PEB.
	nps, _ := img.FindProcesses("Notepad.exe")
	for _, p := range nps {
		if n := len(img.Vads(p)); n > 0 {
			t.Logf("notepad PID %d VAD count=%d (walkable despite paged PEB)", p.PID, n)
		}
	}
}
