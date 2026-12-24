package memimage

import (
	"os"
	"testing"
)

// Integration test against a real image. Skipped unless ZDS_MEMIMAGE and
// ZDS_MEMISF point at a raw image and its matching ISF. Validates that native
// enumeration reproduces the ground-truth process list.
func TestRealImageEnumeration(t *testing.T) {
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
	t.Logf("kernel DTB=%#x base=%#x", img.KernelDTB, img.KernelBase)

	procs, err := img.Processes()
	if err != nil {
		t.Fatalf("Processes: %v", err)
	}
	t.Logf("enumerated %d processes", len(procs))

	byPID := map[uint64]Process{}
	for _, p := range procs {
		byPID[p.PID] = p
	}
	// Ground truth from the vol3 pass.
	want := map[uint64]string{
		4752: "SylantStrikeIn", // ImageFileName is truncated to 15 bytes
		8564: "Notepad.exe",
		8680: "Notepad.exe",
		4476: "MsMpEng.exe",
	}
	for pid, name := range want {
		p, ok := byPID[pid]
		if !ok {
			t.Errorf("process PID %d (%s) not enumerated", pid, name)
			continue
		}
		if p.Name != name {
			t.Errorf("PID %d name = %q, want %q", pid, p.Name, name)
		}
		if p.DTB == 0 {
			t.Errorf("PID %d has zero DTB", pid)
		}
	}
}
