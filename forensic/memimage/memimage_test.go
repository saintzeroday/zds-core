package memimage

import "testing"

func TestClassifyStub(t *testing.T) {
	tests := []struct {
		name  string
		bytes []byte
		va    uint64
		want  HookState
	}{
		{"clean syscall stub", []byte{0x4C, 0x8B, 0xD1, 0xB8, 0x50, 0, 0, 0}, 0x1000, StubClean},
		{"jmp rel32 detour", []byte{0xE9, 0x00, 0x10, 0x00, 0x00, 0x90, 0x90, 0x90}, 0x1000, StubHooked},
		{"jmp rel8 detour", []byte{0xEB, 0x10, 0x90, 0x90, 0x90}, 0x1000, StubHooked},
		{"indirect jmp", []byte{0xFF, 0x25, 0x00, 0x00, 0x00, 0x00}, 0x1000, StubHooked},
		{"push-ret detour", []byte{0x68, 0x00, 0x20, 0x00, 0x00, 0xC3}, 0x1000, StubHooked},
		{"too short", []byte{0x4C, 0x8B}, 0x1000, StubUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := classifyStub(tt.bytes, tt.va)
			if got != tt.want {
				t.Errorf("classifyStub(%x) = %v, want %v", tt.bytes, got, tt.want)
			}
		})
	}
}

func TestClassifyStubTarget(t *testing.T) {
	// E9 with rel32 = 0x1000 at va 0x2000: target = 0x2000 + 5 + 0x1000 = 0x3005.
	b := []byte{0xE9, 0x00, 0x10, 0x00, 0x00, 0x90, 0x90, 0x90}
	state, target := classifyStub(b, 0x2000)
	if state != StubHooked {
		t.Fatalf("state = %v, want HOOKED", state)
	}
	if target != 0x3005 {
		t.Errorf("target = %#x, want 0x3005", target)
	}
}

func TestVadProtectionAndInjected(t *testing.T) {
	tests := []struct {
		name           string
		prot           int
		private        bool
		vadType        int
		wantExec       bool
		wantWrite      bool
		wantInjected   bool
		wantProtString string
	}{
		{"RWX private", protExecuteReadWrite, true, 0, true, true, true, "EXECUTE_READWRITE"},
		{"RWX image-backed", protExecuteReadWrite, false, 2, true, true, false, "EXECUTE_READWRITE"},
		{"RX private", protExecuteRead, true, 0, true, false, true, "EXECUTE_READ"},
		{"RW private (data)", protReadWrite, true, 0, false, true, false, "READWRITE"},
		{"WCX image (normal)", protExecuteWriteCopy, false, 2, true, true, false, "EXECUTE_WRITECOPY"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := Vad{Protection: tt.prot, Private: tt.private, VadType: tt.vadType}
			if v.Executable() != tt.wantExec {
				t.Errorf("Executable() = %v, want %v", v.Executable(), tt.wantExec)
			}
			if v.Writable() != tt.wantWrite {
				t.Errorf("Writable() = %v, want %v", v.Writable(), tt.wantWrite)
			}
			if v.Injected() != tt.wantInjected {
				t.Errorf("Injected() = %v, want %v", v.Injected(), tt.wantInjected)
			}
			if v.ProtString() != tt.wantProtString {
				t.Errorf("ProtString() = %q, want %q", v.ProtString(), tt.wantProtString)
			}
		})
	}
}

func TestModuleUnlinked(t *testing.T) {
	tests := []struct {
		name string
		m    Module
		want bool
	}{
		{"fully linked", Module{Base: 0x1000, BaseName: "ntdll.dll", InLoad: true, InMem: true, InInit: true}, false},
		{"main exe (no init)", Module{Base: 0x1000, BaseName: "app.exe", InLoad: true, InMem: true, InInit: false}, false},
		{"spliced from load", Module{Base: 0x1000, BaseName: "evil.dll", InLoad: false, InMem: true, InInit: false}, true},
		{"init-only artifact", Module{Base: 0x1000, BaseName: "d2d1.dll", InLoad: false, InMem: false, InInit: true}, false},
		{"bogus zero base", Module{Base: 0, BaseName: "", InLoad: false, InMem: true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.m.Unlinked(); got != tt.want {
				t.Errorf("Unlinked() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestReportInfected(t *testing.T) {
	empty := &Report{}
	if empty.Infected() {
		t.Error("empty report Infected() = true, want false")
	}
	with := &Report{Findings: []Finding{{Kind: "injected_code"}}}
	if !with.Infected() {
		t.Error("report with findings Infected() = false, want true")
	}
}
