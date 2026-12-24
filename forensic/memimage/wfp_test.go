package memimage

import (
	"strings"
	"testing"
)

// wfpBlob builds a synthetic serialized policy blob: binary junk, then each of
// the given strings encoded UTF-16LE and separated by a NUL code unit (so the
// carver sees them as distinct runs, like the real NDR payload).
func wfpBlob(strs ...string) []byte {
	out := []byte{0x00, 0x01, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef} // header-ish junk
	for _, s := range strs {
		out = append(out, toUTF16LE(s)...)
		out = append(out, 0x00, 0x00) // NUL terminator between runs
	}
	return out
}

func TestCarveWFPBlob(t *testing.T) {
	const (
		edrPath     = `\Device\HarddiskVolume3\Program Files\Windows Defender Advanced Threat Protection\MsSense.exe`
		notepadPath = `\Device\HarddiskVolume3\Windows\System32\notepad.exe`
		provDesc    = "Microsoft Windows WFP Built-in custom provider."
	)
	tests := []struct {
		name        string
		blob        []byte
		wantOK      bool
		wantPath    string
		wantKnown   bool
		wantSigHits int
	}{
		{
			name:        "edr path with signature",
			blob:        wfpBlob(provDesc, "Custom Outbound Filter", edrPath),
			wantOK:      true,
			wantPath:    edrPath,
			wantKnown:   true,
			wantSigHits: 2,
		},
		{
			name:      "non-edr target still reported",
			blob:      wfpBlob(notepadPath),
			wantOK:    true,
			wantPath:  notepadPath,
			wantKnown: false,
		},
		{
			name:        "signature only, no path",
			blob:        wfpBlob(provDesc),
			wantOK:      true,
			wantPath:    "",
			wantSigHits: 1,
		},
		{
			name:   "benign blob",
			blob:   wfpBlob("some unrelated policy text", "another value"),
			wantOK: false,
		},
		{
			name:   "empty",
			blob:   nil,
			wantOK: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, ok := carveWFPBlob(tt.blob)
			if ok != tt.wantOK {
				t.Fatalf("carveWFPBlob() ok = %v, want %v", ok, tt.wantOK)
			}
			if !ok {
				return
			}
			if f.AppIDPath != tt.wantPath {
				t.Errorf("AppIDPath = %q, want %q", f.AppIDPath, tt.wantPath)
			}
			if f.KnownEDR != tt.wantKnown {
				t.Errorf("KnownEDR = %v, want %v", f.KnownEDR, tt.wantKnown)
			}
			if len(f.Signature) != tt.wantSigHits {
				t.Errorf("Signature hits = %d %v, want %d", len(f.Signature), f.Signature, tt.wantSigHits)
			}
		})
	}
}

func TestContainsUTF16Fold(t *testing.T) {
	data := toUTF16LE("The EDRSilencer Provider Record")
	tests := []struct {
		needle string
		want   bool
	}{
		{"edrsilencer", true},
		{"EDRSILENCER", true},
		{"Provider Record", true},
		{"absent", false},
	}
	for _, tt := range tests {
		if got := containsUTF16Fold(data, tt.needle); got != tt.want {
			t.Errorf("containsUTF16Fold(data, %q) = %v, want %v", tt.needle, got, tt.want)
		}
	}
	// An ASCII (non-UTF16) copy of the needle must NOT match UTF-16LE data.
	if containsUTF16Fold([]byte("edrsilencer"), "edrsilencer") {
		t.Error("containsUTF16Fold matched an 8-bit ASCII buffer, want no match")
	}
}

func TestUTF16leStrings(t *testing.T) {
	blob := wfpBlob("BFE", "ab", "HarddiskVolume")
	got := utf16leStrings(blob, 3)
	// "ab" (len 2) is below minLen 3 and must be dropped; the others kept.
	joined := strings.Join(got, "|")
	if !strings.Contains(joined, "BFE") || !strings.Contains(joined, "HarddiskVolume") {
		t.Errorf("utf16leStrings dropped expected runs: %q", got)
	}
	for _, s := range got {
		if s == "ab" {
			t.Errorf("utf16leStrings kept below-minLen run %q", s)
		}
	}
}

func TestBaseName(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{`\Device\HarddiskVolume3\Windows\System32\MsSense.exe`, "MsSense.exe"},
		{"MsSense.exe", "MsSense.exe"},
		{`C:/x/y/z.exe`, "z.exe"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := baseName(tt.in); got != tt.want {
			t.Errorf("baseName(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestKnownEDRBinaries(t *testing.T) {
	for _, name := range []string{"MsSense.exe", "csfalconservice.exe", "SentinelAgent.exe"} {
		if !knownEDRBinaries[strings.ToLower(name)] {
			t.Errorf("knownEDRBinaries missing %q", name)
		}
	}
	if knownEDRBinaries["notepad.exe"] {
		t.Error("knownEDRBinaries should not contain notepad.exe")
	}
}
