package memimage

import "testing"

func TestDecomposeCellIndex(t *testing.T) {
	tests := []struct {
		name            string
		cell            uint32
		vol, dir, table uint32
		sub             uint64
	}{
		{"zero", 0x00000000, 0, 0, 0, 0},
		{"suboffset only", 0x00000abc, 0, 0, 0, 0xabc},
		{"table index", 0x00001000, 0, 0, 1, 0},
		{"dir index", 0x00200000, 0, 1, 0, 0},
		{"volatile bit", 0x80000000, 1, 0, 0, 0},
		{
			// volatile=1, dir=0x155, table=0x0AA, sub=0x123
			name: "composite",
			cell: 0x80000000 | (0x155 << 21) | (0x0AA << 12) | 0x123,
			vol:  1, dir: 0x155, table: 0x0AA, sub: 0x123,
		},
		{"max fields", 0xFFFFFFFF, 1, 0x3FF, 0x1FF, 0xFFF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vol, dir, table, sub := decomposeCellIndex(tt.cell)
			if vol != tt.vol || dir != tt.dir || table != tt.table || sub != tt.sub {
				t.Errorf("decomposeCellIndex(%#x) = (vol=%d dir=%#x table=%#x sub=%#x), want (vol=%d dir=%#x table=%#x sub=%#x)",
					tt.cell, vol, dir, table, sub, tt.vol, tt.dir, tt.table, tt.sub)
			}
		})
	}
}

func TestUTF16leToString(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want string
	}{
		{"empty", nil, ""},
		{"ascii", []byte{'B', 0, 'F', 0, 'E', 0}, "BFE"},
		{"null terminated", []byte{'a', 0, 'b', 0, 0, 0, 'c', 0}, "ab"},
		{"odd trailing byte ignored", []byte{'h', 0, 'i', 0, 'x'}, "hi"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := utf16leToString(tt.in); got != tt.want {
				t.Errorf("utf16leToString(%v) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestEqualFold(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"ControlSet001", "controlset001", true},
		{"BFE", "bfe", true},
		{"Persistent", "Persistent", true},
		{"Filter", "Filters", false},
		{"", "", true},
		{"abc", "abd", false},
	}
	for _, tt := range tests {
		if got := equalFold(tt.a, tt.b); got != tt.want {
			t.Errorf("equalFold(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestHasSuffixFold(t *testing.T) {
	tests := []struct {
		s, suf string
		want   bool
	}{
		{`\REGISTRY\MACHINE\SYSTEM`, `\SYSTEM`, true},
		{`\registry\machine\system`, `\SYSTEM`, true},
		{`\REGISTRY\MACHINE\SOFTWARE`, `\SYSTEM`, false},
		{`SYSTEM`, `\REGISTRY\MACHINE\SYSTEM`, false},
		{`anything`, ``, true},
	}
	for _, tt := range tests {
		if got := hasSuffixFold(tt.s, tt.suf); got != tt.want {
			t.Errorf("hasSuffixFold(%q, %q) = %v, want %v", tt.s, tt.suf, got, tt.want)
		}
	}
}
