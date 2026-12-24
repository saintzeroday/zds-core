package cmd

import "testing"

func TestPickHighestLE(t *testing.T) {
	// The real bundled x64 netscan build set.
	names := []string{
		"netscan-vista-x64.json", "netscan-win7-x64.json", "netscan-win8-x64.json",
		"netscan-win10-15063-x64.json", "netscan-win10-16299-x64.json",
		"netscan-win10-17134-x64.json", "netscan-win10-17763-x64.json",
		"netscan-win10-18362-x64.json", "netscan-win10-18363-x64.json",
		"netscan-win10-19041-x64.json", "netscan-win10-19935-x64.json",
		"netscan-win10-20348-x64.json", "netscan-win10-x86.json", "readme.txt",
	}
	const prefix = "netscan-win10-"
	tests := []struct {
		name   string
		target uint32
		want   string
	}{
		{"win11 22621 -> highest le (20348)", 22621, "netscan-win10-20348-x64.json"},
		{"win11 22000 -> 20348", 22000, "netscan-win10-20348-x64.json"},
		{"exact 19041", 19041, "netscan-win10-19041-x64.json"},
		{"between 17763 and 18362 -> 17763", 18000, "netscan-win10-17763-x64.json"},
		{"exact boundary 15063", 15063, "netscan-win10-15063-x64.json"},
		{"below all numeric -> none", 15000, ""},
		{"zero -> highest overall (20348)", 0, "netscan-win10-20348-x64.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := pickHighestLE(names, prefix, tt.target); got != tt.want {
				t.Errorf("pickHighestLE(target=%d) = %q, want %q", tt.target, got, tt.want)
			}
		})
	}
}
