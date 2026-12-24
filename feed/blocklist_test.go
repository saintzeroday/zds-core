package feed

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestParseBlocklist(t *testing.T) {
	data, err := os.ReadFile("../fixtures/blocklist_drop.txt")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	entries, err := ParseBlocklist(data)
	if err != nil {
		t.Fatalf("ParseBlocklist() error: %v", err)
	}

	if got := len(entries); got != 5 {
		t.Fatalf("ParseBlocklist() returned %d entries, want 5", got)
	}

	want := []string{
		"1.10.16.0/20",
		"5.188.10.0/23",
		"27.146.0.0/16",
		"45.134.26.0/24",
		"91.243.44.0/24",
	}
	for i, w := range want {
		if entries[i].Value != w {
			t.Errorf("entries[%d].Value = %q, want %q", i, entries[i].Value, w)
		}
	}
}

func TestParseBlocklist_CanonicalAndRejected(t *testing.T) {
	result, err := ParseBlocklistDetailed([]byte("8.8.8.8\tmetadata\n::ffff:8.8.8.8\n8.8.8.8/32\n" +
		"45.134.26.7/24#comment\n::ffff:45.134.26.99/120 ; mapped\n" +
		"2001:4860:4860:0:0:0:0:8888\n2001:4860:4860::8888/128\n" +
		"bad-input\n999.1.1.1\n1.2.3.4/33\n1.2.3.4/garbage\nfe80::1%eth0\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"8.8.8.8", "45.134.26.0/24", "2001:4860:4860::8888"}
	if len(result.Entries) != len(want) {
		t.Fatalf("entries = %+v, want %v", result.Entries, want)
	}
	for i, value := range want {
		if result.Entries[i].Value != value || result.Entries[i].Quarantine != "" {
			t.Errorf("entries[%d] = %+v, want active %s", i, result.Entries[i], value)
		}
	}
	if result.Duplicates != 4 || result.Rejected != 5 || result.Quarantined != 0 {
		t.Errorf("parse counts = %+v, want 4 duplicates, 5 rejected, 0 quarantined", result)
	}
}

func TestParseBlocklist_ProtectedOverlap(t *testing.T) {
	tests := []struct {
		value       string
		quarantined bool
	}{
		{"0.0.0.0", true}, {"::", true}, {"0.0.0.0/0", true}, {"::/0", true},
		{"127.0.0.1", true}, {"::1", true}, {"::ffff:127.0.0.1", true},
		{"10.2.3.4", true}, {"172.16.0.1", true}, {"192.168.0.1", true},
		{"fc01::1", true}, {"169.254.1.1", true}, {"fe80::1", true},
		{"224.0.0.1", true}, {"ff02::1", true},
		// Bases outside protected ranges: base-address-only checks miss these.
		{"172.0.0.0/11", true}, {"192.160.0.0/12", true},
		{"169.252.0.0/14", true}, {"126.0.0.0/7", true},
		{"fe00::/8", true}, {"::fffe:0:0/95", true},
		{"::ffff:172.0.0.0/107", true},
		{"64.0.0.0/6", true}, {"2000::/15", true}, // broad public prefixes
		{"8.8.8.8", false}, {"45.134.26.0/24", false},
		{"172.0.0.0/12", false}, {"192.160.0.0/13", false},
		{"169.252.0.0/15", false}, {"fe00::/9", true}, {"fe00::/16", false},
		{"2001:4860::/32", false}, {"::ffff:8.8.8.0/120", false},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			result, err := ParseBlocklistDetailed([]byte(tt.value))
			if err != nil || len(result.Entries) != 1 {
				t.Fatalf("parse = %+v, %v, want one entry", result, err)
			}
			if got := result.Entries[0].Quarantine != ""; got != tt.quarantined {
				t.Errorf("quarantine = %v, want %v", got, tt.quarantined)
			}
			wantCount := 0
			if tt.quarantined {
				wantCount = 1
			}
			if result.Quarantined != wantCount {
				t.Errorf("quarantined count = %d, want %d", result.Quarantined, wantCount)
			}
		})
	}
}

func TestParseBlocklist_ResourceLimits(t *testing.T) {
	t.Run("oversized body", func(t *testing.T) {
		entries, err := ParseBlocklist(make([]byte, maxFeedBodyBytes+1))
		if err == nil || entries != nil {
			t.Errorf("oversized body = %d entries, %v; want no entries and error", len(entries), err)
		}
	})
	t.Run("oversized line after valid entry", func(t *testing.T) {
		entries, err := ParseBlocklist([]byte("8.8.8.8\n" + strings.Repeat("#", maxBlocklistLineBytes+1)))
		if err == nil || entries != nil {
			t.Errorf("oversized line = %d entries, %v; want no entries and error", len(entries), err)
		}
	})
	t.Run("entry cap", func(t *testing.T) {
		var data bytes.Buffer
		for i := 0; i < maxBlocklistEntries; i++ {
			fmt.Fprintf(&data, "11.%d.%d.%d\n", i>>16, (i>>8)&255, i&255)
		}
		entries, err := ParseBlocklist(data.Bytes())
		if err != nil || len(entries) != maxBlocklistEntries {
			t.Fatalf("at cap = %d entries, %v", len(entries), err)
		}
		data.WriteString("12.0.0.1\n")
		entries, err = ParseBlocklist(data.Bytes())
		if err == nil || entries != nil {
			t.Errorf("over cap = %d entries, %v; want no entries and error", len(entries), err)
		}
	})
}

func TestParseBlocklist_Empty(t *testing.T) {
	data := []byte(`# Just a comment
# Another comment

`)
	entries, err := ParseBlocklist(data)
	if err != nil {
		t.Fatalf("ParseBlocklist() error: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("ParseBlocklist(comments-only) = %d, want 0", len(entries))
	}
}

func TestParseBlocklist_Dedup(t *testing.T) {
	data := []byte(`1.2.3.0/24
1.2.3.0/24
5.6.7.0/24
`)
	entries, err := ParseBlocklist(data)
	if err != nil {
		t.Fatalf("ParseBlocklist() error: %v", err)
	}
	if got := len(entries); got != 2 {
		t.Errorf("ParseBlocklist(with-dupes) = %d, want 2", got)
	}
}

func TestParseBlocklist_InlineComments(t *testing.T) {
	data := []byte(`# Header
10.0.0.0/8 ; RFC1918
172.16.0.0/12 ; RFC1918
192.168.0.0/16
`)
	entries, err := ParseBlocklist(data)
	if err != nil {
		t.Fatalf("ParseBlocklist() error: %v", err)
	}
	if got := len(entries); got != 3 {
		t.Errorf("ParseBlocklist(inline-comments) = %d, want 3", got)
	}
	if entries[0].Value != "10.0.0.0/8" {
		t.Errorf("entries[0].Value = %q, want %q", entries[0].Value, "10.0.0.0/8")
	}
}

func TestFetchBlocklist_LocalFile(t *testing.T) {
	entries, source, err := FetchBlocklist("", "../fixtures/blocklist_drop.txt")
	if err != nil {
		t.Fatalf("FetchBlocklist(file) error: %v", err)
	}
	if source != "../fixtures/blocklist_drop.txt" {
		t.Errorf("source = %q, want fixture path", source)
	}
	if got := len(entries); got != 5 {
		t.Errorf("FetchBlocklist(file) = %d entries, want 5", got)
	}
}

func TestFetchBlocklist_BadFile(t *testing.T) {
	_, _, err := FetchBlocklist("", "/nonexistent/file.txt")
	if err == nil {
		t.Error("FetchBlocklist(bad-path) = nil error, want error")
	}
}
