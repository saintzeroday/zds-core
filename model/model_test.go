package model

import (
	"testing"
	"time"
)

func TestFingerprint(t *testing.T) {
	tests := []struct {
		name      string
		scanner   string
		assetID   int64
		location  string
		primaryID string
	}{
		{"network finding", "nmap", 1, "10.0.0.1:22/tcp", "ssh"},
		{"software finding", "winrm", 2, "cpe:2.3:a:google:chrome:122.0", "chrome"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp1 := Fingerprint(tt.scanner, tt.assetID, tt.location, tt.primaryID)
			fp2 := Fingerprint(tt.scanner, tt.assetID, tt.location, tt.primaryID)

			if fp1 == "" {
				t.Error("Fingerprint() returned empty string")
			}
			if len(fp1) != 64 {
				t.Errorf("Fingerprint() length = %d, want 64 (SHA-256 hex)", len(fp1))
			}
			if fp1 != fp2 {
				t.Errorf("Fingerprint() not deterministic: %q != %q", fp1, fp2)
			}
		})
	}
}

func TestFingerprint_DifferentInputs(t *testing.T) {
	fp1 := Fingerprint("nmap", 1, "10.0.0.1:22/tcp", "ssh")
	fp2 := Fingerprint("nmap", 1, "10.0.0.1:80/tcp", "http")
	fp3 := Fingerprint("nmap", 2, "10.0.0.1:22/tcp", "ssh")

	if fp1 == fp2 {
		t.Error("different locations should produce different fingerprints")
	}
	if fp1 == fp3 {
		t.Error("different asset IDs should produce different fingerprints")
	}
}

func TestSoftware_IsEOL(t *testing.T) {
	now := time.Date(2026, 3, 4, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name    string
		eolDate string
		want    bool
	}{
		{"no eol date", "", false},
		{"future eol", "2028-01-01", false},
		{"past eol", "2024-01-01", true},
		{"today eol", "2026-03-04", false}, // not past until after
		{"yesterday eol", "2026-03-03", true},
		{"invalid date", "not-a-date", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Software{EOLDate: tt.eolDate}
			got := s.IsEOL(now)
			if got != tt.want {
				t.Errorf("IsEOL(%q) = %v, want %v", tt.eolDate, got, tt.want)
			}
		})
	}
}
