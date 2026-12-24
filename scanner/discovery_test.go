package scanner

import (
	"os"
	"testing"
)

func TestParseDiscoveryXML_Small(t *testing.T) {
	data, err := os.ReadFile("../fixtures/nmap_discovery_small.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	assets, err := ParseDiscoveryXML(data, "external")
	if err != nil {
		t.Fatalf("ParseDiscoveryXML() error = %v", err)
	}

	if len(assets) != 5 {
		t.Fatalf("ParseDiscoveryXML() returned %d assets, want 5", len(assets))
	}

	tests := []struct {
		name     string
		index    int
		wantIP   string
		wantHost string
	}{
		{"gateway", 0, "10.0.0.1", "gateway.local"},
		{"workstation-01", 1, "10.0.0.10", "workstation-01.corp.local"},
		{"workstation-02", 2, "10.0.0.11", "workstation-02.corp.local"},
		{"printer", 3, "10.0.0.20", "printer-01"},
		{"no hostname", 4, "10.0.0.50", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := assets[tt.index]
			if a.IPAddress != tt.wantIP {
				t.Errorf("assets[%d].IPAddress = %q, want %q", tt.index, a.IPAddress, tt.wantIP)
			}
			if a.Hostname != tt.wantHost {
				t.Errorf("assets[%d].Hostname = %q, want %q", tt.index, a.Hostname, tt.wantHost)
			}
			if a.Context != "external" {
				t.Errorf("assets[%d].Context = %q, want %q", tt.index, a.Context, "external")
			}
		})
	}
}

func TestParseDiscoveryXML_Large(t *testing.T) {
	data, err := os.ReadFile("../fixtures/nmap_discovery_large.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	assets, err := ParseDiscoveryXML(data, "internal")
	if err != nil {
		t.Fatalf("ParseDiscoveryXML() error = %v", err)
	}

	if len(assets) != 27 {
		t.Fatalf("ParseDiscoveryXML() returned %d assets, want 27", len(assets))
	}

	// Spot-check a few entries
	tests := []struct {
		name     string
		index    int
		wantIP   string
		wantHost string
	}{
		{"first host - firewall", 0, "172.16.0.1", "fw-01.corp.local"},
		{"domain controller", 2, "172.16.0.10", "dc-01.corp.local"},
		{"host with no hostname", 23, "172.16.0.105", ""},
		{"last host - camera", 26, "172.16.0.250", "cam-01"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := assets[tt.index]
			if a.IPAddress != tt.wantIP {
				t.Errorf("assets[%d].IPAddress = %q, want %q", tt.index, a.IPAddress, tt.wantIP)
			}
			if a.Hostname != tt.wantHost {
				t.Errorf("assets[%d].Hostname = %q, want %q", tt.index, a.Hostname, tt.wantHost)
			}
			if a.Context != "internal" {
				t.Errorf("assets[%d].Context = %q, want %q", tt.index, a.Context, "internal")
			}
		})
	}
}

func TestParseDiscoveryXML_Empty(t *testing.T) {
	xml := []byte(`<?xml version="1.0"?><nmaprun></nmaprun>`)
	assets, err := ParseDiscoveryXML(xml, "internal")
	if err != nil {
		t.Fatalf("ParseDiscoveryXML() error = %v", err)
	}
	if len(assets) != 0 {
		t.Errorf("ParseDiscoveryXML() returned %d assets, want 0", len(assets))
	}
}

func TestParseDiscoveryXML_InvalidXML(t *testing.T) {
	_, err := ParseDiscoveryXML([]byte("not xml"), "internal")
	if err == nil {
		t.Error("ParseDiscoveryXML() with invalid XML should return error")
	}
}
