package scanner

import (
	"os"
	"testing"
)

func TestParseServiceXML_Small(t *testing.T) {
	data, err := os.ReadFile("../fixtures/nmap_service_small.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	results, err := ParseServiceXML(data, "external")
	if err != nil {
		t.Fatalf("ParseServiceXML() error = %v", err)
	}

	if len(results) != 3 {
		t.Fatalf("ParseServiceXML() returned %d results, want 3", len(results))
	}

	tests := []struct {
		name          string
		index         int
		wantIP        string
		wantHost      string
		wantFindings  int
		wantFirstTitle string
	}{
		{"gateway", 0, "10.0.0.1", "gateway.local", 3, "22/tcp ssh OpenSSH 8.9"},
		{"workstation", 1, "10.0.0.10", "workstation-01.corp.local", 2, "22/tcp ssh OpenSSH 8.9"},
		{"printer", 2, "10.0.0.20", "printer-01", 1, "9100/tcp jetdirect"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := results[tt.index]
			if r.Asset.IPAddress != tt.wantIP {
				t.Errorf("results[%d].Asset.IPAddress = %q, want %q", tt.index, r.Asset.IPAddress, tt.wantIP)
			}
			if r.Asset.Hostname != tt.wantHost {
				t.Errorf("results[%d].Asset.Hostname = %q, want %q", tt.index, r.Asset.Hostname, tt.wantHost)
			}
			if r.Asset.Context != "external" {
				t.Errorf("results[%d].Asset.Context = %q, want %q", tt.index, r.Asset.Context, "external")
			}
			if len(r.Findings) != tt.wantFindings {
				t.Errorf("results[%d] has %d findings, want %d", tt.index, len(r.Findings), tt.wantFindings)
			}
			if len(r.Findings) > 0 && r.Findings[0].Title != tt.wantFirstTitle {
				t.Errorf("results[%d].Findings[0].Title = %q, want %q", tt.index, r.Findings[0].Title, tt.wantFirstTitle)
			}
		})
	}

	// Verify finding fields on gateway port 80
	f := results[0].Findings[1]
	if f.Scanner != "nmap" {
		t.Errorf("Finding.Scanner = %q, want %q", f.Scanner, "nmap")
	}
	if f.Category != "port" {
		t.Errorf("Finding.Category = %q, want %q", f.Category, "port")
	}
	if f.Severity != "info" {
		t.Errorf("Finding.Severity = %q, want %q", f.Severity, "info")
	}
	if f.State != "open" {
		t.Errorf("Finding.State = %q, want %q", f.State, "open")
	}
	if f.Title != "80/tcp http nginx 1.24" {
		t.Errorf("Finding.Title = %q, want %q", f.Title, "80/tcp http nginx 1.24")
	}
}

func TestParseServiceXML_Large(t *testing.T) {
	data, err := os.ReadFile("../fixtures/nmap_service_large.xml")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	results, err := ParseServiceXML(data, "internal")
	if err != nil {
		t.Fatalf("ParseServiceXML() error = %v", err)
	}

	// 13 hosts up in fixture, but 1 has status=down (172.16.0.70) so 12 up hosts.
	// Of those, 1 (172.16.0.80) has all filtered ports = 0 findings but still appears.
	if len(results) != 12 {
		t.Fatalf("ParseServiceXML() returned %d results, want 12", len(results))
	}

	tests := []struct {
		name         string
		index        int
		wantIP       string
		wantHost     string
		wantFindings int
	}{
		{"firewall", 0, "172.16.0.1", "fw-01.corp.local", 2},
		{"dc-01", 1, "172.16.0.10", "dc-01.corp.local", 5},
		{"dc-02", 2, "172.16.0.11", "dc-02.corp.local", 4},
		{"web-01", 3, "172.16.0.20", "web-01.corp.local", 2},
		{"web-02", 4, "172.16.0.21", "web-02.corp.local", 3},
		{"db-postgres", 5, "172.16.0.30", "db-01.corp.local", 1},
		{"db-mysql", 6, "172.16.0.31", "db-02.corp.local", 1},
		{"app-01", 7, "172.16.0.40", "app-01.corp.local", 2},
		{"ws-01", 8, "172.16.0.50", "ws-01.corp.local", 2},
		{"ws-02", 9, "172.16.0.51", "ws-02.corp.local", 2},
		{"printer", 10, "172.16.0.60", "printer-01.corp.local", 2},
		{"filtered-host", 11, "172.16.0.80", "filtered-host.corp.local", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := results[tt.index]
			if r.Asset.IPAddress != tt.wantIP {
				t.Errorf("results[%d].Asset.IPAddress = %q, want %q", tt.index, r.Asset.IPAddress, tt.wantIP)
			}
			if r.Asset.Hostname != tt.wantHost {
				t.Errorf("results[%d].Asset.Hostname = %q, want %q", tt.index, r.Asset.Hostname, tt.wantHost)
			}
			if r.Asset.Context != "internal" {
				t.Errorf("results[%d].Asset.Context = %q, want %q", tt.index, r.Asset.Context, "internal")
			}
			if len(r.Findings) != tt.wantFindings {
				t.Errorf("results[%d] has %d findings, want %d", tt.index, len(r.Findings), tt.wantFindings)
			}
		})
	}

	// Spot-check: dc-01 kerberos finding
	dcFindings := results[1].Findings
	if dcFindings[1].Title != "88/tcp kerberos Microsoft Windows Kerberos" {
		t.Errorf("dc-01 kerberos title = %q, want %q", dcFindings[1].Title, "88/tcp kerberos Microsoft Windows Kerberos")
	}

	// Spot-check: PostgreSQL finding
	pgFinding := results[5].Findings[0]
	if pgFinding.Title != "5432/tcp postgresql PostgreSQL 16.2" {
		t.Errorf("db-01 finding title = %q, want %q", pgFinding.Title, "5432/tcp postgresql PostgreSQL 16.2")
	}
}

func TestParseServiceXML_Empty(t *testing.T) {
	data := []byte(`<?xml version="1.0"?><nmaprun></nmaprun>`)
	results, err := ParseServiceXML(data, "internal")
	if err != nil {
		t.Fatalf("ParseServiceXML() error = %v", err)
	}
	if len(results) != 0 {
		t.Errorf("ParseServiceXML() returned %d results, want 0", len(results))
	}
}

func TestParseServiceXML_NoOpenPorts(t *testing.T) {
	data := []byte(`<?xml version="1.0"?>
<nmaprun>
<host><status state="up"/>
<address addr="10.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="filtered.local" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="filtered"/><service name="ssh"/></port>
<port protocol="tcp" portid="80"><state state="filtered"/><service name="http"/></port>
</ports>
</host>
</nmaprun>`)

	results, err := ParseServiceXML(data, "internal")
	if err != nil {
		t.Fatalf("ParseServiceXML() error = %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("ParseServiceXML() returned %d results, want 1", len(results))
	}
	if len(results[0].Findings) != 0 {
		t.Errorf("results[0] has %d findings, want 0", len(results[0].Findings))
	}
}

func TestParseServiceXML_InvalidXML(t *testing.T) {
	_, err := ParseServiceXML([]byte("not xml"), "internal")
	if err == nil {
		t.Error("ParseServiceXML() with invalid XML should return error")
	}
}
