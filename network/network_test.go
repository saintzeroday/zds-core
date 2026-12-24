package network

import (
	"strings"
	"testing"
	"time"
)

// pfSense filterlog test line: 22 comma-separated fields minimum.
const testPfSenseLine = `1000000103,,,1000000103,em0,match,pass,in,4,0x0,,64,12345,0,DF,6,tcp,60,10.0.0.50,192.168.1.100,54321,443`

func TestParsePfSenseLog(t *testing.T) {
	t.Run("valid line", func(t *testing.T) {
		rec, err := ParsePfSenseLog(testPfSenseLine)
		if err != nil {
			t.Fatalf("ParsePfSenseLog() error = %v", err)
		}
		if rec.SrcIP != "10.0.0.50" {
			t.Errorf("SrcIP = %q, want %q", rec.SrcIP, "10.0.0.50")
		}
		if rec.DstIP != "192.168.1.100" {
			t.Errorf("DstIP = %q, want %q", rec.DstIP, "192.168.1.100")
		}
		if rec.SrcPort != 54321 {
			t.Errorf("SrcPort = %d, want %d", rec.SrcPort, 54321)
		}
		if rec.DstPort != 443 {
			t.Errorf("DstPort = %d, want %d", rec.DstPort, 443)
		}
		if rec.Protocol != "tcp" {
			t.Errorf("Protocol = %q, want %q", rec.Protocol, "tcp")
		}
		if rec.Action != "allow" {
			t.Errorf("Action = %q, want %q", rec.Action, "allow")
		}
		if rec.SourceDevice != "em0" {
			t.Errorf("SourceDevice = %q, want %q", rec.SourceDevice, "em0")
		}
	})

	t.Run("block action", func(t *testing.T) {
		line := strings.Replace(testPfSenseLine, ",pass,", ",block,", 1)
		rec, err := ParsePfSenseLog(line)
		if err != nil {
			t.Fatalf("ParsePfSenseLog() error = %v", err)
		}
		if rec.Action != "deny" {
			t.Errorf("Action = %q, want %q", rec.Action, "deny")
		}
	})
}

const testFortiGateLine = `date=2026-03-20 time=10:30:00 devname=FGT-01 action=accept srcip=10.0.0.1 srcport=54321 dstip=192.168.1.1 dstport=443 proto=6 sentbyte=1234 rcvdbyte=5678 duration=30`

func TestParseFortiGateLog(t *testing.T) {
	t.Run("valid line", func(t *testing.T) {
		rec, err := ParseFortiGateLog(testFortiGateLine)
		if err != nil {
			t.Fatalf("ParseFortiGateLog() error = %v", err)
		}
		if rec.SrcIP != "10.0.0.1" {
			t.Errorf("SrcIP = %q, want %q", rec.SrcIP, "10.0.0.1")
		}
		if rec.DstIP != "192.168.1.1" {
			t.Errorf("DstIP = %q, want %q", rec.DstIP, "192.168.1.1")
		}
		if rec.SrcPort != 54321 {
			t.Errorf("SrcPort = %d, want %d", rec.SrcPort, 54321)
		}
		if rec.DstPort != 443 {
			t.Errorf("DstPort = %d, want %d", rec.DstPort, 443)
		}
		if rec.Protocol != "tcp" {
			t.Errorf("Protocol = %q, want %q", rec.Protocol, "tcp")
		}
		if rec.Action != "allow" {
			t.Errorf("Action = %q, want %q", rec.Action, "allow")
		}
		if rec.BytesSent != 1234 {
			t.Errorf("BytesSent = %d, want %d", rec.BytesSent, 1234)
		}
		if rec.BytesRecv != 5678 {
			t.Errorf("BytesRecv = %d, want %d", rec.BytesRecv, 5678)
		}
		if rec.Duration != 30 {
			t.Errorf("Duration = %f, want %f", rec.Duration, 30.0)
		}
		if rec.SourceDevice != "FGT-01" {
			t.Errorf("SourceDevice = %q, want %q", rec.SourceDevice, "FGT-01")
		}
		want := time.Date(2026, 3, 20, 10, 30, 0, 0, time.UTC)
		if !rec.Timestamp.Equal(want) {
			t.Errorf("Timestamp = %v, want %v", rec.Timestamp, want)
		}
	})
}

// Palo Alto CSV: 34+ fields, type at [3], src at [7], dst at [8], sport at [24], dport at [25], proto at [29], action at [30], bytes at [32],[33].
const testPaloAltoLine = `1,2026/03/20 10:30:00,001234567890,TRAFFIC,end,0,2026/03/20 10:30:00,10.0.0.5,172.16.0.10,0.0.0.0,0.0.0.0,rule1,user1,,web-browsing,vsys1,trust,untrust,ae1,ae2,log-fwd,2026/03/20 10:30:00,123456,1,54321,443,0,0,0x0,tcp,allow,2048,1024,1024,10,2026/03/20 10:30:00`

func TestParsePaloAltoLog(t *testing.T) {
	t.Run("valid line", func(t *testing.T) {
		rec, err := ParsePaloAltoLog(testPaloAltoLine)
		if err != nil {
			t.Fatalf("ParsePaloAltoLog() error = %v", err)
		}
		if rec.SrcIP != "10.0.0.5" {
			t.Errorf("SrcIP = %q, want %q", rec.SrcIP, "10.0.0.5")
		}
		if rec.DstIP != "172.16.0.10" {
			t.Errorf("DstIP = %q, want %q", rec.DstIP, "172.16.0.10")
		}
		if rec.SrcPort != 54321 {
			t.Errorf("SrcPort = %d, want %d", rec.SrcPort, 54321)
		}
		if rec.DstPort != 443 {
			t.Errorf("DstPort = %d, want %d", rec.DstPort, 443)
		}
		if rec.Protocol != "tcp" {
			t.Errorf("Protocol = %q, want %q", rec.Protocol, "tcp")
		}
		if rec.Action != "allow" {
			t.Errorf("Action = %q, want %q", rec.Action, "allow")
		}
		if rec.BytesSent != 1024 {
			t.Errorf("BytesSent = %d, want %d", rec.BytesSent, 1024)
		}
		if rec.BytesRecv != 1024 {
			t.Errorf("BytesRecv = %d, want %d", rec.BytesRecv, 1024)
		}
	})
}

const testSuricataEVE = `{"timestamp":"2026-03-20T10:30:00.000Z","event_type":"alert","src_ip":"10.0.0.1","src_port":54321,"dest_ip":"192.168.1.1","dest_port":80,"proto":"TCP","alert":{"action":"allowed","signature_id":2001219,"signature":"ET SCAN Potential SSH Scan","category":"Attempted Information Leak","severity":2}}
{"timestamp":"2026-03-20T10:30:01.000Z","event_type":"flow","src_ip":"10.0.0.2","dest_ip":"10.0.0.3","proto":"UDP"}
{"timestamp":"2026-03-20T10:30:02.000Z","event_type":"alert","src_ip":"10.0.0.3","src_port":12345,"dest_ip":"192.168.1.5","dest_port":443,"proto":"TCP","alert":{"action":"blocked","signature_id":2100498,"signature":"GPL ATTACK_RESPONSE id check returned root","category":"Potentially Bad Traffic","severity":1}}`

func TestParseSuricataEVE(t *testing.T) {
	t.Run("multi-line EVE", func(t *testing.T) {
		alerts, err := ParseSuricataEVE([]byte(testSuricataEVE))
		if err != nil {
			t.Fatalf("ParseSuricataEVE() error = %v", err)
		}
		if len(alerts) != 2 {
			t.Fatalf("got %d alerts, want 2", len(alerts))
		}

		a := alerts[0]
		if a.AlertID != "2001219" {
			t.Errorf("AlertID = %q, want %q", a.AlertID, "2001219")
		}
		if a.Severity != 2 {
			t.Errorf("Severity = %d, want %d", a.Severity, 2)
		}
		if a.Category != "Attempted Information Leak" {
			t.Errorf("Category = %q, want %q", a.Category, "Attempted Information Leak")
		}
		if a.Signature != "ET SCAN Potential SSH Scan" {
			t.Errorf("Signature = %q, want %q", a.Signature, "ET SCAN Potential SSH Scan")
		}
		if a.SrcIP != "10.0.0.1" {
			t.Errorf("SrcIP = %q, want %q", a.SrcIP, "10.0.0.1")
		}
		if a.DstPort != 80 {
			t.Errorf("DstPort = %d, want %d", a.DstPort, 80)
		}
		if a.Protocol != "tcp" {
			t.Errorf("Protocol = %q, want %q", a.Protocol, "tcp")
		}
		if a.Action != "allowed" {
			t.Errorf("Action = %q, want %q", a.Action, "allowed")
		}
		if a.Source != "suricata" {
			t.Errorf("Source = %q, want %q", a.Source, "suricata")
		}

		b := alerts[1]
		if b.Action != "blocked" {
			t.Errorf("alerts[1].Action = %q, want %q", b.Action, "blocked")
		}
		if b.Severity != 1 {
			t.Errorf("alerts[1].Severity = %d, want %d", b.Severity, 1)
		}
	})
}

const testSnortAlert = `03/20-10:30:00.123456  [**] [1:2001219:7] ET SCAN Potential SSH Scan [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 10.0.0.1:54321 -> 192.168.1.1:22`

func TestParseSnortAlert(t *testing.T) {
	t.Run("valid alert", func(t *testing.T) {
		alerts, err := ParseSnortAlert([]byte(testSnortAlert))
		if err != nil {
			t.Fatalf("ParseSnortAlert() error = %v", err)
		}
		if len(alerts) != 1 {
			t.Fatalf("got %d alerts, want 1", len(alerts))
		}
		a := alerts[0]
		if a.AlertID != "2001219" {
			t.Errorf("AlertID = %q, want %q", a.AlertID, "2001219")
		}
		if a.Severity != 2 {
			t.Errorf("Severity = %d, want %d", a.Severity, 2)
		}
		if a.Category != "Attempted Information Leak" {
			t.Errorf("Category = %q, want %q", a.Category, "Attempted Information Leak")
		}
		if a.Signature != "ET SCAN Potential SSH Scan" {
			t.Errorf("Signature = %q, want %q", a.Signature, "ET SCAN Potential SSH Scan")
		}
		if a.SrcIP != "10.0.0.1" {
			t.Errorf("SrcIP = %q, want %q", a.SrcIP, "10.0.0.1")
		}
		if a.SrcPort != 54321 {
			t.Errorf("SrcPort = %d, want %d", a.SrcPort, 54321)
		}
		if a.DstIP != "192.168.1.1" {
			t.Errorf("DstIP = %q, want %q", a.DstIP, "192.168.1.1")
		}
		if a.DstPort != 22 {
			t.Errorf("DstPort = %d, want %d", a.DstPort, 22)
		}
		if a.Protocol != "tcp" {
			t.Errorf("Protocol = %q, want %q", a.Protocol, "tcp")
		}
		if a.Source != "snort" {
			t.Errorf("Source = %q, want %q", a.Source, "snort")
		}
	})
}

func TestIPInZone(t *testing.T) {
	zone := Zone{
		Name:  "internal",
		CIDRs: []string{"10.0.0.0/8", "172.16.0.0/12"},
	}

	tests := []struct {
		name string
		ip   string
		want bool
	}{
		{"ip in first cidr", "10.0.0.50", true},
		{"ip in second cidr", "172.16.5.1", true},
		{"ip outside all cidrs", "192.168.1.1", false},
		{"invalid ip", "not-an-ip", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IPInZone(tt.ip, zone)
			if got != tt.want {
				t.Errorf("IPInZone(%q) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestFindZone(t *testing.T) {
	zones := []Zone{
		{Name: "dmz", CIDRs: []string{"172.16.0.0/24"}, ZoneType: "dmz"},
		{Name: "internal", CIDRs: []string{"10.0.0.0/8"}, ZoneType: "internal"},
		{Name: "guest", CIDRs: []string{"192.168.100.0/24"}, ZoneType: "guest"},
	}

	t.Run("matches first zone", func(t *testing.T) {
		z := FindZone("172.16.0.5", zones)
		if z == nil {
			t.Fatal("FindZone() returned nil, want dmz")
		}
		if z.Name != "dmz" {
			t.Errorf("FindZone() = %q, want %q", z.Name, "dmz")
		}
	})

	t.Run("matches second zone", func(t *testing.T) {
		z := FindZone("10.5.5.5", zones)
		if z == nil {
			t.Fatal("FindZone() returned nil, want internal")
		}
		if z.Name != "internal" {
			t.Errorf("FindZone() = %q, want %q", z.Name, "internal")
		}
	})

	t.Run("no match returns nil", func(t *testing.T) {
		z := FindZone("8.8.8.8", zones)
		if z != nil {
			t.Errorf("FindZone() = %v, want nil", z)
		}
	})
}

func TestAnalyzeSegmentation(t *testing.T) {
	zones := []Zone{
		{Name: "guest-wifi", CIDRs: []string{"192.168.100.0/24"}, ZoneType: "guest", TrustLevel: 1},
		{Name: "mgmt", CIDRs: []string{"10.0.0.0/24"}, ZoneType: "management", TrustLevel: 5},
		{Name: "servers", CIDRs: []string{"10.1.0.0/24"}, ZoneType: "internal", TrustLevel: 4},
	}

	t.Run("guest to management flagged", func(t *testing.T) {
		flows := []FlowRecord{
			{SrcIP: "192.168.100.50", DstIP: "10.0.0.1", DstPort: 22, Protocol: "tcp"},
		}
		issues := AnalyzeSegmentation(flows, zones, nil)
		if len(issues) != 1 {
			t.Fatalf("got %d issues, want 1", len(issues))
		}
		if issues[0].SrcZone != "guest-wifi" {
			t.Errorf("SrcZone = %q, want %q", issues[0].SrcZone, "guest-wifi")
		}
		if issues[0].DstZone != "mgmt" {
			t.Errorf("DstZone = %q, want %q", issues[0].DstZone, "mgmt")
		}
	})

	t.Run("internal to internal no issue", func(t *testing.T) {
		flows := []FlowRecord{
			{SrcIP: "10.1.0.5", DstIP: "10.1.0.10", DstPort: 80, Protocol: "tcp"},
		}
		issues := AnalyzeSegmentation(flows, zones, nil)
		if len(issues) != 0 {
			t.Errorf("got %d issues, want 0", len(issues))
		}
	})

	t.Run("allowed port exception", func(t *testing.T) {
		rules := []SegmentationRule{
			{SrcZoneType: "guest", DstZoneType: "internal", AllowedPorts: []int{80, 443}, Deny: true},
		}
		flows := []FlowRecord{
			{SrcIP: "192.168.100.50", DstIP: "10.1.0.5", DstPort: 443, Protocol: "tcp"},
		}
		issues := AnalyzeSegmentation(flows, zones, rules)
		if len(issues) != 0 {
			t.Errorf("got %d issues, want 0 (port 443 allowed)", len(issues))
		}
	})
}

func TestInvalidInputs(t *testing.T) {
	t.Run("empty pfSense", func(t *testing.T) {
		_, err := ParsePfSenseLog("")
		if err == nil {
			t.Error("expected error for empty input")
		}
	})

	t.Run("garbage pfSense", func(t *testing.T) {
		_, err := ParsePfSenseLog("this is not a valid log line")
		if err == nil {
			t.Error("expected error for garbage input")
		}
	})

	t.Run("empty FortiGate", func(t *testing.T) {
		_, err := ParseFortiGateLog("")
		if err == nil {
			t.Error("expected error for empty input")
		}
	})

	t.Run("garbage FortiGate", func(t *testing.T) {
		_, err := ParseFortiGateLog("no key value pairs here at all")
		if err == nil {
			t.Error("expected error for garbage input")
		}
	})

	t.Run("empty PaloAlto", func(t *testing.T) {
		_, err := ParsePaloAltoLog("")
		if err == nil {
			t.Error("expected error for empty input")
		}
	})

	t.Run("garbage PaloAlto", func(t *testing.T) {
		_, err := ParsePaloAltoLog("not,enough,fields")
		if err == nil {
			t.Error("expected error for garbage input")
		}
	})

	t.Run("empty Suricata", func(t *testing.T) {
		_, err := ParseSuricataEVE([]byte{})
		if err == nil {
			t.Error("expected error for empty input")
		}
	})

	t.Run("garbage Suricata", func(t *testing.T) {
		alerts, err := ParseSuricataEVE([]byte("not json at all\n"))
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if len(alerts) != 0 {
			t.Errorf("got %d alerts, want 0 for garbage input", len(alerts))
		}
	})

	t.Run("empty Snort", func(t *testing.T) {
		_, err := ParseSnortAlert([]byte{})
		if err == nil {
			t.Error("expected error for empty input")
		}
	})

	t.Run("garbage Snort", func(t *testing.T) {
		alerts, err := ParseSnortAlert([]byte("garbage line\n"))
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if len(alerts) != 0 {
			t.Errorf("got %d alerts, want 0 for garbage input", len(alerts))
		}
	})

	t.Run("IPInZone invalid CIDR", func(t *testing.T) {
		zone := Zone{CIDRs: []string{"not-a-cidr"}}
		if IPInZone("10.0.0.1", zone) {
			t.Error("expected false for invalid CIDR")
		}
	})
}

// Suppress unused import warning for time package in test constants.
var _ = time.Now
