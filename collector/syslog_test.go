package collector

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

func TestParseSyslogRFC5424(t *testing.T) {
	raw := "<134>1 2026-03-20T10:30:00Z firewall sshd - - Failed password for root"
	got := ParseSyslog(raw)

	if got.Facility != 16 {
		t.Errorf("ParseSyslog(%q).Facility = %d, want 16", raw, got.Facility)
	}
	if got.Severity != 6 {
		t.Errorf("ParseSyslog(%q).Severity = %d, want 6", raw, got.Severity)
	}
	if got.Hostname != "firewall" {
		t.Errorf("ParseSyslog(%q).Hostname = %q, want %q", raw, got.Hostname, "firewall")
	}
	if got.AppName != "sshd" {
		t.Errorf("ParseSyslog(%q).AppName = %q, want %q", raw, got.AppName, "sshd")
	}
	if got.Message != "Failed password for root" {
		t.Errorf("ParseSyslog(%q).Message = %q, want %q", raw, got.Message, "Failed password for root")
	}
	wantTS := time.Date(2026, 3, 20, 10, 30, 0, 0, time.UTC)
	if !got.Timestamp.Equal(wantTS) {
		t.Errorf("ParseSyslog(%q).Timestamp = %v, want %v", raw, got.Timestamp, wantTS)
	}
	if got.SourceType != "syslog" {
		t.Errorf("ParseSyslog(%q).SourceType = %q, want %q", raw, got.SourceType, "syslog")
	}
	if got.Raw != raw {
		t.Errorf("ParseSyslog(%q).Raw = %q, want %q", raw, got.Raw, raw)
	}
}

func TestParseSyslogRFC3164(t *testing.T) {
	raw := "<134>Mar 20 10:30:00 firewall sshd[1234]: Failed password for root"
	got := ParseSyslog(raw)

	if got.Facility != 16 {
		t.Errorf("ParseSyslog(%q).Facility = %d, want 16", raw, got.Facility)
	}
	if got.Severity != 6 {
		t.Errorf("ParseSyslog(%q).Severity = %d, want 6", raw, got.Severity)
	}
	if got.Hostname != "firewall" {
		t.Errorf("ParseSyslog(%q).Hostname = %q, want %q", raw, got.Hostname, "firewall")
	}
	if got.AppName != "sshd" {
		t.Errorf("ParseSyslog(%q).AppName = %q, want %q", raw, got.AppName, "sshd")
	}
	if got.Message != "sshd[1234]: Failed password for root" {
		t.Errorf("ParseSyslog(%q).Message = %q, want %q", raw, got.Message, "sshd[1234]: Failed password for root")
	}
	if got.SourceType != "syslog" {
		t.Errorf("ParseSyslog(%q).SourceType = %q, want %q", raw, got.SourceType, "syslog")
	}
}

func TestParseSyslogPRI(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		facility int
		severity int
	}{
		{"kern.emerg", "<0>1 2026-03-20T10:00:00Z h a - - m", 0, 0},
		{"local0.info", "<134>1 2026-03-20T10:00:00Z h a - - m", 16, 6},
		{"local7.debug", "<191>1 2026-03-20T10:00:00Z h a - - m", 23, 7},
		{"auth.warning", "<36>1 2026-03-20T10:00:00Z h a - - m", 4, 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseSyslog(tt.raw)
			if got.Facility != tt.facility {
				t.Errorf("ParseSyslog(%q).Facility = %d, want %d", tt.raw, got.Facility, tt.facility)
			}
			if got.Severity != tt.severity {
				t.Errorf("ParseSyslog(%q).Severity = %d, want %d", tt.raw, got.Severity, tt.severity)
			}
		})
	}
}

func TestParseSyslogInvalid(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"no_pri", "just some garbage log"},
		{"bad_pri", "<abc>not a number"},
		{"incomplete", "<134>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseSyslog(tt.raw)
			// Should not panic, raw preserved
			if got.Raw != tt.raw {
				t.Errorf("ParseSyslog(%q).Raw = %q, want %q", tt.raw, got.Raw, tt.raw)
			}
			if got.SourceType != "syslog" {
				t.Errorf("ParseSyslog(%q).SourceType = %q, want %q", tt.raw, got.SourceType, "syslog")
			}
		})
	}
}

func TestSyslogCollectorStartStop(t *testing.T) {
	var mu sync.Mutex
	var received []RawLog

	handler := func(log RawLog) {
		mu.Lock()
		received = append(received, log)
		mu.Unlock()
	}

	c := NewSyslogCollector("127.0.0.1:0", handler)
	if err := c.Start(); err != nil {
		t.Fatalf("Start() error: %v", err)
	}
	defer c.Stop()

	if c.Name() != "syslog" {
		t.Errorf("Name() = %q, want %q", c.Name(), "syslog")
	}

	// Send a UDP message
	addr := c.UDPAddr()
	conn, err := net.Dial("udp", addr.String())
	if err != nil {
		t.Fatalf("Dial UDP: %v", err)
	}
	msg := "<134>1 2026-03-20T10:30:00Z testhost testapp - - test message"
	fmt.Fprint(conn, msg)
	conn.Close()

	// Wait for handler
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timeout waiting for syslog message")
		}
		time.Sleep(50 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) == 0 {
		t.Fatal("expected at least 1 received log")
	}
	got := received[0]
	if got.Hostname != "testhost" {
		t.Errorf("received log Hostname = %q, want %q", got.Hostname, "testhost")
	}
	if got.Message != "test message" {
		t.Errorf("received log Message = %q, want %q", got.Message, "test message")
	}
}
