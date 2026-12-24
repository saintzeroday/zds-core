package scanner

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
)

func TestParsePortSpec(t *testing.T) {
	tests := []struct {
		name    string
		spec    string
		wantLen int
		wantErr bool
	}{
		{"default", "", len(nativeDefaultPorts), false},
		{"single", "22", 1, false},
		{"list", "22,80,443", 3, false},
		{"range", "8000-8004", 5, false},
		{"invalid_range", "9000-8000", 0, true},
		{"out_of_bounds", "70000", 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parsePortSpec(tc.spec)
			if (err != nil) != tc.wantErr {
				t.Fatalf("parsePortSpec(%q) err = %v, wantErr %v", tc.spec, err, tc.wantErr)
			}
			if !tc.wantErr && len(got) != tc.wantLen {
				t.Errorf("parsePortSpec(%q) len = %d, want %d", tc.spec, len(got), tc.wantLen)
			}
		})
	}
}

func TestExpandTargetsCIDR(t *testing.T) {
	ips, err := expandTargets("10.0.0.0/30")
	if err != nil {
		t.Fatalf("expandTargets(/30) err = %v", err)
	}
	if len(ips) != 2 || ips[0] != "10.0.0.1" || ips[1] != "10.0.0.2" {
		t.Errorf("expandTargets(/30) = %v, want [10.0.0.1 10.0.0.2]", ips)
	}
	if _, err := expandTargets("10.0.0.0/16"); err == nil {
		t.Error("expandTargets(/16) = nil error, want host-limit error")
	}
}

func TestRunNativePortScanContext(t *testing.T) {
	origDir := ArtifactsDir
	ArtifactsDir = t.TempDir()
	t.Cleanup(func() { ArtifactsDir = origDir })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = fmt.Fprintln(c, "SSH-2.0-OpenSSH_9.9")
			_ = c.Close()
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	portNum, _ := strconv.Atoi(portStr)

	sr, results, err := runNativePortScanContext(context.Background(), "127.0.0.1", "internal", portStr)
	if err != nil {
		t.Fatalf("runNativePortScanContext() err = %v", err)
	}
	if sr.Status != "completed" || sr.Tool != "native-go" {
		t.Errorf("ScanRun = %+v, want completed/native-go", sr)
	}
	if len(results) != 1 || len(results[0].Findings) != 1 {
		t.Fatalf("results = %+v, want 1 host with 1 finding", results)
	}
	f := results[0].Findings[0]
	if f.Port != portNum {
		t.Errorf("finding.Port = %d, want %d", f.Port, portNum)
	}
	if !strings.Contains(f.Title, "SSH-2.0-OpenSSH_9.9") {
		t.Errorf("finding.Title = %q, want banner included", f.Title)
	}
}
