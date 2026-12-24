package main

import "testing"

func TestParseDarwinBootTime(t *testing.T) {
	out := "{ sec = 1712345600, usec = 123456 } Tue Apr  5 12:00:00 2024\n"
	// now is boot + 3600 seconds.
	got := parseDarwinBootTime(out, 1712345600+3600)
	if got != "3600s ago" {
		t.Errorf("parseDarwinBootTime = %q, want %q", got, "3600s ago")
	}
	if got := parseDarwinBootTime("garbage", 100); got != "" {
		t.Errorf("parseDarwinBootTime(garbage) = %q, want empty", got)
	}
	// Clock skew (now before boot) must clamp to zero, not go negative.
	if got := parseDarwinBootTime(out, 1712345600-50); got != "0s ago" {
		t.Errorf("parseDarwinBootTime(skew) = %q, want %q", got, "0s ago")
	}
}

func TestParseSystemProfilerApps(t *testing.T) {
	js := []byte(`{"SPApplicationsDataType":[
		{"_name":"Safari","version":"17.0","obtained_from":"apple"},
		{"_name":"Firefox","version":"125.0","obtained_from":"identified_developer"},
		{"_name":"","version":"x"}
	]}`)
	apps := parseSystemProfilerApps(js)
	if len(apps) != 2 {
		t.Fatalf("parseSystemProfilerApps returned %d, want 2 (nameless skipped)", len(apps))
	}
	if apps[0].Name != "Safari" || apps[0].Version != "17.0" || apps[0].Vendor != "apple" {
		t.Errorf("app[0] = %+v, want Safari/17.0/apple", apps[0])
	}
	if parseSystemProfilerApps([]byte("not json")) != nil {
		t.Error("parseSystemProfilerApps(bad json) should be nil")
	}
}

func TestParseLaunchctlList(t *testing.T) {
	out := "PID\tStatus\tLabel\n" +
		"123\t0\tcom.apple.sshd\n" +
		"-\t0\tcom.local.stopped\n" +
		"456\t0\tcom.local.running\n"
	svcs := parseLaunchctlList(out)
	if len(svcs) != 3 {
		t.Fatalf("parseLaunchctlList returned %d, want 3", len(svcs))
	}
	if svcs[0].Name != "com.apple.sshd" || svcs[0].Status != "running" || svcs[0].PID != 123 {
		t.Errorf("svc[0] = %+v, want running sshd pid 123", svcs[0])
	}
	if svcs[1].Status != "stopped" || svcs[1].PID != 0 {
		t.Errorf("svc[1] = %+v, want stopped pid 0", svcs[1])
	}
}

func TestParseLsofListening(t *testing.T) {
	// sshd listening on tcp 22; a UDP socket on 5353; an established TCP
	// connection (not LISTEN) that must be excluded.
	out := "p100\n" +
		"csshd\n" +
		"f3\n" +
		"PTCP\n" +
		"n*:22\n" +
		"TST=LISTEN\n" +
		"p200\n" +
		"cmDNSResponder\n" +
		"f4\n" +
		"PUDP\n" +
		"n*:5353\n" +
		"p300\n" +
		"ccurl\n" +
		"f5\n" +
		"PTCP\n" +
		"n10.0.0.2:51000\n" +
		"TST=ESTABLISHED\n"

	ports := parseLsofListening(out)
	if len(ports) != 2 {
		t.Fatalf("parseLsofListening returned %d ports, want 2 (established excluded): %+v", len(ports), ports)
	}
	if ports[0].Port != 22 || ports[0].Protocol != "tcp" || ports[0].PID != 100 || ports[0].Process != "sshd" {
		t.Errorf("ports[0] = %+v, want tcp/22 sshd pid 100", ports[0])
	}
	if ports[1].Port != 5353 || ports[1].Protocol != "udp" || ports[1].PID != 200 {
		t.Errorf("ports[1] = %+v, want udp/5353 pid 200", ports[1])
	}
}

func TestSplitHostPort(t *testing.T) {
	cases := []struct {
		in       string
		wantHost string
		wantPort int
		wantOK   bool
	}{
		{"*:22", "*", 22, true},
		{"127.0.0.1:8080", "127.0.0.1", 8080, true},
		{"[::1]:80", "[::1]", 80, true},
		{"*:*", "", 0, false},
		{"noport", "", 0, false},
	}
	for _, c := range cases {
		host, port, ok := splitHostPort(c.in)
		if ok != c.wantOK || (ok && (host != c.wantHost || port != c.wantPort)) {
			t.Errorf("splitHostPort(%q) = (%q,%d,%v), want (%q,%d,%v)", c.in, host, port, ok, c.wantHost, c.wantPort, c.wantOK)
		}
	}
}

func TestIsDynamicPort(t *testing.T) {
	cases := map[int]bool{22: false, 445: false, 49151: false, 49152: true, 53356: true, 65535: true}
	for port, want := range cases {
		if got := isDynamicPort(port); got != want {
			t.Errorf("isDynamicPort(%d) = %v, want %v", port, got, want)
		}
	}
}

func TestParseLsofListeningSkipsEphemeral(t *testing.T) {
	// A real service (22) plus an ephemeral UDP socket (54567) — the noise that
	// rotates every cycle. Only the real service should be reported.
	out := "p100\ncsshd\nf3\nPTCP\nn*:22\nTST=LISTEN\n" +
		"p200\ncmDNSResponder\nf4\nPUDP\nn*:54567\n"
	ports := parseLsofListening(out)
	if len(ports) != 1 || ports[0].Port != 22 {
		t.Errorf("parseLsofListening = %+v, want only port 22 (ephemeral 54567 filtered)", ports)
	}
}
