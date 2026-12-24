package agent

import "testing"

func TestIPv4(t *testing.T) {
	tests := []struct {
		name string
		addr uint32
		want string
	}{
		// DWORDs are little-endian: low byte is the first octet, matching how the
		// Windows MIB tables store network-byte-order addresses.
		{"loopback", 0x0100007F, "127.0.0.1"},
		{"unspecified", 0x00000000, "0.0.0.0"},
		{"private", 0x0500A8C0, "192.168.0.5"},
		{"broadcast", 0xFFFFFFFF, "255.255.255.255"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ipv4(tt.addr); got != tt.want {
				t.Errorf("ipv4(%#x) = %v, want %v", tt.addr, got, tt.want)
			}
		})
	}
}

func TestDecodePort(t *testing.T) {
	tests := []struct {
		name string
		raw  uint32
		want uint16
	}{
		// Port held in network byte order in the low 16 bits of the DWORD.
		{"http", 0x5000, 80},
		{"https", 0xBB01, 443},
		{"zero", 0x0000, 0},
		{"high", 0xFFFF, 65535},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := decodePort(tt.raw); got != tt.want {
				t.Errorf("decodePort(%#x) = %d, want %d", tt.raw, got, tt.want)
			}
		})
	}
}

func TestParseLsof(t *testing.T) {
	// Two processes: a listener and an established connection under one PID, plus
	// a UDP socket under another. Mirrors lsof -FpcnPT field output.
	out := "p123\n" +
		"cnginx\n" +
		"f3\n" +
		"PTCP\n" +
		"n127.0.0.1:80\n" +
		"TST=LISTEN\n" +
		"f4\n" +
		"PTCP\n" +
		"n10.0.0.5:443->93.184.216.34:51000\n" +
		"TST=ESTABLISHED\n" +
		"p456\n" +
		"cdnsmasq\n" +
		"f5\n" +
		"PUDP\n" +
		"n*:53\n"

	conns := parseLsof(out)
	if len(conns) != 3 {
		t.Fatalf("parseLsof returned %d connections, want 3", len(conns))
	}

	want := []NetConnection{
		{Protocol: "tcp", LocalAddr: "127.0.0.1:80", RemoteAddr: "", State: "LISTEN", PID: "123"},
		{Protocol: "tcp", LocalAddr: "10.0.0.5:443", RemoteAddr: "93.184.216.34:51000", State: "ESTABLISHED", PID: "123"},
		{Protocol: "udp", LocalAddr: "*:53", RemoteAddr: "", State: "", PID: "456"},
	}
	for i, w := range want {
		if conns[i] != w {
			t.Errorf("parseLsof conn[%d] = %+v, want %+v", i, conns[i], w)
		}
	}
}

func TestParseLsofEmpty(t *testing.T) {
	if conns := parseLsof(""); len(conns) != 0 {
		t.Errorf("parseLsof(\"\") = %d connections, want 0", len(conns))
	}
}

func TestWinTCPStates(t *testing.T) {
	// Spot-check the state map matches the Linux reader's vocabulary.
	cases := map[uint32]string{2: "LISTEN", 5: "ESTABLISHED", 11: "TIME_WAIT"}
	for code, want := range cases {
		if got := winTCPStates[code]; got != want {
			t.Errorf("winTCPStates[%d] = %q, want %q", code, got, want)
		}
	}
}
