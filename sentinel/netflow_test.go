package sentinel

import "testing"

func TestEvaluateNetFlowWindow(t *testing.T) {
	tests := []struct {
		name           string
		win            NetFlowWindow
		wantSuspicious bool
		wantFlag       string
	}{
		{
			name: "horizontal port scan",
			win: NetFlowWindow{
				SrcIP:      "192.168.1.50",
				TotalFlows: 250,
				Flows: []NetFlowRecord{
					{DstIP: "10.0.0.1", DstPort: 23, BytesOut: 60, BytesIn: 0, TCPFlags: "S"},
					{DstIP: "10.0.0.2", DstPort: 23, BytesOut: 60, BytesIn: 0, TCPFlags: "S"},
					{DstIP: "10.0.0.3", DstPort: 23, BytesOut: 60, BytesIn: 0, TCPFlags: "S"},
					{DstIP: "10.0.0.4", DstPort: 23, BytesOut: 60, BytesIn: 0, TCPFlags: "S"},
					{DstIP: "10.0.0.5", DstPort: 23, BytesOut: 60, BytesIn: 0, TCPFlags: "S"},
					{DstIP: "10.0.0.6", DstPort: 23, BytesOut: 60, BytesIn: 0, TCPFlags: "S"},
					{DstIP: "10.0.0.7", DstPort: 23, BytesOut: 60, BytesIn: 0, TCPFlags: "S"},
					{DstIP: "10.0.0.8", DstPort: 23, BytesOut: 60, BytesIn: 0, TCPFlags: "S"},
				},
			},
			wantSuspicious: true,
			wantFlag:       "netflow:horizontal_port_scan",
		},
		{
			name: "periodic c2 beacon",
			win: NetFlowWindow{
				SrcIP:      "192.168.1.50",
				TotalFlows: 12,
				Flows: []NetFlowRecord{
					{DstIP: "198.51.100.7", Protocol: "6", DstPort: 8443, BytesOut: 120, BytesIn: 64, TSStart: 1000},
					{DstIP: "198.51.100.7", Protocol: "6", DstPort: 8443, BytesOut: 120, BytesIn: 64, TSStart: 1030},
					{DstIP: "198.51.100.7", Protocol: "6", DstPort: 8443, BytesOut: 120, BytesIn: 64, TSStart: 1061},
					{DstIP: "198.51.100.7", Protocol: "6", DstPort: 8443, BytesOut: 120, BytesIn: 64, TSStart: 1090},
					{DstIP: "198.51.100.7", Protocol: "6", DstPort: 8443, BytesOut: 120, BytesIn: 64, TSStart: 1120},
					{DstIP: "198.51.100.7", Protocol: "6", DstPort: 8443, BytesOut: 120, BytesIn: 64, TSStart: 1150},
				},
			},
			wantSuspicious: true,
			wantFlag:       "netflow:periodic_c2_beaconing",
		},
		{
			name: "benign https and dns traffic",
			win: NetFlowWindow{
				SrcIP:      "192.168.1.10",
				TotalFlows: 8,
				Flows: []NetFlowRecord{
					{DstIP: "1.1.1.1", Protocol: "17", DstPort: 53, BytesOut: 78, BytesIn: 240, TSStart: 1000},
					{DstIP: "142.250.80.46", Protocol: "6", DstPort: 443, BytesOut: 1200, BytesIn: 14500, TSStart: 1004},
					{DstIP: "151.101.1.69", Protocol: "6", DstPort: 443, BytesOut: 950, BytesIn: 9800, TSStart: 1029},
					{DstIP: "140.82.114.4", Protocol: "6", DstPort: 443, BytesOut: 820, BytesIn: 6400, TSStart: 1095},
				},
			},
			wantSuspicious: false,
		},
		{
			name: "benign icmp reachability pings",
			win: NetFlowWindow{
				SrcIP:      "192.168.1.10",
				TotalFlows: 12,
				Flows: []NetFlowRecord{
					{DstIP: "192.168.1.1", Protocol: "1", DstPort: 0, BytesOut: 64, BytesIn: 0, TSStart: 1000},
					{DstIP: "192.168.1.1", Protocol: "1", DstPort: 0, BytesOut: 64, BytesIn: 0, TSStart: 1020},
					{DstIP: "192.168.1.1", Protocol: "1", DstPort: 0, BytesOut: 64, BytesIn: 0, TSStart: 1040},
					{DstIP: "192.168.1.1", Protocol: "1", DstPort: 0, BytesOut: 64, BytesIn: 0, TSStart: 1060},
				},
			},
			wantSuspicious: false,
		},
		{
			name: "ssh brute force burst",
			win: NetFlowWindow{
				SrcIP:      "192.168.1.80",
				TotalFlows: 45,
				Flows: []NetFlowRecord{
					{DstIP: "10.0.0.5", Protocol: "6", DstPort: 22, BytesOut: 296, BytesIn: 0},
					{DstIP: "10.0.0.5", Protocol: "6", DstPort: 22, BytesOut: 296, BytesIn: 0},
					{DstIP: "10.0.0.5", Protocol: "6", DstPort: 22, BytesOut: 296, BytesIn: 0},
					{DstIP: "10.0.0.5", Protocol: "6", DstPort: 22, BytesOut: 296, BytesIn: 0},
					{DstIP: "10.0.0.5", Protocol: "6", DstPort: 22, BytesOut: 296, BytesIn: 0},
					{DstIP: "10.0.0.5", Protocol: "6", DstPort: 22, BytesOut: 296, BytesIn: 0},
					{DstIP: "10.0.0.5", Protocol: "6", DstPort: 22, BytesOut: 296, BytesIn: 0},
					{DstIP: "10.0.0.5", Protocol: "6", DstPort: 22, BytesOut: 296, BytesIn: 0},
					{DstIP: "10.0.0.5", Protocol: "6", DstPort: 22, BytesOut: 296, BytesIn: 0},
					{DstIP: "10.0.0.5", Protocol: "6", DstPort: 22, BytesOut: 296, BytesIn: 0},
				},
			},
			wantSuspicious: true,
			wantFlag:       "netflow:remote_service_brute_force",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateNetFlowWindow(tc.win)
			if got.Suspicious != tc.wantSuspicious {
				t.Errorf("EvaluateNetFlowWindow(%q).Suspicious = %v, want %v (flags=%v)", tc.name, got.Suspicious, tc.wantSuspicious, got.Flags)
			}
			if tc.wantFlag != "" {
				found := false
				for _, f := range got.Flags {
					if f == tc.wantFlag {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("EvaluateNetFlowWindow(%q).Flags = %v, want %q", tc.name, got.Flags, tc.wantFlag)
				}
			}
		})
	}
}
