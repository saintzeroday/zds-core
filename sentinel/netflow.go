package sentinel

import (
	"math"
	"sort"
	"strings"
)

// NetFlowRecord represents one bidirectional network flow summary inside a
// bounded observation window (e.g., 5 minutes).
type NetFlowRecord struct {
	SrcIP          string  `json:"src_ip"`
	DstIP          string  `json:"dst_ip"`
	Protocol       string  `json:"protocol"`
	SrcPort        int     `json:"src_port"`
	DstPort        int     `json:"dst_port"`
	BytesIn        float64 `json:"bytes_in"`
	BytesOut       float64 `json:"bytes_out"`
	PktsIn         float64 `json:"pkts_in"`
	PktsOut        float64 `json:"pkts_out"`
	TCPFlags       string  `json:"tcp_flags"`
	FlowDurationMS float64 `json:"flow_duration_ms"`
	TSStart        float64 `json:"ts_start"`
}

// NetFlowWindow encapsulates a source host's sampled flows within a time window.
type NetFlowWindow struct {
	SrcIP      string          `json:"src_ip"`
	TotalFlows int             `json:"total_flows"`
	Flows      []NetFlowRecord `json:"flows"`
}

// NetFlowAssessment summarizes deterministic, label-free flow anomaly signals
// computed before LLM triage so Tier-2 reasoning is grounded in exact telemetry math.
type NetFlowAssessment struct {
	Flags          []string `json:"flags"`
	UniqueDstIPs   int      `json:"unique_dst_ips"`
	UniqueDstPorts int      `json:"unique_dst_ports"`
	ZeroReplyRatio float64  `json:"zero_reply_ratio"`
	MeanIATSec     float64  `json:"mean_iat_sec"`
	CVIAT          float64  `json:"cv_iat"`
	Suspicious     bool     `json:"suspicious"`
}

var knownBotnetOrScanPorts = map[int]bool{
	23: true, 2323: true, 4444: true, 5555: true, 6667: true,
	8081: true, 1337: true, 37215: true, 52869: true, 31337: true,
}

var bruteForceServicePorts = map[int]bool{
	21: true, 22: true, 23: true, 445: true, 3389: true, 5900: true,
}

func isICMPProto(proto string) bool {
	p := strings.ToLower(strings.TrimSpace(proto))
	return p == "1" || p == "58" || p == "icmp" || p == "icmpv6"
}

func isTCPProto(proto string) bool {
	p := strings.ToLower(strings.TrimSpace(proto))
	return p == "6" || p == "tcp"
}

// EvaluateNetFlowWindow computes deterministic network anomaly indicators for a
// NetFlow window without relying on any external labels or ML weights.
func EvaluateNetFlowWindow(win NetFlowWindow) NetFlowAssessment {
	out := NetFlowAssessment{CVIAT: -1.0}
	if len(win.Flows) == 0 {
		return out
	}

	dstIPs := make(map[string]int)
	dstPorts := make(map[int]int)
	zeroReplies := 0
	synOnly := 0
	icmpFlows := 0
	tcpFlows := 0
	totalBytesIn := 0.0
	timestamps := make([]float64, 0, len(win.Flows))
	botnetPortHits := 0
	brutePortHits := 0

	for _, f := range win.Flows {
		if f.DstIP != "" {
			dstIPs[f.DstIP]++
		}
		dstPorts[f.DstPort]++
		if isICMPProto(f.Protocol) {
			icmpFlows++
		}
		if isTCPProto(f.Protocol) {
			tcpFlows++
		}
		if knownBotnetOrScanPorts[f.DstPort] {
			botnetPortHits++
		}
		if bruteForceServicePorts[f.DstPort] && isTCPProto(f.Protocol) {
			brutePortHits++
		}
		if f.BytesIn <= 0 {
			zeroReplies++
		}
		totalBytesIn += f.BytesIn
		fl := strings.ToUpper(strings.TrimSpace(f.TCPFlags))
		if fl == "S" || fl == "SYN" || fl == "0X02" {
			synOnly++
		}
		if f.TSStart > 0 {
			timestamps = append(timestamps, f.TSStart)
		}
	}

	n := float64(len(win.Flows))
	out.UniqueDstIPs = len(dstIPs)
	out.UniqueDstPorts = len(dstPorts)
	out.ZeroReplyRatio = float64(zeroReplies) / n
	synRatio := float64(synOnly) / n
	mostlyICMP := float64(icmpFlows)/n >= 0.80
	mostlyTCP := float64(tcpFlows)/n >= 0.60

	if len(timestamps) >= 4 {
		sort.Float64s(timestamps)
		intervals := make([]float64, 0, len(timestamps)-1)
		for i := 1; i < len(timestamps); i++ {
			dt := timestamps[i] - timestamps[i-1]
			if dt >= 0 {
				intervals = append(intervals, dt)
			}
		}
		if len(intervals) >= 3 {
			sum := 0.0
			for _, dt := range intervals {
				sum += dt
			}
			mean := sum / float64(len(intervals))
			out.MeanIATSec = mean
			if mean > 0.05 {
				varSum := 0.0
				for _, dt := range intervals {
					diff := dt - mean
					varSum += diff * diff
				}
				std := math.Sqrt(varSum / float64(len(intervals)))
				out.CVIAT = std / mean
			}
		}
	}

	totalFlows := win.TotalFlows
	if totalFlows < len(win.Flows) {
		totalFlows = len(win.Flows)
	}

	// Pure ICMP windows (routine ping/reachability) are not port scans or TCP C2.
	if mostlyICMP {
		return out
	}

	// 1. Horizontal port scan: many distinct destination IPs on a small set of service ports
	// (distinguishes real scans from UDP P2P/DHT which hits random ephemeral dst ports).
	if out.UniqueDstIPs >= 8 && out.UniqueDstPorts <= 4 && (out.ZeroReplyRatio >= 0.70 || synRatio >= 0.70) {
		out.Flags = append(out.Flags, "netflow:horizontal_port_scan")
	}

	// 2. High-volume unanswered flood / DDoS targeting concentrated service ports.
	if totalFlows >= 40 && out.UniqueDstPorts <= 4 && out.ZeroReplyRatio >= 0.85 {
		out.Flags = append(out.Flags, "netflow:high_volume_unanswered_flood")
	}

	// 3. IoT / Telnet / Mirai / IRC botnet port probing or C2 traffic.
	if botnetPortHits >= 2 || (botnetPortHits >= 1 && out.ZeroReplyRatio >= 0.60) {
		out.Flags = append(out.Flags, "netflow:botnet_or_telnet_port_activity")
	}

	// 4. Concentrated TCP brute-force attack against remote-access service ports (SSH/RDP/SMB/FTP/VNC).
	if brutePortHits >= 10 && totalFlows >= 20 && out.UniqueDstPorts <= 2 {
		out.Flags = append(out.Flags, "netflow:remote_service_brute_force")
	}

	// Check whether all destination ports are non-standard (excluding DNS/HTTP/HTTPS/NTP/ICMP).
	nonStandardOnly := true
	for p := range dstPorts {
		if p == 53 || p == 80 || p == 443 || p == 123 || p == 0 {
			nonStandardOnly = false
			break
		}
	}

	// 5. Periodic or sustained TCP C2 beaconing to 1-2 external endpoints on a single non-standard port.
	if mostlyTCP && nonStandardOnly && out.UniqueDstIPs <= 2 && out.UniqueDstPorts == 1 {
		if totalFlows >= 6 && out.CVIAT >= 0 && out.CVIAT <= 0.30 && out.MeanIATSec >= 1.0 {
			out.Flags = append(out.Flags, "netflow:periodic_c2_beaconing")
		} else if totalFlows >= 10 && out.ZeroReplyRatio >= 0.80 && totalBytesIn == 0 {
			out.Flags = append(out.Flags, "netflow:unanswered_single_target_c2_or_attack")
		} else if totalFlows >= 6 && out.MeanIATSec >= 5.0 {
			out.Flags = append(out.Flags, "netflow:repeated_nonstandard_tcp_c2")
		}
	}

	out.Suspicious = len(out.Flags) > 0
	return out
}
