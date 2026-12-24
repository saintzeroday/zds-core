package network

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ParsePfSenseLog parses a pfSense filterlog CSV line into a FlowRecord.
// Format: rule,sub-rule,anchor,tracker,interface,reason,action,direction,ip-version,...
// For IPv4 TCP/UDP the fields after ip-version vary, but key positions are:
// [6]=action, [16]=proto, [18]=src, [19]=dst (for IPv4 with standard fields).
// Actual pfSense filterlog for IPv4:
// rule,sub-rule,anchor,tracker,iface,reason,action,dir,ipver,tos,ecn,ttl,id,offset,flags,proto_id,proto,length,src,dst,src_port,dst_port,...
func ParsePfSenseLog(line string) (*FlowRecord, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, fmt.Errorf("empty line")
	}

	fields := strings.Split(line, ",")
	if len(fields) < 22 {
		return nil, fmt.Errorf("insufficient fields: got %d, need at least 22", len(fields))
	}

	action := strings.ToLower(strings.TrimSpace(fields[6]))
	switch action {
	case "pass":
		action = "allow"
	case "block":
		action = "deny"
	}

	protoName := strings.ToLower(strings.TrimSpace(fields[16]))

	srcIP := strings.TrimSpace(fields[18])
	dstIP := strings.TrimSpace(fields[19])

	srcPort, err := strconv.Atoi(strings.TrimSpace(fields[20]))
	if err != nil {
		return nil, fmt.Errorf("invalid src port %q: %w", fields[20], err)
	}
	dstPort, err := strconv.Atoi(strings.TrimSpace(fields[21]))
	if err != nil {
		return nil, fmt.Errorf("invalid dst port %q: %w", fields[21], err)
	}

	iface := strings.TrimSpace(fields[4])

	return &FlowRecord{
		Timestamp:    time.Now().UTC(),
		SrcIP:        srcIP,
		SrcPort:      srcPort,
		DstIP:        dstIP,
		DstPort:      dstPort,
		Protocol:     protoName,
		Action:       action,
		SourceDevice: iface,
	}, nil
}

// ParseFortiGateLog parses a FortiGate key=value syslog line into a FlowRecord.
// Expected keys: date, time, action, srcip, srcport, dstip, dstport, proto, sentbyte, rcvdbyte, devname.
func ParseFortiGateLog(line string) (*FlowRecord, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, fmt.Errorf("empty line")
	}

	kv := parseKeyValue(line)
	if len(kv) == 0 {
		return nil, fmt.Errorf("no key-value pairs found")
	}

	dateStr := kv["date"]
	timeStr := kv["time"]
	if dateStr == "" || timeStr == "" {
		return nil, fmt.Errorf("missing date or time field")
	}
	ts, err := time.Parse("2006-01-02 15:04:05", dateStr+" "+timeStr)
	if err != nil {
		return nil, fmt.Errorf("invalid timestamp: %w", err)
	}

	action := strings.ToLower(kv["action"])
	switch action {
	case "accept":
		action = "allow"
	case "deny", "drop", "close":
		// keep as-is for deny/drop, map close to allow
		if action == "close" {
			action = "allow"
		}
	}

	srcPort, _ := strconv.Atoi(kv["srcport"])
	dstPort, _ := strconv.Atoi(kv["dstport"])
	sentBytes, _ := strconv.ParseInt(kv["sentbyte"], 10, 64)
	rcvdBytes, _ := strconv.ParseInt(kv["rcvdbyte"], 10, 64)
	dur, _ := strconv.ParseFloat(kv["duration"], 64)

	proto := protoNumberToName(kv["proto"])

	srcIP := kv["srcip"]
	dstIP := kv["dstip"]
	if srcIP == "" || dstIP == "" {
		return nil, fmt.Errorf("missing srcip or dstip")
	}

	return &FlowRecord{
		Timestamp:    ts.UTC(),
		SrcIP:        srcIP,
		SrcPort:      srcPort,
		DstIP:        dstIP,
		DstPort:      dstPort,
		Protocol:     proto,
		BytesSent:    sentBytes,
		BytesRecv:    rcvdBytes,
		Duration:     dur,
		Action:       action,
		SourceDevice: kv["devname"],
	}, nil
}

// ParsePaloAltoLog parses a Palo Alto CSV syslog traffic log line into a FlowRecord.
// Key field positions (0-indexed): 3=type, 7=src, 8=dst, 24=sport, 25=dport,
// 29=proto, 30=action, 32=bytes_sent, 33=bytes_recv.
func ParsePaloAltoLog(line string) (*FlowRecord, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, fmt.Errorf("empty line")
	}

	fields := strings.Split(line, ",")
	if len(fields) < 34 {
		return nil, fmt.Errorf("insufficient fields: got %d, need at least 34", len(fields))
	}

	logType := strings.TrimSpace(fields[3])
	if logType != "TRAFFIC" && logType != "traffic" {
		return nil, fmt.Errorf("not a traffic log: type=%q", logType)
	}

	srcIP := strings.TrimSpace(fields[7])
	dstIP := strings.TrimSpace(fields[8])

	srcPort, err := strconv.Atoi(strings.TrimSpace(fields[24]))
	if err != nil {
		return nil, fmt.Errorf("invalid src port: %w", err)
	}
	dstPort, err := strconv.Atoi(strings.TrimSpace(fields[25]))
	if err != nil {
		return nil, fmt.Errorf("invalid dst port: %w", err)
	}

	proto := strings.ToLower(strings.TrimSpace(fields[29]))
	action := strings.ToLower(strings.TrimSpace(fields[30]))

	bytesSent, _ := strconv.ParseInt(strings.TrimSpace(fields[32]), 10, 64)
	bytesRecv, _ := strconv.ParseInt(strings.TrimSpace(fields[33]), 10, 64)

	// Parse timestamp from field 1 (receive_time)
	var ts time.Time
	if t := strings.TrimSpace(fields[1]); t != "" {
		ts, _ = time.Parse("2006/01/02 15:04:05", t)
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	return &FlowRecord{
		Timestamp:    ts.UTC(),
		SrcIP:        srcIP,
		SrcPort:      srcPort,
		DstIP:        dstIP,
		DstPort:      dstPort,
		Protocol:     proto,
		BytesSent:    bytesSent,
		BytesRecv:    bytesRecv,
		Action:       action,
		SourceDevice: strings.TrimSpace(fields[1]),
	}, nil
}

// parseKeyValue splits a space-delimited key=value string into a map.
// Handles quoted values like msg="some message".
func parseKeyValue(line string) map[string]string {
	result := make(map[string]string)
	i := 0
	for i < len(line) {
		// skip whitespace
		for i < len(line) && line[i] == ' ' {
			i++
		}
		if i >= len(line) {
			break
		}
		// find '='
		eqIdx := strings.IndexByte(line[i:], '=')
		if eqIdx < 0 {
			break
		}
		key := line[i : i+eqIdx]
		i += eqIdx + 1
		if i >= len(line) {
			result[key] = ""
			break
		}

		var val string
		if line[i] == '"' {
			// quoted value
			i++ // skip opening quote
			end := strings.IndexByte(line[i:], '"')
			if end < 0 {
				val = line[i:]
				i = len(line)
			} else {
				val = line[i : i+end]
				i += end + 1
			}
		} else {
			end := strings.IndexByte(line[i:], ' ')
			if end < 0 {
				val = line[i:]
				i = len(line)
			} else {
				val = line[i : i+end]
				i += end
			}
		}
		result[key] = val
	}
	return result
}

// protoNumberToName converts an IP protocol number string to a name.
func protoNumberToName(proto string) string {
	switch proto {
	case "6":
		return "tcp"
	case "17":
		return "udp"
	case "1":
		return "icmp"
	case "58":
		return "icmpv6"
	default:
		lower := strings.ToLower(proto)
		if lower == "tcp" || lower == "udp" || lower == "icmp" {
			return lower
		}
		return proto
	}
}
