package network

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// suricataEvent represents a single Suricata EVE JSON event.
type suricataEvent struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	SrcIP     string `json:"src_ip"`
	SrcPort   int    `json:"src_port"`
	DestIP    string `json:"dest_ip"`
	DestPort  int    `json:"dest_port"`
	Proto     string `json:"proto"`
	Alert     struct {
		Action      string `json:"action"`
		SignatureID int    `json:"signature_id"`
		Signature   string `json:"signature"`
		Category    string `json:"category"`
		Severity    int    `json:"severity"`
	} `json:"alert"`
	Payload string `json:"payload"`
}

// ParseSuricataEVE parses Suricata EVE JSON (JSONL format, one event per line).
// Only events with event_type="alert" are returned.
func ParseSuricataEVE(data []byte) ([]IDSAlert, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty input")
	}

	var alerts []IDSAlert
	scanner := bufio.NewScanner(bytes.NewReader(data))
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var evt suricataEvent
		if err := json.Unmarshal([]byte(line), &evt); err != nil {
			continue // skip malformed lines
		}

		if evt.EventType != "alert" {
			continue
		}

		ts, err := time.Parse("2006-01-02T15:04:05.000Z", evt.Timestamp)
		if err != nil {
			// try alternate formats
			ts, err = time.Parse("2006-01-02T15:04:05Z", evt.Timestamp)
			if err != nil {
				ts, err = time.Parse(time.RFC3339, evt.Timestamp)
				if err != nil {
					ts = time.Time{}
				}
			}
		}

		alerts = append(alerts, IDSAlert{
			Timestamp: ts.UTC(),
			AlertID:   strconv.Itoa(evt.Alert.SignatureID),
			Severity:  evt.Alert.Severity,
			Category:  evt.Alert.Category,
			Signature: evt.Alert.Signature,
			SrcIP:     evt.SrcIP,
			SrcPort:   evt.SrcPort,
			DstIP:     evt.DestIP,
			DstPort:   evt.DestPort,
			Protocol:  strings.ToLower(evt.Proto),
			Action:    evt.Alert.Action,
			Payload:   evt.Payload,
			Source:    "suricata",
		})
	}

	if err := scanner.Err(); err != nil {
		return alerts, fmt.Errorf("scanner error: %w", err)
	}

	return alerts, nil
}

// ParseSnortAlert parses Snort alert fast format output.
// Format per line: MM/DD-HH:MM:SS.USEC  [**] [gid:sid:rev] message [**] [Classification: category] [Priority: N] {PROTO} SRC:PORT -> DST:PORT
func ParseSnortAlert(data []byte) ([]IDSAlert, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty input")
	}

	var alerts []IDSAlert
	scanner := bufio.NewScanner(bytes.NewReader(data))

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		alert, err := parseSnortLine(line)
		if err != nil {
			continue // skip malformed lines
		}
		alerts = append(alerts, *alert)
	}

	if err := scanner.Err(); err != nil {
		return alerts, fmt.Errorf("scanner error: %w", err)
	}

	return alerts, nil
}

// parseSnortLine parses a single Snort fast alert line.
func parseSnortLine(line string) (*IDSAlert, error) {
	// Extract timestamp: MM/DD-HH:MM:SS.USEC
	tsEnd := strings.Index(line, "  ")
	if tsEnd < 0 {
		return nil, fmt.Errorf("no timestamp separator found")
	}
	tsStr := strings.TrimSpace(line[:tsEnd])
	rest := line[tsEnd:]

	// Parse timestamp (use current year since Snort doesn't include it)
	ts, err := parseSnortTimestamp(tsStr)
	if err != nil {
		return nil, fmt.Errorf("invalid timestamp: %w", err)
	}

	// Extract [**] [gid:sid:rev] message [**]
	firstMarker := strings.Index(rest, "[**]")
	if firstMarker < 0 {
		return nil, fmt.Errorf("missing first [**] marker")
	}
	rest = rest[firstMarker+4:]

	secondMarker := strings.Index(rest, "[**]")
	if secondMarker < 0 {
		return nil, fmt.Errorf("missing second [**] marker")
	}
	sigBlock := strings.TrimSpace(rest[:secondMarker])
	rest = rest[secondMarker+4:]

	// Parse [gid:sid:rev] message
	var alertID, signature string
	if strings.HasPrefix(sigBlock, "[") {
		closeBracket := strings.Index(sigBlock, "]")
		if closeBracket > 0 {
			idParts := strings.Split(sigBlock[1:closeBracket], ":")
			if len(idParts) >= 2 {
				alertID = idParts[1] // sid
			}
			signature = strings.TrimSpace(sigBlock[closeBracket+1:])
		}
	}

	// Extract [Classification: ...] [Priority: N]
	var category string
	var severity int
	if idx := strings.Index(rest, "[Classification:"); idx >= 0 {
		classEnd := strings.Index(rest[idx:], "]")
		if classEnd > 0 {
			category = strings.TrimSpace(rest[idx+len("[Classification:") : idx+classEnd])
		}
	}
	if idx := strings.Index(rest, "[Priority:"); idx >= 0 {
		priEnd := strings.Index(rest[idx:], "]")
		if priEnd > 0 {
			priStr := strings.TrimSpace(rest[idx+len("[Priority:") : idx+priEnd])
			severity, _ = strconv.Atoi(priStr)
		}
	}

	// Extract {PROTO} SRC:PORT -> DST:PORT
	var proto, srcIP, dstIP string
	var srcPort, dstPort int
	if idx := strings.Index(rest, "{"); idx >= 0 {
		protoEnd := strings.Index(rest[idx:], "}")
		if protoEnd > 0 {
			proto = strings.ToLower(strings.TrimSpace(rest[idx+1 : idx+protoEnd]))
			addrPart := strings.TrimSpace(rest[idx+protoEnd+1:])
			srcIP, srcPort, dstIP, dstPort = parseSnortAddresses(addrPart)
		}
	}

	return &IDSAlert{
		Timestamp: ts.UTC(),
		AlertID:   alertID,
		Severity:  severity,
		Category:  category,
		Signature: signature,
		SrcIP:     srcIP,
		SrcPort:   srcPort,
		DstIP:     dstIP,
		DstPort:   dstPort,
		Protocol:  proto,
		Action:    "allowed",
		Source:    "snort",
	}, nil
}

// parseSnortTimestamp parses MM/DD-HH:MM:SS.USEC format.
func parseSnortTimestamp(s string) (time.Time, error) {
	// Split into date and time parts
	parts := strings.SplitN(s, "-", 2)
	if len(parts) != 2 {
		return time.Time{}, fmt.Errorf("invalid format: %q", s)
	}
	datePart := parts[0] // MM/DD
	timePart := parts[1] // HH:MM:SS.USEC

	dateParts := strings.Split(datePart, "/")
	if len(dateParts) != 2 {
		return time.Time{}, fmt.Errorf("invalid date: %q", datePart)
	}
	month, err := strconv.Atoi(dateParts[0])
	if err != nil {
		return time.Time{}, err
	}
	day, err := strconv.Atoi(dateParts[1])
	if err != nil {
		return time.Time{}, err
	}

	// Strip microseconds for parsing
	timeBase := timePart
	var usec int
	if dotIdx := strings.Index(timePart, "."); dotIdx >= 0 {
		timeBase = timePart[:dotIdx]
		usec, _ = strconv.Atoi(timePart[dotIdx+1:])
	}

	timeParts := strings.Split(timeBase, ":")
	if len(timeParts) != 3 {
		return time.Time{}, fmt.Errorf("invalid time: %q", timeBase)
	}
	hour, _ := strconv.Atoi(timeParts[0])
	min, _ := strconv.Atoi(timeParts[1])
	sec, _ := strconv.Atoi(timeParts[2])

	year := time.Now().Year()
	return time.Date(year, time.Month(month), day, hour, min, sec, usec*1000, time.UTC), nil
}

// parseSnortAddresses parses "SRC:PORT -> DST:PORT" from Snort output.
func parseSnortAddresses(s string) (srcIP string, srcPort int, dstIP string, dstPort int) {
	s = strings.TrimSpace(s)
	parts := strings.Split(s, " -> ")
	if len(parts) != 2 {
		return
	}

	srcIP, srcPort = splitHostPort(strings.TrimSpace(parts[0]))
	dstIP, dstPort = splitHostPort(strings.TrimSpace(parts[1]))
	return
}

// splitHostPort splits "IP:PORT" into IP string and port int.
func splitHostPort(s string) (string, int) {
	lastColon := strings.LastIndex(s, ":")
	if lastColon < 0 {
		return s, 0
	}
	ip := s[:lastColon]
	port, _ := strconv.Atoi(s[lastColon+1:])
	return ip, port
}
