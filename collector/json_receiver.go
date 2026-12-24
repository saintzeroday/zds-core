package collector

import (
	"encoding/json"
	"fmt"
	"time"
)

// ParseJSONLog parses a generic JSON log entry into a RawLog.
// It looks for common field names: timestamp/time/@timestamp, hostname/host,
// message/msg, severity/level, source/src_ip.
func ParseJSONLog(data []byte) (RawLog, error) {
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return RawLog{}, fmt.Errorf("invalid json: %w", err)
	}

	log := RawLog{
		SourceType: "json",
		Raw:        string(data),
		Timestamp:  time.Now().UTC(),
	}

	// Timestamp
	if ts := findString(m, "timestamp", "time", "@timestamp", "ts", "date"); ts != "" {
		if parsed, err := parseTimestamp(ts); err == nil {
			log.Timestamp = parsed
		}
	}

	// Hostname
	log.Hostname = findString(m, "hostname", "host", "computer", "node")

	// Message
	log.Message = findString(m, "message", "msg", "log", "text", "body")

	// Source
	log.Source = findString(m, "source", "src_ip", "src", "origin", "sender")
	if log.Source != "" {
		log.Source = "json:" + log.Source
	}

	// App name
	log.AppName = findString(m, "app", "appname", "app_name", "application", "program", "service")

	// Severity — try to parse as int for syslog-style, otherwise map string
	if sevStr := findString(m, "severity", "level", "priority", "sev"); sevStr != "" {
		log.Severity = parseSeverityLevel(sevStr)
	}

	return log, nil
}

// findString returns the first non-empty string value found for any of the given keys.
func findString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch val := v.(type) {
			case string:
				if val != "" {
					return val
				}
			case float64:
				return fmt.Sprintf("%g", val)
			case bool:
				return fmt.Sprintf("%t", val)
			}
		}
	}
	return ""
}

// parseTimestamp tries several common timestamp formats.
func parseTimestamp(s string) (time.Time, error) {
	formats := []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02T15:04:05Z07:00",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"Jan  2 15:04:05",
		"Jan 2 15:04:05",
		time.RFC1123,
		time.RFC1123Z,
	}
	for _, f := range formats {
		if t, err := time.Parse(f, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized timestamp format: %s", s)
}

// parseSeverityLevel converts common severity strings to syslog-compatible int.
func parseSeverityLevel(s string) int {
	switch s {
	case "0", "emerg", "emergency", "fatal":
		return 0
	case "1", "alert":
		return 1
	case "2", "crit", "critical":
		return 2
	case "3", "err", "error":
		return 3
	case "4", "warn", "warning":
		return 4
	case "5", "notice":
		return 5
	case "6", "info", "informational":
		return 6
	case "7", "debug", "trace":
		return 7
	default:
		return 6 // default to info
	}
}
