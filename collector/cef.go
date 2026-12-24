package collector

import (
	"fmt"
	"strconv"
	"strings"
)

// CEFEvent represents a parsed Common Event Format log entry.
type CEFEvent struct {
	Version       int
	DeviceVendor  string
	DeviceProduct string
	DeviceVersion string
	SignatureID   string
	Name          string
	Severity      int
	Extensions    map[string]string
}

// ParseCEF parses a CEF-formatted log line.
// Format: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
func ParseCEF(line string) (*CEFEvent, error) {
	if len(line) == 0 {
		return nil, fmt.Errorf("empty cef line")
	}

	// Must start with "CEF:"
	if !strings.HasPrefix(line, "CEF:") {
		return nil, fmt.Errorf("missing CEF: prefix")
	}

	// Split on unescaped pipes
	fields := splitCEFFields(line[4:]) // skip "CEF:"
	if len(fields) < 7 {
		return nil, fmt.Errorf("expected at least 7 pipe-delimited fields, got %d", len(fields))
	}

	version, err := strconv.Atoi(strings.TrimSpace(fields[0]))
	if err != nil {
		return nil, fmt.Errorf("invalid version: %w", err)
	}

	severity, err := strconv.Atoi(strings.TrimSpace(fields[6]))
	if err != nil {
		return nil, fmt.Errorf("invalid severity: %w", err)
	}

	event := &CEFEvent{
		Version:       version,
		DeviceVendor:  unescapeCEF(fields[1]),
		DeviceProduct: unescapeCEF(fields[2]),
		DeviceVersion: unescapeCEF(fields[3]),
		SignatureID:   unescapeCEF(fields[4]),
		Name:          unescapeCEF(fields[5]),
		Severity:      severity,
		Extensions:    make(map[string]string),
	}

	// Parse extensions if present (field index 7+)
	if len(fields) > 7 {
		ext := strings.Join(fields[7:], "|")
		event.Extensions = parseCEFExtensions(ext)
	}

	return event, nil
}

// splitCEFFields splits on pipe characters, respecting backslash escapes.
// Only splits the first 7 pipes (8 fields); everything after is the extension.
func splitCEFFields(s string) []string {
	var fields []string
	var current strings.Builder
	pipeCount := 0

	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == '|' {
			current.WriteByte('|')
			i++ // skip escaped pipe
			continue
		}
		if s[i] == '|' && pipeCount < 7 {
			fields = append(fields, current.String())
			current.Reset()
			pipeCount++
			continue
		}
		current.WriteByte(s[i])
	}
	fields = append(fields, current.String())
	return fields
}

// unescapeCEF replaces escaped pipes and backslashes in CEF fields.
func unescapeCEF(s string) string {
	s = strings.ReplaceAll(s, "\\|", "|")
	s = strings.ReplaceAll(s, "\\\\", "\\")
	return s
}

// parseCEFExtensions parses "key=value key2=value2" from CEF extension field.
func parseCEFExtensions(ext string) map[string]string {
	result := make(map[string]string)
	ext = strings.TrimSpace(ext)
	if ext == "" {
		return result
	}

	// Extensions are key=value pairs. Keys have no spaces. Values may contain
	// spaces but end at the next key= pattern. We find all "key=" positions.
	type kv struct {
		key   string
		start int // start of value
	}

	var pairs []kv
	i := 0
	for i < len(ext) {
		// Find next '='
		eqIdx := strings.Index(ext[i:], "=")
		if eqIdx < 0 {
			break
		}
		eqIdx += i

		// Key is the word before '='. Walk backward from eqIdx to find key start.
		keyStart := eqIdx
		for keyStart > i && ext[keyStart-1] != ' ' {
			keyStart--
		}
		key := ext[keyStart:eqIdx]
		if key == "" {
			i = eqIdx + 1
			continue
		}

		// If we have a previous pair, its value ends here (at keyStart-1 or keyStart)
		if len(pairs) > 0 {
			prev := &pairs[len(pairs)-1]
			valEnd := keyStart
			if valEnd > prev.start && ext[valEnd-1] == ' ' {
				valEnd--
			}
			val := ""
			if valEnd > prev.start {
				val = ext[prev.start:valEnd]
			}
			result[prev.key] = val
		}

		pairs = append(pairs, kv{key: key, start: eqIdx + 1})
		i = eqIdx + 1
	}

	// Last pair's value goes to end of string
	if len(pairs) > 0 {
		last := pairs[len(pairs)-1]
		result[last.key] = ext[last.start:]
	}

	return result
}
