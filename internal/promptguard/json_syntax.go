package promptguard

import (
	"errors"
	"unicode/utf8"
)

const maxOutputJSONBytes = 1 << 20
const maxOutputJSONDepth = 64

var errOutputJSON = errors.New("invalid or ambiguous JSON output")

// validateOutputJSON enforces one bounded document with unique decoded object
// names and valid Unicode scalars. It never authorizes decoded output.
func validateOutputJSON(output string) error {
	if len(output) > maxOutputJSONBytes || !utf8.ValidString(output) || !validOutputJSONSurrogates(output) {
		return errOutputJSON
	}
	return validateOutputJSONSyntax(output)
}

// encoding/json's legacy API replaces unpaired escaped UTF-16 surrogates. Check
// the raw escapes before that information is lost, matching strict jsontext.
// Ordinary escaped backslashes and explicitly encoded U+FFFD remain valid.
func validOutputJSONSurrogates(value string) bool {
	inString := false
	for i := 0; i < len(value); i++ {
		if !inString {
			if value[i] == '"' {
				inString = true
			}
			continue
		}
		if value[i] == '"' {
			inString = false
			continue
		}
		if value[i] != '\\' {
			continue
		}
		i++
		if i >= len(value) {
			return false
		}
		if value[i] != 'u' {
			continue
		}
		code, ok := outputJSONHex(value, i+1)
		if !ok {
			return false
		}
		i += 4
		if code >= 0xdc00 && code <= 0xdfff {
			return false
		}
		if code >= 0xd800 && code <= 0xdbff {
			if i+6 >= len(value) || value[i+1] != '\\' || value[i+2] != 'u' {
				return false
			}
			low, ok := outputJSONHex(value, i+3)
			if !ok || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}

func outputJSONHex(value string, start int) (uint16, bool) {
	if start+4 > len(value) {
		return 0, false
	}
	var result uint16
	for _, c := range []byte(value[start : start+4]) {
		var digit byte
		switch {
		case c >= '0' && c <= '9':
			digit = c - '0'
		case c >= 'a' && c <= 'f':
			digit = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			digit = c - 'A' + 10
		default:
			return 0, false
		}
		result = result<<4 | uint16(digit)
	}
	return result, true
}
