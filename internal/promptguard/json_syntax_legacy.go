//go:build !go1.27 || !goexperiment.jsonv2

package promptguard

import (
	"encoding/json"
	"io"
	"strings"
)

// validateOutputJSON enforces bounded, single-document syntax with unique
// member names. It deliberately does not authorize the decoded output.
func validateOutputJSONSyntax(output string) error {
	invalid := errOutputJSON
	d := json.NewDecoder(strings.NewReader(output))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > maxOutputJSONDepth {
			return invalid
		}
		token, err := d.Token()
		if err != nil {
			return invalid
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		if depth >= maxOutputJSONDepth {
			return invalid
		}
		switch delim {
		case '{':
			keys := make(map[string]struct{})
			for d.More() {
				key, err := d.Token()
				name, ok := key.(string)
				if err != nil || !ok {
					return invalid
				}
				if _, exists := keys[name]; exists {
					return invalid
				}
				keys[name] = struct{}{}
				if err := value(depth + 1); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim('}') {
				return invalid
			}
		case '[':
			for d.More() {
				if err := value(depth + 1); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim(']') {
				return invalid
			}
		default:
			return invalid
		}
		return nil
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return invalid
	}
	return nil
}
