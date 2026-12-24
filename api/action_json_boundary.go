package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// The caller limits the HTTP body. Bound nesting independently of its size.
const maxActionJSONDepth = 128

func decodeActionJSONBody(body io.Reader, req any) error {
	return decodeActionJSONBodyFields(body, req, []string{"context", "target", "ports", "user", "password", "source", "agent_id", "session_type", "width", "height", "quality"})
}

func decodeActionJSONBodyFields(body io.Reader, req any, fields []string) error {
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8")
	}
	depth, inString, escaped := 0, false, false
	for _, b := range data {
		if inString {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > maxActionJSONDepth {
				return errors.New("JSON nesting limit exceeded")
			}
		case '}', ']':
			depth--
		}
	}
	if err := validateActionJSON(data); err != nil {
		return err
	}
	// Preserve single legacy case variants and unknown extension fields, but
	// reject aliases of fields used by the action request schemas.
	if err := rejectActionAliases(data, fields); err != nil {
		return err
	}
	return json.Unmarshal(data, req)
}

func rejectActionAliases(data []byte, fields []string) error {
	d := json.NewDecoder(bytes.NewReader(data))
	first, err := d.Token()
	if err != nil {
		return err
	}
	if first != json.Delim('{') {
		return nil
	} // the typed decoder reports type errors
	seen := make(map[string]bool, len(fields))
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return err
		}
		name, ok := token.(string)
		if !ok {
			return errors.New("invalid envelope name")
		}
		for _, field := range fields {
			if strings.EqualFold(name, field) {
				if seen[field] {
					return errors.New("ambiguous JSON field")
				}
				seen[field] = true
				break
			}
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return err
		}
	}
	return nil
}
