// Package strictjson validates that a JSON payload contains exactly one valid
// UTF-8 JSON value with no trailing data, no duplicate keys, no case-folding
// key collisions, and bounded nesting depth.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxDepth = 64

// ErrInvalid is returned when JSON fails strict validation.
var ErrInvalid = errors.New("strict json validation failed")

func foldKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		b.WriteRune(m)
	}
	return b.String()
}

// Validate reports whether raw is a single strict JSON value.
func Validate(raw []byte) error {
	if !utf8.Valid(raw) {
		return ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := validateValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrInvalid
	}
	return nil
}

func validateValue(dec *json.Decoder, depth int) error {
	if depth > maxDepth {
		return ErrInvalid
	}
	tok, err := dec.Token()
	if err != nil {
		return ErrInvalid
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := map[string]struct{}{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return ErrInvalid
				}
				key, ok := kt.(string)
				if !ok {
					return ErrInvalid
				}
				f := foldKey(key)
				if _, dup := seen[f]; dup {
					return ErrInvalid
				}
				seen[f] = struct{}{}
				if err := validateValue(dec, depth+1); err != nil {
					return err
				}
			}
			if end, err := dec.Token(); err != nil || end != json.Delim('}') {
				return ErrInvalid
			}
			return nil
		case '[':
			for dec.More() {
				if err := validateValue(dec, depth+1); err != nil {
					return err
				}
			}
			if end, err := dec.Token(); err != nil || end != json.Delim(']') {
				return ErrInvalid
			}
			return nil
		}
		return ErrInvalid
	case string, json.Number, bool, nil:
		return nil
	}
	return ErrInvalid
}
