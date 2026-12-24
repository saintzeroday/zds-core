package execution

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

// DecodeProtocolJSON is deliberately v1-only: exact struct spellings, unique
// decoded names, no nulls, valid Unicode and bounded nesting. Legacy Decode
// retains its published compatibility behavior.
func DecodeProtocolJSON(raw []byte, value any) error {
	if !utf8.Valid(raw) || !validProtocolSurrogates(raw) {
		return fmt.Errorf("invalid protocol Unicode")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := walkProtocolJSON(d, reflect.TypeOf(value).Elem(), 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("expected one protocol document")
	}
	return Decode(bytes.NewReader(raw), value)
}
func walkProtocolJSON(d *json.Decoder, typ reflect.Type, depth int) error {
	if depth > 32 {
		return fmt.Errorf("protocol nesting limit exceeded")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	if token == nil {
		return fmt.Errorf("protocol null is not permitted")
	}
	if delimiter, ok := token.(json.Delim); ok {
		switch delimiter {
		case '{':
			if typ.Kind() != reflect.Struct && typ.Kind() != reflect.Map {
				return fmt.Errorf("unexpected protocol object")
			}
			fields := map[string]reflect.Type{}
			required := map[string]bool{}
			if typ.Kind() == reflect.Struct {
				for i := 0; i < typ.NumField(); i++ {
					f := typ.Field(i)
					name, options, _ := strings.Cut(f.Tag.Get("json"), ",")
					if name == "" || name == "-" {
						continue
					}
					fields[name] = f.Type
					if !strings.Contains(options, "omitempty") {
						required[name] = true
					}
				}
			}
			seen := map[string]bool{}
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok || seen[name] {
					return fmt.Errorf("duplicate protocol member")
				}
				seen[name] = true
				var child reflect.Type
				if typ.Kind() == reflect.Map {
					child = typ.Elem()
				} else {
					child = fields[name]
					if child == nil {
						return fmt.Errorf("unknown protocol field %q", name)
					}
					delete(required, name)
				}
				if err = walkProtocolJSON(d, child, depth+1); err != nil {
					return err
				}
			}
			if len(required) > 0 {
				return fmt.Errorf("missing required protocol field")
			}
			end, err := d.Token()
			if err != nil || end != json.Delim('}') {
				return fmt.Errorf("invalid protocol object")
			}
			return nil
		case '[':
			if typ.Kind() != reflect.Slice || typ.Elem().Kind() == reflect.Uint8 {
				return fmt.Errorf("unexpected protocol array")
			}
			for d.More() {
				if err := walkProtocolJSON(d, typ.Elem(), depth+1); err != nil {
					return err
				}
			}
			end, err := d.Token()
			if err != nil || end != json.Delim(']') {
				return fmt.Errorf("invalid protocol array")
			}
			return nil
		}
		return fmt.Errorf("invalid protocol delimiter")
	}
	// The final typed decoder enforces primitive types and base64 byte strings.
	return nil
}
func validProtocolSurrogates(raw []byte) bool {
	inString := false
	for i := 0; i < len(raw); i++ {
		if !inString {
			if raw[i] == '"' {
				inString = true
			}
			continue
		}
		if raw[i] == '"' {
			inString = false
			continue
		}
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return false
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return false
		}
		n, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if n >= 0xdc00 && n <= 0xdfff {
			return false
		}
		if n >= 0xd800 && n <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}
