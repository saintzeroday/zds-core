//go:build !go1.27 || !goexperiment.jsonv2

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// Validate duplicate names in Go 1.26 while preserving legacy decoding.
func validateActionJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := readActionJSONValue(d); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func readActionJSONValue(d *json.Decoder) error {
	token, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		names := make(map[string]struct{})
		for d.More() {
			token, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := token.(string)
			if !ok {
				return errors.New("invalid object name")
			}
			if _, exists := names[name]; exists {
				return errors.New("duplicate object name")
			}
			names[name] = struct{}{}
			if err := readActionJSONValue(d); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("invalid object end")
		}
	case '[':
		for d.More() {
			if err := readActionJSONValue(d); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("invalid array end")
		}
	default:
		return errors.New("invalid JSON delimiter")
	}
	return nil
}
