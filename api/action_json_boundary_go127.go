//go:build go1.27 && goexperiment.jsonv2

package api

import (
	"encoding/json/jsontext"
	"errors"
)

func validateActionJSON(data []byte) error {
	// The legacy decoder accepts unpaired escaped UTF-16 surrogates. Preserve
	// that behavior for existing clients; raw invalid UTF-8 is rejected before
	// this call. Duplicate object names are rejected at every nesting level.
	if !jsontext.Value(data).IsValid(jsontext.AllowInvalidUTF8(true)) {
		return errors.New("invalid or ambiguous JSON")
	}
	return nil
}
