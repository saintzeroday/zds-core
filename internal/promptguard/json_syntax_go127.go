//go:build go1.27 && goexperiment.jsonv2

package promptguard

import (
	"encoding/json/jsontext"
	"io"
	"strings"
)

func validateOutputJSONSyntax(output string) error {
	d := jsontext.NewDecoder(strings.NewReader(output))
	started, finished := false, false
	for {
		_, err := d.ReadToken()
		if err == io.EOF {
			if started && finished {
				return nil
			}
			return errOutputJSON
		}
		if err != nil || finished || d.StackDepth() > maxOutputJSONDepth {
			return errOutputJSON
		}
		started = true
		finished = d.StackDepth() == 0
	}
}
