package malcolm

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMalcolmTimestampRepresentationIsBounded(t *testing.T) {
	for _, token := range []string{"1e1000000", "1e-1000000", "0e999999999", strings.Repeat("1", 65), "1e99999999999999999999"} {
		t.Run(token[:min(20, len(token))], func(t *testing.T) {
			if _, err := documentTime(map[string]any{"firstPacket": json.Number(token)}); err == nil {
				t.Fatal("unbounded timestamp arithmetic accepted")
			}
		})
	}
	for _, token := range []string{"1794312000000", "1794312000000.0", "1.794312e12"} {
		observed, err := documentTime(map[string]any{"firstPacket": json.Number(token)})
		if err != nil || observed.Format(time.RFC3339) != "2026-11-10T12:00:00Z" {
			t.Fatalf("native epoch representation rejected: %v", err)
		}
	}
}

func FuzzMalcolmDocumentRoundTrip(f *testing.F) {
	fixture, err := os.ReadFile("testdata/documents.json")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(fixture)
	f.Add([]byte(aliasComplete))
	f.Add([]byte(`{"timed_out":false,"Timed_Out":true}`))
	f.Fuzz(func(t *testing.T, input []byte) {
		batch, err := Parse(input)
		if err != nil {
			if batch != nil {
				t.Fatal("failed parse returned partial evidence")
			}
			return
		}
		decoder := json.NewDecoder(bytes.NewReader(input))
		decoder.UseNumber()
		var value any
		if err := decoder.Decode(&value); err != nil {
			t.Fatal("accepted input was not JSON")
		}
		formatted, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		second, err := Parse(formatted)
		if err != nil || len(second.Documents) != len(batch.Documents) {
			t.Fatal("formatting changed accepted evidence")
		}
		for i, document := range batch.Documents {
			if document.Index != second.Documents[i].Index || document.ID != second.Documents[i].ID || document.SHA256 != second.Documents[i].SHA256 || Hash(document.Source) != document.SHA256 {
				t.Fatal("formatting changed document identity or source hash")
			}
		}
	})
}
