package malcolm

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	b, e := os.ReadFile("testdata/documents.json")
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestParseDocumentsPreservesAlertAndObservation(t *testing.T) {
	b, e := Parse(fixture(t))
	if e != nil {
		t.Fatal(e)
	}
	if len(b.Documents) != 2 {
		t.Fatal("document count")
	}
	a, o := b.Documents[0], b.Documents[1]
	if a.Kind != "alert" || a.Severity != "medium" || a.SignatureID != "900001" || a.DestinationPort != 443 || a.SHA256 != Hash(a.Source) || !a.MatchesIP("192.0.2.20") || a.MatchesIP("192.0.2.99") || o.Kind != "observation" || o.ZeekUID != "Csynthetic" || a.CommunityID != o.CommunityID || a.Provider != "suricata" || o.Provider != "zeek" || o.Transport != "tcp" {
		t.Fatal("normalization lost evidence or manufactured a finding")
	}
}

func TestMalcolmTransportFromNativeEngineLayouts(t *testing.T) {
	cases := []struct {
		name, network, protocol, want string
		rejected                      bool
	}{
		{"scalar", `"udp"`, `17`, "udp", false},
		{"Zeek array", `["udp"]`, `17`, "udp", false},
		{"repeated same protocol", `["UDP","udp"]`, `17`, "udp", false},
		{"Arkime UDP", `null`, `17`, "udp", false},
		{"Arkime TCP", `null`, `6`, "tcp", false},
		{"unknown protocol", `null`, `250`, "", false},
		{"ambiguous array", `["tcp","udp"]`, `17`, "", true},
		{"malformed array", `[17]`, `17`, "", true},
		{"conflicting fields", `"tcp"`, `17`, "", true},
		{"out of range", `null`, `256`, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var export map[string]any
			decoder := json.NewDecoder(bytes.NewReader(fixture(t)))
			decoder.UseNumber()
			if err := decoder.Decode(&export); err != nil {
				t.Fatal(err)
			}
			source := export["results"].([]any)[0].(map[string]any)["_source"].(map[string]any)
			var value any
			if err := json.Unmarshal([]byte(tc.network), &value); err != nil {
				t.Fatal(err)
			}
			source["network"].(map[string]any)["transport"] = value
			source["ipProtocol"] = json.Number(tc.protocol)
			input, err := json.Marshal(export)
			if err != nil {
				t.Fatal(err)
			}
			batch, err := Parse(input)
			if tc.rejected {
				if err == nil {
					t.Fatal("ambiguous or malformed transport accepted")
				}
				return
			}
			if err != nil || batch.Documents[0].Transport != tc.want {
				t.Fatalf("native transport lost: %v", err)
			}
		})
	}
}

func TestParseRejectsPartialMalformedAndAmbiguousDocuments(t *testing.T) {
	valid := string(fixture(t))
	cases := map[string]string{
		"timeout":                strings.Replace(valid, `"timed_out": false`, `"timed_out": true`, 1),
		"unknown status":         strings.Replace(valid, `"timed_out": false`, `"timed_out": null`, 1),
		"missing shard status":   strings.Replace(valid, `"failed": 0`, `"other": 0`, 1),
		"failed shard":           strings.Replace(valid, `"failed": 0`, `"failed": 1`, 1),
		"truncated":              strings.Replace(valid, `"value": 2`, `"value": 3`, 1),
		"lower bound":            strings.Replace(valid, `"relation": "eq"`, `"relation": "gte"`, 1),
		"invalid IP":             strings.ReplaceAll(valid, "192.0.2.20", "not-an-ip"),
		"missing timestamp":      strings.Replace(valid, "2026-11-10T12:00:00Z", "unknown", 1),
		"bad alert severity":     strings.Replace(valid, `"severity": 2`, `"severity": 0`, 1),
		"duplicate key":          strings.Replace(valid, `"timed_out": false`, `"timed_out": true, "timed_out": false`, 1),
		"case alias ambiguity":   strings.Replace(valid, `"timed_out": false`, `"Timed_Out": true, "timed_out": false`, 1),
		"malformed alert object": strings.Replace(valid, `"suricata": {"alert": {"severity": 2}}`, `"suricata": {"alert": "not-an-object"}`, 1),
		"duplicate identity":     strings.Replace(valid, "synthetic-connection-1", "synthetic-alert-1", 1),
		"trailing JSON":          valid + `{}`,
		"oversize":               strings.Repeat(" ", MaxBytes+1),
		"deep nesting":           strings.Repeat("[", 40) + "0" + strings.Repeat("]", 40),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if b, e := Parse([]byte(input)); e == nil || b != nil {
				t.Fatal("invalid export accepted")
			}
		})
	}
}

func TestCanonicalSourceIdentity(t *testing.T) {
	input := fixture(t)
	var obj any
	if e := json.Unmarshal(input, &obj); e != nil {
		t.Fatal(e)
	}
	compact, _ := json.Marshal(obj)
	one, e := Parse(input)
	if e != nil {
		t.Fatal(e)
	}
	two, e := Parse(compact)
	if e != nil {
		t.Fatal(e)
	}
	if one.Documents[0].SHA256 != two.Documents[0].SHA256 {
		t.Fatal("formatting changed source identity")
	}
}

func TestEmptySearchAndLegacyEVEFields(t *testing.T) {
	empty := []byte(`{"results":[],"total":{"value":0,"relation":"eq"},"shards":{"total":1,"successful":1,"failed":0},"timed_out":false}`)
	b, e := Parse(empty)
	if e != nil || len(b.Documents) != 0 {
		t.Fatalf("valid empty search: %v", e)
	}
	unknown := bytes.Replace(empty, []byte(`"value":0,`), nil, 1)
	if _, e = Parse(unknown); e == nil {
		t.Fatal("missing zero-count metadata accepted")
	}
	legacy := strings.Replace(string(fixture(t)), `"rule": {"name": "Synthetic lab detection", "id": "900001"},`, "", 1)
	legacy = strings.Replace(legacy, `"alert": {"severity": 2}`, `"alert": {"severity": 2, "signature":"Synthetic lab detection", "signature_id":900001}`, 1)
	b, e = Parse([]byte(legacy))
	if e != nil || b.Documents[0].SignatureID != "900001" {
		t.Fatalf("legacy EVE: %v", e)
	}
	conflict := strings.Replace(string(fixture(t)), `"alert": {"severity": 2}`, `"alert": {"severity": 2, "signature":"different", "signature_id":900001}`, 1)
	if _, e = Parse([]byte(conflict)); e == nil {
		t.Fatal("conflicting alert representation accepted")
	}
}

func TestArkimeNumericCaptureTime(t *testing.T) {
	var export map[string]any
	decoder := json.NewDecoder(bytes.NewReader(fixture(t)))
	decoder.UseNumber()
	if e := decoder.Decode(&export); e != nil {
		t.Fatal(e)
	}
	source := export["results"].([]any)[0].(map[string]any)["_source"].(map[string]any)
	source["@timestamp"] = json.Number("1794332666234")
	source["firstPacket"] = json.Number("1794312000000.0")
	b, e := json.Marshal(export)
	if e != nil {
		t.Fatal(e)
	}
	batch, e := Parse(b)
	if e != nil {
		t.Fatal(e)
	}
	if batch.Documents[0].Timestamp.Format(time.RFC3339) != "2026-11-10T12:00:00Z" {
		t.Fatal("indexing time replaced capture time")
	}
	source["firstPacket"] = json.Number("1794312000000.001")
	b, _ = json.Marshal(export)
	if _, e = Parse(b); e == nil {
		t.Fatal("fractional epoch milliseconds silently rounded")
	}
}
