package malcolm

import (
	"strings"
	"testing"
)

const aliasComplete = `{"results":[],"total":{"value":0,"relation":"eq"},"shards":{"total":1,"successful":1,"failed":0},"timed_out":false}`

func TestRejectConsumedUnicodeAliases(t *testing.T) {
	source := `{"@timestamp":"2026-11-10T12:00:00Z","source":{"ip":"192.0.2.1"},"destination":{"ip":"192.0.2.2","port":443},"network":{"transport":"udp"}}`
	one := strings.Replace(aliasComplete, `"results":[]`, `"results":[{"_index":"synthetic","_id":"doc1","_source":`+source+`}]`, 1)
	one = strings.Replace(one, `"value":0`, `"value":1`, 1)
	cases := map[string]string{
		"shards":     strings.Replace(aliasComplete, `"shards":`, `"ſhards":{"total":1,"successful":0,"failed":1},"shards":`, 1),
		"results":    strings.Replace(aliasComplete, `"results":[]`, `"reſults":[{"_index":"bad"}],"results":[]`, 1),
		"successful": strings.Replace(aliasComplete, `"successful":1`, `"ſuccessful":0,"successful":1`, 1),
		"source":     strings.Replace(one, `"_source":`, `"_ſource":{"@timestamp":"invalid"},"_source":`, 1),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if batch, err := Parse([]byte(input)); err == nil || batch != nil {
				t.Fatal("consumed Unicode aliases bypassed ambiguity guard")
			}
		})
	}
}

func TestAliasFixPreservesCurrentExtensionAndCaseBehavior(t *testing.T) {
	cases := []struct {
		name, input string
		accept      bool
	}{
		{"canonical", aliasComplete, true},
		{"valid extension", strings.TrimSuffix(aliasComplete, "}") + `,"vendor_extension":{"value":true}}`, true},
		{"single consumed long s", strings.Replace(aliasComplete, `"shards":`, `"ſhards":`, 1), true},
		{"exact duplicate", strings.Replace(aliasComplete, `"timed_out":false`, `"timed_out":true,"timed_out":false`, 1), false},
		{"ASCII alias", strings.Replace(aliasComplete, `"timed_out":false`, `"Timed_Out":true,"timed_out":false`, 1), false},
		{"unknown long s policy unchanged", strings.TrimSuffix(aliasComplete, "}") + `,"vendor_s":1,"vendor_ſ":2}`, true},
		{"unknown Kelvin policy unchanged", strings.TrimSuffix(aliasComplete, "}") + `,"vendor_k":1,"vendor_K":2}`, false},
		{"opaque object matching field spellings", strings.TrimSuffix(aliasComplete, "}") + `,"vendor":{"shards":1,"ſhards":2}}`, true},
		{"consumed-source map stays opaque", strings.Replace(aliasComplete, `"results":[]`, `"results":[{"_index":"synthetic","_id":"doc1","_source":{"@timestamp":"2026-11-10T12:00:00Z","source":{"ip":"192.0.2.1"},"destination":{"ip":"192.0.2.2"},"results":1,"reſults":2}}]`, 1), false},
	}
	// Fix the count in this one-document source-map fixture.
	cases[len(cases)-1].input = strings.Replace(cases[len(cases)-1].input, `"value":0`, `"value":1`, 1)
	cases[len(cases)-1].accept = true
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			batch, err := Parse([]byte(tc.input))
			if (err == nil) != tc.accept || (err != nil && batch != nil) {
				t.Fatalf("behavior changed: accept=%t want=%t err=%v", err == nil, tc.accept, err)
			}
		})
	}
}
