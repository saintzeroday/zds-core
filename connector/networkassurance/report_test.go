package networkassurance

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, e := os.ReadFile("testdata/" + name + "-report.json")
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func encoded(t *testing.T, r *Report) []byte {
	t.Helper()
	b, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestExportedStandaloneReports(t *testing.T) {
	for _, name := range []string{"ios", "asa"} {
		t.Run(name, func(t *testing.T) {
			b := fixture(t, name)
			r, e := Parse(b)
			if e != nil {
				t.Fatal(e)
			}
			if r.Coverage.NotAssessed == 0 {
				t.Fatal("fixture must retain unknown checks")
			}
			if name == "ios" && r.Guidance == nil || name == "asa" && r.Benchmark == nil {
				t.Fatal("optional coverage lost")
			}
			f := Findings(r, 7, 9)
			if len(f) != r.Coverage.Failed {
				t.Fatal("nonfailed checks became findings")
			}
			for _, v := range f {
				if v.TenantID != 7 || v.AssetID != 9 || v.Category != "network_configuration" || v.FingerprintHash == r.Checks[0].Fingerprint {
					t.Fatal("identity mismatch")
				}
			}
			if _, e = Read(bytes.NewReader(b)); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestReportStrictJSON(t *testing.T) {
	b := fixture(t, "ios")
	cases := map[string][]byte{
		"duplicate":         bytes.Replace(b, []byte(`"engine": "0.4.0"`), []byte(`"engine":"0.4.0","engine":"0.4.0"`), 1),
		"escaped_duplicate": bytes.Replace(b, []byte(`"engine": "0.4.0"`), []byte(`"engine":"0.4.0","eng\u0069ne":"0.4.0"`), 1),
		"case_alias":        bytes.Replace(b, []byte(`"engine"`), []byte(`"Engine"`), 1),
		"unknown":           bytes.Replace(b, []byte(`"engine"`), []byte(`"unknown"`), 1),
		"missing":           bytes.Replace(b, []byte(`"engine": "0.4.0",`), nil, 1),
		"null_scalar":       bytes.Replace(b, []byte(`"engine": "0.4.0"`), []byte(`"engine":null`), 1),
		"version":           bytes.Replace(b, []byte(`"0.4.0"`), []byte(`"0.4.1"`), 1),
		"schema":            bytes.Replace(b, []byte(Schema), []byte("zds.acl-probe/v1"), 1),
		"trailing":          append(bytes.Clone(b), []byte(`{}`)...),
		"fraction":          bytes.Replace(b, []byte(`"input_lines": 10`), []byte(`"input_lines": 10.0`), 1),
		"negative":          bytes.Replace(b, []byte(`"input_lines": 10`), []byte(`"input_lines": -1`), 1),
		"overflow":          bytes.Replace(b, []byte(`"input_lines": 10`), []byte(`"input_lines": 999999999999999999999`), 1),
		"surrogate":         bytes.Replace(b, []byte(`"synthetic"`), []byte(`"\ud800"`), 1),
		"invalid_utf8":      append(bytes.Clone(b), 255),
		"oversize":          []byte(strings.Repeat(" ", MaxBytes+1)),
		"empty":             nil,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(in, b) {
				t.Fatal("mutation did not apply")
			}
			if _, e := Parse(in); e == nil {
				t.Fatal("accepted malformed report")
			}
		})
	}
	if _, e := Read(strings.NewReader(strings.Repeat(" ", MaxBytes+1))); e == nil {
		t.Fatal("unbounded read")
	}
}
func TestReportSemanticBounds(t *testing.T) {
	cases := map[string]func(*Report){
		"duplicate_check":       func(r *Report) { r.Checks = append(r.Checks, r.Checks[0]) },
		"conflicting_duplicate": func(r *Report) { c := r.Checks[0]; c.Status = "pass"; r.Checks = append(r.Checks, c) },
		"wrong_counts":          func(r *Report) { r.Coverage.Failed++ },
		"guidance_counts":       func(r *Report) { r.Guidance.ManualTopics++ },
		"no_limits":             func(r *Report) { r.Limitations = nil },
		"text":                  func(r *Report) { r.Limitations[0] = strings.Repeat("a", MaxText+1) },
		"too_many":              func(r *Report) { r.Checks = make([]Check, MaxChecks+1) },
		"line_outside":          func(r *Report) { r.Checks[0].Lines = []int{r.Coverage.InputLines + 1} },
		"line_duplicate":        func(r *Report) { r.Checks[0].Lines = []int{1, 1} },
		"recognized":            func(r *Report) { r.Coverage.RecognizedLines = r.Coverage.InputLines },
		"unknown_line":          func(r *Report) { r.Coverage.UnassessedLines = []int{0} },
		"severity":              func(r *Report) { r.Checks[0].Severity = "safe" },
		"status":                func(r *Report) { r.Checks[0].Status = "secure" },
		"manual_success":        func(r *Report) { r.Checks[0].Evaluation = "manual_review"; r.Checks[0].Status = "pass" },
		"scope_whitespace":      func(r *Report) { r.Checks[0].Scope = "\nscope" },
		"mixed_profiles":        func(r *Report) { r.Benchmark = &Benchmark{} },
		"source_hash":           func(r *Report) { r.ConfigSHA256 = "fake" },
		"source_identity":       func(r *Report) { r.Identity.Customer = "a|b" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			r, e := Parse(fixture(t, "ios"))
			if e != nil {
				t.Fatal(e)
			}
			mut(r)
			if _, e = Parse(encoded(t, r)); e == nil {
				t.Fatal("accepted invalid assertion")
			}
		})
	}
	r, e := Parse(fixture(t, "asa"))
	if e != nil {
		t.Fatal(e)
	}
	r.Benchmark.EvaluatedRequirements++
	if _, e = Parse(encoded(t, r)); e == nil {
		t.Fatal("benchmark mismatch accepted")
	}
}
func TestFindingIdentityBinding(t *testing.T) {
	r, e := Parse(fixture(t, "ios"))
	if e != nil {
		t.Fatal(e)
	}
	base := Findings(r, 1, 1)
	r.Identity.Customer = "other"
	r.Identity.Asset = "other"
	r.Checks[0].Fingerprint = strings.Repeat("b", 64)
	same := Findings(r, 1, 1)
	if same[0].FingerprintHash != base[0].FingerprintHash {
		t.Fatal("source labels define identity")
	}
	other := Findings(r, 1, 2)
	if other[0].FingerprintHash == base[0].FingerprintHash {
		t.Fatal("asset not bound")
	}
	for i := range r.Checks {
		r.Checks[i].Scope += "|changed"
	}
	changed := Findings(r, 1, 1)
	if changed[0].FingerprintHash == base[0].FingerprintHash {
		t.Fatal("scope not bound")
	}
}
