//go:build eval

package eval

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestEvalHarness_ParseTestResults(t *testing.T) {
	tests := []struct {
		name    string
		output  string
		prefix  string
		want    evalMetrics
		wantErr bool
	}{
		{
			name: "counts outcomes without nested output or report",
			output: `{"Action":"run","Test":"TestEval_Models"}
{"Action":"output","Test":"TestEval_Models","Output":"--- FAIL: TestNested (0.0s)"}
{"Action":"pass","Test":"TestEval_Models/subtest"}
{"Action":"pass","Test":"TestEval_Models"}
{"Action":"fail","Test":"TestEval_Exports"}
{"Action":"skip","Test":"TestEval_AllTestsPass"}
{"Action":"skip","Test":"TestEval_Report"}
{"Action":"pass","Test":"TestOther"}
{"Action":"fail","Package":"example/eval"}`,
			prefix: "TestEval_",
			want: evalMetrics{Total: 3, Passed: 1, Failed: 1, Skipped: 1,
				Names: []string{"TestEval_Exports"}},
		},
		{
			name:   "migration actually passed",
			output: `{"Action":"pass","Test":"TestSchemaVersion"}`,
			prefix: "TestSchemaVersion",
			want:   evalMetrics{Total: 1, Passed: 1},
		},
		{
			name:    "empty output",
			prefix:  "TestEval_",
			wantErr: true,
		},
		{
			name:    "no matching test",
			output:  `{"Action":"pass","Package":"example/store"}`,
			prefix:  "TestSchemaVersion",
			wantErr: true,
		},
		{
			name:    "all skipped",
			output:  `{"Action":"skip","Test":"TestEval_Models"}`,
			prefix:  "TestEval_",
			want:    evalMetrics{Total: 1, Skipped: 1},
			wantErr: true,
		},
		{
			name:    "truncated output after pass",
			output:  "{\"Action\":\"pass\",\"Test\":\"TestEval_Models\"}\n{",
			prefix:  "TestEval_",
			want:    evalMetrics{Total: 1, Passed: 1},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseTestResults([]byte(tt.output), tt.prefix)
			if (err != nil) != tt.wantErr {
				t.Errorf("parseTestResults() error = %v, want error %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseTestResults() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Exercise the actual report test with a synthetic go command. This never
// launches the broad evaluation suite or reads repository files.
func TestEvalHarness_Report(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("synthetic go command requires /bin/sh")
	}
	testBinary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		output     string
		exitCode   string
		blockWrite bool
		wantFail   bool
	}{
		{"success", `{"Action":"pass","Test":"TestEval_Models"}`, "0", false, false},
		{"failed test", `{"Action":"fail","Test":"TestEval_Models"}`, "1", false, true},
		{"command failure after pass", `{"Action":"pass","Test":"TestEval_Models"}`, "1", false, true},
		{"no tests", `{"Action":"pass","Package":"example/eval"}`, "0", false, true},
		{"malformed output", `not json`, "0", false, true},
		{"unwritable report", `{"Action":"pass","Test":"TestEval_Models"}`, "0", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmp := t.TempDir()
			evalDir := filepath.Join(tmp, "eval")
			if err := os.Mkdir(evalDir, 0755); err != nil {
				t.Fatal(err)
			}
			// Assert that the child enables the build tag and disables recursion.
			script := "#!/bin/sh\n" +
				"[ \"$*\" = 'test -tags eval -json ./ -count=1 -run ^TestEval_' ] || exit 90\n" +
				"[ \"$ZDS_EVAL_REPORT\" = 0 ] || exit 91\n" +
				"printf '%s\\n' '" + tt.output + "'\nexit " + tt.exitCode + "\n"
			if err := os.WriteFile(filepath.Join(tmp, "go"), []byte(script), 0755); err != nil {
				t.Fatal(err)
			}
			reportPath := filepath.Join(tmp, "eval-report.json")
			if tt.blockWrite {
				if err := os.Mkdir(reportPath, 0755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(testBinary, "-test.run=^TestEval_Report$", "-test.v")
			cmd.Dir = evalDir
			cmd.Env = append(os.Environ(), "ZDS_EVAL_REPORT=1", "PATH="+tmp)
			out, err := cmd.CombinedOutput()
			if (err != nil) != tt.wantFail {
				t.Fatalf("report error = %v, want failure %v\n%s", err, tt.wantFail, out)
			}
			if !tt.wantFail {
				data, err := os.ReadFile(reportPath)
				if err != nil {
					t.Fatal(err)
				}
				var got evalMetrics
				if err := json.Unmarshal(data, &got); err != nil {
					t.Fatal(err)
				}
				if got.Total != 1 || got.Passed != 1 || got.Failed != 0 {
					t.Errorf("report = %+v, want one passing test", got)
				}
			}
		})
	}
}
