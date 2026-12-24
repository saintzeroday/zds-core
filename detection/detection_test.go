package detection

import (
	"testing"
)

func TestNewEngine(t *testing.T) {
	e := NewEngine()
	if e == nil {
		t.Error("NewEngine() returned nil")
	}
	if got := len(e.ListRules()); got != 0 {
		t.Errorf("NewEngine() rules = %d, want 0", got)
	}
}

func TestAddRule(t *testing.T) {
	e := NewEngine()
	r := Rule{Name: "test-rule", DataSource: "auth_failure", Enabled: true}
	if err := e.AddRule(r); err != nil {
		t.Errorf("AddRule() error = %v, want nil", err)
	}
	if got := len(e.ListRules()); got != 1 {
		t.Errorf("ListRules() len = %d, want 1", got)
	}
}

func TestAddRuleValidation(t *testing.T) {
	e := NewEngine()
	tests := []struct {
		name    string
		rule    Rule
		wantErr bool
	}{
		{"missing name", Rule{DataSource: "x"}, true},
		{"missing datasource", Rule{Name: "x"}, true},
		{"valid", Rule{Name: "x", DataSource: "y"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := e.AddRule(tt.rule)
			if (err != nil) != tt.wantErr {
				t.Errorf("AddRule() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAddRuleDuplicate(t *testing.T) {
	e := NewEngine()
	r := Rule{Name: "dup", DataSource: "x"}
	_ = e.AddRule(r)
	if err := e.AddRule(r); err == nil {
		t.Error("AddRule() duplicate should return error")
	}
}

func TestRemoveRule(t *testing.T) {
	e := NewEngine()
	_ = e.AddRule(Rule{Name: "r1", DataSource: "x", Enabled: true})
	e.RemoveRule("r1")
	if got := len(e.ListRules()); got != 0 {
		t.Errorf("after RemoveRule, len = %d, want 0", got)
	}
}

func TestEvaluateMatch(t *testing.T) {
	e := NewEngine()
	_ = e.AddRule(Rule{
		Name:       "psexec-detect",
		DataSource: "process_create",
		Severity:   "high",
		Condition: Condition{
			Fields: []FieldMatch{
				{Field: "process_name", Operator: "contains", Value: "psexec"},
			},
		},
		Enabled: true,
	})

	event := map[string]any{
		"event_type":   "process_create",
		"process_name": "psexec.exe",
	}
	alerts := e.Evaluate(event)
	if len(alerts) != 1 {
		t.Errorf("Evaluate() alerts = %d, want 1", len(alerts))
		return
	}
	if alerts[0].RuleName != "psexec-detect" {
		t.Errorf("alert RuleName = %q, want %q", alerts[0].RuleName, "psexec-detect")
	}
	if alerts[0].Status != "new" {
		t.Errorf("alert Status = %q, want %q", alerts[0].Status, "new")
	}
}

func TestEvaluateNoMatch(t *testing.T) {
	e := NewEngine()
	_ = e.AddRule(Rule{
		Name:       "psexec-detect",
		DataSource: "process_create",
		Condition: Condition{
			Fields: []FieldMatch{
				{Field: "process_name", Operator: "contains", Value: "psexec"},
			},
		},
		Enabled: true,
	})

	event := map[string]any{
		"event_type":   "process_create",
		"process_name": "notepad.exe",
	}
	alerts := e.Evaluate(event)
	if len(alerts) != 0 {
		t.Errorf("Evaluate() alerts = %d, want 0", len(alerts))
	}
}

func TestEvaluateMultipleRules(t *testing.T) {
	e := NewEngine()
	_ = e.AddRule(Rule{
		Name: "rule-a", DataSource: "process_create",
		Condition: Condition{Fields: []FieldMatch{{Field: "process_name", Operator: "eq", Value: "cmd.exe"}}},
		Enabled:   true,
	})
	_ = e.AddRule(Rule{
		Name: "rule-b", DataSource: "process_create",
		Condition: Condition{Fields: []FieldMatch{{Field: "process_name", Operator: "eq", Value: "powershell.exe"}}},
		Enabled:   true,
	})

	event := map[string]any{
		"event_type":   "process_create",
		"process_name": "cmd.exe",
	}
	alerts := e.Evaluate(event)
	if len(alerts) != 1 {
		t.Errorf("Evaluate() alerts = %d, want 1", len(alerts))
		return
	}
	if alerts[0].RuleName != "rule-a" {
		t.Errorf("alert RuleName = %q, want %q", alerts[0].RuleName, "rule-a")
	}
}

func TestFieldMatchEq(t *testing.T) {
	tests := []struct {
		name  string
		val   any
		match string
		want  bool
	}{
		{"exact match", "admin", "admin", true},
		{"no match", "user", "admin", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := map[string]any{"username": tt.val}
			fm := FieldMatch{Field: "username", Operator: "eq", Value: tt.match}
			got := matchField(event, fm)
			if got != tt.want {
				t.Errorf("matchField eq(%v, %v) = %v, want %v", tt.val, tt.match, got, tt.want)
			}
		})
	}
}

func TestFieldMatchContains(t *testing.T) {
	event := map[string]any{"command": "powershell -enc base64stuff"}
	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{"found", "powershell", true},
		{"not found", "cmd.exe", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fm := FieldMatch{Field: "command", Operator: "contains", Value: tt.value}
			if got := matchField(event, fm); got != tt.want {
				t.Errorf("matchField contains(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}

func TestFieldMatchRegex(t *testing.T) {
	tests := []struct {
		name    string
		val     string
		pattern string
		want    bool
	}{
		{"match", "wevtutil cl Security", `wevtutil\s+cl`, true},
		{"no match", "notepad.exe", `wevtutil\s+cl`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := map[string]any{"command": tt.val}
			fm := FieldMatch{Field: "command", Operator: "regex", Value: tt.pattern}
			if got := matchField(event, fm); got != tt.want {
				t.Errorf("matchField regex(%q, %q) = %v, want %v", tt.val, tt.pattern, got, tt.want)
			}
		})
	}
}

func TestFieldMatchIn(t *testing.T) {
	tests := []struct {
		name string
		val  string
		list string
		want bool
	}{
		{"in list", "admin", "admin, root, system", true},
		{"not in list", "user", "admin, root, system", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := map[string]any{"username": tt.val}
			fm := FieldMatch{Field: "username", Operator: "in", Value: tt.list}
			if got := matchField(event, fm); got != tt.want {
				t.Errorf("matchField in(%q, %q) = %v, want %v", tt.val, tt.list, got, tt.want)
			}
		})
	}
}

func TestFieldMatchExists(t *testing.T) {
	tests := []struct {
		name  string
		event map[string]any
		field string
		want  bool
	}{
		{"exists", map[string]any{"src_ip": "1.2.3.4"}, "src_ip", true},
		{"missing", map[string]any{}, "src_ip", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fm := FieldMatch{Field: tt.field, Operator: "exists"}
			if got := matchField(tt.event, fm); got != tt.want {
				t.Errorf("matchField exists(%q) = %v, want %v", tt.field, got, tt.want)
			}
		})
	}
}

func TestFieldMatchGtLt(t *testing.T) {
	tests := []struct {
		name string
		val  any
		op   string
		cmp  string
		want bool
	}{
		{"gt int true", 200, "gt", "100", true},
		{"gt int false", 50, "gt", "100", false},
		{"lt float true", 3.14, "lt", "4.0", true},
		{"lt float false", 5.0, "lt", "4.0", false},
		{"gt string number", "150", "gt", "100", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := map[string]any{"bytes_sent": tt.val}
			fm := FieldMatch{Field: "bytes_sent", Operator: tt.op, Value: tt.cmp}
			if got := matchField(event, fm); got != tt.want {
				t.Errorf("matchField %s(%v, %v) = %v, want %v", tt.op, tt.val, tt.cmp, got, tt.want)
			}
		})
	}
}

func TestBuiltinRules(t *testing.T) {
	rules := BuiltinRules()
	if len(rules) < 20 {
		t.Errorf("BuiltinRules() count = %d, want >= 20", len(rules))
	}
	for _, r := range rules {
		if r.Name == "" {
			t.Error("builtin rule has empty name")
		}
		if r.DataSource == "" {
			t.Errorf("builtin rule %q has empty data source", r.Name)
		}
		if !r.IsBuiltin {
			t.Errorf("builtin rule %q has IsBuiltin=false", r.Name)
		}
		if r.Author != "ZDS Core" {
			t.Errorf("builtin rule %q author = %q, want %q", r.Name, r.Author, "ZDS Core")
		}
	}
}

func TestRunTestPass(t *testing.T) {
	e := NewEngine()
	_ = e.AddRule(Rule{
		Name: "test-rule", DataSource: "process_create",
		Condition: Condition{Fields: []FieldMatch{{Field: "process_name", Operator: "eq", Value: "malware.exe"}}},
		Enabled:   true,
	})

	tc := TestCase{
		Name:     "detect malware",
		RuleName: "test-rule",
		Events: []map[string]any{
			{"event_type": "process_create", "process_name": "malware.exe"},
		},
		ShouldMatch:    true,
		ExpectedAlerts: 1,
	}
	result := e.RunTest(tc)
	if !result.Passed {
		t.Errorf("RunTest() passed = false, want true (alerts: %d, error: %s)", result.AlertsFound, result.Error)
	}
}

func TestRunTestFail(t *testing.T) {
	e := NewEngine()
	_ = e.AddRule(Rule{
		Name: "test-rule", DataSource: "process_create",
		Condition: Condition{Fields: []FieldMatch{{Field: "process_name", Operator: "eq", Value: "malware.exe"}}},
		Enabled:   true,
	})

	tc := TestCase{
		Name:     "should not match",
		RuleName: "test-rule",
		Events: []map[string]any{
			{"event_type": "process_create", "process_name": "notepad.exe"},
		},
		ShouldMatch:    true,
		ExpectedAlerts: 1,
	}
	result := e.RunTest(tc)
	if result.Passed {
		t.Error("RunTest() passed = true, want false")
	}
}

func TestDisabledRule(t *testing.T) {
	e := NewEngine()
	_ = e.AddRule(Rule{
		Name: "disabled-rule", DataSource: "process_create",
		Condition: Condition{Fields: []FieldMatch{{Field: "process_name", Operator: "eq", Value: "cmd.exe"}}},
		Enabled:   false,
	})

	event := map[string]any{
		"event_type":   "process_create",
		"process_name": "cmd.exe",
	}
	alerts := e.Evaluate(event)
	if len(alerts) != 0 {
		t.Errorf("disabled rule fired, alerts = %d, want 0", len(alerts))
	}
}
