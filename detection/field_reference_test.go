package detection

import "testing"

func TestFieldReferenceOperands(t *testing.T) {
	for _, tt := range []struct {
		name  string
		event map[string]any
		eq    bool
		ne    bool
	}{
		{name: "equal", event: map[string]any{"left": "7", "right": "7"}, eq: true},
		{name: "different", event: map[string]any{"left": "7", "right": "3"}, ne: true},
		{name: "numeric types", event: map[string]any{"left": int64(7), "right": float64(7)}, eq: true},
		{name: "literal spelling is not reference value", event: map[string]any{"left": "right", "right": "7"}, ne: true},
		{name: "missing reference", event: map[string]any{"left": "7"}},
		{name: "missing primary", event: map[string]any{"right": "7"}},
		{name: "null reference", event: map[string]any{"left": "7", "right": nil}},
		{name: "null primary", event: map[string]any{"left": nil, "right": "7"}},
		{name: "both null", event: map[string]any{"left": nil, "right": nil}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for operator, want := range map[string]bool{"eq_field": tt.eq, "ne_field": tt.ne} {
				if got := matchField(tt.event, FieldMatch{Field: "left", Operator: operator, Value: "right"}); got != want {
					t.Errorf("matchField(%v, %s) = %v, want %v", tt.event, operator, got, want)
				}
			}
		})
	}
}

func TestCrossTenantRuleComparesEventFields(t *testing.T) {
	engine := NewEngine()
	for _, rule := range BuiltinRules() {
		if err := engine.AddRule(rule); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name  string
		event map[string]any
		want  int
	}{
		{name: "cross tenant", event: map[string]any{"event_type": "ai_tool_call", "tool_tenant_id": "7", "session_tenant_id": "3"}, want: 1},
		{name: "same tenant", event: map[string]any{"event_type": "ai_tool_call", "tool_tenant_id": "7", "session_tenant_id": "7"}},
		{name: "same numeric tenant", event: map[string]any{"event_type": "ai_tool_call", "tool_tenant_id": 7, "session_tenant_id": 7}},
		{name: "session unknown", event: map[string]any{"event_type": "ai_tool_call", "tool_tenant_id": "7"}},
		{name: "wrong source", event: map[string]any{"event_type": "other", "tool_tenant_id": "7", "session_tenant_id": "3"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			count := 0
			for _, alert := range engine.Evaluate(tt.event) {
				if alert.RuleName != "AI Tool — Cross-Tenant Invocation" {
					continue
				}
				count++
				if alert.MatchedFields["tool_tenant_id"] != "7" || alert.MatchedFields["session_tenant_id"] != "3" {
					t.Errorf("alert lacks both compared tenant values: %v", alert.MatchedFields)
				}
			}
			if count != tt.want {
				t.Errorf("Evaluate() cross-tenant alerts = %d, want %d", count, tt.want)
			}
		})
	}
}
