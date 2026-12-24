package detection

import "time"

// Rule is a detection rule that matches against security events.
type Rule struct {
	ID          int64     `json:"id"`
	TenantID    int64     `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Severity    string    `json:"severity"`    // "critical", "high", "medium", "low", "info"
	DataSource  string    `json:"data_source"` // event_type to match: "auth_failure", "process_create", etc.
	Condition   Condition `json:"condition"`
	MitreIDs    []string  `json:"mitre_ids"` // T1078, T1110, etc.
	Tags        []string  `json:"tags"`
	Enabled     bool      `json:"enabled"`
	IsBuiltin   bool      `json:"is_builtin"`
	Author      string    `json:"author"`
	References  []string  `json:"references"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Condition defines the matching logic for a rule.
type Condition struct {
	// Field-level matches (AND logic between fields)
	Fields []FieldMatch `json:"fields"`
	// Threshold: require N events in TimeWindow
	Threshold  int           `json:"threshold"` // 0 = single event match
	TimeWindow time.Duration `json:"time_window"`
	GroupBy    string        `json:"group_by"` // field to group events by (e.g., "src_ip", "username")
}

// FieldMatch defines a single field comparison.
type FieldMatch struct {
	Field    string `json:"field"`    // "src_ip", "username", "process_name", etc.
	Operator string `json:"operator"` // "eq", "ne", "contains", "regex", "in", "gt", "lt", "exists", "eq_field", "ne_field"
	// Value is a literal (comma-separated for "in"), except eq_field/ne_field
	// where it names another field in the event. Missing/null operands do not match.
	Value string `json:"value"`
}

// Alert is generated when a rule matches.
type Alert struct {
	ID            int64             `json:"id"`
	TenantID      int64             `json:"tenant_id"`
	RuleID        int64             `json:"rule_id"`
	RuleName      string            `json:"rule_name"`
	Severity      string            `json:"severity"`
	Title         string            `json:"title"`
	Description   string            `json:"description"`
	MitreIDs      []string          `json:"mitre_ids"`
	MatchedFields map[string]string `json:"matched_fields"` // field values that triggered the alert
	EventCount    int               `json:"event_count"`
	Status        string            `json:"status"` // "new", "investigating", "resolved", "false_positive"
	DetectedAt    time.Time         `json:"detected_at"`
}

// TestCase defines a detection rule test.
type TestCase struct {
	Name           string           `json:"name"`
	RuleName       string           `json:"rule_name"`
	Events         []map[string]any `json:"events"` // synthetic events
	ShouldMatch    bool             `json:"should_match"`
	ExpectedAlerts int              `json:"expected_alerts"`
}

// TestResult is the outcome of running a test case.
type TestResult struct {
	TestName    string `json:"test_name"`
	RuleName    string `json:"rule_name"`
	Passed      bool   `json:"passed"`
	AlertsFound int    `json:"alerts_found"`
	Error       string `json:"error"`
}
