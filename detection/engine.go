// Package detection is ZDS Core's rule engine for matching security events
// against detection rules. The central type is Engine: callers load Rules
// (see BuiltinRules in builtin.go for the shipped set), then call Evaluate
// with a normalized event map, which returns Alerts for every enabled rule
// whose DataSource equals the event's "event_type" field and whose Condition
// fields all match. Threshold/aggregation rules (Condition.Threshold > 0) are
// skipped by Evaluate because they need an external event store to count
// occurrences over a TimeWindow. Rules carry MITRE ATT&CK technique IDs,
// which downstream packages (diamond, redteam) use for coverage mapping.
// If a rule unexpectedly fails to fire, look at matchField in this file —
// all comparisons are done on the event value stringified via fmt.Sprintf.
package detection

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Engine evaluates security events against detection rules.
type Engine struct {
	mu    sync.RWMutex
	rules []Rule
}

// NewEngine returns a new detection engine with no rules loaded.
func NewEngine() *Engine {
	return &Engine{}
}

// AddRule validates and adds a rule to the engine.
func (e *Engine) AddRule(rule Rule) error {
	if rule.Name == "" {
		return fmt.Errorf("rule name is required")
	}
	if rule.DataSource == "" {
		return fmt.Errorf("rule data source is required")
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	for _, r := range e.rules {
		if r.Name == rule.Name {
			return fmt.Errorf("rule %q already exists", rule.Name)
		}
	}

	e.rules = append(e.rules, rule)
	return nil
}

// RemoveRule removes a rule by name.
func (e *Engine) RemoveRule(name string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	for i, r := range e.rules {
		if r.Name == name {
			e.rules = append(e.rules[:i], e.rules[i+1:]...)
			return
		}
	}
}

// ListRules returns a copy of all loaded rules.
func (e *Engine) ListRules() []Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()

	out := make([]Rule, len(e.rules))
	copy(out, e.rules)
	return out
}

// Evaluate checks an event against all enabled rules and returns any alerts.
func (e *Engine) Evaluate(event map[string]any) []Alert {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var alerts []Alert
	eventType, _ := event["event_type"].(string)

	for _, rule := range e.rules {
		if !rule.Enabled {
			continue
		}
		if rule.DataSource != eventType {
			continue
		}
		// Threshold/aggregation rules require an event store; skip for now.
		if rule.Condition.Threshold > 0 {
			continue
		}
		if matchCondition(event, rule.Condition) {
			alerts = append(alerts, buildAlert(event, rule))
		}
	}
	return alerts
}

// RunTest evaluates a test case against the named rule and returns the result.
func (e *Engine) RunTest(tc TestCase) TestResult {
	e.mu.RLock()
	var target *Rule
	for i := range e.rules {
		if e.rules[i].Name == tc.RuleName {
			r := e.rules[i]
			target = &r
			break
		}
	}
	e.mu.RUnlock()

	if target == nil {
		return TestResult{
			TestName: tc.Name,
			RuleName: tc.RuleName,
			Passed:   false,
			Error:    fmt.Sprintf("rule %q not found", tc.RuleName),
		}
	}

	alertCount := 0
	for _, ev := range tc.Events {
		// Ensure event_type is set to the rule's data source if missing.
		if _, ok := ev["event_type"]; !ok {
			ev["event_type"] = target.DataSource
		}
		if matchCondition(ev, target.Condition) {
			alertCount++
		}
	}

	passed := false
	if tc.ShouldMatch && alertCount >= tc.ExpectedAlerts {
		passed = true
	}
	if !tc.ShouldMatch && alertCount == 0 {
		passed = true
	}

	return TestResult{
		TestName:    tc.Name,
		RuleName:    tc.RuleName,
		Passed:      passed,
		AlertsFound: alertCount,
	}
}

func matchCondition(event map[string]any, cond Condition) bool {
	for _, fm := range cond.Fields {
		if !matchField(event, fm) {
			return false
		}
	}
	return true
}

func matchField(event map[string]any, fm FieldMatch) bool {
	val, exists := event[fm.Field]

	if fm.Operator == "exists" {
		return exists
	}
	if !exists {
		return false
	}

	strVal := fmt.Sprintf("%v", val)

	switch fm.Operator {
	case "eq":
		return strVal == fm.Value
	case "ne":
		return strVal != fm.Value
	case "eq_field", "ne_field":
		// A referenced field is evidence, not a literal comparison string.
		other, ok := event[fm.Value]
		if !ok || val == nil || other == nil {
			return false
		}
		equal := strVal == fmt.Sprintf("%v", other)
		if fm.Operator == "eq_field" {
			return equal
		}
		return !equal
	case "contains":
		return strings.Contains(strVal, fm.Value)
	case "regex":
		matched, err := regexp.MatchString(fm.Value, strVal)
		return err == nil && matched
	case "in":
		parts := strings.Split(fm.Value, ",")
		for _, p := range parts {
			if strings.TrimSpace(p) == strVal {
				return true
			}
		}
		return false
	case "gt":
		return compareNumeric(val, fm.Value, func(a, b float64) bool { return a > b })
	case "lt":
		return compareNumeric(val, fm.Value, func(a, b float64) bool { return a < b })
	default:
		return false
	}
}

func compareNumeric(eventVal any, threshold string, cmp func(a, b float64) bool) bool {
	var a float64
	switch v := eventVal.(type) {
	case float64:
		a = v
	case int:
		a = float64(v)
	case int64:
		a = float64(v)
	case string:
		var err error
		a, err = strconv.ParseFloat(v, 64)
		if err != nil {
			return false
		}
	default:
		s := fmt.Sprintf("%v", v)
		var err error
		a, err = strconv.ParseFloat(s, 64)
		if err != nil {
			return false
		}
	}

	b, err := strconv.ParseFloat(threshold, 64)
	if err != nil {
		return false
	}
	return cmp(a, b)
}

func buildAlert(event map[string]any, rule Rule) Alert {
	matched := make(map[string]string)
	for _, fm := range rule.Condition.Fields {
		if v, ok := event[fm.Field]; ok {
			matched[fm.Field] = fmt.Sprintf("%v", v)
		}
		if fm.Operator == "eq_field" || fm.Operator == "ne_field" {
			if v, ok := event[fm.Value]; ok {
				matched[fm.Value] = fmt.Sprintf("%v", v)
			}
		}
	}

	return Alert{
		RuleID:        rule.ID,
		TenantID:      rule.TenantID,
		RuleName:      rule.Name,
		Severity:      rule.Severity,
		Title:         rule.Name,
		Description:   rule.Description,
		MitreIDs:      rule.MitreIDs,
		MatchedFields: matched,
		EventCount:    1,
		Status:        "new",
		DetectedAt:    time.Now(),
	}
}
