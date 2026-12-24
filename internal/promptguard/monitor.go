package promptguard

import (
	"fmt"
	"sync"
	"time"
)

// Alert represents a monitoring violation.
type Alert struct {
	Type    string // "budget", "alignment", "timing"
	Message string
	At      time.Time
}

// BudgetMonitor tracks and limits tool/action usage per session.
type BudgetMonitor struct {
	mu           sync.Mutex
	toolCalls    int
	maxToolCalls int
	actions      map[string]int
	maxPerAction map[string]int
}

// NewBudgetMonitor creates a budget monitor with the given limits.
func NewBudgetMonitor(maxToolCalls int, maxPerAction map[string]int) *BudgetMonitor {
	return &BudgetMonitor{
		maxToolCalls: maxToolCalls,
		actions:      make(map[string]int),
		maxPerAction: maxPerAction,
	}
}

// RecordToolCall records a tool call and returns error if budget exceeded.
func (m *BudgetMonitor) RecordToolCall(action string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.toolCalls++
	if m.toolCalls > m.maxToolCalls {
		return fmt.Errorf("total tool call budget exceeded (%d/%d)", m.toolCalls, m.maxToolCalls)
	}

	m.actions[action]++
	if max, ok := m.maxPerAction[action]; ok && m.actions[action] > max {
		return fmt.Errorf("per-action budget exceeded for %q (%d/%d)", action, m.actions[action], max)
	}

	return nil
}

// Reset clears all counters.
func (m *BudgetMonitor) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.toolCalls = 0
	m.actions = make(map[string]int)
}

// Counts returns current tool call count and per-action counts.
func (m *BudgetMonitor) Counts() (total int, perAction map[string]int) {
	m.mu.Lock()
	defer m.mu.Unlock()

	copied := make(map[string]int, len(m.actions))
	for k, v := range m.actions {
		copied[k] = v
	}
	return m.toolCalls, copied
}

// AlignmentMonitor verifies actions match classified intent.
type AlignmentMonitor struct {
	allowedTools map[string][]string // intent action → allowed tool names
}

// NewAlignmentMonitor creates an alignment monitor with the given mapping.
func NewAlignmentMonitor(mapping map[string][]string) *AlignmentMonitor {
	return &AlignmentMonitor{
		allowedTools: mapping,
	}
}

// Check returns error if the tool call doesn't align with the intent.
func (m *AlignmentMonitor) Check(intent *Intent, toolCall string) error {
	allowed, ok := m.allowedTools[intent.Action]
	if !ok {
		return fmt.Errorf("no tool mapping for intent action %q", intent.Action)
	}

	for _, t := range allowed {
		if t == toolCall {
			return nil
		}
	}

	return fmt.Errorf("tool %q not aligned with intent action %q", toolCall, intent.Action)
}

// TimingMonitor detects anomalous execution patterns.
type TimingMonitor struct {
	mu          sync.Mutex
	maxDuration time.Duration
	maxSteps    int
	steps       []time.Duration
}

// NewTimingMonitor creates a timing monitor with the given limits.
func NewTimingMonitor(maxDuration time.Duration, maxSteps int) *TimingMonitor {
	return &TimingMonitor{
		maxDuration: maxDuration,
		maxSteps:    maxSteps,
	}
}

// RecordStep records a step duration. Returns error if max exceeded.
func (m *TimingMonitor) RecordStep(d time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.steps = append(m.steps, d)

	if len(m.steps) > m.maxSteps {
		return fmt.Errorf("max steps exceeded (%d/%d)", len(m.steps), m.maxSteps)
	}

	var total time.Duration
	for _, s := range m.steps {
		total += s
	}
	if total > m.maxDuration {
		return fmt.Errorf("max duration exceeded (%v/%v)", total, m.maxDuration)
	}

	return nil
}

// TotalDuration returns sum of all recorded steps.
func (m *TimingMonitor) TotalDuration() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()

	var total time.Duration
	for _, s := range m.steps {
		total += s
	}
	return total
}

// Reset clears all steps.
func (m *TimingMonitor) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.steps = nil
}

// Monitor combines all behavioral monitors.
type Monitor struct {
	Budget    *BudgetMonitor
	Alignment *AlignmentMonitor
	Timing    *TimingMonitor
	OnAlert   func(Alert) // optional callback for violations
}

// NewMonitor creates a combined monitor. Any monitor parameter may be nil.
func NewMonitor(budget *BudgetMonitor, alignment *AlignmentMonitor, timing *TimingMonitor) *Monitor {
	return &Monitor{
		Budget:    budget,
		Alignment: alignment,
		Timing:    timing,
	}
}

// CheckToolCall validates a tool call against all active monitors.
// Returns first error encountered (budget, alignment, or nil).
func (m *Monitor) CheckToolCall(intent *Intent, toolCall string) error {
	if m.Budget != nil {
		if err := m.Budget.RecordToolCall(toolCall); err != nil {
			if m.OnAlert != nil {
				m.OnAlert(Alert{Type: "budget", Message: err.Error(), At: time.Now()})
			}
			return err
		}
	}

	if m.Alignment != nil {
		if err := m.Alignment.Check(intent, toolCall); err != nil {
			if m.OnAlert != nil {
				m.OnAlert(Alert{Type: "alignment", Message: err.Error(), At: time.Now()})
			}
			return err
		}
	}

	return nil
}

// RecordStep delegates to timing monitor if present.
func (m *Monitor) RecordStep(d time.Duration) error {
	if m.Timing == nil {
		return nil
	}

	err := m.Timing.RecordStep(d)
	if err != nil && m.OnAlert != nil {
		m.OnAlert(Alert{Type: "timing", Message: err.Error(), At: time.Now()})
	}
	return err
}
