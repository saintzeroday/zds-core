// Package notify delivers security alerts to operator-facing backends: email
// (SMTP+STARTTLS), Slack incoming webhooks, generic HTTP webhooks, and syslog.
//
// The Notifier interface is the contract every backend implements (Send + Name).
// Backends register into a global registry (Register/Get/List); Dispatch routes
// an Alert to the notifiers named by the AlertRules it matches (severity floor +
// optional source filter), de-duplicating so a notifier fires at most once per
// alert. MultiNotifier is the simpler fan-out: it calls every backend it was
// built with and aggregates errors instead of consulting rules.
//
// Note: syslog.go is build-tagged !windows; the SyslogNotifier is unavailable
// on Windows. Notification (the newer struct) converts to the legacy Alert via
// ToAlert for the rule-based path.
//
// Where to look if it breaks: a "notifier not registered" error from Dispatch
// means an AlertRule references a name that was never Register'd; silent
// non-delivery usually means the alert's severity fell below the rule's
// MinSeverity or its Source was filtered out.
package notify

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Channel represents a notification delivery channel.
type Channel string

const (
	ChannelEmail   Channel = "email"
	ChannelSlack   Channel = "slack"
	ChannelWebhook Channel = "webhook"
	ChannelSyslog  Channel = "syslog"
)

// Notification is a structured message to be sent via one or more channels.
type Notification struct {
	Title    string            `json:"title"`
	Body     string            `json:"body"`
	Severity string            `json:"severity"` // critical, high, medium, low, info
	Channel  Channel           `json:"channel"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// ToAlert converts a Notification to the legacy Alert type for backwards
// compatibility with rule-based dispatch.
func (n Notification) ToAlert() Alert {
	return Alert{
		Title:     n.Title,
		Message:   n.Body,
		Severity:  n.Severity,
		Source:    string(n.Channel),
		Timestamp: time.Now(),
		Fields:    n.Metadata,
	}
}

// MultiNotifier fans out to multiple Notifier backends.
// All backends are called; errors are collected.
type MultiNotifier struct {
	backends []Notifier
}

// NewMultiNotifier creates a MultiNotifier from the given backends.
func NewMultiNotifier(backends ...Notifier) *MultiNotifier {
	return &MultiNotifier{backends: backends}
}

// Send dispatches the alert to every backend, collecting errors.
func (m *MultiNotifier) Send(ctx context.Context, alert Alert) error {
	var errs []string
	for _, b := range m.backends {
		if err := b.Send(ctx, alert); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s", b.Name(), err.Error()))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("multi-send failures: %s", strings.Join(errs, "; "))
	}
	return nil
}

// Name returns the name of this notifier.
func (m *MultiNotifier) Name() string { return "multi" }

// Alert represents a notification event to be dispatched.
type Alert struct {
	Title     string            `json:"title"`
	Message   string            `json:"message"`
	Severity  string            `json:"severity"` // critical, high, medium, low, info
	Source    string            `json:"source"`
	Timestamp time.Time         `json:"timestamp"`
	Fields    map[string]string `json:"fields,omitempty"`
	TenantID  int64             `json:"tenant_id"`
}

// AlertRule determines which notifiers receive an alert.
type AlertRule struct {
	Name        string   `json:"name"`
	MinSeverity string   `json:"min_severity"` // critical, high, medium, low, info
	Sources     []string `json:"sources"`      // empty = all sources
	Notifiers   []string `json:"notifiers"`
	Enabled     bool     `json:"enabled"`
}

// Notifier sends alerts to an external destination.
type Notifier interface {
	Send(ctx context.Context, alert Alert) error
	Name() string
}

var (
	mu        sync.RWMutex
	notifiers = map[string]Notifier{}
)

// Register adds a notifier to the global registry.
func Register(name string, n Notifier) {
	mu.Lock()
	defer mu.Unlock()
	notifiers[name] = n
}

// Get returns a notifier by name.
func Get(name string) (Notifier, bool) {
	mu.RLock()
	defer mu.RUnlock()
	n, ok := notifiers[name]
	return n, ok
}

// List returns sorted names of all registered notifiers.
func List() []string {
	mu.RLock()
	defer mu.RUnlock()
	names := make([]string, 0, len(notifiers))
	for name := range notifiers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// severityRank maps severity strings to numeric rank for comparison.
// Higher rank = more severe.
func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

// matchesRule checks whether an alert satisfies a rule's criteria.
func matchesRule(alert Alert, rule AlertRule) bool {
	if !rule.Enabled {
		return false
	}
	if severityRank(alert.Severity) < severityRank(rule.MinSeverity) {
		return false
	}
	if len(rule.Sources) > 0 {
		found := false
		for _, s := range rule.Sources {
			if strings.EqualFold(s, alert.Source) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Dispatch sends an alert to all notifiers that match the given rules.
// Returns a slice of errors for any failed sends (nil entries omitted).
func Dispatch(ctx context.Context, alert Alert, rules []AlertRule) []error {
	var errs []error
	sent := map[string]bool{}

	for _, rule := range rules {
		if !matchesRule(alert, rule) {
			continue
		}
		for _, name := range rule.Notifiers {
			if sent[name] {
				continue
			}
			n, ok := Get(name)
			if !ok {
				errs = append(errs, fmt.Errorf("notifier %q not registered", name))
				sent[name] = true
				continue
			}
			if err := n.Send(ctx, alert); err != nil {
				errs = append(errs, fmt.Errorf("notifier %q: %w", name, err))
			}
			sent[name] = true
		}
	}
	return errs
}
