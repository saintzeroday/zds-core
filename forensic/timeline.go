package forensic

import (
	"sort"
	"time"
)

// TimelineFilter specifies criteria for filtering timeline events.
type TimelineFilter struct {
	From     time.Time
	To       time.Time
	Source   string
	Severity string
	Hostname string
	Actor    string
}

// TimelineSummary contains aggregate statistics about a timeline.
type TimelineSummary struct {
	TotalEvents  int            `json:"total_events"`
	BySource     map[string]int `json:"by_source"`
	BySeverity   map[string]int `json:"by_severity"`
	FirstEvent   time.Time      `json:"first_event"`
	LastEvent    time.Time      `json:"last_event"`
	UniqueHosts  []string       `json:"unique_hosts"`
	UniqueActors []string       `json:"unique_actors"`
}

// Timeline holds a collection of forensic events for reconstruction.
type Timeline struct {
	Events []TimelineEvent
}

// NewTimeline creates an empty timeline.
func NewTimeline() *Timeline {
	return &Timeline{}
}

// AddEvent appends a single event to the timeline.
func (t *Timeline) AddEvent(event TimelineEvent) {
	t.Events = append(t.Events, event)
}

// AddEvents appends a batch of events to the timeline.
func (t *Timeline) AddEvents(events []TimelineEvent) {
	t.Events = append(t.Events, events...)
}

// Sort orders events by timestamp ascending.
func (t *Timeline) Sort() {
	sort.Slice(t.Events, func(i, j int) bool {
		return t.Events[i].Timestamp.Before(t.Events[j].Timestamp)
	})
}

// Filter returns events matching all non-zero fields in the filter.
func (t *Timeline) Filter(opts TimelineFilter) []TimelineEvent {
	var result []TimelineEvent
	for _, e := range t.Events {
		if !opts.From.IsZero() && e.Timestamp.Before(opts.From) {
			continue
		}
		if !opts.To.IsZero() && e.Timestamp.After(opts.To) {
			continue
		}
		if opts.Source != "" && e.Source != opts.Source {
			continue
		}
		if opts.Severity != "" && e.Severity != opts.Severity {
			continue
		}
		if opts.Hostname != "" && e.Hostname != opts.Hostname {
			continue
		}
		if opts.Actor != "" && e.Actor != opts.Actor {
			continue
		}
		result = append(result, e)
	}
	return result
}

// Summarize produces aggregate statistics about the timeline.
func (t *Timeline) Summarize() TimelineSummary {
	s := TimelineSummary{
		TotalEvents: len(t.Events),
		BySource:    make(map[string]int),
		BySeverity:  make(map[string]int),
	}
	if len(t.Events) == 0 {
		return s
	}

	hostSet := make(map[string]struct{})
	actorSet := make(map[string]struct{})

	for _, e := range t.Events {
		s.BySource[e.Source]++
		s.BySeverity[e.Severity]++
		if e.Hostname != "" {
			hostSet[e.Hostname] = struct{}{}
		}
		if e.Actor != "" {
			actorSet[e.Actor] = struct{}{}
		}
	}

	// time range — sort a copy to find first/last
	sorted := make([]TimelineEvent, len(t.Events))
	copy(sorted, t.Events)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Timestamp.Before(sorted[j].Timestamp)
	})
	s.FirstEvent = sorted[0].Timestamp
	s.LastEvent = sorted[len(sorted)-1].Timestamp

	// unique lists sorted for deterministic output
	s.UniqueHosts = sortedKeys(hostSet)
	s.UniqueActors = sortedKeys(actorSet)

	return s
}

func sortedKeys(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
