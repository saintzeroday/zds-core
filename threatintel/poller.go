package threatintel

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/saintzeroday/zds-core/internal/netsec"
	"github.com/saintzeroday/zds-core/store"
)

// validateFeedURL checks that a feed URL does not target private, loopback, or
// link-local network addresses. Returns an error if the URL is unsafe.
func validateFeedURL(rawURL string) error {
	if err := netsec.ValidatePublicURL(rawURL); err != nil {
		return fmt.Errorf("feed url must not target private/internal networks: %w", err)
	}
	return nil
}

// Poller periodically fetches enabled threat intelligence feeds and upserts
// extracted IOCs into the store.
//
// Lifecycle: NewPoller() -> Start(ctx) -> runs in background -> Stop()
// Start() is idempotent (safe to call multiple times without Stop()).
// Stop() blocks until the goroutine exits.
//
// Feed processing: each feed URL is fetched via HTTP, the response is parsed
// according to feed_type (CSV, STIX, IP list, or fallback text extraction),
// and IOCs are upserted into the threat_iocs table. Feed responses are capped
// at 50 MB to prevent memory exhaustion from malicious feeds.
type Poller struct {
	mu       sync.Mutex
	db       *store.DB
	client   *http.Client
	tick     time.Duration
	cancel   context.CancelFunc
	done     chan struct{}
	skipSSRF bool // bypass SSRF validation (for testing with httptest servers)
}

// NewPoller creates a Poller that checks for due feeds every tick interval.
// If tick is zero, it defaults to 60 seconds.
func NewPoller(db *store.DB, client *http.Client, tick time.Duration) *Poller {
	if client == nil {
		client = netsec.NewSafeClient(30 * time.Second)
	}
	if tick <= 0 {
		tick = 60 * time.Second
	}
	return &Poller{
		db:     db,
		client: client,
		tick:   tick,
	}
}

// Start begins the background polling loop. It is safe to call Start only
// once; subsequent calls without a Stop in between are no-ops.
func (p *Poller) Start(ctx context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cancel != nil {
		return // already running
	}
	ctx, p.cancel = context.WithCancel(ctx)
	p.done = make(chan struct{})
	go p.loop(ctx)
}

// Stop signals the polling goroutine to exit and blocks until it finishes.
func (p *Poller) Stop() {
	p.mu.Lock()
	cancel := p.cancel
	done := p.done
	p.mu.Unlock()

	if cancel == nil {
		return
	}
	cancel()
	<-done

	p.mu.Lock()
	p.cancel = nil
	p.done = nil
	p.mu.Unlock()
}

func (p *Poller) loop(ctx context.Context) {
	defer close(p.done)
	// Run one immediate poll, then tick.
	p.pollAll(ctx)
	ticker := time.NewTicker(p.tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.pollAll(ctx)
		}
	}
}

// PollAll fetches all enabled feeds and processes those that are due.
// It is exported so callers (CLI, API) can trigger a one-shot poll cycle.
func (p *Poller) PollAll(ctx context.Context) {
	p.pollAll(ctx)
}

// pollAll fetches all enabled feeds and processes those that are due.
func (p *Poller) pollAll(ctx context.Context) {
	feeds, err := p.db.ListAllEnabledThreatFeeds()
	if err != nil {
		slog.Error("poller: listing feeds", "error", err)
		return
	}
	now := time.Now()
	for _, feed := range feeds {
		if ctx.Err() != nil {
			return
		}
		if !isDue(feed, now) {
			continue
		}
		if err := p.pollFeed(ctx, feed); err != nil {
			slog.Error("poller: polling feed", "feed", feed.Name, "id", feed.ID, "error", err)
		}
	}
}

// isDue returns true if a feed should be polled based on its interval and
// last poll timestamp.
func isDue(feed store.ThreatFeedRow, now time.Time) bool {
	if feed.LastPollAt == nil {
		return true
	}
	interval := time.Duration(feed.PollIntervalMinutes) * time.Minute
	if interval <= 0 {
		interval = 60 * time.Minute
	}
	return now.Sub(*feed.LastPollAt) >= interval
}

// pollFeed fetches a single feed URL, parses the response, upserts IOCs,
// and updates the feed's last-polled timestamp.
func (p *Poller) pollFeed(ctx context.Context, feed store.ThreatFeedRow) error {
	slog.Info("poller: fetching feed", "feed", feed.Name, "type", feed.FeedType, "url", feed.URL)

	// SECURITY: block SSRF — reject feeds pointing at private/loopback/link-local addresses.
	if !p.skipSSRF {
		if err := validateFeedURL(feed.URL); err != nil {
			return fmt.Errorf("ssrf protection for %s: %w", feed.Name, err)
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feed.URL, nil)
	if err != nil {
		return fmt.Errorf("creating request for %s: %w", feed.Name, err)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetching %s: %w", feed.Name, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("feed %s returned status %d", feed.Name, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 50*1024*1024)) // 50 MB cap
	if err != nil {
		return fmt.Errorf("reading body for %s: %w", feed.Name, err)
	}

	var iocs []IOCEntry
	switch feed.FeedType {
	case FeedTypeCSV:
		iocs, err = parseCSVFeed(string(body), feed.Name)
	case FeedTypeIPList:
		iocs = ExtractIOCsFromText(string(body), feed.Name)
	case FeedTypeSTIXFile, FeedTypeJSON:
		iocs, err = parseSTIXBundle(body, feed.Name)
	default:
		// Fall back to plain-text IOC extraction for unknown types.
		iocs = ExtractIOCsFromText(string(body), feed.Name)
	}
	if err != nil {
		return fmt.Errorf("parsing %s feed %s: %w", feed.FeedType, feed.Name, err)
	}

	upserted := 0
	for _, ioc := range iocs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, err := p.db.InsertThreatIOC(
			feed.TenantID,
			ioc.Type,
			ioc.Value,
			ioc.Source,
			ioc.Severity,
			joinTags(ioc.Tags),
			joinTags(ioc.ThreatActors),
			joinTags(ioc.Campaigns),
			ioc.Confidence,
		)
		if err != nil {
			slog.Warn("poller: upsert ioc failed", "feed", feed.Name, "ioc", ioc.Value, "error", err)
			continue
		}
		upserted++
	}

	now := time.Now()
	if err := p.db.UpdateThreatFeedLastPoll(feed.ID, now, upserted); err != nil {
		return fmt.Errorf("updating last poll for %s: %w", feed.Name, err)
	}
	slog.Info("poller: feed polled", "feed", feed.Name, "iocs_upserted", upserted)
	return nil
}

// parseCSVFeed parses CSV data where each row contains IOC indicators.
// Expected columns: type, value, severity (optional additional columns ignored).
// Lines starting with # are treated as comments.
func parseCSVFeed(data, source string) ([]IOCEntry, error) {
	r := csv.NewReader(strings.NewReader(data))
	r.Comment = '#'
	r.TrimLeadingSpace = true
	r.FieldsPerRecord = -1 // variable columns

	now := time.Now()
	var entries []IOCEntry
	seen := make(map[string]bool)

	for {
		record, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return entries, fmt.Errorf("csv parse: %w", err)
		}
		if len(record) < 2 {
			continue
		}
		iocType := strings.TrimSpace(strings.ToLower(record[0]))
		value := strings.TrimSpace(record[1])
		if iocType == "" || value == "" || iocType == "type" {
			continue // skip header or empty
		}
		severity := "medium"
		if len(record) >= 3 {
			s := strings.TrimSpace(strings.ToLower(record[2]))
			if s == "low" || s == "medium" || s == "high" || s == "critical" {
				severity = s
			}
		}
		key := iocType + ":" + value
		if seen[key] {
			continue
		}
		seen[key] = true
		entries = append(entries, IOCEntry{
			Type:      iocType,
			Value:     value,
			Source:    source,
			Severity:  severity,
			FirstSeen: now,
			LastSeen:  now,
			Active:    true,
		})
	}
	return entries, nil
}

// stixBundle is a minimal STIX 2.x bundle for IOC extraction.
type stixBundle struct {
	Type    string       `json:"type"`
	Objects []stixObject `json:"objects"`
}

type stixObject struct {
	Type        string   `json:"type"`
	Name        string   `json:"name"`
	Pattern     string   `json:"pattern"`
	Description string   `json:"description"`
	Created     string   `json:"created"`
	Labels      []string `json:"labels"`
	Confidence  int      `json:"confidence"`
}

// parseSTIXBundle extracts IOCs from a STIX 2.x JSON bundle. It looks for
// indicator objects and falls back to plain-text extraction on the pattern field.
func parseSTIXBundle(data []byte, source string) ([]IOCEntry, error) {
	var bundle stixBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, fmt.Errorf("stix json: %w", err)
	}

	now := time.Now()
	var entries []IOCEntry
	seen := make(map[string]bool)

	for _, obj := range bundle.Objects {
		if obj.Type != "indicator" {
			continue
		}
		// Extract IOCs from the STIX pattern string.
		extracted := ExtractIOCsFromText(obj.Pattern, source)
		for _, ioc := range extracted {
			key := ioc.Type + ":" + ioc.Value
			if seen[key] {
				continue
			}
			seen[key] = true
			ioc.FirstSeen = now
			ioc.LastSeen = now
			if obj.Confidence > 0 {
				ioc.Confidence = float64(obj.Confidence) / 100.0
			}
			if len(obj.Labels) > 0 {
				ioc.Tags = obj.Labels
			}
			entries = append(entries, ioc)
		}
	}
	return entries, nil
}

// parseIPList parses a plain text list of IOCs, one per line.
// Lines starting with # are ignored.
func parseIPList(data, source string) []IOCEntry {
	now := time.Now()
	var entries []IOCEntry
	seen := make(map[string]bool)

	scanner := bufio.NewScanner(strings.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Use the text extractor on each line to classify the IOC type.
		extracted := ExtractIOCsFromText(line, source)
		for _, ioc := range extracted {
			key := ioc.Type + ":" + ioc.Value
			if seen[key] {
				continue
			}
			seen[key] = true
			ioc.FirstSeen = now
			ioc.LastSeen = now
			entries = append(entries, ioc)
		}
	}
	return entries
}

// joinTags joins a string slice into a JSON array string for storage.
func joinTags(tags []string) string {
	if len(tags) == 0 {
		return "[]"
	}
	parts := make([]string, len(tags))
	for i, t := range tags {
		parts[i] = `"` + t + `"`
	}
	return "[" + strings.Join(parts, ",") + "]"
}
