package threatintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/saintzeroday/zds-core/store"
)

func testDB(t *testing.T) *store.DB {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestParseCSVFeed(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantLen int
		wantErr bool
	}{
		{
			name:    "basic csv",
			input:   "# comment\ntype,value,severity\nip,203.0.113.5,high\ndomain,evil.xyz,critical\n",
			wantLen: 2,
		},
		{
			name:    "duplicates removed",
			input:   "ip,203.0.113.5,high\nip,203.0.113.5,high\n",
			wantLen: 1,
		},
		{
			name:    "missing columns skipped",
			input:   "ip\ndomain,evil.xyz\n",
			wantLen: 1,
		},
		{
			name:    "default severity",
			input:   "ip,203.0.113.10\n",
			wantLen: 1,
		},
		{
			name:    "empty input",
			input:   "",
			wantLen: 0,
		},
		{
			name:    "header only",
			input:   "type,value,severity\n",
			wantLen: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entries, err := parseCSVFeed(tt.input, "test")
			if (err != nil) != tt.wantErr {
				t.Errorf("parseCSVFeed() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if len(entries) != tt.wantLen {
				t.Errorf("parseCSVFeed() len = %d, want %d", len(entries), tt.wantLen)
			}
		})
	}
}

func TestParseCSVFeedFields(t *testing.T) {
	t.Helper()
	input := "ip,203.0.113.5,high\n"
	entries, err := parseCSVFeed(input, "mylist")
	if err != nil {
		t.Fatalf("parseCSVFeed() error = %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("parseCSVFeed() len = %d, want 1", len(entries))
	}
	e := entries[0]
	if e.Type != "ip" {
		t.Errorf("Type = %q, want %q", e.Type, "ip")
	}
	if e.Value != "203.0.113.5" {
		t.Errorf("Value = %q, want %q", e.Value, "203.0.113.5")
	}
	if e.Severity != "high" {
		t.Errorf("Severity = %q, want %q", e.Severity, "high")
	}
	if e.Source != "mylist" {
		t.Errorf("Source = %q, want %q", e.Source, "mylist")
	}
}

func TestParseSTIXBundle(t *testing.T) {
	bundle := `{
		"type": "bundle",
		"objects": [
			{
				"type": "indicator",
				"name": "Malicious IP",
				"pattern": "[ipv4-addr:value = '203.0.113.50']",
				"labels": ["malicious-activity"],
				"confidence": 85
			},
			{
				"type": "malware",
				"name": "not an indicator"
			}
		]
	}`
	entries, err := parseSTIXBundle([]byte(bundle), "stix-test")
	if err != nil {
		t.Fatalf("parseSTIXBundle() error = %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("parseSTIXBundle() len = %d, want 1", len(entries))
	}
	if entries[0].Value != "203.0.113.50" {
		t.Errorf("Value = %q, want %q", entries[0].Value, "203.0.113.50")
	}
	if entries[0].Confidence != 0.85 {
		t.Errorf("Confidence = %f, want 0.85", entries[0].Confidence)
	}
}

func TestParseSTIXBundleBadJSON(t *testing.T) {
	_, err := parseSTIXBundle([]byte("not json"), "bad")
	if err == nil {
		t.Error("parseSTIXBundle() expected error for bad json, got nil")
	}
}

func TestParseIPList(t *testing.T) {
	input := "# blocklist\n203.0.113.1\n203.0.113.2\n\n# another comment\n203.0.113.3\n"
	entries := parseIPList(input, "blocklist")
	if len(entries) != 3 {
		t.Errorf("parseIPList() len = %d, want 3", len(entries))
	}
}

func TestParseIPListDuplicates(t *testing.T) {
	input := "203.0.113.1\n203.0.113.1\n"
	entries := parseIPList(input, "dup")
	if len(entries) != 1 {
		t.Errorf("parseIPList() len = %d, want 1", len(entries))
	}
}

func TestIsDue(t *testing.T) {
	now := time.Now()
	past := now.Add(-2 * time.Hour)
	recent := now.Add(-5 * time.Minute)

	tests := []struct {
		name string
		feed store.ThreatFeedRow
		want bool
	}{
		{
			name: "never polled",
			feed: store.ThreatFeedRow{PollIntervalMinutes: 60},
			want: true,
		},
		{
			name: "overdue",
			feed: store.ThreatFeedRow{PollIntervalMinutes: 60, LastPollAt: &past},
			want: true,
		},
		{
			name: "not due",
			feed: store.ThreatFeedRow{PollIntervalMinutes: 60, LastPollAt: &recent},
			want: false,
		},
		{
			name: "zero interval defaults to 60m and is due",
			feed: store.ThreatFeedRow{PollIntervalMinutes: 0, LastPollAt: &past},
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isDue(tt.feed, now)
			if got != tt.want {
				t.Errorf("isDue() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestJoinTags(t *testing.T) {
	tests := []struct {
		name string
		tags []string
		want string
	}{
		{"nil", nil, "[]"},
		{"empty", []string{}, "[]"},
		{"one", []string{"a"}, `["a"]`},
		{"two", []string{"a", "b"}, `["a","b"]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := joinTags(tt.tags)
			if got != tt.want {
				t.Errorf("joinTags(%v) = %q, want %q", tt.tags, got, tt.want)
			}
		})
	}
}

func TestPollerStartStop(t *testing.T) {
	if os.Getenv("CI") != "" {
		t.Skip("skipping timing-sensitive test in CI")
	}

	db := testDB(t)

	// Set up a mock server that serves a CSV feed.
	callCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ip,203.0.113.99,high\n"))
	}))
	defer srv.Close()

	// Insert an enabled feed pointing at our test server.
	_, err := db.InsertThreatFeed(1, "test-csv", FeedTypeCSV, srv.URL, "test feed", 1)
	if err != nil {
		t.Fatalf("InsertThreatFeed() error = %v", err)
	}

	p := NewPoller(db, srv.Client(), 100*time.Millisecond)
	p.skipSSRF = true // allow httptest loopback server
	ctx := context.Background()
	p.Start(ctx)

	// Wait for at least one poll cycle.
	time.Sleep(300 * time.Millisecond)
	p.Stop()

	if callCount < 1 {
		t.Errorf("expected at least 1 fetch, got %d", callCount)
	}

	// Verify IOC was upserted.
	iocs, err := db.SearchThreatIOCs(1, IOCTypeIP, "", "", true, 100)
	if err != nil {
		t.Fatalf("SearchThreatIOCs() error = %v", err)
	}
	found := false
	for _, ioc := range iocs {
		if ioc.Value == "203.0.113.99" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected IOC 203.0.113.99 to be upserted")
	}
}

func TestPollerDoubleStartNoop(t *testing.T) {
	db := testDB(t)
	p := NewPoller(db, nil, 1*time.Hour)
	ctx := context.Background()
	p.Start(ctx)
	p.Start(ctx) // should be a no-op
	p.Stop()
}

func TestPollFeedBadURL(t *testing.T) {
	db := testDB(t)
	p := NewPoller(db, nil, 1*time.Hour)
	feed := store.ThreatFeedRow{
		ID:       1,
		TenantID: 1,
		Name:     "bad",
		FeedType: FeedTypeCSV,
		URL:      "http://127.0.0.1:1/nonexistent",
	}
	err := p.pollFeed(context.Background(), feed)
	if err == nil {
		t.Error("pollFeed() expected error for bad URL, got nil")
	}
}

func TestPollFeedBadStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	db := testDB(t)
	p := NewPoller(db, srv.Client(), 1*time.Hour)
	feed := store.ThreatFeedRow{
		ID:       1,
		TenantID: 1,
		Name:     "bad-status",
		FeedType: FeedTypeCSV,
		URL:      srv.URL,
	}
	err := p.pollFeed(context.Background(), feed)
	if err == nil {
		t.Error("pollFeed() expected error for 500 status, got nil")
	}
}

func TestPollFeedCSV(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ip,203.0.113.10,high\ndomain,evil.xyz,critical\n"))
	}))
	defer srv.Close()

	db := testDB(t)
	feedID, err := db.InsertThreatFeed(1, "csv-test", FeedTypeCSV, srv.URL, "test", 60)
	if err != nil {
		t.Fatalf("InsertThreatFeed() error = %v", err)
	}

	p := NewPoller(db, srv.Client(), 1*time.Hour)
	p.skipSSRF = true // allow httptest loopback server
	feed := store.ThreatFeedRow{
		ID:       feedID,
		TenantID: 1,
		Name:     "csv-test",
		FeedType: FeedTypeCSV,
		URL:      srv.URL,
	}
	if err := p.pollFeed(context.Background(), feed); err != nil {
		t.Fatalf("pollFeed() error = %v", err)
	}

	// Verify IOCs inserted.
	iocs, err := db.SearchThreatIOCs(1, "", "", "", false, 100)
	if err != nil {
		t.Fatalf("SearchThreatIOCs() error = %v", err)
	}
	if len(iocs) < 2 {
		t.Errorf("SearchThreatIOCs() len = %d, want >= 2", len(iocs))
	}

	// Verify last poll updated.
	updatedFeed, err := db.GetThreatFeed(feedID, 1)
	if err != nil {
		t.Fatalf("GetThreatFeed() error = %v", err)
	}
	if updatedFeed.LastPollAt == nil {
		t.Error("expected LastPollAt to be set after poll")
	}
}

func TestPollFeedSTIX(t *testing.T) {
	stixData := `{
		"type": "bundle",
		"objects": [
			{
				"type": "indicator",
				"name": "C2 Server",
				"pattern": "[ipv4-addr:value = '203.0.113.77']",
				"confidence": 90
			}
		]
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(stixData))
	}))
	defer srv.Close()

	db := testDB(t)
	feedID, err := db.InsertThreatFeed(1, "stix-test", FeedTypeSTIXFile, srv.URL, "test", 60)
	if err != nil {
		t.Fatalf("InsertThreatFeed() error = %v", err)
	}

	p := NewPoller(db, srv.Client(), 1*time.Hour)
	p.skipSSRF = true // allow httptest loopback server
	feed := store.ThreatFeedRow{
		ID:       feedID,
		TenantID: 1,
		Name:     "stix-test",
		FeedType: FeedTypeSTIXFile,
		URL:      srv.URL,
	}
	if err := p.pollFeed(context.Background(), feed); err != nil {
		t.Fatalf("pollFeed() error = %v", err)
	}

	iocs, err := db.SearchThreatIOCs(1, IOCTypeIP, "", "", false, 100)
	if err != nil {
		t.Fatalf("SearchThreatIOCs() error = %v", err)
	}
	found := false
	for _, ioc := range iocs {
		if ioc.Value == "203.0.113.77" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected IOC 203.0.113.77 from STIX feed")
	}
}

func TestPollFeedPlainText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("# blocklist\n203.0.113.20\n203.0.113.21\n"))
	}))
	defer srv.Close()

	db := testDB(t)
	feedID, err := db.InsertThreatFeed(1, "ip-list", FeedTypeIPList, srv.URL, "test", 60)
	if err != nil {
		t.Fatalf("InsertThreatFeed() error = %v", err)
	}

	p := NewPoller(db, srv.Client(), 1*time.Hour)
	p.skipSSRF = true // allow httptest loopback server
	feed := store.ThreatFeedRow{
		ID:       feedID,
		TenantID: 1,
		Name:     "ip-list",
		FeedType: FeedTypeIPList,
		URL:      srv.URL,
	}
	if err := p.pollFeed(context.Background(), feed); err != nil {
		t.Fatalf("pollFeed() error = %v", err)
	}

	iocs, err := db.SearchThreatIOCs(1, IOCTypeIP, "", "", false, 100)
	if err != nil {
		t.Fatalf("SearchThreatIOCs() error = %v", err)
	}
	if len(iocs) < 2 {
		t.Errorf("SearchThreatIOCs() len = %d, want >= 2", len(iocs))
	}
}

func TestPollFeedContextCancel(t *testing.T) {
	// Use a server that blocks until the request context is done.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	db := testDB(t)
	p := NewPoller(db, srv.Client(), 1*time.Hour)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	feed := store.ThreatFeedRow{
		ID:       1,
		TenantID: 1,
		Name:     "slow",
		FeedType: FeedTypeCSV,
		URL:      srv.URL,
	}
	err := p.pollFeed(ctx, feed)
	if err == nil {
		t.Error("pollFeed() expected error on context cancellation, got nil")
	}
}
