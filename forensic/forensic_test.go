package forensic

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func sha256hex(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

func TestHashFile(t *testing.T) {
	content := "evidence payload data"
	path := writeTemp(t, "evidence.bin", content)

	got, err := HashFile(path)
	if err != nil {
		t.Fatalf("HashFile(%q) error: %v", path, err)
	}

	want := sha256hex(content)
	if got != want {
		t.Errorf("HashFile(%q) = %s, want %s", path, got, want)
	}
}

func TestHashFile_NotFound(t *testing.T) {
	_, err := HashFile("/nonexistent/file.bin")
	if err == nil {
		t.Error("HashFile on nonexistent file: expected error, got nil")
	}
}

func TestVerifyEvidence(t *testing.T) {
	content := "forensic data 12345"
	path := writeTemp(t, "verified.bin", content)
	correctHash := sha256hex(content)

	tests := []struct {
		name    string
		hash    string
		wantErr bool
	}{
		{"correct hash", correctHash, false},
		{"wrong hash", "0000000000000000000000000000000000000000000000000000000000000000", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			item := EvidenceItem{
				StoragePath: path,
				FileHash:    tc.hash,
			}
			err := VerifyEvidence(item)
			if (err != nil) != tc.wantErr {
				t.Errorf("VerifyEvidence() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestNewCustodyEntry(t *testing.T) {
	e1 := NewCustodyEntry(42, "collected", "analyst1", "initial collection", "")
	if e1.EvidenceID != 42 {
		t.Errorf("EvidenceID = %d, want 42", e1.EvidenceID)
	}
	if e1.Action != "collected" {
		t.Errorf("Action = %q, want %q", e1.Action, "collected")
	}
	if e1.EntryHash == "" {
		t.Error("EntryHash is empty")
	}
	if e1.PreviousHash != "" {
		t.Errorf("PreviousHash = %q, want empty", e1.PreviousHash)
	}

	// deterministic: same inputs same hash
	hash := computeEntryHash(42, "collected", "analyst1", "initial collection", false, e1.Timestamp, "")
	if e1.EntryHash != hash {
		t.Errorf("EntryHash = %s, want %s", e1.EntryHash, hash)
	}
}

func TestValidateCustodyChain(t *testing.T) {
	ts := time.Date(2026, 3, 20, 10, 0, 0, 0, time.UTC)

	makeEntry := func(evidenceID int64, action, actor string, ts time.Time, prevHash string) CustodyEntry {
		t.Helper()
		hash := computeEntryHash(evidenceID, action, actor, "", false, ts, prevHash)
		return CustodyEntry{
			EvidenceID:   evidenceID,
			Action:       action,
			Actor:        actor,
			Timestamp:    ts,
			PreviousHash: prevHash,
			EntryHash:    hash,
		}
	}

	t.Run("valid chain", func(t *testing.T) {
		e1 := makeEntry(1, "collected", "alice", ts, "")
		e2 := makeEntry(1, "analyzed", "bob", ts.Add(time.Hour), e1.EntryHash)
		e3 := makeEntry(1, "stored", "carol", ts.Add(2*time.Hour), e2.EntryHash)
		if err := ValidateCustodyChain([]CustodyEntry{e1, e2, e3}); err != nil {
			t.Errorf("ValidateCustodyChain() unexpected error: %v", err)
		}
	})

	t.Run("broken chain", func(t *testing.T) {
		e1 := makeEntry(1, "collected", "alice", ts, "")
		e2 := makeEntry(1, "analyzed", "bob", ts.Add(time.Hour), e1.EntryHash)
		e2.PreviousHash = "tampered"
		if err := ValidateCustodyChain([]CustodyEntry{e1, e2}); err == nil {
			t.Error("ValidateCustodyChain() expected error for broken chain, got nil")
		}
	})

	t.Run("tampered entry hash", func(t *testing.T) {
		e1 := makeEntry(1, "collected", "alice", ts, "")
		e1.EntryHash = "tampered"
		if err := ValidateCustodyChain([]CustodyEntry{e1}); err == nil {
			t.Error("ValidateCustodyChain() expected error for tampered hash, got nil")
		}
	})

	t.Run("first entry non-empty previous", func(t *testing.T) {
		e1 := makeEntry(1, "collected", "alice", ts, "somehash")
		if err := ValidateCustodyChain([]CustodyEntry{e1}); err == nil {
			t.Error("ValidateCustodyChain() expected error for first entry with previous hash, got nil")
		}
	})

	t.Run("empty chain", func(t *testing.T) {
		if err := ValidateCustodyChain(nil); err != nil {
			t.Errorf("ValidateCustodyChain(nil) unexpected error: %v", err)
		}
	})
}

func TestTimelineAddAndSort(t *testing.T) {
	tl := NewTimeline()

	ts1 := time.Date(2026, 3, 20, 12, 0, 0, 0, time.UTC)
	ts2 := time.Date(2026, 3, 20, 10, 0, 0, 0, time.UTC)
	ts3 := time.Date(2026, 3, 20, 14, 0, 0, 0, time.UTC)

	tl.AddEvent(TimelineEvent{Timestamp: ts1, Source: "audit", Description: "second"})
	tl.AddEvent(TimelineEvent{Timestamp: ts2, Source: "edr", Description: "first"})
	tl.AddEvent(TimelineEvent{Timestamp: ts3, Source: "incident", Description: "third"})

	tl.Sort()

	if len(tl.Events) != 3 {
		t.Fatalf("len(Events) = %d, want 3", len(tl.Events))
	}
	if tl.Events[0].Description != "first" {
		t.Errorf("Events[0].Description = %q, want %q", tl.Events[0].Description, "first")
	}
	if tl.Events[1].Description != "second" {
		t.Errorf("Events[1].Description = %q, want %q", tl.Events[1].Description, "second")
	}
	if tl.Events[2].Description != "third" {
		t.Errorf("Events[2].Description = %q, want %q", tl.Events[2].Description, "third")
	}
}

func TestTimelineAddEvents(t *testing.T) {
	tl := NewTimeline()
	ts := time.Date(2026, 3, 20, 10, 0, 0, 0, time.UTC)

	tl.AddEvents([]TimelineEvent{
		{Timestamp: ts, Source: "a"},
		{Timestamp: ts.Add(time.Hour), Source: "b"},
	})
	if len(tl.Events) != 2 {
		t.Errorf("len(Events) = %d, want 2", len(tl.Events))
	}
}

func TestTimelineFilter(t *testing.T) {
	tl := NewTimeline()
	base := time.Date(2026, 3, 20, 10, 0, 0, 0, time.UTC)

	tl.AddEvents([]TimelineEvent{
		{Timestamp: base, Source: "edr", Severity: "high", Hostname: "srv01", Actor: "alice"},
		{Timestamp: base.Add(time.Hour), Source: "audit", Severity: "low", Hostname: "srv02", Actor: "bob"},
		{Timestamp: base.Add(2 * time.Hour), Source: "edr", Severity: "critical", Hostname: "srv01", Actor: "alice"},
		{Timestamp: base.Add(3 * time.Hour), Source: "syslog", Severity: "medium", Hostname: "srv03", Actor: "carol"},
	})

	tests := []struct {
		name  string
		opts  TimelineFilter
		count int
	}{
		{"by source", TimelineFilter{Source: "edr"}, 2},
		{"by severity", TimelineFilter{Severity: "high"}, 1},
		{"by hostname", TimelineFilter{Hostname: "srv01"}, 2},
		{"by actor", TimelineFilter{Actor: "bob"}, 1},
		{"by time range", TimelineFilter{
			From: base.Add(30 * time.Minute),
			To:   base.Add(150 * time.Minute),
		}, 2},
		{"combined", TimelineFilter{Source: "edr", Hostname: "srv01"}, 2},
		{"no match", TimelineFilter{Source: "manual"}, 0},
		{"empty filter", TimelineFilter{}, 4},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tl.Filter(tc.opts)
			if len(got) != tc.count {
				t.Errorf("Filter(%+v) returned %d events, want %d", tc.opts, len(got), tc.count)
			}
		})
	}
}

func TestTimelineSummarize(t *testing.T) {
	tl := NewTimeline()
	base := time.Date(2026, 3, 20, 10, 0, 0, 0, time.UTC)

	tl.AddEvents([]TimelineEvent{
		{Timestamp: base, Source: "edr", Severity: "high", Hostname: "srv01", Actor: "alice"},
		{Timestamp: base.Add(time.Hour), Source: "audit", Severity: "low", Hostname: "srv02", Actor: "bob"},
		{Timestamp: base.Add(2 * time.Hour), Source: "edr", Severity: "high", Hostname: "srv01", Actor: "alice"},
	})

	s := tl.Summarize()

	if s.TotalEvents != 3 {
		t.Errorf("TotalEvents = %d, want 3", s.TotalEvents)
	}
	if s.BySource["edr"] != 2 {
		t.Errorf("BySource[edr] = %d, want 2", s.BySource["edr"])
	}
	if s.BySource["audit"] != 1 {
		t.Errorf("BySource[audit] = %d, want 1", s.BySource["audit"])
	}
	if s.BySeverity["high"] != 2 {
		t.Errorf("BySeverity[high] = %d, want 2", s.BySeverity["high"])
	}
	if !s.FirstEvent.Equal(base) {
		t.Errorf("FirstEvent = %v, want %v", s.FirstEvent, base)
	}
	if !s.LastEvent.Equal(base.Add(2 * time.Hour)) {
		t.Errorf("LastEvent = %v, want %v", s.LastEvent, base.Add(2*time.Hour))
	}
	if len(s.UniqueHosts) != 2 {
		t.Errorf("len(UniqueHosts) = %d, want 2", len(s.UniqueHosts))
	}
	if len(s.UniqueActors) != 2 {
		t.Errorf("len(UniqueActors) = %d, want 2", len(s.UniqueActors))
	}
}

func TestTimelineSummarize_Empty(t *testing.T) {
	tl := NewTimeline()
	s := tl.Summarize()
	if s.TotalEvents != 0 {
		t.Errorf("TotalEvents = %d, want 0", s.TotalEvents)
	}
}

const sampleYARA = `rule Mimikatz_Detection {
    meta:
        description = "Detects Mimikatz credential dumper"
        author = "ZDS Core"
        severity = "critical"
        date = "2026-03-20"
    strings:
        $s1 = "mimikatz" nocase
        $s2 = "sekurlsa::logonpasswords"
        $s3 = {4D 49 4D 49}
    condition:
        any of them
}`

func TestParseYARARule(t *testing.T) {
	meta, err := ParseYARARule(sampleYARA)
	if err != nil {
		t.Fatalf("ParseYARARule() error: %v", err)
	}
	if meta.Name != "Mimikatz_Detection" {
		t.Errorf("Name = %q, want %q", meta.Name, "Mimikatz_Detection")
	}
	if meta.Description != "Detects Mimikatz credential dumper" {
		t.Errorf("Description = %q, want %q", meta.Description, "Detects Mimikatz credential dumper")
	}
	if meta.Author != "ZDS Core" {
		t.Errorf("Author = %q, want %q", meta.Author, "ZDS Core")
	}
	if meta.Severity != "critical" {
		t.Errorf("Severity = %q, want %q", meta.Severity, "critical")
	}
	if meta.Date != "2026-03-20" {
		t.Errorf("Date = %q, want %q", meta.Date, "2026-03-20")
	}
	if len(meta.StringIDs) != 3 {
		t.Fatalf("len(StringIDs) = %d, want 3", len(meta.StringIDs))
	}
	wantIDs := []string{"$s1", "$s2", "$s3"}
	for i, want := range wantIDs {
		if meta.StringIDs[i] != want {
			t.Errorf("StringIDs[%d] = %q, want %q", i, meta.StringIDs[i], want)
		}
	}
	if meta.Condition != "any of them" {
		t.Errorf("Condition = %q, want %q", meta.Condition, "any of them")
	}
}

func TestParseYARARule_NoName(t *testing.T) {
	_, err := ParseYARARule("{ condition: true }")
	if err == nil {
		t.Error("ParseYARARule() expected error for missing rule name, got nil")
	}
}

func TestValidateYARARule(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr bool
	}{
		{"valid rule", sampleYARA, false},
		{"missing rule keyword", "{ condition: any of them }", true},
		{"missing condition", "rule Test { strings: $a = \"test\" }", true},
		{"unbalanced braces", "rule Test { condition: true", true},
		{"no braces", "rule Test condition: true", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateYARARule(tc.content)
			if (err != nil) != tc.wantErr {
				t.Errorf("ValidateYARARule() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestValidEvidenceTypes(t *testing.T) {
	types := ValidEvidenceTypes()
	if len(types) != 7 {
		t.Errorf("len(ValidEvidenceTypes()) = %d, want 7", len(types))
	}
}

func TestValidCustodyActions(t *testing.T) {
	actions := ValidCustodyActions()
	if len(actions) != 6 {
		t.Errorf("len(ValidCustodyActions()) = %d, want 6", len(actions))
	}
}
