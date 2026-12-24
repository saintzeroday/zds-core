package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// --- mock collector for registry/runner tests ---

type mockCollector struct {
	name     string
	interval time.Duration
	events   []CollectedEvent
	err      error
	mu       sync.Mutex
	calls    int
}

func (m *mockCollector) Name() string              { return m.name }
func (m *mockCollector) Interval() time.Duration    { return m.interval }
func (m *mockCollector) Collect(ctx context.Context) ([]CollectedEvent, error) {
	m.mu.Lock()
	m.calls++
	m.mu.Unlock()
	return m.events, m.err
}
func (m *mockCollector) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

// --- mock readers for process and netconn ---

type mockProcessReader struct {
	procs []ProcessInfo
	err   error
}

func (m *mockProcessReader) ReadProcesses() ([]ProcessInfo, error) {
	return m.procs, m.err
}

type mockNetConnReader struct {
	conns []NetConnection
	err   error
}

func (m *mockNetConnReader) ReadConnections() ([]NetConnection, error) {
	return m.conns, m.err
}

// --- FIM tests ---

func TestFIMCollectorDetectsNewFile(t *testing.T) {
	t.Helper()
	dir := t.TempDir()

	fim := NewFIMCollector([]string{dir}, time.Second)

	// First collect — empty baseline.
	ctx := context.Background()
	events, err := fim.Collect(ctx)
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("Collect() on empty dir returned %d events, want 0", len(events))
	}

	// Create a file.
	path := filepath.Join(dir, "newfile.txt")
	if err := os.WriteFile(path, []byte("hello"), 0644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	// Second collect — should detect new file.
	events, err = fim.Collect(ctx)
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("Collect() returned %d events, want 1", len(events))
	}
	if events[0].EventType != "file_created" {
		t.Errorf("EventType = %q, want %q", events[0].EventType, "file_created")
	}
	if events[0].Data["path"] != path {
		t.Errorf("Data[path] = %q, want %q", events[0].Data["path"], path)
	}
	if events[0].Source != "fim" {
		t.Errorf("Source = %q, want %q", events[0].Source, "fim")
	}
}

func TestFIMCollectorDetectsModifiedFile(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "modify.txt")

	if err := os.WriteFile(path, []byte("original"), 0644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	fim := NewFIMCollector([]string{dir}, time.Second)
	ctx := context.Background()

	// First collect — establishes baseline.
	if _, err := fim.Collect(ctx); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	// Modify the file.
	if err := os.WriteFile(path, []byte("modified content"), 0644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	// Second collect — should detect modification.
	events, err := fim.Collect(ctx)
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("Collect() returned %d events, want 1", len(events))
	}
	if events[0].EventType != "file_modified" {
		t.Errorf("EventType = %q, want %q", events[0].EventType, "file_modified")
	}
	if events[0].Severity != "medium" {
		t.Errorf("Severity = %q, want %q", events[0].Severity, "medium")
	}
	if events[0].Data["old_hash"] == events[0].Data["new_hash"] {
		t.Error("old_hash and new_hash should differ for modified file")
	}
}

func TestFIMCollectorDetectsDeletedFile(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "delete_me.txt")

	if err := os.WriteFile(path, []byte("doomed"), 0644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	fim := NewFIMCollector([]string{dir}, time.Second)
	ctx := context.Background()

	// First collect — establishes baseline.
	if _, err := fim.Collect(ctx); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	// Delete the file.
	if err := os.Remove(path); err != nil {
		t.Fatalf("Remove() error = %v", err)
	}

	// Second collect — should detect deletion.
	events, err := fim.Collect(ctx)
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("Collect() returned %d events, want 1", len(events))
	}
	if events[0].EventType != "file_deleted" {
		t.Errorf("EventType = %q, want %q", events[0].EventType, "file_deleted")
	}
	if events[0].Severity != "high" {
		t.Errorf("Severity = %q, want %q", events[0].Severity, "high")
	}
}

func TestFIMCollectorNoChangeNoEvents(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "stable.txt")

	if err := os.WriteFile(path, []byte("stable"), 0644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	fim := NewFIMCollector([]string{dir}, time.Second)
	ctx := context.Background()

	// First collect — baseline.
	if _, err := fim.Collect(ctx); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	// Second collect — no changes.
	events, err := fim.Collect(ctx)
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(events) != 0 {
		t.Errorf("Collect() returned %d events, want 0 (no changes)", len(events))
	}
}

// --- Process collector tests ---

func TestProcessCollectorCollect(t *testing.T) {
	t.Helper()
	reader := &mockProcessReader{
		procs: []ProcessInfo{
			{PID: "1", Name: "init", User: "root", CmdLine: "/sbin/init", CPU: "0.1", Memory: "0.5"},
			{PID: "42", Name: "sshd", User: "root", CmdLine: "/usr/sbin/sshd -D", CPU: "0.0", Memory: "0.3"},
			{PID: "100", Name: "zds-agent", User: "zds", CmdLine: "/opt/zds/agent", CPU: "1.2", Memory: "2.1"},
		},
	}

	pc := NewProcessCollectorWithReader(time.Second, reader)

	if pc.Name() != "process" {
		t.Errorf("Name() = %q, want %q", pc.Name(), "process")
	}

	ctx := context.Background()
	events, err := pc.Collect(ctx)
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("Collect() returned %d events, want 3", len(events))
	}

	// Verify first event fields.
	e := events[0]
	if e.EventType != "process" {
		t.Errorf("EventType = %q, want %q", e.EventType, "process")
	}
	if e.Data["pid"] != "1" {
		t.Errorf("Data[pid] = %q, want %q", e.Data["pid"], "1")
	}
	if e.Data["name"] != "init" {
		t.Errorf("Data[name] = %q, want %q", e.Data["name"], "init")
	}
	if e.Source != "process" {
		t.Errorf("Source = %q, want %q", e.Source, "process")
	}
}

func TestProcessCollectorError(t *testing.T) {
	t.Helper()
	reader := &mockProcessReader{
		err: fmt.Errorf("permission denied"),
	}

	pc := NewProcessCollectorWithReader(time.Second, reader)

	ctx := context.Background()
	_, err := pc.Collect(ctx)
	if err == nil {
		t.Fatal("Collect() error = nil, want error")
	}
}

// --- Network connection collector tests ---

func TestNetConnCollectorCollect(t *testing.T) {
	t.Helper()
	reader := &mockNetConnReader{
		conns: []NetConnection{
			{Protocol: "tcp", LocalAddr: "10.0.0.5:8080", RemoteAddr: "10.0.0.1:54321", State: "ESTABLISHED", PID: "42"},
			{Protocol: "tcp", LocalAddr: "0.0.0.0:22", RemoteAddr: "0.0.0.0:0", State: "LISTEN", PID: "100"},
			{Protocol: "udp", LocalAddr: "10.0.0.5:53", RemoteAddr: "8.8.8.8:53", State: "", PID: "200"},
		},
	}

	nc := NewNetConnCollectorWithReader(time.Second, reader)

	if nc.Name() != "netconn" {
		t.Errorf("Name() = %q, want %q", nc.Name(), "netconn")
	}

	ctx := context.Background()
	events, err := nc.Collect(ctx)
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("Collect() returned %d events, want 3", len(events))
	}

	e := events[0]
	if e.EventType != "connection" {
		t.Errorf("EventType = %q, want %q", e.EventType, "connection")
	}
	if e.Data["protocol"] != "tcp" {
		t.Errorf("Data[protocol] = %q, want %q", e.Data["protocol"], "tcp")
	}
	if e.Data["local_addr"] != "10.0.0.5:8080" {
		t.Errorf("Data[local_addr] = %q, want %q", e.Data["local_addr"], "10.0.0.5:8080")
	}
	if e.Data["state"] != "ESTABLISHED" {
		t.Errorf("Data[state] = %q, want %q", e.Data["state"], "ESTABLISHED")
	}
	if e.Source != "netconn" {
		t.Errorf("Source = %q, want %q", e.Source, "netconn")
	}
}

func TestNetConnCollectorError(t *testing.T) {
	t.Helper()
	reader := &mockNetConnReader{
		err: fmt.Errorf("access denied"),
	}

	nc := NewNetConnCollectorWithReader(time.Second, reader)

	ctx := context.Background()
	_, err := nc.Collect(ctx)
	if err == nil {
		t.Fatal("Collect() error = nil, want error")
	}
}

// --- Registry tests ---

func TestCollectorRegistry(t *testing.T) {
	t.Helper()
	ResetCollectors()
	defer ResetCollectors()

	m1 := &mockCollector{name: "test-a", interval: time.Second}
	m2 := &mockCollector{name: "test-b", interval: time.Second}

	RegisterCollector(m1)
	RegisterCollector(m2)

	names := ListCollectors()
	if len(names) != 2 {
		t.Fatalf("ListCollectors() returned %d, want 2", len(names))
	}

	got := GetCollector("test-a")
	if got == nil {
		t.Fatal("GetCollector(test-a) = nil, want non-nil")
	}
	if got.Name() != "test-a" {
		t.Errorf("GetCollector(test-a).Name() = %q, want %q", got.Name(), "test-a")
	}

	missing := GetCollector("nonexistent")
	if missing != nil {
		t.Errorf("GetCollector(nonexistent) = %v, want nil", missing)
	}
}

func TestCollectorRegistryOverwrite(t *testing.T) {
	t.Helper()
	ResetCollectors()
	defer ResetCollectors()

	m1 := &mockCollector{name: "dup", interval: time.Second}
	m2 := &mockCollector{name: "dup", interval: 2 * time.Second}

	RegisterCollector(m1)
	RegisterCollector(m2)

	names := ListCollectors()
	if len(names) != 1 {
		t.Fatalf("ListCollectors() returned %d, want 1 (overwrite)", len(names))
	}

	got := GetCollector("dup")
	if got.Interval() != 2*time.Second {
		t.Errorf("GetCollector(dup).Interval() = %v, want %v", got.Interval(), 2*time.Second)
	}
}

// --- RunCollectors tests ---

func TestRunCollectors(t *testing.T) {
	t.Helper()
	ResetCollectors()
	defer ResetCollectors()

	m := &mockCollector{
		name:     "ticker",
		interval: 20 * time.Millisecond,
		events: []CollectedEvent{
			{Source: "ticker", EventType: "test", Severity: "info"},
		},
	}
	RegisterCollector(m)

	var mu sync.Mutex
	var received []CollectedEvent

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	RunCollectors(ctx, func(events []CollectedEvent) error {
		mu.Lock()
		received = append(received, events...)
		mu.Unlock()
		return nil
	})

	mu.Lock()
	count := len(received)
	mu.Unlock()

	if count < 2 {
		t.Errorf("RunCollectors sent %d batches, want at least 2", count)
	}

	calls := m.callCount()
	if calls < 2 {
		t.Errorf("collector called %d times, want at least 2", calls)
	}
}

func TestRunCollectorsEmpty(t *testing.T) {
	t.Helper()
	ResetCollectors()
	defer ResetCollectors()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	err := RunCollectors(ctx, func(events []CollectedEvent) error {
		return nil
	})
	if err != context.DeadlineExceeded {
		t.Errorf("RunCollectors() error = %v, want %v", err, context.DeadlineExceeded)
	}
}
