package connector

import (
	"testing"
)

// stubConnector is a minimal Connector for registry tests.
type stubConnector struct {
	name string
	typ  ConnectorType
}

func (s *stubConnector) Name() string          { return s.name }
func (s *stubConnector) Type() ConnectorType   { return s.typ }
func (s *stubConnector) ImportFile(data []byte, format string) ([]NormalizedFinding, error) {
	return nil, nil
}

func stubFactory(name string, typ ConnectorType) ConnectorFactory {
	return func(config map[string]string) (Connector, error) {
		return &stubConnector{name: name, typ: typ}, nil
	}
}

func TestRegisterAndGet(t *testing.T) {
	t.Helper()
	// Save and restore registry state.
	mu.Lock()
	orig := connectors
	connectors = map[string]ConnectorFactory{}
	mu.Unlock()
	defer func() {
		mu.Lock()
		connectors = orig
		mu.Unlock()
	}()

	Register("test-scanner", stubFactory("test-scanner", TypeVulnScanner))

	c, err := Get("test-scanner", nil)
	if err != nil {
		t.Fatalf("Get(test-scanner) error: %v", err)
	}
	if c.Name() != "test-scanner" {
		t.Errorf("Name() = %q, want %q", c.Name(), "test-scanner")
	}
	if c.Type() != TypeVulnScanner {
		t.Errorf("Type() = %q, want %q", c.Type(), TypeVulnScanner)
	}
}

func TestListConnectors(t *testing.T) {
	mu.Lock()
	orig := connectors
	connectors = map[string]ConnectorFactory{}
	mu.Unlock()
	defer func() {
		mu.Lock()
		connectors = orig
		mu.Unlock()
	}()

	Register("charlie", stubFactory("charlie", TypeCloud))
	Register("alpha", stubFactory("alpha", TypeNetwork))
	Register("bravo", stubFactory("bravo", TypeAppSec))

	got := ListConnectors()
	want := []string{"alpha", "bravo", "charlie"}
	if len(got) != len(want) {
		t.Fatalf("ListConnectors() returned %d items, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("ListConnectors()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestGetUnknown(t *testing.T) {
	mu.Lock()
	orig := connectors
	connectors = map[string]ConnectorFactory{}
	mu.Unlock()
	defer func() {
		mu.Lock()
		connectors = orig
		mu.Unlock()
	}()

	_, err := Get("nonexistent", nil)
	if err == nil {
		t.Fatal("Get(nonexistent) expected error, got nil")
	}
}
