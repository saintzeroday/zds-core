package vault

import (
	"testing"
	"time"
)

func TestRegisterAndGet(t *testing.T) {
	// Save and restore original factories.
	mu.Lock()
	origFactories := factories
	factories = map[string]Factory{}
	mu.Unlock()
	defer func() {
		mu.Lock()
		factories = origFactories
		mu.Unlock()
	}()

	Register("test", func(cfg VaultConfig) (VaultProvider, error) {
		return &mockProvider{name: "test"}, nil
	})

	p, err := Get("test", VaultConfig{Address: "http://localhost"})
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if p.Name() != "test" {
		t.Errorf("Name() = %q, want %q", p.Name(), "test")
	}
}

func TestGetUnknownProvider(t *testing.T) {
	mu.Lock()
	origFactories := factories
	factories = map[string]Factory{}
	mu.Unlock()
	defer func() {
		mu.Lock()
		factories = origFactories
		mu.Unlock()
	}()

	_, err := Get("nonexistent", VaultConfig{})
	if err == nil {
		t.Error("Get() error = nil, want error for unknown provider")
	}
}

func TestList(t *testing.T) {
	mu.Lock()
	origFactories := factories
	factories = map[string]Factory{}
	mu.Unlock()
	defer func() {
		mu.Lock()
		factories = origFactories
		mu.Unlock()
	}()

	Register("beta", func(cfg VaultConfig) (VaultProvider, error) { return nil, nil })
	Register("alpha", func(cfg VaultConfig) (VaultProvider, error) { return nil, nil })

	got := List()
	if len(got) != 2 {
		t.Fatalf("List() len = %d, want 2", len(got))
	}
	if got[0] != "alpha" || got[1] != "beta" {
		t.Errorf("List() = %v, want [alpha beta]", got)
	}
}

func TestCredentialFields(t *testing.T) {
	c := &Credential{
		Username:  "admin",
		Password:  "secret",
		Domain:    "CORP",
		Source:    "test",
		ExpiresAt: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC),
	}
	if c.Username != "admin" {
		t.Errorf("Username = %q, want %q", c.Username, "admin")
	}
	if c.ExpiresAt.Year() != 2026 {
		t.Errorf("ExpiresAt.Year() = %d, want 2026", c.ExpiresAt.Year())
	}
}

type mockProvider struct {
	name string
}

func (m *mockProvider) GetCredential(path string) (*Credential, error) {
	return &Credential{Username: "mock", Password: "pass", Source: m.name}, nil
}

func (m *mockProvider) ListCredentials(prefix string) ([]string, error) {
	return []string{"cred1", "cred2"}, nil
}

func (m *mockProvider) Name() string { return m.name }
