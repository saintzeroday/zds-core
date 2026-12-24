// Package vault provides a pluggable credential retrieval abstraction for
// external secrets managers (HashiCorp Vault, CyberArk, etc.).
//
// Architecture:
//   - VaultProvider is the core interface: GetCredential, ListCredentials, Name
//   - Providers register themselves via Register() at init time (see hashicorp/ and cyberark/ subdirs)
//   - Callers use Get(name, config) to instantiate a configured provider
//   - The registry is protected by an RWMutex for safe concurrent access
//
// GOTCHA: All VaultProvider methods that need context should accept context.Context
// as their first argument. The current interface was designed before context was
// added; new providers should wrap calls with context internally.
package vault

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// VaultProvider retrieves credentials from an external secrets manager.
type VaultProvider interface {
	// GetCredential reads a single credential at the given path.
	GetCredential(path string) (*Credential, error)
	// ListCredentials returns credential paths matching the prefix.
	ListCredentials(prefix string) ([]string, error)
	// Name returns the provider name.
	Name() string
}

// Credential holds a retrieved secret.
type Credential struct {
	Username  string
	Password  string
	Domain    string
	Source    string
	ExpiresAt time.Time
}

// VaultConfig holds connection parameters for a vault provider.
type VaultConfig struct {
	Provider    string
	Address     string
	Token       string
	Namespace   string
	InsecureTLS bool
}

// Factory creates a VaultProvider from a config.
type Factory func(VaultConfig) (VaultProvider, error)

var (
	mu        sync.RWMutex
	factories = map[string]Factory{}
)

// Register adds a provider factory to the registry.
func Register(name string, factory Factory) {
	mu.Lock()
	defer mu.Unlock()
	factories[name] = factory
}

// Get creates a provider instance from the registry.
func Get(name string, cfg VaultConfig) (VaultProvider, error) {
	mu.RLock()
	factory, ok := factories[name]
	mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown vault provider %q", name)
	}
	return factory(cfg)
}

// List returns sorted names of all registered providers.
func List() []string {
	mu.RLock()
	defer mu.RUnlock()
	names := make([]string, 0, len(factories))
	for name := range factories {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
