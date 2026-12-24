package edr

import (
	"fmt"
	"sort"
	"sync"
)

// ProviderFactory creates an EDRProvider from a config map.
type ProviderFactory func(config map[string]string) (EDRProvider, error)

var (
	mu        sync.RWMutex
	providers = map[string]ProviderFactory{}
)

// Register adds a provider factory to the registry.
func Register(name string, factory ProviderFactory) {
	mu.Lock()
	defer mu.Unlock()
	providers[name] = factory
}

// Get creates a provider instance from the registry.
func Get(name string, config map[string]string) (EDRProvider, error) {
	mu.RLock()
	factory, ok := providers[name]
	mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown edr provider %q", name)
	}
	return factory(config)
}

// ListProviders returns sorted names of all registered providers.
func ListProviders() []string {
	mu.RLock()
	defer mu.RUnlock()
	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
