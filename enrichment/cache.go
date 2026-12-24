package enrichment

import (
	"sync"
	"time"
)

// Cache is a thread-safe LRU cache for enrichment lookups.
type Cache struct {
	mu      sync.Mutex
	items   map[string]*cacheItem
	order   []string // insertion order for LRU eviction
	maxSize int
}

type cacheItem struct {
	value     any
	expiresAt time.Time
}

// NewCache creates a new cache with the given maximum size.
func NewCache(maxSize int) *Cache {
	if maxSize < 1 {
		maxSize = 1
	}
	return &Cache{
		items:   make(map[string]*cacheItem),
		order:   nil,
		maxSize: maxSize,
	}
}

// Get returns the cached value if it exists and has not expired.
func (c *Cache) Get(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	item, ok := c.items[key]
	if !ok {
		return nil, false
	}
	if time.Now().After(item.expiresAt) {
		c.removeLocked(key)
		return nil, false
	}
	return item.value, true
}

// Set adds or updates a cache entry with the given TTL. Evicts the oldest
// entry if the cache exceeds maxSize.
func (c *Cache) Set(key string, value any, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// If key already exists, remove it from order so we can re-append
	if _, ok := c.items[key]; ok {
		c.removeFromOrder(key)
	}

	c.items[key] = &cacheItem{
		value:     value,
		expiresAt: time.Now().Add(ttl),
	}
	c.order = append(c.order, key)

	// Evict oldest entries if over capacity
	for len(c.items) > c.maxSize {
		oldest := c.order[0]
		c.removeLocked(oldest)
	}
}

// Delete removes a cache entry.
func (c *Cache) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removeLocked(key)
}

// Clear removes all cache entries.
func (c *Cache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = make(map[string]*cacheItem)
	c.order = nil
}

// Size returns the number of entries in the cache.
func (c *Cache) Size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

func (c *Cache) removeLocked(key string) {
	delete(c.items, key)
	c.removeFromOrder(key)
}

func (c *Cache) removeFromOrder(key string) {
	for i, k := range c.order {
		if k == key {
			c.order = append(c.order[:i], c.order[i+1:]...)
			return
		}
	}
}
