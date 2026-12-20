package cache

import (
	"container/list"
	"sync"
	"time"
)

// Exact shared caching TTLs matching Run 1 (worker/cache.js and docs/api-contract.md).
const (
	TTLRadarJSON     = 300 * time.Second   // 5 min
	TTLRSSXML        = 600 * time.Second   // 10 min
	TTLCVEDetail     = 21600 * time.Second // 6 hours
	TTLCVEIOCs       = 21600 * time.Second // 6 hours
	TTLIntelIPURL    = 21600 * time.Second // 6 hours
	TTLIntelHashDom  = 86400 * time.Second // 24 hours
	TTLCerts         = 43200 * time.Second // 12 hours
	TTLDegradedShort = 300 * time.Second   // 5 min
	TTLDegradedHash  = 7200 * time.Second  // 2 hours

	DefaultMaxEntries = 2048
	DefaultMaxBytes   = 64 * 1024 * 1024 // 64 MB
)

type entry struct {
	key       string
	data      []byte
	ttlSec    int
	expiresAt time.Time
}

// Cache is a bounded, thread-safe in-memory LRU cache with per-entry TTL expiration.
type Cache struct {
	mu         sync.Mutex
	maxEntries int
	maxBytes   int64
	curBytes   int64
	items      map[string]*list.Element
	order      *list.List // front = most recently used
	now        func() time.Time
}

// New creates a bounded LRU/TTL Cache. Non-positive limits fall back to defaults.
func New(maxEntries int, maxBytes int64) *Cache {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	return &Cache{
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
		items:      make(map[string]*list.Element),
		order:      list.New(),
		now:        time.Now,
	}
}

// Get returns a cloned copy of the cached payload if present and unexpired.
func (c *Cache) Get(key string) ([]byte, int, bool) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.items[key]
	if !ok {
		return nil, 0, false
	}
	ent := elem.Value.(*entry)
	if !now.Before(ent.expiresAt) {
		c.removeElement(elem)
		return nil, 0, false
	}
	c.order.MoveToFront(elem)
	out := make([]byte, len(ent.data))
	copy(out, ent.data)
	return out, ent.ttlSec, true
}

// Set inserts or updates key with a cloned copy of data and the specified TTL.
// Non-positive TTLs or single entries exceeding maxBytes are ignored.
func (c *Cache) Set(key string, data []byte, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	size := int64(len(data))
	if size > c.maxBytes {
		return
	}

	cloned := make([]byte, len(data))
	copy(cloned, data)
	ttlSec := int(ttl / time.Second)
	if ttlSec < 1 {
		ttlSec = 1
	}
	expiresAt := c.now().Add(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.items[key]; ok {
		ent := elem.Value.(*entry)
		c.curBytes -= int64(len(ent.data))
		ent.data = cloned
		ent.ttlSec = ttlSec
		ent.expiresAt = expiresAt
		c.curBytes += size
		c.order.MoveToFront(elem)
	} else {
		ent := &entry{
			key:       key,
			data:      cloned,
			ttlSec:    ttlSec,
			expiresAt: expiresAt,
		}
		elem := c.order.PushFront(ent)
		c.items[key] = elem
		c.curBytes += size
	}

	c.evictLocked()
}

// Delete removes key from the cache if present.
func (c *Cache) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.items[key]; ok {
		c.removeElement(elem)
	}
}

// Len returns the number of entries currently stored (including possibly expired ones).
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

func (c *Cache) evictLocked() {
	for len(c.items) > c.maxEntries || c.curBytes > c.maxBytes {
		back := c.order.Back()
		if back == nil {
			break
		}
		c.removeElement(back)
	}
}

func (c *Cache) removeElement(elem *list.Element) {
	ent := elem.Value.(*entry)
	c.order.Remove(elem)
	delete(c.items, ent.key)
	c.curBytes -= int64(len(ent.data))
	if c.curBytes < 0 {
		c.curBytes = 0
	}
}
