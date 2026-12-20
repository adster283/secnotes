package cache

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestLRUEvictionAndTTLExpiry(t *testing.T) {
	c := New(2, 1024)
	cur := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return cur }

	c.Set("a", []byte("one"), 10*time.Second)
	c.Set("b", []byte("two"), 10*time.Second)

	// Access "a" so "b" becomes LRU.
	if v, ttl, ok := c.Get("a"); !ok || string(v) != "one" || ttl != 10 {
		t.Fatalf("expected hit for a, got %q %d %v", v, ttl, ok)
	}

	c.Set("c", []byte("three"), 10*time.Second)
	if _, _, ok := c.Get("b"); ok {
		t.Fatal("expected b to be evicted as LRU")
	}
	if _, _, ok := c.Get("a"); !ok {
		t.Fatal("expected a to remain cached")
	}

	// Expire entries.
	cur = cur.Add(11 * time.Second)
	if _, _, ok := c.Get("a"); ok {
		t.Fatal("expected a to expire")
	}
	if c.Len() != 1 {
		t.Fatalf("expected 1 remaining entry before accessing c, got %d", c.Len())
	}
}

func TestByteLimitEviction(t *testing.T) {
	c := New(100, 10)
	c.Set("k1", []byte("123456"), time.Minute)
	c.Set("k2", []byte("123456"), time.Minute) // total 12 > 10 -> evict k1

	if _, _, ok := c.Get("k1"); ok {
		t.Fatal("expected k1 evicted due to maxBytes")
	}
	if v, _, ok := c.Get("k2"); !ok || string(v) != "123456" {
		t.Fatal("expected k2 present")
	}

	// Oversized single entry ignored.
	c.Set("huge", []byte("12345678901"), time.Minute)
	if _, _, ok := c.Get("huge"); ok {
		t.Fatal("expected oversized entry to be ignored")
	}
}

func TestConcurrentAccess(t *testing.T) {
	c := New(64, 1<<20)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				k := fmt.Sprintf("k-%d-%d", id%4, i%16)
				c.Set(k, []byte("payload"), time.Minute)
				c.Get(k)
				if i%17 == 0 {
					c.Delete(k)
				}
			}
		}(g)
	}
	wg.Wait()
}
