package worker

import (
	"container/list"
	"sync"
	"sync/atomic"
)

// S3FIFOCache is a concurrent, byte-bounded cache. Callers must treat stored
// and returned slices as immutable. The ghost FIFO holds at most one key per resident.
type S3FIFOCache[K comparable] struct {
	mu                    sync.Mutex
	maxBytes, smallTarget int64
	bytes, smallBytes     int64
	evictions             uint64
	small, main, ghost    list.List
	items, ghosts         map[K]*list.Element
}

type s3fifoEntry[K comparable] struct {
	key        K
	value      []byte
	prefetched *atomic.Bool
	freq       uint8
	main       bool
}

// NewS3FIFOCache creates an empty cache. A nonpositive budget disables storage.
func NewS3FIFOCache[K comparable](maxBytes int64) *S3FIFOCache[K] {
	if maxBytes <= 0 {
		return &S3FIFOCache[K]{}
	}
	return &S3FIFOCache[K]{
		maxBytes:    maxBytes,
		smallTarget: max(1, maxBytes/10),
		items:       make(map[K]*list.Element),
		ghosts:      make(map[K]*list.Element),
	}
}

// Has probes residency without increasing the entry's frequency.
func (c *S3FIFOCache[K]) Has(key K) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.items[key] != nil
}

// Get returns the resident slice without copying or changing FIFO order.
func (c *S3FIFOCache[K]) Get(key K) ([]byte, bool) {
	data, _, ok := c.getWithPrefetch(key)
	return data, ok
}

func (c *S3FIFOCache[K]) getWithPrefetch(key K) ([]byte, *atomic.Bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el := c.items[key]
	if el == nil {
		return nil, nil, false
	}
	e := el.Value.(*s3fifoEntry[K])
	e.freq = min(e.freq+1, 3)
	return e.value, e.prefetched, true
}

// Add stores value without copying, ignoring values larger than the budget.
func (c *S3FIFOCache[K]) Add(key K, value []byte) {
	c.addWithPrefetch(key, value, nil)
}

func (c *S3FIFOCache[K]) addWithPrefetch(key K, value []byte, prefetched *atomic.Bool) {
	delta := int64(len(value))
	if c.maxBytes == 0 || delta > c.maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var e *s3fifoEntry[K]
	if el := c.items[key]; el != nil {
		e = el.Value.(*s3fifoEntry[K])
		delta -= int64(len(e.value))
	} else {
		e = &s3fifoEntry[K]{key: key, main: c.forget(key)}
		if e.main {
			c.items[key] = c.main.PushBack(e)
		} else {
			c.items[key] = c.small.PushBack(e)
		}
	}
	e.value, e.prefetched = value, prefetched
	c.bytes += delta
	if !e.main {
		c.smallBytes += delta
	}
	for c.bytes > c.maxBytes {
		c.evict()
	}
}

// Remove deletes key from both the cache and its admission history.
func (c *S3FIFOCache[K]) Remove(key K) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el := c.items[key]; el != nil {
		c.drop(el)
	} else {
		c.forget(key)
	}
}

// RemoveFunc retires matching residents and their admission history.
// match runs under the cache lock and must not acquire a shard lock.
func (c *S3FIFOCache[K]) RemoveFunc(match func(K) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key := range c.ghosts {
		if match(key) {
			c.forget(key)
		}
	}
	for key, el := range c.items {
		if match(key) {
			c.drop(el)
		}
	}
}

// Len returns the number of resident entries.
func (c *S3FIFOCache[K]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

// Bytes returns the total length of resident values.
func (c *S3FIFOCache[K]) Bytes() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bytes
}

// Evictions counts entries discarded for capacity, excluding explicit removals.
func (c *S3FIFOCache[K]) Evictions() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evictions
}

func (c *S3FIFOCache[K]) evict() {
	el := c.main.Front()
	if c.smallBytes > c.smallTarget || el == nil {
		el = c.small.Front()
	}
	e := el.Value.(*s3fifoEntry[K])
	switch {
	case e.freq == 0:
		if !e.main {
			c.ghosts[e.key] = c.ghost.PushBack(e.key)
		}
		c.evictions++
		c.drop(el)
	case e.main:
		e.freq--
		c.main.MoveToBack(el)
	default:
		c.small.Remove(el)
		c.smallBytes -= int64(len(e.value))
		e.main = true
		e.freq = 0
		c.items[e.key] = c.main.PushBack(e)
	}
}

func (c *S3FIFOCache[K]) drop(el *list.Element) {
	e := el.Value.(*s3fifoEntry[K])
	if e.main {
		c.main.Remove(el)
	} else {
		c.small.Remove(el)
		c.smallBytes -= int64(len(e.value))
	}
	delete(c.items, e.key)
	c.bytes -= int64(len(e.value))
	for len(c.ghosts) > len(c.items) {
		key, _ := c.ghost.Remove(c.ghost.Front()).(K)
		delete(c.ghosts, key)
	}
}

func (c *S3FIFOCache[K]) forget(key K) bool {
	el := c.ghosts[key]
	if el == nil {
		return false
	}
	c.ghost.Remove(el)
	delete(c.ghosts, key)
	return true
}
