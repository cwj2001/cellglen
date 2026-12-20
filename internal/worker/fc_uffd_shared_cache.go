//go:build linux

package worker

import (
	"container/list"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const (
	fcDefaultSharedChunkCacheBytes = 64 << 20
	fcSharedChunkShards            = 64
	fcMaxUFFDDiffLayers            = 4
)

var fcNodeSharedChunks = NewSharedChunkCache(fcDefaultSharedChunkCacheBytes)

// SharedChunkKey identifies a verified stream and an entry in its guest-sorted
// index. Multiple dirty runs can occupy the same 64 KiB window.
type SharedChunkKey struct {
	CompressedSHA256 [32]byte
	ChunkIdx         uint32
}

// SharedChunkCache is a node-wide LRU of immutable, verified chunks. Lookups
// and in-flight loads are sharded. Only admission serializes across shards,
// so a small or skewed workload can use the entire byte budget.
type SharedChunkCache struct {
	maxBytes                int64
	shards                  [fcSharedChunkShards]fcSharedShard
	clock                   atomic.Uint64
	admit                   sync.Mutex
	bytes                   int64
	entries                 int
	hits, misses, evictions atomic.Uint64
}

type fcSharedShard struct {
	mu     sync.Mutex
	items  map[SharedChunkKey]*fcSharedChunk
	lru    list.List
	oldest atomic.Uint64 // zero when empty
}

type fcSharedChunk struct {
	key SharedChunkKey
	// Closing ready publishes data and err to waiters even if the entry
	// is evicted before they run. Neither field is ever changed again.
	ready      chan struct{}
	data       []byte
	err        error
	prefetched atomic.Bool
	element    *list.Element
	age        uint64
}

// NewSharedChunkCache returns an empty cache. Nonpositive limits bypass
// caching entirely, including speculative loads.
func NewSharedChunkCache(maxBytes int64) *SharedChunkCache {
	return &SharedChunkCache{maxBytes: max(0, maxBytes)}
}

func (c *SharedChunkCache) Bytes() int64 {
	c.admit.Lock()
	defer c.admit.Unlock()
	return c.bytes
}

func (c *SharedChunkCache) Entries() int {
	c.admit.Lock()
	defer c.admit.Unlock()
	return c.entries
}

func (c *SharedChunkCache) Hits() uint64      { return c.hits.Load() }
func (c *SharedChunkCache) Misses() uint64    { return c.misses.Load() }
func (c *SharedChunkCache) Evictions() uint64 { return c.evictions.Load() }

func (s *fcSharedShard) publishOldest() {
	var age uint64
	if tail := s.lru.Back(); tail != nil {
		age = tail.Value.(*fcSharedChunk).age
	}
	s.oldest.Store(age)
}

// Called with admit held. A concurrent hit may promote the chosen tail;
// recheck it under its shard lock rather than locking all shards on eviction.
func (c *SharedChunkCache) evictOldest() {
	for {
		var victim *fcSharedShard
		var oldest uint64
		for i := range c.shards {
			s := &c.shards[i]
			if age := s.oldest.Load(); age != 0 && (victim == nil || age < oldest) {
				victim, oldest = s, age
			}
		}
		victim.mu.Lock()
		if victim.oldest.Load() != oldest {
			victim.mu.Unlock()
			continue
		}
		entry := victim.lru.Remove(victim.lru.Back()).(*fcSharedChunk)
		delete(victim.items, entry.key)
		victim.publishOldest()
		victim.mu.Unlock()
		c.bytes -= int64(len(entry.data))
		c.entries--
		c.evictions.Add(1)
		return
	}
}

func (c *SharedChunkCache) publish(s *fcSharedShard, entry *fcSharedChunk, prefetch bool) {
	n := int64(len(entry.data))
	keep := entry.err == nil && n <= c.maxBytes
	if keep {
		c.admit.Lock()
		defer c.admit.Unlock()
		for c.bytes > c.maxBytes-n {
			c.evictOldest()
		}
	}
	s.mu.Lock()
	if keep {
		c.bytes += n
		c.entries++
		entry.prefetched.Store(prefetch)
		entry.age = c.clock.Add(1)
		entry.element = s.lru.PushFront(entry)
		s.publishOldest()
	} else {
		delete(s.items, entry.key)
	}
	close(entry.ready)
	s.mu.Unlock()
}

func (c *SharedChunkCache) shard(key SharedChunkKey) *fcSharedShard {
	return &c.shards[(uint32(key.CompressedSHA256[0])^key.ChunkIdx)&(fcSharedChunkShards-1)]
}

func (c *SharedChunkCache) resident(key SharedChunkKey) bool {
	s := c.shard(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.items[key]
	return entry != nil && entry.element != nil
}

// load borrows the same read-only slice for hits and coalesced waiters.
// Never yield a flight after claiming it: a foreground fault might be
// waiting on this very result. The preemption unit is one read + unpack.
func (c *SharedChunkCache) load(key SharedChunkKey, b *fcChunkPager, prefetch bool, read func() ([]byte, error)) ([]byte, error) {
	if c.maxBytes == 0 {
		return read()
	}
	s := c.shard(key)
	var stop <-chan struct{}
	if prefetch {
		stop = b.stop
	}
	for {
		if prefetch && !b.waitIdle() {
			return nil, os.ErrClosed
		}
		s.mu.Lock()
		entry := s.items[key]
		if entry == nil {
			if prefetch && b.demandInFlight.Load() > 0 {
				s.mu.Unlock()
				continue
			}
			if s.items == nil {
				s.items = make(map[SharedChunkKey]*fcSharedChunk)
			}
			entry = &fcSharedChunk{key: key, ready: make(chan struct{})}
			s.items[key] = entry
			s.mu.Unlock()
			c.misses.Add(1)
			b.stats.sharedMisses.Add(1)
			entry.data, entry.err = read()
			c.publish(s, entry, prefetch)
			if prefetch && entry.err == nil && int64(len(entry.data)) <= c.maxBytes {
				b.stats.prefetched.Add(1)
			}
			return entry.data, entry.err
		}
		if entry.element != nil {
			entry.age = c.clock.Add(1)
			s.lru.MoveToFront(entry.element)
			s.publishOldest()
			s.mu.Unlock()
		} else {
			s.mu.Unlock()
			select {
			case <-stop:
				return nil, os.ErrClosed
			case <-entry.ready:
			}
			if errors.Is(entry.err, os.ErrClosed) {
				continue // retry with our descriptor, not the leader's
			}
			if entry.err != nil {
				return nil, entry.err
			}
		}
		c.hits.Add(1)
		b.stats.sharedHits.Add(1)
		if !prefetch && entry.prefetched.CompareAndSwap(true, false) {
			b.stats.prefetchHits.Add(1)
		}
		return entry.data, nil
	}
}

// LayeredDiffLayer is an immutable FCSDC1 diff. Borrowed files remain the
// caller's responsibility and must outlive all branches using them.
type LayeredDiffLayer struct {
	File     *os.File
	Payload  fcHibernationPayload
	Borrowed bool
}

type fcChunkLayer struct {
	file     *os.File
	borrowed bool
	digest   [32]byte
	entries  []fcChunkEntry
	physical []uint32
}

// LayeredChunkUFFDBacking resolves newest-to-oldest diffs over snapshot.mem.
type LayeredChunkUFFDBacking struct{ fcChunkPager }

var _ firecracker.UFFDBacking = (*LayeredChunkUFFDBacking)(nil)

// NewLayeredChunkUFFDBacking takes 1..4 layers, newest first. It consumes
// base and every non-borrowed file even on failure. Pass withSharedBase()
// to keep ownership of an immutable base until the last branch closes.
func NewLayeredChunkUFFDBacking(base firecracker.UFFDBacking, layers []LayeredDiffLayer, size int64, opts ...fcChunkOption) (*LayeredChunkUFFDBacking, error) {
	b := new(LayeredChunkUFFDBacking)
	if err := b.open(base, layers, size, opts); err != nil {
		return nil, err
	}
	return b, nil
}

func withSharedBase() fcChunkOption {
	return func(b *fcChunkPager) { b.borrowBase = true }
}

// A single-layer caller may additionally pin the expected stream digest.
func withSharedChunkCache(c *SharedChunkCache, expected ...[32]byte) fcChunkOption {
	return func(b *fcChunkPager) {
		b.shared = c
		if len(expected) != 0 {
			b.expectedDigest = &expected[0]
		}
	}
}

func (b *fcChunkPager) configure(base firecracker.UFFDBacking, opts []fcChunkOption) {
	b.base = base
	b.maxCacheBytes = fcUFFDChunkCacheMaxBytes
	b.prefetchBudget = fcUFFDChunkPrefetchBytes
	for _, opt := range opts {
		opt(b)
	}
}

func (l *fcChunkLayer) readIndex(ctx context.Context, image *fcImage, p fcHibernationPayload, size int64) error {
	if p.File != "mem.diff.zst" || image.before.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("invalid Firecracker chunk overlay file")
	}
	var err error
	l.entries, err = fcReadChunkIndex(ctx, image.File, image.before.Size, p, size, &l.physical)
	if err != nil {
		return err
	}
	// Admission verified the full stream. The index digest alone covers
	// only the layout and CRC32C values, not the chunk bytes.
	_, err = hex.Decode(l.digest[:], []byte(p.CompressedSHA256))
	return err
}

func (b *fcChunkPager) open(base firecracker.UFFDBacking, layers []LayeredDiffLayer, size int64, opts []fcChunkOption) (err error) {
	b.configure(base, opts)
	defer func() {
		if err != nil {
			for _, l := range layers {
				if l.File != nil && !l.Borrowed {
					err = errors.Join(err, l.File.Close())
				}
			}
			if base != nil && !b.borrowBase {
				err = errors.Join(err, base.Close())
			}
		}
	}()
	if len(layers) < 1 || len(layers) > fcMaxUFFDDiffLayers {
		return fmt.Errorf("Firecracker UFFD requires 1 to %d diff layers, got %d", fcMaxUFFDDiffLayers, len(layers))
	}
	if base == nil || base.Size() != size || size%fcSparsePageSize != 0 {
		return errors.New("invalid Firecracker chunk overlay base or size")
	}
	b.layers = make([]fcChunkLayer, len(layers))
	for i, src := range layers {
		if src.File == nil {
			return fmt.Errorf("missing Firecracker UFFD diff layer %d", i)
		}
		image := fcImage{File: src.File}
		if err := unix.Fstat(int(src.File.Fd()), &image.before); err != nil {
			return err
		}
		layer := &b.layers[i]
		layer.file, layer.borrowed = src.File, src.Borrowed
		if err := layer.readIndex(context.Background(), &image, src.Payload, size); err != nil {
			return fmt.Errorf("Firecracker UFFD diff layer %d: %w", i, err)
		}
		if err := image.unchanged(); err != nil {
			return err
		}
	}
	if b.expectedDigest != nil && (len(b.layers) != 1 || *b.expectedDigest != b.layers[0].digest) {
		return errors.New("Firecracker UFFD shared cache digest mismatch")
	}
	b.start()
	return nil
}
