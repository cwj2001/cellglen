//go:build linux

package worker

import (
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
)

var fcNodeSharedChunks = NewSharedChunkCache(fcDefaultSharedChunkCacheBytes)

func (f *Firecracker) sharedChunkCache() *SharedChunkCache {
	if f.SharedChunkCache != nil {
		return f.SharedChunkCache
	}
	return fcNodeSharedChunks
}

// SharedChunkKey identifies a verified stream and an entry in its guest-sorted
// index. Multiple dirty runs can occupy the same 64 KiB window.
type SharedChunkKey struct {
	CompressedSHA256 [32]byte
	ChunkIdx         uint32
}

// SharedChunkCache shares immutable, verified chunks across the node.
// Shards coalesce loads; only the S3-FIFO owns resident entries. Always
// acquire a shard before the cache, never the other way around.
type SharedChunkCache struct {
	maxBytes     int64
	s3           *S3FIFOCache[SharedChunkKey]
	shards       [fcSharedChunkShards]fcSharedShard
	hits, misses atomic.Uint64
}

type fcSharedShard struct {
	mu       sync.Mutex
	inflight map[SharedChunkKey]*fcSharedFlight
}

type fcSharedFlight struct {
	// Closing ready publishes the result even if evicted before waiters run.
	ready      chan struct{}
	data       []byte
	err        error
	prefetched atomic.Bool
}

// NewSharedChunkCache returns an empty cache. Nonpositive limits bypass
// caching entirely, including speculative loads.
func NewSharedChunkCache(maxBytes int64) *SharedChunkCache {
	return &SharedChunkCache{maxBytes: max(0, maxBytes), s3: NewS3FIFOCache[SharedChunkKey](maxBytes)}
}

func (c *SharedChunkCache) Bytes() int64      { return c.s3.Bytes() }
func (c *SharedChunkCache) Entries() int      { return c.s3.Len() }
func (c *SharedChunkCache) Hits() uint64      { return c.hits.Load() }
func (c *SharedChunkCache) Misses() uint64    { return c.misses.Load() }
func (c *SharedChunkCache) Evictions() uint64 { return c.s3.Evictions() }

func (c *SharedChunkCache) shard(key SharedChunkKey) *fcSharedShard {
	return &c.shards[(uint32(key.CompressedSHA256[0])^key.ChunkIdx)&(fcSharedChunkShards-1)]
}

// EvictStream discards resident chunks without interfering with live readers.
func (c *SharedChunkCache) EvictStream(digest [32]byte) {
	c.s3.RemoveFunc(func(k SharedChunkKey) bool { return k.CompressedSHA256 == digest })
}

// Prepopulate transfers immutable, verified decoded zstd bytes from an encode.
// These are demand-ready, not speculative prefetches.
func (c *SharedChunkCache) Prepopulate(digest [32]byte, chunkIdx uint32, raw []byte) {
	if len(raw) == 0 || int64(len(raw)) > c.maxBytes {
		return
	}
	key := SharedChunkKey{CompressedSHA256: digest, ChunkIdx: chunkIdx}
	s := c.shard(key)
	s.mu.Lock()
	c.s3.addWithPrefetch(key, raw, &atomic.Bool{})
	s.mu.Unlock()
}

// tryGet borrows immutable resident bytes without joining or starting a flight.
func (c *SharedChunkCache) tryGet(key SharedChunkKey, b *fcChunkPager) ([]byte, bool) {
	data, prefetched, ok := c.s3.getWithPrefetch(key)
	if ok {
		c.recordHit(b, false, prefetched)
	}
	return data, ok
}

func (c *SharedChunkCache) recordHit(b *fcChunkPager, prefetch bool, prefetched *atomic.Bool) {
	c.hits.Add(1)
	b.stats.sharedHits.Add(1)
	if !prefetch && prefetched.CompareAndSwap(true, false) {
		b.stats.prefetchHits.Add(1)
	}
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
		data, prefetched, ok := c.s3.getWithPrefetch(key)
		if ok {
			s.mu.Unlock()
		} else if flight := s.inflight[key]; flight != nil {
			s.mu.Unlock()
			select {
			case <-stop:
				return nil, os.ErrClosed
			case <-flight.ready:
			}
			if errors.Is(flight.err, os.ErrClosed) {
				continue // retry with our descriptor, not the leader's
			}
			if flight.err != nil {
				return nil, flight.err
			}
			data, prefetched = flight.data, &flight.prefetched
		} else {
			if prefetch && (b.demandInFlight.Load() > 0 || firecracker.UFFDDemandActive()) {
				s.mu.Unlock()
				continue
			}
			if s.inflight == nil {
				s.inflight = make(map[SharedChunkKey]*fcSharedFlight)
			}
			flight := &fcSharedFlight{ready: make(chan struct{})}
			s.inflight[key] = flight
			s.mu.Unlock()

			c.misses.Add(1)
			b.stats.sharedMisses.Add(1)
			data, err := read()
			keep := err == nil && int64(len(data)) <= c.maxBytes
			s.mu.Lock()
			flight.data, flight.err = data, err
			if keep {
				flight.prefetched.Store(prefetch)
				c.s3.addWithPrefetch(key, data, &flight.prefetched)
			}
			delete(s.inflight, key)
			close(flight.ready)
			s.mu.Unlock()
			if prefetch && keep {
				b.stats.prefetched.Add(1)
			}
			return data, err
		}
		c.recordHit(b, prefetch, prefetched)
		return data, nil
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
