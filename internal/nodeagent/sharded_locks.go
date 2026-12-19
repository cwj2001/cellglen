package nodeagent

import (
	"math/bits"
	"slices"
	"sync"
	"unsafe"
)

const (
	DefaultSandboxLockShards = 128
	// Bound the allocation to 8 MiB of shards and keep indices in uint16.
	maxSandboxLockShards = 1 << 16
)

// Space neighboring mutexes two cache lines apart, including on machines
// that prefetch adjacent lines. Bind the unlock methods once, not per lock.
type sandboxLockShard struct {
	mu              sync.RWMutex
	unlock, runlock func()
	_               [128 - unsafe.Sizeof(sync.RWMutex{}) - 2*unsafe.Sizeof(func() {})]byte
}

// ShardedSandboxLocks maps sandbox IDs to a fixed set of reader/writer locks.
// Different IDs can share a shard. Use a single Multiple call instead of
// nesting acquisitions, even for readers (a writer may be waiting).
type ShardedSandboxLocks struct {
	shards []sandboxLockShard
}

// NewShardedSandboxLocks rounds a positive shard count up to a power of two
// (at most 65536). A nonpositive count selects DefaultSandboxLockShards.
func NewShardedSandboxLocks(shards int) *ShardedSandboxLocks {
	if shards <= 0 {
		shards = DefaultSandboxLockShards
	}
	shards = 1 << bits.Len(uint(min(shards, maxSandboxLockShards)-1))
	s := &ShardedSandboxLocks{shards: make([]sandboxLockShard, shards)}
	for i := range s.shards {
		shard := &s.shards[i]
		shard.unlock, shard.runlock = shard.mu.Unlock, shard.mu.RUnlock
	}
	return s
}

func (s *ShardedSandboxLocks) Shards() int { return len(s.shards) }

// ShardIndex hashes the raw bytes of id with FNV-1a.
func (s *ShardedSandboxLocks) ShardIndex(id string) int {
	h := uint64(14695981039346656037)
	for i := range len(id) {
		h ^= uint64(id[i])
		h *= 1099511628211
	}
	return int(h & uint64(len(s.shards)-1))
}

// Lock takes the exclusive shard lock. Call the returned function exactly once.
func (s *ShardedSandboxLocks) Lock(id string) func() {
	shard := &s.shards[s.ShardIndex(id)]
	shard.mu.Lock()
	return shard.unlock
}

// RLock takes a shared shard lock. Call the returned function exactly once.
func (s *ShardedSandboxLocks) RLock(id string) func() {
	shard := &s.shards[s.ShardIndex(id)]
	shard.mu.RLock()
	return shard.runlock
}

// TryLock is the nonblocking form of Lock. On contention it returns nil, false.
func (s *ShardedSandboxLocks) TryLock(id string) (func(), bool) {
	shard := &s.shards[s.ShardIndex(id)]
	if !shard.mu.TryLock() {
		return nil, false
	}
	return shard.unlock, true
}

// TryRLock is the nonblocking form of RLock. On contention it returns nil, false.
func (s *ShardedSandboxLocks) TryRLock(id string) (func(), bool) {
	shard := &s.shards[s.ShardIndex(id)]
	if !shard.mu.TryRLock() {
		return nil, false
	}
	return shard.runlock, true
}

// LockMultiple locks each distinct shard once in ascending order. The returned
// function releases in reverse order and is safe to call more than once.
func (s *ShardedSandboxLocks) LockMultiple(ids ...string) func() {
	return s.lockMultiple(ids, false)
}

// RLockMultiple is the shared form of LockMultiple.
func (s *ShardedSandboxLocks) RLockMultiple(ids ...string) func() {
	return s.lockMultiple(ids, true)
}

// Keep the common small set inline. Return it by value so the unlock closure
// never retains a slice into the sorting scratch space or the caller's IDs.
type sandboxShardOrder struct {
	small [16]uint16
	large []uint16
	n     int
}

func (o *sandboxShardOrder) indices() []uint16 {
	if o.large != nil {
		return o.large[:o.n]
	}
	return o.small[:o.n]
}

func (s *ShardedSandboxLocks) shardOrder(ids []string) sandboxShardOrder {
	o := sandboxShardOrder{n: len(ids)}
	if o.n > len(o.small) {
		o.large = make([]uint16, o.n)
	}
	indices := o.indices()
	for i, id := range ids {
		indices[i] = uint16(s.ShardIndex(id))
	}
	slices.Sort(indices)
	o.n = len(slices.Compact(indices))
	return o
}

func (s *ShardedSandboxLocks) lockMultiple(ids []string, read bool) func() {
	switch len(ids) {
	case 0:
		return func() {}
	case 1:
		if read {
			return sync.OnceFunc(s.RLock(ids[0]))
		}
		return sync.OnceFunc(s.Lock(ids[0]))
	}
	order := s.shardOrder(ids)
	for _, i := range order.indices() {
		s.shards[i].acquire(read)
	}
	return sync.OnceFunc(func() {
		indices := order.indices()
		for i := len(indices) - 1; i >= 0; i-- {
			s.shards[indices[i]].release(read)
		}
	})
}

// LockAll takes an exclusive node-wide barrier in the same order as
// LockMultiple. Its reverse-order release is idempotent.
func (s *ShardedSandboxLocks) LockAll() func() { return s.lockAll(false) }

// RLockAll is the shared form of LockAll.
func (s *ShardedSandboxLocks) RLockAll() func() { return s.lockAll(true) }

func (s *ShardedSandboxLocks) lockAll(read bool) func() {
	for i := range s.shards {
		s.shards[i].acquire(read)
	}
	return sync.OnceFunc(func() {
		for i := len(s.shards) - 1; i >= 0; i-- {
			s.shards[i].release(read)
		}
	})
}

func (shard *sandboxLockShard) acquire(read bool) {
	if read {
		shard.mu.RLock()
	} else {
		shard.mu.Lock()
	}
}

func (shard *sandboxLockShard) release(read bool) {
	if read {
		shard.mu.RUnlock()
	} else {
		shard.mu.Unlock()
	}
}
