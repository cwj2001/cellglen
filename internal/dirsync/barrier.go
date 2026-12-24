// Package dirsync coalesces concurrent durability barriers on one directory.
package dirsync

import "sync"

// Barrier is scoped to a single directory. Its zero value is ready for use.
// There is at most one sync in flight and one group queued behind it.
type Barrier struct {
	mu   sync.Mutex
	busy bool
	next *group
}

type group struct {
	start, done chan struct{}
	err         error
}

// Sync must be called after publication. A caller can join only a group whose
// sync has not yet started: an in-flight fsync may already have sampled the
// directory before this caller's rename. The idle path adds no delay or channel.
func (b *Barrier) Sync(syncDir func() error) error {
	b.mu.Lock()
	g := b.next
	if g != nil {
		b.mu.Unlock()
		<-g.done
		return g.err
	}
	if b.busy {
		g = &group{start: make(chan struct{}), done: make(chan struct{})}
		b.next = g
		b.mu.Unlock()
		<-g.start
	} else {
		b.busy = true
		b.mu.Unlock()
	}

	err := syncDir()
	if g != nil {
		g.err = err
		close(g.done)
	}
	b.mu.Lock()
	if next := b.next; next != nil {
		b.next = nil
		close(next.start)
	} else {
		b.busy = false
	}
	b.mu.Unlock()
	return err
}
