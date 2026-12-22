package observability

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// batchQueue owns one writer. At most queueSize waiting values and one batch
// are retained, even if the writer never makes progress. Only Close takes the
// exclusive lock, and never holds it over a write or while waiting for a drain.
type batchQueue[T any] struct {
	mu       sync.RWMutex
	queue    chan T        // nil when admission has stopped
	rejected atomic.Uint64 // admission only (the existing event sink contract)
	dropped  atomic.Uint64 // invalid samples, failed delivery and canceled writes
	cancel   context.CancelFunc
	done     chan struct{}
	err      error // published by closing done
}

func newBatchQueue[T any](queueSize, batchSize int, interval time.Duration, write func(context.Context, []T) error, closeBackend func() error) *batchQueue[T] {
	ctx, cancel := context.WithCancel(context.Background())
	queue := make(chan T, queueSize)
	q := &batchQueue[T]{queue: queue, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(q.done)
		defer cancel()
		q.run(ctx, queue, batchSize, interval, write)
		if closeBackend != nil {
			q.err = closeBackend()
		}
	}()
	return q
}

func (q *batchQueue[T]) DroppedCount() uint64 { return q.rejected.Load() + q.dropped.Load() }

func (q *batchQueue[T]) offer(v T) bool { return q.offerPrepared(func() T { return v }) }

// Delay copying mutable caller data until there is room. Another producer
// may still win the last slot; never wait for the consumer or for Close.
func (q *batchQueue[T]) offerPrepared(prepare func() T) bool {
	if q.mu.TryRLock() {
		defer q.mu.RUnlock()
		if len(q.queue) < cap(q.queue) {
			select {
			case q.queue <- prepare():
				return true
			default:
			}
		}
	}
	q.rejected.Add(1)
	return false
}

func (q *batchQueue[T]) run(ctx context.Context, queue <-chan T, size int, interval time.Duration, write func(context.Context, []T) error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	batch := make([]T, 0, size)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := write(ctx, batch); err != nil {
			q.dropped.Add(uint64(len(batch)))
		}
		clear(batch)
		batch = batch[:0]
	}
	for ctx.Err() == nil {
		select {
		case v, ok := <-queue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, v)
			if len(batch) == size {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
	// Cancellation is only possible once Close has stopped all producers.
	q.dropped.Add(uint64(len(queue) + len(batch)))
}

func (q *batchQueue[T]) Close(ctx context.Context) error {
	select {
	case <-q.done:
		return q.err
	default:
	}
	q.mu.Lock()
	if q.queue != nil {
		close(q.queue)
		q.queue = nil
	}
	q.mu.Unlock()
	select {
	case <-q.done:
		return q.err
	case <-ctx.Done():
		q.cancel()
		return ctx.Err()
	}
}
