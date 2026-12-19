package nodeagent

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

const (
	timerWheelLevels = 3
	timerWheelBits   = 8
	timerWheelSlots  = 1 << timerWheelBits
)

// TimerWheelConfig's zero value selects a 100ms tick, three levels of 256
// slots (25.6s, 6553.6s, and about 19.4 days), and a list for longer leases.
type TimerWheelConfig struct {
	TickInterval  time.Duration
	Workers       int              // Defaults to max(4, runtime.NumCPU()).
	Now           func() time.Time // Defaults to time.Now.
	StartTime     time.Time        // Defaults to Now().
	DisableTicker bool             // Start workers but drive time only with Advance.
}

// TimerWheel is a concurrent keyed deadline scheduler. Before Start, Advance
// invokes callbacks synchronously; after Start, only the workers invoke them.
// The wheel must not be copied.
type TimerWheel struct {
	mu         sync.Mutex
	levels     [timerWheelLevels][timerWheelSlots]timerBucket
	overflow   timerBucket
	active     map[string]*timerEntry // Includes queued timers until claimed.
	generation uint64
	origin     time.Time
	current    time.Time
	tick       int64
	interval   time.Duration
	now        func() time.Time

	workers       int
	disableTicker bool
	cancel        context.CancelFunc // Non-nil once started.
	stopped       bool
	wg            sync.WaitGroup

	// When both locks are needed, acquire mu before dispatchMu. Consumers
	// release dispatchMu before claiming a generation under mu.
	dispatchMu sync.Mutex
	available  *sync.Cond
	ready      timerBucket
	closing    bool
}

type timerEntry struct {
	key        string
	deadline   time.Time
	tick       int64
	callback   func()
	generation atomic.Uint64 // A nonzero ticket while active; zero once retired.
	bucket     *timerBucket
	prev, next *timerEntry
}

// The same intrusive links serve the wheel, overflow and dispatch queues.
// Wheel lists are protected by mu; published queues by dispatchMu.
type timerBucket struct {
	first, last *timerEntry
	n           int
	queued      bool
}

func (b *timerBucket) push(e *timerEntry) {
	e.bucket = b
	e.prev = b.last
	if b.last == nil {
		b.first = e
	} else {
		b.last.next = e
	}
	b.last = e
	b.n++
}

// Only mu changes e.bucket. In particular a worker popping a ticket leaves
// the queue identity intact until it can claim the ticket or lose to Cancel.
func (b *timerBucket) remove(e *timerEntry) {
	if e.prev == nil {
		b.first = e.next
	} else {
		e.prev.next = e.next
	}
	if e.next == nil {
		b.last = e.prev
	} else {
		e.next.prev = e.prev
	}
	e.prev, e.next = nil, nil
	b.n--
}

// NewTimerWheel creates a virtual wheel without starting any goroutines.
func NewTimerWheel(cfg TimerWheelConfig) *TimerWheel {
	if cfg.TickInterval <= 0 {
		cfg.TickInterval = 100 * time.Millisecond
	}
	if cfg.Workers <= 0 {
		cfg.Workers = max(4, runtime.NumCPU())
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.StartTime.IsZero() {
		cfg.StartTime = cfg.Now()
	}
	w := &TimerWheel{
		active:        make(map[string]*timerEntry),
		origin:        cfg.StartTime,
		current:       cfg.StartTime,
		interval:      cfg.TickInterval,
		now:           cfg.Now,
		workers:       cfg.Workers,
		disableTicker: cfg.DisableTicker,
		ready:         timerBucket{queued: true},
	}
	w.available = sync.NewCond(&w.dispatchMu)
	return w
}

// Schedule replaces any unclaimed timer for key. Empty keys and nil callbacks
// are ignored. Deadlines at or before the current time become due on the next
// Advance (the next tick when running), never inline in Schedule.
func (w *TimerWheel) Schedule(key string, deadline time.Time, callback func()) {
	if key == "" || callback == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	e := w.active[key]
	if e == nil {
		e = &timerEntry{key: key}
		w.active[key] = e
	} else {
		w.unlink(e)
	}
	e.callback = callback
	w.arm(e, deadline)
}

// Reschedule preserves the callback but replaces the deadline and generation,
// even if the old generation is queued. Past deadlines work as in Schedule.
func (w *TimerWheel) Reschedule(key string, deadline time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	e := w.active[key]
	if e == nil || w.stopped {
		return false
	}
	w.unlink(e)
	w.arm(e, deadline)
	return true
}

// Cancel succeeds exactly when the timer is still scheduled or queued and
// no worker has claimed its callback.
func (w *TimerWheel) Cancel(key string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	e := w.active[key]
	if e == nil {
		return false
	}
	w.unlink(e)
	e.generation.Store(0)
	delete(w.active, key)
	return true
}

// Len includes queued callbacks that can still be canceled, but not running ones.
func (w *TimerWheel) Len() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.active)
}

func (w *TimerWheel) unlink(e *timerEntry) {
	b := e.bucket
	if b.queued {
		w.dispatchMu.Lock()
		defer w.dispatchMu.Unlock()
		if e.prev == nil && b.first != e {
			// Already popped. Changing the generation under mu invalidates
			// the consumer's snapshot before it can claim this callback.
			return
		}
	}
	b.remove(e)
}

func (w *TimerWheel) arm(e *timerEntry, deadline time.Time) {
	w.generation++
	e.generation.Store(w.generation)
	e.deadline = deadline
	e.tick = max(w.tick, int64(deadline.Sub(w.origin)/w.interval))
	w.bucket(e.tick).push(e)
}

// Distance selects the level; the corresponding byte of the absolute tick
// selects its slot. No duration multiplication is needed for large intervals.
func (w *TimerWheel) bucket(tick int64) *timerBucket {
	distance := tick - w.tick
	for level := range w.levels {
		if distance < timerWheelSlots {
			return &w.levels[level][tick&(timerWheelSlots-1)]
		}
		distance >>= timerWheelBits
		tick >>= timerWheelBits
	}
	return &w.overflow
}

// Advance moves time forward and returns the number of expirations collected,
// including any subsequently canceled before dispatch. Equal times are useful
// for newly scheduled, already-due timers. Backward advances do nothing.
func (w *TimerWheel) Advance(now time.Time) int {
	w.mu.Lock()
	if w.stopped || now.Before(w.current) {
		w.mu.Unlock()
		return 0
	}
	old := w.tick
	w.current = now
	w.tick = int64(now.Sub(w.origin) / w.interval)

	// Visit the old fine slot too: its sub-tick deadlines may have become
	// due. Higher levels need only the coarse boundaries crossed. Sweeping
	// fine to coarse lets us demote directly relative to the final time,
	// without revisiting a moved entry, even after many full revolutions.
	var due *timerBucket
	for level := range w.levels {
		shift := level * timerWheelBits
		first, last := old>>shift, w.tick>>shift
		if level != 0 {
			first++
		}
		for offset := range min(last-first, timerWheelSlots-1) + 1 {
			b := &w.levels[level][(first+offset)&(timerWheelSlots-1)]
			due = w.sweep(b, due)
		}
	}
	const coarseShift = (timerWheelLevels - 1) * timerWheelBits
	if old>>coarseShift != w.tick>>coarseShift {
		due = w.sweep(&w.overflow, due)
	}
	if due == nil {
		w.mu.Unlock()
		return 0
	}
	n := due.n
	if w.cancel != nil {
		w.enqueue(due)
		w.mu.Unlock()
	} else {
		w.mu.Unlock()
		w.dispatch(due)
	}
	return n
}

func (w *TimerWheel) sweep(b, due *timerBucket) *timerBucket {
	for e := b.first; e != nil; {
		next := e.next
		if !e.deadline.After(w.current) {
			if due == nil {
				due = &timerBucket{queued: true}
			}
			b.remove(e)
			due.push(e)
			if w.cancel != nil {
				// The batch will be spliced into ready before releasing mu.
				e.bucket = &w.ready
			}
		} else if dst := w.bucket(e.tick); dst != b {
			b.remove(e)
			dst.push(e)
		}
		e = next
	}
	return due
}

// Splice an entire batch in O(1) without waiting for a free worker. There is
// at most one linked entry per active key, even under repeated lease churn.
func (w *TimerWheel) enqueue(batch *timerBucket) {
	w.dispatchMu.Lock()
	if w.ready.last == nil {
		w.ready.first = batch.first
	} else {
		w.ready.last.next = batch.first
		batch.first.prev = w.ready.last
	}
	w.ready.last = batch.last
	w.ready.n += batch.n
	for range min(w.workers, batch.n) {
		w.available.Signal()
	}
	w.dispatchMu.Unlock()
}

// Workers share the ready queue. Each synchronous Advance instead drains its
// own private batch, with the same cancellation and generation guarantees.
func (w *TimerWheel) dispatch(queue *timerBucket) {
	for {
		w.dispatchMu.Lock()
		for queue.first == nil && queue == &w.ready && !w.closing {
			w.available.Wait()
		}
		e := queue.first
		if e == nil {
			w.dispatchMu.Unlock()
			return
		}
		generation := e.generation.Load()
		queue.remove(e)
		w.dispatchMu.Unlock()

		// Claim and removal from active are one transition with respect to
		// Schedule, Reschedule, Cancel and Len. A popped entry may by now
		// have been reused for another deadline, even in the same queue.
		w.mu.Lock()
		if !e.generation.CompareAndSwap(generation, 0) {
			w.mu.Unlock()
			continue
		}
		delete(w.active, e.key)
		callback := e.callback
		w.mu.Unlock()
		callback()
	}
}

// Start starts the bounded pool and optional wall ticker once. Canceling ctx
// initiates the same shutdown as Stop; call Stop to wait for completion.
func (w *TimerWheel) Start(ctx context.Context) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cancel != nil || w.stopped {
		return
	}
	ctx, w.cancel = context.WithCancel(ctx)
	for range w.workers {
		w.wg.Go(func() { w.dispatch(&w.ready) })
	}
	w.wg.Go(func() {
		var ticks <-chan time.Time
		if !w.disableTicker {
			ticker := time.NewTicker(w.interval)
			defer ticker.Stop()
			ticks = ticker.C
		}
		for {
			select {
			case <-ctx.Done():
				w.shutdown()
				return
			case <-ticks:
				w.Advance(w.now())
			}
		}
	})
}

// Stop permanently closes the wheel, discards future timers and waits for
// workers to drain accepted callbacks. It is safe before Start or repeatedly.
// A worker callback must not wait for its own completion by calling Stop.
func (w *TimerWheel) Stop() {
	w.shutdown()
	w.wg.Wait()
}

func (w *TimerWheel) shutdown() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	w.stopped = true
	for key, e := range w.active {
		if !e.bucket.queued {
			e.bucket.remove(e)
			delete(w.active, key)
		}
	}
	if w.cancel != nil {
		w.cancel()
		w.dispatchMu.Lock()
		w.closing = true
		w.available.Broadcast()
		w.dispatchMu.Unlock()
	}
}
