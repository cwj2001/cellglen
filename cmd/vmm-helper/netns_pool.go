package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const (
	defaultTeardownWorkers    = 4
	defaultTeardownQueue      = 256
	defaultWarmRefillInterval = time.Second
	defaultWarmQuietWindow    = 250 * time.Millisecond
	defaultWarmCloseWorkers   = 16
	warmPoolEnvVar            = "CELLGLEN_VMM_HELPER_WARM_POOL"

	coldRefillPauseThreshold = 12
	busyRefillMaxAttempts    = 16
)

type teardownJob struct {
	slot   int
	detach func() error
	link   func() error
	onDone func(error)
	done   chan struct{}
}

// One queue spans all daemon authorities. Workers never take a slot lock:
// the next owner may already hold it while waiting for deletion to finish.
type asyncTeardown struct {
	mu       sync.Mutex
	inFlight map[int]chan struct{}
	queue    chan teardownJob
	closed   bool

	wg        sync.WaitGroup
	closeOnce sync.Once
	closeDone chan struct{}
}

func newAsyncTeardown(workers, queueSize int) *asyncTeardown {
	t := &asyncTeardown{
		inFlight:  make(map[int]chan struct{}),
		queue:     make(chan teardownJob, queueSize),
		closeDone: make(chan struct{}),
	}
	for range workers {
		t.wg.Go(func() {
			for first := range t.queue {
				// Drop the namespace pins together so cleanup_net can reap
				// peer veths in bulk before we check for stragglers.
				batch := [32]teardownJob{first}
				detachErrs := [len(batch)]error{first.detach()}
				n := 1
			drain:
				for n < len(batch) {
					select {
					case job, ok := <-t.queue:
						if !ok {
							break drain
						}
						detachErrs[n] = job.detach()
						batch[n] = job
						n++
					default:
						break drain
					}
				}
				for i, job := range batch[:n] {
					_ = t.finish(job, detachErrs[i])
				}
			}
		})
	}
	return t
}

func (t *asyncTeardown) Enqueue(slot int, detach, link func() error, onDone func(error)) error {
	job := teardownJob{slot: slot, detach: detach, link: link, onDone: onDone}
	if t == nil {
		return t.run(job)
	}
	t.mu.Lock()
	for prev := t.inFlight[slot]; prev != nil; prev = t.inFlight[slot] {
		t.mu.Unlock()
		<-prev
		t.mu.Lock()
	}
	if t.closed {
		t.mu.Unlock()
		return t.run(job)
	}
	job.done = make(chan struct{})
	t.inFlight[slot] = job.done
	select {
	case t.queue <- job:
		t.mu.Unlock()
		return nil
	default:
		// Backpressure: do the work here, still tracked by WaitSlot and Close.
		t.wg.Add(1)
		t.mu.Unlock()
		defer t.wg.Done()
		return t.run(job)
	}
}

func (t *asyncTeardown) run(job teardownJob) error {
	return t.finish(job, job.detach())
}

func (t *asyncTeardown) finish(job teardownJob, err error) error {
	if job.link != nil {
		if linkErr := job.link(); linkErr != nil {
			err = errors.Join(err, linkErr)
		}
	}
	if job.done != nil {
		t.finishSlot(job.slot, job.done)
	}
	if job.onDone != nil {
		job.onDone(err)
	}
	return err
}

func (t *asyncTeardown) finishSlot(slot int, done chan struct{}) {
	t.mu.Lock()
	delete(t.inFlight, slot)
	close(done)
	t.mu.Unlock()
}

func (t *asyncTeardown) WaitSlot(slot int) {
	if t == nil {
		return
	}
	for {
		t.mu.Lock()
		done := t.inFlight[slot]
		t.mu.Unlock()
		if done == nil {
			return
		}
		<-done
	}
}

func (t *asyncTeardown) IsInFlight(slot int) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.inFlight[slot] != nil
}

func (t *asyncTeardown) Close(timeout time.Duration) {
	if t == nil {
		return
	}
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		close(t.queue)
		t.mu.Unlock()
		go func() {
			t.wg.Wait()
			close(t.closeDone)
		}()
	})
	if timeout <= 0 {
		<-t.closeDone
		return
	}
	select {
	case <-t.closeDone:
	case <-time.After(timeout):
	}
}

func warmPoolWatermark(cfg firecracker.JailConfig) int {
	if cfg.Slots <= 0 {
		return 0
	}
	if raw := os.Getenv(warmPoolEnvVar); raw != "" {
		if v, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && v >= 0 {
			return min(v, cfg.Slots/2)
		}
		// Preserve the legacy default for malformed emergency overrides.
	} else if cfg.WarmPool != nil {
		return min(*cfg.WarmPool, cfg.Slots/2)
	}
	return min(256, cfg.Slots/2)
}

type warmEntry struct {
	slot  int
	nsDev uint64
	nsIno uint64
}

const noWarmPoolGeneration = 1

var warmPoolGeneration atomic.Uint64
var seedWarmPoolGeneration = sync.OnceFunc(func() {
	// Opaque across helper restarts; distinct for each pool in this process.
	var seed [8]byte
	rand.Read(seed[:])
	warmPoolGeneration.Store(binary.LittleEndian.Uint64(seed[:]))
})

func nextWarmPoolGeneration() uint64 {
	seedWarmPoolGeneration()
	for {
		if g := warmPoolGeneration.Add(1); g > noWarmPoolGeneration {
			return g
		}
	}
}

type preparedNetSlots struct {
	Generation uint64 `json:"generation"`
	Slots      []int  `json:"slots"`
}

// Only fresh, never-claimed namespaces belong here. Claim permanently
// transfers ownership to up; down always destroys the network.
type netnsPool struct {
	h            *authority
	generation   uint64
	lockPolicy   func() (io.Closer, error)
	watermark    int
	lowWatermark uint64
	interval     time.Duration
	quietWindow  time.Duration
	epoch        time.Time
	activeUp     atomic.Int32
	lastUpDone   atomic.Int64
	lastSlot     atomic.Int64
	depth        atomic.Uint64
	wake         chan struct{}
	stop         chan struct{}
	refillDone   chan struct{}

	mu        sync.Mutex
	warm      map[int]warmEntry
	started   bool
	closed    bool
	closeOnce sync.Once
	drained   atomic.Bool
}

func newNetnsPool(h *authority, lockPolicy func() (io.Closer, error), watermark int, interval time.Duration) *netnsPool {
	if interval <= 0 {
		interval = defaultWarmRefillInterval
	}
	return &netnsPool{
		h: h, generation: nextWarmPoolGeneration(), lockPolicy: lockPolicy, watermark: watermark, interval: interval,
		lowWatermark: uint64(max(1, watermark/2)), quietWindow: defaultWarmQuietWindow, epoch: time.Now(),
		wake: make(chan struct{}, 1), stop: make(chan struct{}), refillDone: make(chan struct{}),
		warm: make(map[int]warmEntry),
	}
}

func (p *netnsPool) Start() {
	if p == nil || p.watermark <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.started {
		return
	}
	p.started = true
	go p.refillLoop()
}

func (p *netnsPool) Notify() {
	if p == nil {
		return
	}
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Zero is reserved for a pool that has not completed any net-up yet.
func (p *netnsPool) monoMark() int64 { return time.Since(p.epoch).Nanoseconds() + 1 }

func (p *netnsPool) BeginUp(slot int) func() {
	if p == nil {
		return func() {}
	}
	if slot > 0 {
		p.lastSlot.Store(int64(slot))
	}
	p.activeUp.Add(1)
	return sync.OnceFunc(func() {
		p.lastUpDone.Store(p.monoMark())
		if rem := p.activeUp.Add(-1); rem == 0 || (rem < coldRefillPauseThreshold && p.depth.Load() < p.lowWatermark) {
			p.Notify()
		}
	})
}

func (p *netnsPool) quietRemaining() (wait time.Duration, busy bool) {
	if p.quietWindow <= 0 {
		return 0, false
	}
	if p.activeUp.Load() > 0 {
		return 0, true
	}
	last := p.lastUpDone.Load()
	if last == 0 {
		return 0, false
	}
	elapsed := time.Duration(p.monoMark() - last)
	if elapsed < p.quietWindow {
		return p.quietWindow - elapsed, true
	}
	return 0, false
}

func (p *netnsPool) canRefillNow() (wait time.Duration, allow bool) {
	if p.depth.Load() >= p.lowWatermark {
		wait, busy := p.quietRemaining()
		return wait, !busy
	}
	return 0, p.activeUp.Load() < coldRefillPauseThreshold
}

func (p *netnsPool) Claim(slot int) (warmEntry, bool) {
	if p == nil {
		return warmEntry{}, false
	}
	if slot > 0 {
		p.lastSlot.Store(int64(slot))
	}
	p.mu.Lock()
	entry, ok := p.warm[slot]
	if ok {
		delete(p.warm, slot)
		p.depth.Store(uint64(len(p.warm)))
	}
	wake := ok && !p.closed
	p.mu.Unlock()
	if wake {
		active := p.activeUp.Load()
		if active == 0 || (active < coldRefillPauseThreshold && p.depth.Load() < p.lowWatermark) {
			p.Notify()
		}
	}
	return entry, ok
}

// preparedSlots copies only hints, never reserves a slot or transfers custody.
func (p *netnsPool) preparedSlots() preparedNetSlots {
	view := preparedNetSlots{Generation: noWarmPoolGeneration, Slots: []int{}}
	if p == nil {
		return view
	}
	p.mu.Lock()
	view.Generation = p.generation
	if !p.closed && len(p.warm) != 0 {
		view.Slots = make([]int, 0, len(p.warm))
		for slot := range p.warm {
			view.Slots = append(view.Slots, slot)
		}
	}
	p.mu.Unlock()
	slices.Sort(view.Slots)
	return view
}

func (p *netnsPool) IsDrained() bool { return p == nil || p.drained.Load() }

func (p *netnsPool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.warm)
}

func (p *netnsPool) hasWarm(n int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.warm[n]
	return ok
}

func (p *netnsPool) isStopped() bool {
	select {
	case <-p.stop:
		return true
	default:
		return false
	}
}

func (p *netnsPool) refillLoop() {
	defer close(p.refillDone)
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	var quietTimer *time.Timer
	var quietCh <-chan time.Time
	stopQuiet := func() {
		if quietTimer != nil {
			quietTimer.Stop()
			quietTimer, quietCh = nil, nil
		}
	}
	defer stopQuiet()
	for {
		stopQuiet()
		if wait := p.refillOnce(); wait > 0 {
			quietTimer = time.NewTimer(wait)
			quietCh = quietTimer.C
		}
		select {
		case <-p.stop:
			return
		case <-p.wake:
		case <-quietCh:
		case <-ticker.C:
		}
	}
}

func (h *authority) occupiedSlots() (map[int]bool, error) {
	entries, err := h.slotEntries()
	if err != nil {
		return nil, err
	}
	occupied := make(map[int]bool)
	for _, entry := range entries {
		if name, ok := strings.CutSuffix(entry.Name(), ".json"); ok {
			n, err := strconv.Atoi(name)
			if err != nil {
				return nil, err
			}
			occupied[n] = true
		}
	}
	return occupied, nil
}

func (h *authority) slotStateAbsent(n int) bool {
	var st unix.Stat_t
	return unix.Fstatat(int(h.slots.Fd()), stateName(n), &st, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT
}

func (p *netnsPool) refillOnce() time.Duration {
	deficit := p.watermark - int(p.depth.Load())
	if p.isStopped() || deficit <= 0 {
		return 0
	}
	if wait, allow := p.canRefillNow(); !allow {
		return wait
	}
	// The upper half is available to no-NIC runs. Never stage a TAP
	// there for a UID that could be assigned without claiming this pool.
	total := p.h.config.Slots / 2
	if total <= 0 {
		return 0
	}
	occupied, err := p.h.occupiedSlots()
	if err != nil {
		return 0
	}
	prevSlot := p.lastSlot.Load()
	start := int(prevSlot)%total + 1
	busyBudget := min(busyRefillMaxAttempts, deficit)
	for offset := range total {
		if p.isStopped() || int(p.depth.Load()) >= p.watermark {
			return 0
		}
		n := ((start - 1 + offset) % total) + 1
		if occupied[n] || p.hasWarm(n) || p.h.teardown.IsInFlight(n) {
			continue
		}
		if wait, allow := p.canRefillNow(); !allow {
			return wait
		}
		if p.activeUp.Load() > 0 {
			busyBudget--
		}
		_, stopPass := p.warmOne(n)
		if busyBudget == 0 {
			// Resume past misses unless a foreground request moved the cursor.
			p.lastSlot.CompareAndSwap(prevSlot, int64(n))
			return 0
		}
		if stopPass {
			return 0
		}
	}
	return 0
}

func (p *netnsPool) warmOne(n int) (warmed, stopPass bool) {
	policyLock, err := p.lockPolicy()
	if err != nil {
		return false, true
	}
	defer policyLock.Close()
	unlock, ok, err := p.h.tryLockSlot(n)
	if err != nil || !ok {
		return false, false
	}
	defer unlock()
	if p.isStopped() {
		return false, true
	}
	// The directory scan was only a hint. Check custody under the slot lock.
	if p.h.teardown.IsInFlight(n) || !p.h.slotStateAbsent(n) || p.hasWarm(n) {
		return false, false
	}
	if present, err := p.h.netnsExists(n); err != nil || present {
		return false, err != nil
	}
	if present, err := p.h.vethExists(n); err != nil || present {
		return false, err != nil
	}
	dev, ino, err := p.h.createBlankSlotNet(n)
	if err != nil {
		return false, true
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = p.h.destroySlotNet(n)
		return false, true
	}
	p.warm[n] = warmEntry{slot: n, nsDev: dev, nsIno: ino}
	p.depth.Store(uint64(len(p.warm)))
	p.mu.Unlock()
	return true, false
}

func (p *netnsPool) Close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		defer p.drained.Store(true)
		p.mu.Lock()
		p.closed = true
		started := p.started
		close(p.stop)
		p.mu.Unlock()
		if started {
			<-p.refillDone
		}

		// Snapshot keys only: an up already holding a slot lock must still
		// be able to claim its entry before we acquire that same lock.
		p.mu.Lock()
		slots := make([]int, 0, len(p.warm))
		for n := range p.warm {
			slots = append(slots, n)
		}
		p.mu.Unlock()
		switch len(slots) {
		case 0:
			return
		case 1:
			p.closeSlot(slots[0])
		default:
			var workers sync.WaitGroup
			jobs := make(chan int)
			for range min(defaultWarmCloseWorkers, len(slots)) {
				workers.Go(func() {
					for n := range jobs {
						p.closeSlot(n)
					}
				})
			}
			for _, n := range slots {
				jobs <- n
			}
			close(jobs)
			workers.Wait()
		}
	})
}

func (p *netnsPool) closeSlot(n int) {
	unlock, err := p.h.lockSlot(n)
	entry, ok := p.Claim(n)
	if err != nil {
		return
	}
	defer unlock()
	if !ok || !p.h.slotStateAbsent(n) {
		return
	}
	dev, ino, err := p.h.netnsIdentity(n)
	if err == nil && ino != 0 && dev == entry.nsDev && ino == entry.nsIno {
		_ = p.h.destroySlotNet(n)
	}
}
