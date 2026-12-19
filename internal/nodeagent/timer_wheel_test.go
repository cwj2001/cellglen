package nodeagent

import (
	"context"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const wheelTestDay = 24 * time.Hour

// Deliberately not aligned to a wall-clock tick.
var wheelTestStart = time.Unix(1700000000, 987654321)

func TestTimerWheelDeterministicHierarchy(t *testing.T) {
	start := wheelTestStart
	w := NewTimerWheel(TimerWheelConfig{Now: func() time.Time { return start }})
	deadlines := []time.Duration{
		time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 150 * time.Millisecond,
		25500 * time.Millisecond, 25600 * time.Millisecond, time.Minute, 30 * time.Minute, 109 * time.Minute,
		6553600 * time.Millisecond, 2 * time.Hour, wheelTestDay, 19 * wheelTestDay,
		(1 << 24) * 100 * time.Millisecond, 20 * wheelTestDay, 30 * wheelTestDay, 45 * wheelTestDay,
	}
	var fired []time.Duration
	for _, d := range deadlines {
		w.Schedule(d.String(), start.Add(d), func() { fired = append(fired, d) })
	}
	for i, d := range deadlines {
		if n := w.Advance(start.Add(d - time.Millisecond)); n != 0 || len(fired) != i {
			t.Fatalf("early expiration before %v: dispatched %d, fired %v", d, n, fired)
		}
		if n := w.Advance(start.Add(d)); n != 1 || len(fired) != i+1 || fired[i] != d {
			t.Fatalf("at %v: dispatched %d, fired %v", d, n, fired)
		}
		if got := w.Len(); got != len(deadlines)-i-1 {
			t.Fatalf("at %v: %d timers left", d, got)
		}
	}

	t.Run("incremental across wraps", func(t *testing.T) {
		const tick = time.Millisecond
		w := NewTimerWheel(TimerWheelConfig{StartTime: start, TickInterval: tick})
		// Begin near the end of both fine levels. A distance of 65535
		// ticks then hashes to the current L1 index, one revolution away.
		base := start.Add(65535*tick + tick/2)
		w.Advance(base)
		var fired []int
		for _, at := range []int{1, 255, 256, 257, 65535, 65536, 65537} {
			w.Schedule(strconv.Itoa(at), base.Add(time.Duration(at)*tick), func() { fired = append(fired, at) })
		}
		for i := range 65538 {
			before := len(fired)
			if n := w.Advance(base.Add(time.Duration(i) * tick)); n != 0 {
				if n != 1 || len(fired) != before+1 || fired[before] != i {
					t.Fatalf("tick %d: dispatched %d, fired %v", i, n, fired)
				}
			}
		}
		if len(fired) != 7 || w.Len() != 0 {
			t.Fatalf("lost timer across wrap: %v", fired)
		}
	})

	t.Run("overflow cascading through all levels", func(t *testing.T) {
		const tick = 100 * time.Millisecond
		const top = (1 << 24) + (140 << 16)
		const middle = top + (33 << 8)
		const fine = middle + 37
		w := NewTimerWheel(TimerWheelConfig{StartTime: start})
		deadline := start.Add(fine*tick + 7*time.Millisecond)
		called := 0
		w.Schedule("retention", deadline, func() { called++ })
		for _, step := range []struct {
			ticks int
			want  *timerBucket
		}{
			{0, &w.overflow}, {141 << 16, &w.levels[2][140]},
			{top, &w.levels[1][33]}, {middle, &w.levels[0][37]}, {fine, &w.levels[0][37]},
		} {
			if n := w.Advance(start.Add(time.Duration(step.ticks) * tick)); n != 0 || called != 0 || w.Len() != 1 {
				t.Fatalf("retention expired at tick %d", step.ticks)
			}
			if w.active["retention"].bucket != step.want {
				t.Fatalf("retention did not cascade at tick %d", step.ticks)
			}
		}
		if w.Advance(deadline.Add(-time.Nanosecond)) != 0 || w.Advance(deadline) != 1 || called != 1 {
			t.Fatal("retention did not expire exactly at the sub-tick deadline")
		}
	})

	t.Run("single 35-day jump", func(t *testing.T) {
		w := NewTimerWheel(TimerWheelConfig{StartTime: start})
		fired := 0
		for _, d := range deadlines {
			w.Schedule(d.String(), start.Add(d), func() { fired++ })
		}
		if n := w.Advance(start.Add(35 * wheelTestDay)); n != len(deadlines)-1 || fired != n || w.Len() != 1 {
			t.Fatalf("jump dispatched %d, fired %d, remaining %d", n, fired, w.Len())
		}
		if w.Advance(start.Add(45*wheelTestDay)) != 1 || fired != len(deadlines) {
			t.Fatal("overflow timer lost after jump")
		}
	})
}

func TestTimerWheelRescheduleAndLeaseExtension(t *testing.T) {
	start := wheelTestStart
	w := NewTimerWheel(TimerWheelConfig{StartTime: start})
	calls := 0
	callback := func() { calls++ }
	w.Schedule("", start, callback)
	w.Schedule("nil", start, nil)
	if w.Len() != 0 || w.Reschedule("missing", start) || w.Cancel("missing") {
		t.Fatal("invalid schedule or missing lease was treated as active")
	}
	deadline := start.Add(50 * time.Millisecond)
	w.Schedule("lease", deadline, callback)
	w.Schedule("lease", start, nil)
	for _, d := range []time.Duration{time.Minute, 3 * time.Hour, 30 * wheelTestDay, 45 * wheelTestDay} {
		next := start.Add(d)
		if !w.Reschedule("lease", next) || w.Len() != 1 {
			t.Fatalf("failed to extend to %v", d)
		}
		if w.Advance(deadline) != 0 || calls != 0 {
			t.Fatalf("old deadline %v fired", deadline)
		}
		deadline = next
	}
	short := start.Add(30*wheelTestDay + 25*time.Millisecond)
	if !w.Reschedule("lease", short) || w.Advance(short.Add(-time.Millisecond)) != 0 || w.Advance(short) != 1 {
		t.Fatal("shortened lease missed its final deadline")
	}
	if w.Reschedule("lease", deadline) || w.Cancel("lease") || w.Advance(deadline) != 0 || calls != 1 {
		t.Fatal("expired lease was revived or fired twice")
	}

	w.Schedule("past", start, callback)
	w.Schedule("now", deadline.Add(time.Hour), callback)
	if !w.Reschedule("now", deadline) || w.Advance(short) != 0 || calls != 1 || w.Len() != 2 {
		t.Fatal("past deadline fired inline or wheel regressed")
	}
	if w.Advance(deadline) != 2 || calls != 3 || w.Len() != 0 {
		t.Fatal("past and current deadlines were not collected on equal Advance")
	}
}

func awaitWheel[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(3 * time.Second):
		t.Fatal("timer wheel made no progress")
		var zero T
		return zero
	}
}

func advanceWheelWithin(t *testing.T, w *TimerWheel, now time.Time, want int) {
	t.Helper()
	done := make(chan int, 1)
	go func() { done <- w.Advance(now) }()
	if n := awaitWheel(t, done); n != want {
		t.Fatalf("Advance(%v) = %d, want %d", now, n, want)
	}
}

func TestTimerWheelCancelAndGenerationTokenRace(t *testing.T) {
	start := wheelTestStart
	w := NewTimerWheel(TimerWheelConfig{StartTime: start})
	durations := []time.Duration{time.Millisecond, time.Minute, 2 * time.Hour, 20 * wheelTestDay, 30 * wheelTestDay, 45 * wheelTestDay}
	for _, d := range durations {
		w.Schedule(d.String(), start.Add(d), func() { t.Errorf("canceled %v fired", d) })
	}
	for i, index := range []int{4, 0, 1, 2, 5, 3} {
		key := durations[index].String()
		if !w.Cancel(key) || w.Cancel(key) || w.Len() != len(durations)-i-1 {
			t.Fatalf("incorrect cancellation for %s, remaining %d", key, w.Len())
		}
	}
	if w.Advance(start.Add(60*wheelTestDay)) != 0 {
		t.Fatal("canceled timers remained in wheel")
	}

	t.Run("queued behind a worker", func(t *testing.T) {
		w := NewTimerWheel(TimerWheelConfig{StartTime: start, Workers: 1, DisableTicker: true})
		w.Start(t.Context())
		t.Cleanup(w.Stop)
		entered, release := make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		t.Cleanup(unblock)
		w.Schedule("barrier", start, func() { close(entered); <-release })
		advanceWheelWithin(t, w, start, 1)
		awaitWheel(t, entered)
		if w.Cancel("barrier") || w.Reschedule("barrier", start) || w.Len() != 0 {
			t.Fatal("running handler still cancelable")
		}

		var stale, moved, replaced atomic.Int32
		now := start.Add(time.Second)
		later := now.Add(time.Hour)
		w.Schedule("cancel", now, func() { stale.Add(1) })
		w.Schedule("move", now, func() { moved.Add(1) })
		w.Schedule("replace", now, func() { stale.Add(1) })
		advanceWheelWithin(t, w, now, 3)
		if w.Len() != 3 || !w.Cancel("cancel") || w.Cancel("cancel") || !w.Reschedule("move", later) {
			t.Fatal("queued entries were not cancelable and reschedulable")
		}
		w.Schedule("replace", later, func() { replaced.Add(1) })
		fence := make(chan struct{})
		w.Schedule("fence", start, func() { close(fence) })
		advanceWheelWithin(t, w, now, 1)
		unblock()
		awaitWheel(t, fence) // The only worker has passed every old queue position.
		if stale.Load() != 0 || moved.Load() != 0 || replaced.Load() != 0 || w.Len() != 2 {
			t.Fatal("a superseded queued generation ran")
		}
		advanceWheelWithin(t, w, later, 2)
		w.Stop()
		if stale.Load() != 0 || moved.Load() != 1 || replaced.Load() != 1 || w.Len() != 0 {
			t.Fatal("shutdown lost or duplicated queued work")
		}
	})

	for _, mode := range []string{"synchronous", "workers"} {
		t.Run(mode, func(t *testing.T) {
			const rounds, producers = 64, 48
			w := NewTimerWheel(TimerWheelConfig{StartTime: start, Workers: 4, DisableTicker: true})
			if mode == "workers" {
				w.Start(t.Context())
			}
			t.Cleanup(w.Stop)
			var keys [producers]string
			for i := range keys {
				keys[i] = strconv.Itoa(i)
			}
			// Each round issues one generation per key. Everyone races to
			// expire, extend or cancel everyone else's leases. A successful
			// extension/cancel and an invocation must be mutually exclusive,
			// whichever records its result first. A running, older callback
			// can legitimately finish after the next round starts.
			var tickets [rounds][producers]atomic.Uint64
			var stale atomic.Int64
			for round := range rounds {
				gen := uint64(round + 1)
				now := start.Add(time.Duration(round) * time.Millisecond)
				invalidate := func(i int) {
					if tickets[round][i].Swap(gen+1) == 0 {
						stale.Add(1)
					}
				}
				begin := make(chan struct{})
				var wg sync.WaitGroup
				for i := range producers {
					tickets[round][i].Store(gen)
					wg.Go(func() {
						<-begin
						w.Schedule(keys[i], now, func() {
							if !tickets[round][i].CompareAndSwap(gen, 0) {
								stale.Add(1)
							}
						})
						for j := range 24 {
							k := (i + 5*j + round) % producers
							switch (i + j) % 3 {
							case 0:
								w.Advance(now)
							case 1:
								if w.Reschedule(keys[k], now.Add(30*wheelTestDay)) {
									invalidate(k)
								}
							case 2:
								if w.Cancel(keys[k]) {
									invalidate(k)
								}
							}
						}
					})
				}
				close(begin)
				wg.Wait()
				w.Advance(now)
				for i, key := range keys {
					if w.Cancel(key) {
						invalidate(i)
					}
				}
			}
			w.Advance(start.Add(60 * wheelTestDay))
			w.Stop()
			if stale.Load() != 0 || w.Len() != 0 {
				t.Fatalf("stale generations: %d, remaining: %d", stale.Load(), w.Len())
			}
			for r := range tickets {
				for i := range tickets[r] {
					if tickets[r][i].Load() == uint64(r+1) {
						t.Fatalf("generation %d of key %d disappeared without firing or cancellation", r+1, i)
					}
				}
			}
		})
	}
}

func TestTimerWheelSlowHandlerDoesNotStallTick(t *testing.T) {
	start := wheelTestStart
	w := NewTimerWheel(TimerWheelConfig{StartTime: start, Workers: 2, DisableTicker: true})
	w.Start(t.Context())
	t.Cleanup(w.Stop)
	entered, release := make(chan struct{}, 2), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	slow := func() { entered <- struct{}{}; <-release }
	w.Schedule("slow", start, slow)
	advanceWheelWithin(t, w, start, 1)
	awaitWheel(t, entered)

	next := start.Add(100 * time.Millisecond)
	fast := make(chan struct{})
	w.Schedule("fast", next, func() { close(fast) })
	advanceWheelWithin(t, w, next, 1)
	awaitWheel(t, fast)
	w.Schedule("also-slow", next, slow)
	advanceWheelWithin(t, w, next, 1)
	awaitWheel(t, entered)

	const burst = 5000
	var calls atomic.Int32
	for i := range burst {
		w.Schedule(strconv.Itoa(i), next, func() { calls.Add(1) })
	}
	advanceWheelWithin(t, w, next, burst)
	if w.Len() != burst || calls.Load() != 0 {
		t.Fatal("burst escaped the bounded pool or was dropped")
	}
	unblock()
	w.Stop()
	if calls.Load() != burst || w.Len() != 0 {
		t.Fatalf("drained %d of %d callbacks", calls.Load(), burst)
	}
}

func TestTimerWheelReentrantCallbacks(t *testing.T) {
	for _, mode := range []string{"synchronous", "workers"} {
		t.Run(mode, func(t *testing.T) {
			start := wheelTestStart
			w := NewTimerWheel(TimerWheelConfig{StartTime: start, Workers: 1, DisableTicker: true})
			if mode == "workers" {
				w.Start(t.Context())
			}
			t.Cleanup(w.Stop)
			first, second := make(chan struct{}), make(chan struct{})
			unexpected := func() { t.Error("canceled callback ran") }
			w.Schedule("self", start, func() {
				defer close(first)
				if w.Len() != 1 || w.Cancel("self") || w.Reschedule("self", start) || !w.Cancel("other") {
					t.Error("callback saw incorrect running or queued state")
				}
				w.Schedule("self", start, unexpected)
				if !w.Cancel("self") {
					t.Error("could not cancel newly registered self")
				}
				w.Schedule("self", start.Add(time.Hour), func() { close(second) })
				if !w.Reschedule("self", start.Add(-time.Hour)) || w.Len() != 1 {
					t.Error("could not shorten newly registered self")
				}
			})
			w.Schedule("other", start, unexpected)
			advanceWheelWithin(t, w, start, 2)
			awaitWheel(t, first)
			advanceWheelWithin(t, w, start, 1)
			awaitWheel(t, second)
			if w.Len() != 0 {
				t.Fatal("reentrant timer was not retired")
			}
		})
	}
}

func TestTimerWheelRealTimeTickerAndNoGoroutineLeak(t *testing.T) {
	baseline := runtime.NumGoroutine()
	unused := NewTimerWheel(TimerWheelConfig{})
	unused.Stop()
	unused.Stop()

	w := NewTimerWheel(TimerWheelConfig{TickInterval: 10 * time.Millisecond, Workers: 4})
	w.Start(t.Context())
	w.Start(t.Context())
	t.Cleanup(w.Stop)
	now := time.Now()
	fired := make(chan time.Duration, 4)
	for i, offset := range []time.Duration{-time.Hour, 15 * time.Millisecond, 35 * time.Millisecond} {
		deadline := now.Add(offset)
		w.Schedule(strconv.Itoa(i), deadline, func() { fired <- time.Since(deadline) })
	}
	w.Schedule("shorten", now.Add(time.Hour), func() { fired <- time.Since(now) })
	if !w.Reschedule("shorten", now) {
		t.Fatal("could not shorten live timer")
	}
	for range 4 {
		if late := awaitWheel(t, fired); late < 0 {
			t.Fatalf("ticker fired %v early", -late)
		}
	}
	w.Schedule("future", now.Add(time.Hour), func() { t.Error("shutdown fired a future timer") })
	var stops sync.WaitGroup
	for range 4 {
		stops.Go(w.Stop)
	}
	stops.Wait()
	w.Stop()
	if w.Len() != 0 || w.Advance(now.Add(2*time.Hour)) != 0 {
		t.Fatal("stopped wheel retained future timers")
	}

	ctx, cancel := context.WithCancel(t.Context())
	manual := NewTimerWheel(TimerWheelConfig{Workers: 4, DisableTicker: true})
	manual.Start(ctx)
	cancel()
	defer manual.Stop()
	limit := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > baseline && time.Now().Before(limit) {
		time.Sleep(time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseline {
		t.Fatalf("goroutines after shutdown = %d, baseline = %d", got, baseline)
	}
}

func BenchmarkTimerWheel5000(b *testing.B) {
	const size = 5000
	const tick = 100 * time.Millisecond
	start := wheelTestStart
	var keys [size]string
	for i := range keys {
		keys[i] = "sandbox-" + strconv.Itoa(i)
	}
	callback := func() {}
	seed := func(w *TimerWheel) {
		for i, key := range keys {
			w.Schedule(key, start.Add(time.Duration(i+1)*tick), callback)
		}
	}
	newWheel := func() *TimerWheel { return NewTimerWheel(TimerWheelConfig{StartTime: start}) }
	b.Run("Schedule/Insert", func(b *testing.B) {
		w := newWheel()
		deadline := start.Add(30 * time.Minute)
		i := 0
		b.ReportAllocs()
		for b.Loop() {
			if i == size {
				b.StopTimer()
				for _, key := range keys {
					w.Cancel(key)
				}
				i = 0
				b.StartTimer()
			}
			w.Schedule(keys[i], deadline, callback)
			i++
		}
	})
	b.Run("Schedule/Replace", func(b *testing.B) {
		w := newWheel()
		seed(w)
		deadline := start.Add(30 * time.Minute)
		i := 0
		b.ReportAllocs()
		for b.Loop() {
			w.Schedule(keys[i%size], deadline, callback)
			i++
		}
	})
	b.Run("Reschedule", func(b *testing.B) {
		w := newWheel()
		seed(w)
		deadline := start.Add(time.Hour)
		i := 0
		b.ReportAllocs()
		for b.Loop() {
			w.Reschedule(keys[i%size], deadline)
			deadline = deadline.Add(tick)
			i++
		}
	})
	b.Run("Cancel", func(b *testing.B) {
		w := newWheel()
		seed(w)
		i := 0
		b.ReportAllocs()
		for b.Loop() {
			if i == size {
				b.StopTimer()
				seed(w)
				i = 0
				b.StartTimer()
			}
			w.Cancel(keys[i])
			i++
		}
	})
	b.Run("AdvanceTick", func(b *testing.B) {
		w := newWheel()
		for _, key := range keys {
			w.Schedule(key, start.Add(365*wheelTestDay), callback)
		}
		now := start
		b.ReportAllocs()
		for b.Loop() {
			now = now.Add(tick)
			w.Advance(now)
		}
	})
	b.Run("Combined", func(b *testing.B) {
		w := newWheel()
		seed(w)
		now := start
		i := 0
		b.ReportAllocs()
		for b.Loop() {
			// One expiry and replacement, a lease extension, and an
			// independent cancellation/recreation keep 5000 leases live.
			now = now.Add(tick)
			w.Advance(now)
			w.Schedule(keys[i], now.Add(time.Second), callback)
			w.Reschedule(keys[i], now.Add(size*tick))
			other := keys[(i+size/2)%size]
			w.Cancel(other)
			w.Schedule(other, now.Add(size/2*tick), callback)
			i = (i + 1) % size
		}
		if w.Len() != size {
			b.Fatalf("active timers: %d", w.Len())
		}
	})
}
