package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func newTestAIMDWriteGuard(t *testing.T, cfg AIMDWriteGuardConfig) *AIMDWriteGuard {
	t.Helper()
	g, err := NewAIMDWriteGuard(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func acquireAIMDWrite(t *testing.T, g *AIMDWriteGuard) func(time.Duration, error) {
	t.Helper()
	release, err := g.Acquire(t.Context())
	if err != nil {
		t.Fatalf("write unexpectedly refused: %v", err)
	}
	return release
}

func TestAIMDWriteGuardConfig(t *testing.T) {
	for _, cfg := range []AIMDWriteGuardConfig{
		{MinLimit: -1}, {InitialLimit: -1}, {MaxLimit: -1}, {MinLimit: 5, MaxLimit: 4},
		{SlowStartThreshold: -1}, {TargetRTT: -1}, {RetryAfter: -1}, {MinInteractiveReserve: -1},
		{Beta: -0.1}, {Beta: 1}, {Beta: math.NaN()}, {Beta: math.Inf(1)},
		{AdditiveStep: -1}, {AdditiveStep: math.NaN()}, {AdditiveStep: math.Inf(1)},
		{InteractiveReserveRatio: -0.1}, {InteractiveReserveRatio: 1}, {InteractiveReserveRatio: math.NaN()},
	} {
		if g, err := NewAIMDWriteGuard(cfg); g != nil || err == nil {
			t.Errorf("accepted invalid configuration %+v", cfg)
		}
	}
	g := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{})
	if m := g.Snapshot(); m.Limit != 16 || m.BatchLimit != 12 || m.SlowStartThreshold != 64 {
		t.Fatalf("default window: %+v", m)
	}
	acquireAIMDWrite(t, g)(25*time.Millisecond, nil)
	acquireAIMDWrite(t, g)(25*time.Millisecond+1, nil)
	if m := g.Snapshot(); math.Abs(m.CWND-11.9) > 1e-12 || m.Limit != 11 || m.BatchLimit != 8 {
		t.Fatalf("default target and backoff: %+v", m)
	}
	for _, tc := range []struct {
		cfg          AIMDWriteGuardConfig
		limit, batch int
		threshold    float64
	}{
		{AIMDWriteGuardConfig{MinLimit: 20, MaxLimit: 24}, 20, 15, 20},
		{AIMDWriteGuardConfig{MaxLimit: 7, SlowStartThreshold: 9, MinInteractiveReserve: 3}, 7, 4, 7},
		{AIMDWriteGuardConfig{MinLimit: 2, MaxLimit: 2, SlowStartThreshold: 1, MinInteractiveReserve: 8}, 2, 1, 2},
		{AIMDWriteGuardConfig{MinLimit: 1, MaxLimit: 1}, 1, 1, 1},
	} {
		m := newTestAIMDWriteGuard(t, tc.cfg).Snapshot()
		if m.Limit != tc.limit || m.BatchLimit != tc.batch || m.SlowStartThreshold != tc.threshold {
			t.Errorf("bounds for %+v: %+v", tc.cfg, m)
		}
	}
}

func TestAIMDWriteGuardSlowStartAndAdditiveIncrease(t *testing.T) {
	conflict := errors.New("write conflict")
	g := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{
		MinLimit: 1, InitialLimit: 2, MaxLimit: 5, SlowStartThreshold: 4, AdditiveStep: 2,
		TargetRTT: time.Millisecond, IsCongestionError: func(err error) bool { return !errors.Is(err, conflict) },
	})
	for i, want := range []float64{3, 4, 4.5, 4.5 + 2/4.5, 5, 5} {
		acquireAIMDWrite(t, g)(time.Millisecond, nil)
		if m := g.Snapshot(); math.Abs(m.CWND-want) > 1e-12 || m.Limit != int(want) || m.Increases != uint64(min(i+1, 5)) {
			t.Fatalf("completion %d: want window %v, got %+v", i+1, want, m)
		}
	}
	acquireAIMDWrite(t, g)(0, conflict)
	if m := g.Snapshot(); m.CWND != 5 || m.Decreases != 0 {
		t.Fatalf("application error signaled congestion: %+v", m)
	}
	acquireAIMDWrite(t, g)(time.Millisecond+1, conflict)
	if m := g.Snapshot(); m.CWND != 3.5 || m.Decreases != 1 {
		t.Fatalf("non-congestion error masked a slow write: %+v", m)
	}
}

func TestAIMDWriteGuardMultiplicativeDecreaseAndEpochFence(t *testing.T) {
	g := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{
		MinLimit: 2, InitialLimit: 18, Beta: 0.5, Now: func() time.Time { return time.Unix(1, 0) },
	})
	first, second, late := acquireAIMDWrite(t, g), acquireAIMDWrite(t, g), acquireAIMDWrite(t, g)
	first(time.Second, nil)
	second(0, context.DeadlineExceeded)
	if m := g.Snapshot(); m.CWND != 9 || m.SlowStartThreshold != 9 || m.Decreases != 1 || m.InFlight != 1 {
		t.Fatalf("one stall cut the window more than once: %+v", m)
	}
	acquireAIMDWrite(t, g)(0, errors.New("store unavailable"))
	late(time.Second, nil)
	if m := g.Snapshot(); m.CWND != 4.5 || m.SlowStartThreshold != 4.5 || m.Limit != 4 || m.Decreases != 2 {
		t.Fatalf("backoff at a frozen clock with a late completion: %+v", m)
	}
	acquireAIMDWrite(t, g)(0, context.Canceled)
	acquireAIMDWrite(t, g)(time.Hour, fmt.Errorf("caller left: %w", context.Canceled))
	if m := g.Snapshot(); m.CWND != 4.5 || m.Increases != 0 || m.Decreases != 2 || m.InFlight != 0 {
		t.Fatalf("cancellation trained the window: %+v", m)
	}
	acquireAIMDWrite(t, g)(0, nil)
	if m := g.Snapshot(); math.Abs(m.CWND-(4.5+1/4.5)) > 1e-12 {
		t.Fatalf("did not enter congestion avoidance after backoff: %+v", m)
	}
	for range 2 {
		acquireAIMDWrite(t, g)(time.Second, nil)
	}
	if m := g.Snapshot(); m.CWND != 2 || m.SlowStartThreshold != 2 || m.Decreases != 4 || m.BatchLimit != 1 {
		t.Fatalf("sequential stalls must back off to the floor: %+v", m)
	}
}

func TestAIMDWriteGuardPriorityHeadroom(t *testing.T) {
	ctx := t.Context()
	batch := WithWritePriority(ctx, PriorityBatch)
	if WritePriorityFromContext(ctx) != PriorityInteractive || WritePriorityFromContext(batch) != PriorityBatch ||
		PriorityInteractive.String() != "interactive" || PriorityBatch.String() != "batch" {
		t.Fatal("unexpected priority defaults or names")
	}
	g := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{InitialLimit: 5, InteractiveReserveRatio: 0.3})
	expectShed := func(ctx context.Context) {
		t.Helper()
		release, err := g.Acquire(ctx)
		var shed *WriteCapacityExceededError
		if release != nil || !errors.Is(err, ErrWriteCapacityExceeded) || !errors.As(err, &shed) ||
			shed.Reason != WriteShedConcurrency || shed.RetryAfter != time.Second || shed.Message == "" {
			t.Fatalf("expected concurrency refusal, got %v", err)
		}
	}
	var releases []func(time.Duration, error)
	for range 3 {
		release, err := g.Acquire(batch)
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	expectShed(batch)
	releases = append(releases, acquireAIMDWrite(t, g))
	releases[0](0, context.Canceled)
	expectShed(batch) // Two batch plus one interactive already fill the batch limit.
	releases = append(releases, acquireAIMDWrite(t, g), acquireAIMDWrite(t, g))
	expectShed(ctx)
	canceled, cancel := context.WithCancel(batch)
	cancel()
	if release, err := g.Acquire(canceled); release != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation must precede shedding: %v", err)
	}
	if m := g.Snapshot(); m.BatchLimit != 3 || m.InFlight != 5 || m.InFlightInteractive != 3 || m.InFlightBatch != 2 ||
		m.AllowedBatch != 3 || m.AllowedInteractive != 3 || m.ShedBatch != 2 || m.ShedInteractive != 1 {
		t.Fatalf("priority accounting: %+v", m)
	}
	for _, release := range releases {
		release(0, nil)
	}
	if m := g.Snapshot(); m.InFlight != 0 || m.Increases != 5 {
		t.Fatalf("release accounting: %+v", m)
	}
}

func TestAIMDWriteGuardHTTPAndExecute(t *testing.T) {
	now := time.Unix(100, 0)
	g := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{
		MinLimit: 1, InitialLimit: 4, Beta: 0.5, RetryAfter: 1500 * time.Millisecond, Now: func() time.Time { return now },
	})
	ctx := t.Context()
	batch := WithWritePriority(ctx, PriorityBatch)
	failure := errors.New("write failed")
	err := g.Execute(batch, func(got context.Context) error {
		if got != batch || g.Snapshot().InFlightBatch != 1 {
			t.Fatal("Execute lost the batch context or slot")
		}
		now = now.Add(3 * time.Millisecond)
		return failure
	})
	if m := g.Snapshot(); !errors.Is(err, failure) || m.LastRTT != 3*time.Millisecond || m.Limit != 2 || m.InFlight != 0 {
		t.Fatalf("Execute error=%v metrics=%+v", err, m)
	}
	hold := acquireAIMDWrite(t, g)
	err = g.ExecutePriority(ctx, PriorityBatch, func(context.Context) error { t.Fatal("ran refused batch write"); return nil })
	if !errors.Is(err, ErrWriteCapacityExceeded) {
		t.Fatalf("batch refusal: %v", err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now = now.Add(5 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	})
	h := g.Middleware(next)
	before := g.Snapshot()
	for _, method := range []string{"GET", "HEAD", "OPTIONS"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(batch, method, "/secrets", nil))
		if w.Code != 204 || g.Snapshot() != before {
			t.Fatalf("guard affected %s: %d, %+v", method, w.Code, g.Snapshot())
		}
	}
	for i, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		r := httptest.NewRequest(method, "/secrets", nil)
		if i%2 == 0 {
			r.Header.Set("X-Write-Priority", "batch")
		} else {
			r = r.WithContext(batch)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var body map[string]any
		if w.Code != 503 || w.Header().Get("Retry-After") != "2" || w.Header().Get("Content-Type") != "application/json" ||
			json.Unmarshal(w.Body.Bytes(), &body) != nil || body["code"] != float64(503) || body["reason"] != string(WriteShedConcurrency) ||
			body["retryAfterSeconds"] != float64(2) || body["message"] == nil || body["message"] == "" {
			t.Fatalf("%s: %d %v %s", method, w.Code, w.Header(), w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	g.WrapWriteHandler(next)(w, httptest.NewRequest("POST", "/secrets", nil))
	if m := g.Snapshot(); w.Code != 204 || m.LastRTT != 5*time.Millisecond || m.InFlight != 1 || m.ShedBatch != 5 || m.CWND != 2.5 {
		t.Fatalf("interactive write: status=%d, metrics=%+v", w.Code, m)
	}
	hold(0, context.Canceled)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(canceled, "POST", "/secrets", nil))
	if w.Code != 408 || w.Header().Get("Retry-After") != "" {
		t.Fatalf("canceled write: %d %v", w.Code, w.Header())
	}
}

func TestAIMDHTTPFailureFeedback(t *testing.T) {
	now := time.Unix(100, 0)
	g := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{Now: func() time.Time { return now }})
	for _, status := range []int{503, 501, 500, 504} {
		before := g.Snapshot()
		h := g.WrapWriteHandler(func(w http.ResponseWriter, _ *http.Request) {
			if status == 503 || status == 501 {
				now = now.Add(time.Second) // Even a slow placement refusal is not a store write.
			}
			w.WriteHeader(status)
		})
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest("POST", "/", nil))
		after := g.Snapshot()
		if w.Code != status || (after.CWND < before.CWND) != (status == 500 || status == 504) || after.InFlight != 0 {
			t.Fatalf("HTTP %d: before=%+v after=%+v", status, before, after)
		}
	}
}

func TestAIMDWriteGuardConcurrent(t *testing.T) {
	const workers = 64
	g := newTestAIMDWriteGuard(t, AIMDWriteGuardConfig{InitialLimit: 8, Beta: 0.5})
	var releases [workers]func(time.Duration, error)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			release, err := g.AcquirePriority(t.Context(), WritePriority(i%2))
			if err != nil && !errors.Is(err, ErrWriteCapacityExceeded) {
				t.Errorf("unexpected admission error: %v", err)
			}
			releases[i] = release
		})
	}
	wg.Wait()
	if m := g.Snapshot(); m.InFlight != 8 || m.InFlightBatch > 6 || m.InFlightInteractive+m.InFlightBatch != 8 ||
		m.AllowedInteractive+m.AllowedBatch != 8 || m.AllowedInteractive+m.ShedInteractive != workers/2 || m.AllowedBatch+m.ShedBatch != workers/2 {
		t.Fatalf("concurrent admission: %+v", m)
	}
	for _, release := range releases {
		if release != nil {
			for range 4 {
				wg.Go(func() { release(time.Second, nil) })
			}
		}
	}
	wg.Wait()
	if m := g.Snapshot(); m.InFlight != 0 || m.InFlightInteractive != 0 || m.InFlightBatch != 0 || m.CWND != 4 || m.Decreases != 1 {
		t.Fatalf("concurrent duplicate releases: %+v", m)
	}
}
