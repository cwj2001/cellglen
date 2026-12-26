package server

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestWriteGuard(t *testing.T, cfg WriteGuardConfig) *WriteGuard {
	t.Helper()
	g, err := NewWriteGuard(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func acquireTestWrite(t *testing.T, g *WriteGuard) func(time.Duration) {
	t.Helper()
	release, err := g.Acquire(t.Context())
	if err != nil {
		t.Fatalf("write unexpectedly refused: %v", err)
	}
	return release
}

func expectWriteShed(t *testing.T, g *WriteGuard, reason WriteGuardShedReason, retry time.Duration) {
	t.Helper()
	release, err := g.Acquire(t.Context())
	var shed *WriteCapacityExceededError
	if release != nil || !errors.Is(err, ErrWriteCapacityExceeded) || !errors.As(err, &shed) {
		t.Fatalf("expected capacity refusal, got %v", err)
	}
	if shed.Reason != reason || shed.RetryAfter != retry || shed.HTTPStatus() != 503 || shed.Message == "" {
		t.Fatalf("shed reason=%q retry=%v status=%d message=%q, want %q for %v", shed.Reason, shed.RetryAfter, shed.HTTPStatus(), shed.Message, reason, retry)
	}
}

func TestWriteGuardConfigJSON(t *testing.T) {
	want := WriteGuardConfig{
		Mode: "aimd", MaxConcurrentWrites: 3, WritesPerSecond: 2.5, Burst: 4,
		MaxStoreWriteLatency: 1500 * time.Millisecond, LatencyWindowSize: 8, MinLatencySamples: 5,
		LatencyOpenDuration: 2 * time.Minute, MinLimit: 1, InitialLimit: 2, MaxLimit: 7,
		TargetRTT: 500 * time.Millisecond,
	}
	prefix := `{"mode":"aimd","maxConcurrentWrites":3,"writesPerSecond":2.5,"burst":4,
		"latencyWindowSize":8,"minLatencySamples":5,"minLimit":1,"initialLimit":2,"maxLimit":7,`
	for _, test := range []struct{ name, durations string }{
		{"strings", `"maxStoreWriteLatency":"1.5s","latencyOpenDuration":"2m","targetRTT":"500ms"`},
		{"integers", `"maxStoreWriteLatency":1500000000,"latencyOpenDuration":120000000000,"targetRTT":500000000`},
		{"mixed", `"maxStoreWriteLatency":"1.5s","latencyOpenDuration":120000000000,"targetRTT":"500ms"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := prefix + test.durations + `}`
			var direct WriteGuardConfig
			if err := json.Unmarshal([]byte(body), &direct); err != nil || !reflect.DeepEqual(direct, want) {
				t.Fatalf("direct write guard = %+v, err = %v", direct, err)
			}
			var cfg Config
			d := json.NewDecoder(strings.NewReader(`{"writeGuard":` + body + `}`))
			d.DisallowUnknownFields()
			if err := d.Decode(&cfg); err != nil || cfg.WriteGuard == nil || !reflect.DeepEqual(*cfg.WriteGuard, want) {
				t.Fatalf("nested write guard = %+v, err = %v", cfg.WriteGuard, err)
			}

			encoded, err := json.Marshal(cfg.WriteGuard)
			if err != nil {
				t.Fatal(err)
			}
			type legacyWriteGuardConfig WriteGuardConfig
			var legacy legacyWriteGuardConfig
			if err := json.Unmarshal(encoded, &legacy); err != nil || !reflect.DeepEqual(WriteGuardConfig(legacy), want) {
				t.Fatalf("legacy decoder could not read %s: %+v, %v", encoded, legacy, err)
			}
		})
	}

	now := time.Unix(1700000000, 0)
	cfg := WriteGuardConfig{Mode: "aimd", Now: func() time.Time { return now }}
	if err := json.Unmarshal([]byte(`{"targetRTT":9223372036854775807,"latencyOpenDuration":-9223372036854775808}`), &cfg); err != nil ||
		cfg.TargetRTT != time.Duration(math.MaxInt64) || cfg.LatencyOpenDuration != time.Duration(math.MinInt64) ||
		cfg.Mode != "aimd" || cfg.Now == nil || cfg.Now() != now {
		t.Fatalf("nanosecond limits or preconfigured fields changed: %+v, %v", cfg, err)
	}
}

func TestWriteGuardConfigJSONRejectsInvalidFields(t *testing.T) {
	for _, field := range []string{"maxStoreWriteLatency", "latencyOpenDuration", "targetRTT"} {
		for _, value := range []string{
			`"1.5"`, `"not-a-duration"`, `"9223372036854775808ns"`, `9223372036854775808`,
			`-9223372036854775809`, `1.5`, `1e3`, `true`, `null`, `{}`,
		} {
			t.Run(field+"/"+value, func(t *testing.T) {
				var cfg WriteGuardConfig
				if err := json.Unmarshal([]byte(`{"`+field+`":`+value+`}`), &cfg); err == nil {
					t.Fatal("accepted malformed or out-of-range duration")
				}
			})
		}
	}
	for _, test := range []struct{ name, data string }{
		{"unknown", `{"targetRttTypo":"500ms"}`},
		{"wrong case", `{"TargetRTT":"500ms"}`},
		{"programmatic clock", `{"now":null}`},
		{"duplicate duration", `{"targetRTT":"5ms","targetRTT":5000000}`},
		{"escaped duplicate", `{"burst":2,"\u0062urst":3}`},
		{"null scalar", `{"burst":null}`},
		{"wrong scalar", `{"mode":true}`},
		{"integer overflow", `{"minLimit":9223372036854775808}`},
		{"invalid nested duration", `{"latencyOpenDuration":"2minutes"}`},
		{"wrong object type", `[]`},
		{"invalid syntax", `{"targetRTT":}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var cfg Config
			d := json.NewDecoder(strings.NewReader(`{"writeGuard":` + test.data + `}`))
			d.DisallowUnknownFields()
			if err := d.Decode(&cfg); err == nil {
				t.Fatalf("strict nested decoding accepted %s", test.data)
			}
		})
	}
}

func TestLoadControllerConfigWithMixedJSONFormats(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.json")
	body := `{
		"managementBodyTimeoutSeconds": 2,
		"checkpointStore": {"endpoint":"https://checkpoints.example","Bucket":"private-checkpoints","maxArchiveBytes":4096},
		"writeGuard": {"mode":"static","maxStoreWriteLatency":"1.5s","latencyOpenDuration":500000000},
		"burstPressure": {"rateHalfLife":1500000000,"idleEvictAfter":"2m"}
	}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if store := cfg.CheckpointStore; store == nil || store.Endpoint != "https://checkpoints.example" ||
		store.Bucket != "private-checkpoints" || store.MaxArchiveBytes != 4096 {
		t.Fatalf("loaded checkpoint store = %+v", store)
	}
	if guard := cfg.WriteGuard; guard == nil || guard.Mode != "static" ||
		guard.MaxStoreWriteLatency != 1500*time.Millisecond || guard.LatencyOpenDuration != 500*time.Millisecond {
		t.Fatalf("loaded write guard = %+v", guard)
	}
	if pressure := cfg.BurstPressure; pressure == nil ||
		pressure.RateHalfLife != 1500*time.Millisecond || pressure.IdleEvictAfter != 2*time.Minute {
		t.Fatalf("loaded burst pressure = %+v", pressure)
	}

	for _, test := range []struct{ name, config string }{
		{"outer unknown", strings.Replace(body, `"managementBodyTimeoutSeconds"`, `"unexpected"`, 1)},
		{"nested unknown", strings.Replace(body, `"rateHalfLife"`, `"unknown"`, 1)},
		{"checkpoint alias conflict", strings.Replace(body, `"Bucket":`, `"bucket":"other","Bucket":`, 1)},
		{"trailing object", body + `{}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "controller.json")
			if err := os.WriteFile(path, []byte(test.config), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("accepted invalid controller configuration: %s", test.config)
			}
		})
	}
}

func TestWriteGuardConfig(t *testing.T) {
	for _, cfg := range []WriteGuardConfig{
		{MaxConcurrentWrites: -1}, {WritesPerSecond: -1}, {WritesPerSecond: math.NaN()},
		{WritesPerSecond: math.Inf(1)}, {WritesPerSecond: math.Inf(-1)}, {Burst: -1},
		{MaxStoreWriteLatency: -1}, {LatencyWindowSize: -1}, {MinLatencySamples: -1},
		{LatencyWindowSize: 3, MinLatencySamples: 4}, {LatencyOpenDuration: -1},
	} {
		if g, err := NewWriteGuard(cfg); g != nil || err == nil {
			t.Errorf("accepted invalid configuration %+v", cfg)
		}
	}
	now := time.Unix(100, 0)
	clock := func() time.Time { return now }
	g := newTestWriteGuard(t, WriteGuardConfig{Now: clock})
	var releases []func(time.Duration)
	for range 16 {
		releases = append(releases, acquireTestWrite(t, g))
	}
	expectWriteShed(t, g, WriteShedConcurrency, time.Second)
	for _, release := range releases {
		release(time.Hour)
	}
	for range 34 {
		acquireTestWrite(t, g)(time.Hour)
	}
	expectWriteShed(t, g, WriteShedRate, 20*time.Millisecond)
	now = now.Add(20 * time.Millisecond)
	acquireTestWrite(t, g)(0)
	if m := g.Snapshot(); m.CircuitOpen || m.Allowed != 51 || m.InFlight != 0 {
		t.Fatalf("unexpected default behavior: %+v", m)
	}

	g = newTestWriteGuard(t, WriteGuardConfig{Now: clock, MaxStoreWriteLatency: time.Second})
	for range 8 {
		acquireTestWrite(t, g)(2 * time.Second)
	}
	expectWriteShed(t, g, WriteShedLatency, 5*time.Second)
	g = newTestWriteGuard(t, WriteGuardConfig{Now: clock, WritesPerSecond: 2.1})
	for range 3 {
		acquireTestWrite(t, g)(0)
	}
	expectWriteShed(t, g, WriteShedRate, 476190477*time.Nanosecond)

	g = newTestWriteGuard(t, WriteGuardConfig{Burst: 65})
	for range 4 {
		acquireTestWrite(t, g)(time.Second)
	}
	for range 60 {
		acquireTestWrite(t, g)(time.Millisecond)
	}
	if p95 := g.Snapshot().LatencyP95; p95 != time.Second {
		t.Fatalf("64th sample: P95 = %v", p95)
	}
	acquireTestWrite(t, g)(time.Millisecond)
	if p95 := g.Snapshot().LatencyP95; p95 != time.Millisecond {
		t.Fatalf("oldest sample was not evicted at the default window size: P95 = %v", p95)
	}
}

func TestWriteGuardConcurrencyAndCancellation(t *testing.T) {
	g := newTestWriteGuard(t, WriteGuardConfig{MaxConcurrentWrites: 2, Burst: 3, Now: func() time.Time { return time.Time{} }})
	first := acquireTestWrite(t, g)
	second := acquireTestWrite(t, g)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if release, err := g.Acquire(ctx); release != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation must precede capacity checks: %v", err)
	}
	expectWriteShed(t, g, WriteShedConcurrency, time.Second)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() { first(time.Millisecond) })
	}
	wg.Wait()
	if m := g.Snapshot(); m.InFlight != 1 || m.ShedConcurrency != 1 || m.Allowed != 2 {
		t.Fatalf("after repeated release: %+v", m)
	}
	third := acquireTestWrite(t, g) // concurrency refusal did not consume the last token
	expectWriteShed(t, g, WriteShedConcurrency, time.Second)
	second(0)
	third(0)
	expectWriteShed(t, g, WriteShedRate, 20*time.Millisecond)
	if m := g.Snapshot(); m.InFlight != 0 || m.Allowed != 3 || m.ShedConcurrency != 2 || m.ShedRate != 1 {
		t.Fatalf("unexpected counters: %+v", m)
	}
}

func TestWriteGuardTokenBucket(t *testing.T) {
	now := time.Unix(10, 0)
	g := newTestWriteGuard(t, WriteGuardConfig{WritesPerSecond: 2, Burst: 2, MaxConcurrentWrites: 1, Now: func() time.Time { return now }})
	for range 2 {
		acquireTestWrite(t, g)(0)
	}
	expectWriteShed(t, g, WriteShedRate, 500*time.Millisecond)
	now = now.Add(125 * time.Millisecond)
	for range 3 {
		expectWriteShed(t, g, WriteShedRate, 375*time.Millisecond)
	}
	now = now.Add(375 * time.Millisecond)
	acquireTestWrite(t, g)(0)
	now = now.Add(time.Hour)
	for range 2 {
		acquireTestWrite(t, g)(0)
	}
	expectWriteShed(t, g, WriteShedRate, 500*time.Millisecond)
	if m := g.Snapshot(); m.ShedRate != 5 || m.Allowed != 5 || m.InFlight != 0 {
		t.Fatalf("unexpected token accounting: %+v", m)
	}
	g = newTestWriteGuard(t, WriteGuardConfig{WritesPerSecond: 1, Now: func() time.Time { return now }})
	acquireTestWrite(t, g)(0)
	for range 9 {
		now = now.Add(100 * time.Millisecond)
		if _, err := g.Acquire(t.Context()); !errors.Is(err, ErrWriteCapacityExceeded) {
			t.Fatalf("fractional token admitted a write: %v", err)
		}
	}
	now = now.Add(100 * time.Millisecond)
	acquireTestWrite(t, g)(0)

	for d, want := range map[time.Duration]int{0: 1, -1: 1, time.Millisecond: 1, time.Second: 1, time.Second + 1: 2, 3 * time.Second: 3} {
		if got := (&WriteCapacityExceededError{RetryAfter: d}).RetryAfterSeconds(); got != want {
			t.Errorf("RetryAfterSeconds(%v) = %d, want %d", d, got, want)
		}
	}
}

func TestWriteGuardLatencyCircuit(t *testing.T) {
	now := time.Unix(1, 0)
	g := newTestWriteGuard(t, WriteGuardConfig{
		MaxStoreWriteLatency: 10 * time.Millisecond, LatencyWindowSize: 20, MinLatencySamples: 20,
		LatencyOpenDuration: 2500 * time.Millisecond, Now: func() time.Time { return now },
	})
	// Rank 19 of 20 excludes the single outlier. Evict it, then introduce two.
	acquireTestWrite(t, g)(time.Second)
	for range 18 {
		acquireTestWrite(t, g)(time.Millisecond)
	}
	if g.Snapshot().CircuitOpen {
		t.Fatal("circuit opened before the minimum sample count")
	}
	acquireTestWrite(t, g)(10 * time.Millisecond)
	if m := g.Snapshot(); m.CircuitOpen || m.LatencyP95 != 10*time.Millisecond {
		t.Fatalf("P95 at threshold should not trip: %+v", m)
	}
	acquireTestWrite(t, g)(30 * time.Millisecond)
	acquireTestWrite(t, g)(20 * time.Millisecond)
	if m := g.Snapshot(); !m.CircuitOpen || m.LatencyP95 != 20*time.Millisecond {
		t.Fatalf("rolling P95 failed to trip: %+v", m)
	}
	expectWriteShed(t, g, WriteShedLatency, 2500*time.Millisecond)
	now = now.Add(2 * time.Second)
	expectWriteShed(t, g, WriteShedLatency, time.Second)
	now = now.Add(500 * time.Millisecond)
	probe := acquireTestWrite(t, g)
	expectWriteShed(t, g, WriteShedLatency, time.Second)
	now = now.Add(3 * time.Second)
	expectWriteShed(t, g, WriteShedLatency, time.Second)
	probe(11 * time.Millisecond)
	probe(0)
	expectWriteShed(t, g, WriteShedLatency, 2500*time.Millisecond)
	now = now.Add(2500 * time.Millisecond)
	acquireTestWrite(t, g)(10 * time.Millisecond)
	if m := g.Snapshot(); m.CircuitOpen || m.LatencyP95 != 10*time.Millisecond || m.ShedLatency != 5 || m.InFlight != 0 {
		t.Fatalf("healthy probe did not reset the window: %+v", m)
	}
	acquireTestWrite(t, g)(time.Second)
	acquireTestWrite(t, g)(time.Millisecond)
}

func TestWriteGuardHalfOpenAdmission(t *testing.T) {
	now := time.Unix(10, 0)
	g := newTestWriteGuard(t, WriteGuardConfig{
		Now: func() time.Time { return now }, MaxStoreWriteLatency: time.Millisecond, MinLatencySamples: 1,
		LatencyOpenDuration: time.Second, WritesPerSecond: 0.5, Burst: 1,
	})
	acquireTestWrite(t, g)(time.Second)
	now = now.Add(time.Second)
	expectWriteShed(t, g, WriteShedRate, time.Second)
	now = now.Add(time.Second)
	probe := acquireTestWrite(t, g) // a rate refusal must not reserve a probe
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			release, err := g.Acquire(t.Context())
			var shed *WriteCapacityExceededError
			if release != nil || !errors.As(err, &shed) || shed.Reason != WriteShedLatency {
				t.Errorf("overlapping probe: %v", err)
			}
		})
	}
	wg.Wait()
	probe(0)
	if m := g.Snapshot(); m.Allowed != 2 || m.ShedLatency != 32 || m.ShedRate != 1 || m.InFlight != 0 || m.CircuitOpen {
		t.Fatalf("probe accounting: %+v", m)
	}
}

func TestWriteGuardExecuteAndElapsedLatency(t *testing.T) {
	now := time.Unix(100, 0)
	g := newTestWriteGuard(t, WriteGuardConfig{MaxStoreWriteLatency: 5 * time.Millisecond, MinLatencySamples: 2, Now: func() time.Time { return now }})
	release := acquireTestWrite(t, g)
	now = now.Add(time.Millisecond)
	release(-1)
	if got := g.Snapshot().LatencyP95; got != time.Millisecond {
		t.Fatalf("measured latency = %v", got)
	}
	failure := errors.New("store write failed")
	ctx := t.Context()
	err := g.Execute(ctx, func(got context.Context) error {
		if got != ctx || g.Snapshot().InFlight != 1 {
			t.Fatal("Execute did not hold a slot with the caller's context")
		}
		now = now.Add(7 * time.Millisecond)
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatalf("lost write error: %v", err)
	}
	if err := g.Execute(ctx, func(context.Context) error { t.Fatal("ran refused write"); return nil }); !errors.Is(err, ErrWriteCapacityExceeded) {
		t.Fatalf("Execute refusal: %v", err)
	}
	if m := g.Snapshot(); m.InFlight != 0 || !m.CircuitOpen || m.LatencyP95 != 7*time.Millisecond {
		t.Fatalf("Execute did not release with elapsed time: %+v", m)
	}
}

func TestWriteGuardIsolatesCreatesFromMetadata(t *testing.T) {
	ca := newControllerCA(t)
	cfg := registryControllerConfig(t, ca)
	cfg.WriteGuard = &WriteGuardConfig{MaxConcurrentWrites: 1}
	cfg.Volumes = &VolumesConfig{Enabled: true}
	s, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	row, resources := registryAgent(t, ca, "node-a")
	f := serveRegistryController(t, s, resources)
	registerExecutionNode(t, f, row)
	pollDirectory(t, s, 1)
	awaitRegisteredLease(t, f, row.NodeID)

	release, err := s.writeGuard.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	f.request(f.public, "POST", "/v2/sandboxes", `{}`, nil, 503)
	f.request(f.public, "POST", "/secrets", `{"name":"test-key","value":"fixture-value"}`, nil, 201)
	release(0, nil)

	release, err = s.metadataGuard.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer release(0, nil)
	f.request(f.public, "GET", "/v2/cluster/events", "", nil, 200)
	raw, _ := diagnosticHTTP(t, f, "/v3/templates", f.key, http.StatusOK)
	var catalog []templateCatalogEntry
	if json.Unmarshal(raw, &catalog) != nil || len(catalog) != 1 || catalog[0].TemplateID != cfg.TemplateID {
		t.Fatalf("disabled or saturated builder hid static templates: %s", raw)
	}
	for _, path := range []string{"/secrets", "/v3/templates", "/v2/volumes", "/v2/nodes/node-a/drain"} {
		if got := f.request(f.public, "POST", path, `{}`, nil, 503); got["reason"] != "concurrency" {
			t.Fatalf("%s not protected by metadata guard: %v", path, got)
		}
	}
	f.create(201)
}

func TestWriteGuardHTTP(t *testing.T) {
	for _, tc := range []struct {
		reason WriteGuardShedReason
		retry  int
	}{
		{WriteShedConcurrency, 1}, {WriteShedRate, 3}, {WriteShedLatency, 2},
	} {
		t.Run(string(tc.reason), func(t *testing.T) {
			now := time.Unix(1, 0)
			g := newTestWriteGuard(t, WriteGuardConfig{
				Now: func() time.Time { return now }, MaxConcurrentWrites: 1, WritesPerSecond: 0.4, Burst: 1,
				MaxStoreWriteLatency: time.Second, MinLatencySamples: 1, LatencyOpenDuration: 1500 * time.Millisecond,
			})
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					now = now.Add(2 * time.Second)
				}
				w.WriteHeader(http.StatusNoContent)
			})
			h := g.Middleware(next)
			switch tc.reason {
			case WriteShedConcurrency:
				defer acquireTestWrite(t, g)(0)
			case WriteShedRate:
				acquireTestWrite(t, g)(0)
			case WriteShedLatency:
				w := httptest.NewRecorder()
				g.WrapWriteHandler(next)(w, httptest.NewRequest(http.MethodPost, "/secrets", nil))
				if w.Code != 204 || !g.Snapshot().CircuitOpen || g.Snapshot().InFlight != 0 {
					t.Fatalf("admitted write: status=%d, guard=%+v", w.Code, g.Snapshot())
				}
			}
			before := g.Snapshot()
			for _, method := range []string{"GET", "HEAD", "OPTIONS"} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(method, "/secrets", nil))
				if w.Code != 204 || g.Snapshot() != before {
					t.Fatalf("%s affected by guard: %d, %+v", method, w.Code, g.Snapshot())
				}
			}
			for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(method, "/secrets", nil))
				var body map[string]any
				if w.Code != 503 || w.Header().Get("Retry-After") != strconv.Itoa(tc.retry) || w.Header().Get("Content-Type") != "application/json" ||
					json.Unmarshal(w.Body.Bytes(), &body) != nil || body["code"] != float64(503) || body["reason"] != string(tc.reason) ||
					body["retryAfterSeconds"] != float64(tc.retry) || body["message"] == nil || body["message"] == "" {
					t.Fatalf("%s: %d %v %s", method, w.Code, w.Header(), w.Body.String())
				}
			}
		})
	}
}

func TestWriteGuardConcurrentAccounting(t *testing.T) {
	const workers, attempts = 64, 100
	g := newTestWriteGuard(t, WriteGuardConfig{MaxConcurrentWrites: 4, Burst: 200, WritesPerSecond: 1, Now: func() time.Time { return time.Time{} }})
	var wg sync.WaitGroup
	var successes atomic.Uint64
	start := make(chan struct{})
	for range workers {
		wg.Go(func() {
			<-start
			for range attempts {
				release, err := g.Acquire(t.Context())
				if err != nil {
					if !errors.Is(err, ErrWriteCapacityExceeded) {
						t.Errorf("unexpected error: %v", err)
					}
					continue
				}
				successes.Add(1)
				if n := g.Snapshot().InFlight; n < 1 || n > 4 {
					t.Errorf("in-flight count = %d", n)
				}
				release(time.Millisecond)
				release(0)
			}
		})
	}
	close(start)
	wg.Wait()
	m := g.Snapshot()
	if m.Allowed == 0 || m.Allowed > 200 || m.Allowed != successes.Load() || m.InFlight != 0 ||
		m.Allowed+m.ShedConcurrency+m.ShedRate+m.ShedLatency != workers*attempts {
		t.Fatalf("lost or double-counted writes: %+v, observed %d admissions", m, successes.Load())
	}
}
