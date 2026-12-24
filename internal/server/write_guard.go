package server

import (
	"context"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/configjson"
)

type WriteGuardShedReason string

const (
	WriteShedConcurrency WriteGuardShedReason = "concurrency"
	WriteShedRate        WriteGuardShedReason = "rate"
	WriteShedLatency     WriteGuardShedReason = "latency"
)

var ErrWriteCapacityExceeded = errors.New("controller write capacity exceeded")

type WriteCapacityExceededError struct {
	Reason     WriteGuardShedReason
	RetryAfter time.Duration
	Message    string
}

func (e *WriteCapacityExceededError) Error() string   { return e.Message }
func (e *WriteCapacityExceededError) Unwrap() error   { return ErrWriteCapacityExceeded }
func (e *WriteCapacityExceededError) HTTPStatus() int { return http.StatusServiceUnavailable }

func (e *WriteCapacityExceededError) RetryAfterSeconds() int {
	if e.RetryAfter <= time.Second {
		return 1
	}
	return 1 + int((e.RetryAfter-1)/time.Second)
}

// WriteGuardConfig defaults to static admission. In static mode a zero
// MaxStoreWriteLatency disables latency shedding but not measurements.
type WriteGuardConfig struct {
	Mode                 string           `json:"mode,omitempty"`
	MaxConcurrentWrites  int              `json:"maxConcurrentWrites,omitempty"`
	WritesPerSecond      float64          `json:"writesPerSecond,omitempty"`
	Burst                int              `json:"burst,omitempty"`
	MaxStoreWriteLatency time.Duration    `json:"maxStoreWriteLatency,omitempty"`
	LatencyWindowSize    int              `json:"latencyWindowSize,omitempty"`
	MinLatencySamples    int              `json:"minLatencySamples,omitempty"`
	LatencyOpenDuration  time.Duration    `json:"latencyOpenDuration,omitempty"`
	Now                  func() time.Time `json:"-"`

	// AIMD-only window bounds, starting concurrency and latency objective.
	MinLimit     int           `json:"minLimit,omitempty"`
	InitialLimit int           `json:"initialLimit,omitempty"`
	MaxLimit     int           `json:"maxLimit,omitempty"`
	TargetRTT    time.Duration `json:"targetRTT,omitempty"`
}

// UnmarshalJSON accepts duration strings as well as legacy nanosecond integers.
func (cfg *WriteGuardConfig) UnmarshalJSON(data []byte) error {
	next := *cfg
	if err := configjson.DecodeFields(data, map[string]any{
		"mode":                 &next.Mode,
		"maxConcurrentWrites":  &next.MaxConcurrentWrites,
		"writesPerSecond":      &next.WritesPerSecond,
		"burst":                &next.Burst,
		"maxStoreWriteLatency": &next.MaxStoreWriteLatency,
		"latencyWindowSize":    &next.LatencyWindowSize,
		"minLatencySamples":    &next.MinLatencySamples,
		"latencyOpenDuration":  &next.LatencyOpenDuration,
		"minLimit":             &next.MinLimit,
		"initialLimit":         &next.InitialLimit,
		"maxLimit":             &next.MaxLimit,
		"targetRTT":            &next.TargetRTT,
	}); err != nil {
		return err
	}
	*cfg = next
	return nil
}

type WriteGuardMetrics struct {
	Allowed         uint64
	ShedConcurrency uint64
	ShedRate        uint64
	ShedLatency     uint64
	InFlight        int64
	LatencyP95      time.Duration
	CircuitOpen     bool
}

// WriteGuard is a non-blocking admission gate shared by controller store writes.
// One lock covers all three limits, so refusal never reserves another resource.
type WriteGuard struct {
	cfg WriteGuardConfig

	mu            sync.Mutex
	metrics       WriteGuardMetrics
	tokens        float64
	lastRefill    time.Time
	openUntil     time.Time
	probeInFlight bool
	latencies     []time.Duration
	ordered       []time.Duration
	next          int
}

func (cfg *WriteGuardConfig) normalizeStatic() error {
	if cfg.Mode != "" && cfg.Mode != "static" {
		return errors.New("static write guard requires an empty or static mode")
	}
	if cfg.MinLimit != 0 || cfg.InitialLimit != 0 || cfg.MaxLimit != 0 || cfg.TargetRTT != 0 {
		return errors.New("minLimit, initialLimit, maxLimit and targetRTT require mode aimd")
	}
	if cfg.MaxConcurrentWrites < 0 || cfg.Burst < 0 {
		return errors.New("write concurrency and burst must be non-negative")
	}
	if cfg.WritesPerSecond < 0 || math.IsNaN(cfg.WritesPerSecond) || math.IsInf(cfg.WritesPerSecond, 0) {
		return errors.New("write rate must be finite and non-negative")
	}
	if cfg.MaxStoreWriteLatency < 0 || cfg.LatencyOpenDuration < 0 {
		return errors.New("write latency and cooldown must be non-negative")
	}
	if cfg.LatencyWindowSize < 0 || cfg.MinLatencySamples < 0 {
		return errors.New("latency window and minimum samples must be non-negative")
	}
	if cfg.MaxConcurrentWrites == 0 {
		cfg.MaxConcurrentWrites = 16
	}
	if cfg.WritesPerSecond == 0 {
		cfg.WritesPerSecond = 50
	}
	if cfg.Burst == 0 {
		cfg.Burst = max(1, int(math.Ceil(cfg.WritesPerSecond)))
	}
	if cfg.LatencyWindowSize == 0 {
		cfg.LatencyWindowSize = 64
	}
	if cfg.MinLatencySamples == 0 {
		cfg.MinLatencySamples = min(8, cfg.LatencyWindowSize)
	}
	if cfg.MinLatencySamples > cfg.LatencyWindowSize {
		return errors.New("minimum latency samples exceed the window size")
	}
	if cfg.LatencyOpenDuration == 0 {
		cfg.LatencyOpenDuration = 5 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return nil
}

func NewWriteGuard(cfg WriteGuardConfig) (*WriteGuard, error) {
	if err := cfg.normalizeStatic(); err != nil {
		return nil, err
	}
	return &WriteGuard{cfg: cfg, tokens: float64(cfg.Burst), lastRefill: cfg.Now()}, nil
}

// Acquire returns an idempotent release function. Pass the store's actual write
// latency, or a negative duration to measure the entire time holding the slot.
func (g *WriteGuard) Acquire(ctx context.Context) (release func(storeWriteLatency time.Duration), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.cfg.Now()
	probe := g.metrics.CircuitOpen
	if probe && (g.probeInFlight || now.Before(g.openUntil)) {
		g.metrics.ShedLatency++
		return nil, &WriteCapacityExceededError{
			Reason: WriteShedLatency, RetryAfter: max(time.Second, g.openUntil.Sub(now)), Message: "controller store writes are slow",
		}
	}
	if g.metrics.InFlight >= int64(g.cfg.MaxConcurrentWrites) {
		g.metrics.ShedConcurrency++
		return nil, &WriteCapacityExceededError{
			Reason: WriteShedConcurrency, RetryAfter: time.Second, Message: "controller write concurrency limit reached",
		}
	}
	// Refill from the last admission so a stream of refused attempts cannot
	// accumulate rounding error and delay the next token.
	elapsed := max(0, now.Sub(g.lastRefill))
	tokens := min(float64(g.cfg.Burst), g.tokens+elapsed.Seconds()*g.cfg.WritesPerSecond)
	if tokens < 1 {
		g.metrics.ShedRate++
		nanos := math.Ceil((1 - tokens) / g.cfg.WritesPerSecond * float64(time.Second))
		retry := time.Duration(math.MaxInt64)
		if nanos < math.MaxInt64 {
			retry = time.Duration(nanos)
		}
		return nil, &WriteCapacityExceededError{
			Reason: WriteShedRate, RetryAfter: retry, Message: "controller write rate limit reached",
		}
	}

	g.probeInFlight = probe
	g.tokens = tokens - 1
	if elapsed > 0 {
		g.lastRefill = now
	}
	g.metrics.Allowed++
	g.metrics.InFlight++
	var once sync.Once
	return func(latency time.Duration) {
		once.Do(func() {
			if latency < 0 {
				latency = max(0, g.cfg.Now().Sub(now))
			}
			g.finishWrite(latency, probe)
		})
	}, nil
}

func (g *WriteGuard) finishWrite(latency time.Duration, probe bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.metrics.InFlight--
	if probe {
		g.probeInFlight = false
		if latency <= g.cfg.MaxStoreWriteLatency {
			g.metrics.CircuitOpen = false
			g.latencies = g.latencies[:0]
			g.ordered = g.ordered[:0]
			g.next = 0
		} else {
			g.openUntil = g.cfg.Now().Add(g.cfg.LatencyOpenDuration)
		}
	}
	g.recordWriteLatency(latency)
	// Completions from before a trip still count, but cannot extend the cooldown.
	if !g.metrics.CircuitOpen && g.cfg.MaxStoreWriteLatency > 0 && len(g.latencies) >= g.cfg.MinLatencySamples && g.metrics.LatencyP95 > g.cfg.MaxStoreWriteLatency {
		g.metrics.CircuitOpen = true
		g.openUntil = g.cfg.Now().Add(g.cfg.LatencyOpenDuration)
	}
}

// Keep an ordered view of the ring, replacing just the evicted observation
// rather than copying and sorting the entire window on every completion.
func (g *WriteGuard) recordWriteLatency(latency time.Duration) {
	if len(g.latencies) == g.cfg.LatencyWindowSize {
		i, _ := slices.BinarySearch(g.ordered, g.latencies[g.next])
		g.ordered = slices.Delete(g.ordered, i, i+1)
		g.latencies[g.next] = latency
		g.next = (g.next + 1) % len(g.latencies)
	} else {
		g.latencies = append(g.latencies, latency)
	}
	i, _ := slices.BinarySearch(g.ordered, latency)
	g.ordered = slices.Insert(g.ordered, i, latency)
	n := len(g.ordered)
	g.metrics.LatencyP95 = g.ordered[n-n/20-1] // ceil(0.95*n) - 1
}

func (g *WriteGuard) Snapshot() WriteGuardMetrics {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.metrics
}

func (g *WriteGuard) Execute(ctx context.Context, fn func(context.Context) error) error {
	release, err := g.Acquire(ctx)
	if err != nil {
		return err
	}
	defer release(-1)
	return fn(ctx)
}

// WrapWriteHandler is for controller store routes, not the execution data plane.
func (g *WriteGuard) WrapWriteHandler(next http.HandlerFunc) http.HandlerFunc {
	return g.wrapWriteHandler(next, nil)
}

func (g *WriteGuard) wrapWriteHandler(next http.HandlerFunc, onShed func()) http.HandlerFunc {
	return wrapWriteHandler(next, onShed, func(w http.ResponseWriter, r *http.Request) error {
		release, err := g.Acquire(r.Context())
		if err != nil {
			return err
		}
		defer release(-1)
		next(w, r)
		return nil
	})
}

// Only admission failures are returned. An admitted handler owns its response.
func wrapWriteHandler(next http.HandlerFunc, onShed func(), guarded func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			next(w, r)
			return
		}
		if err := guarded(w, r); err != nil {
			var shed *WriteCapacityExceededError
			if !errors.As(err, &shed) {
				reject(w, http.StatusRequestTimeout, err.Error())
				return
			}
			if onShed != nil {
				onShed()
			}
			seconds := shed.RetryAfterSeconds()
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			writeJSON(w, shed.HTTPStatus(), map[string]any{
				"code":              shed.HTTPStatus(),
				"message":           shed.Message,
				"reason":            string(shed.Reason),
				"retryAfterSeconds": seconds,
			})
		}
	}
}

func (g *WriteGuard) Middleware(next http.Handler) http.Handler {
	return g.WrapWriteHandler(next.ServeHTTP)
}
