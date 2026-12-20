package server

import (
	"cmp"
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type WritePriority uint8

const (
	PriorityInteractive WritePriority = iota
	PriorityBatch
)

func (p WritePriority) String() string {
	if p == PriorityBatch {
		return "batch"
	}
	return "interactive"
}

type writePriorityKey struct{}

func WithWritePriority(ctx context.Context, p WritePriority) context.Context {
	return context.WithValue(ctx, writePriorityKey{}, p)
}

func WritePriorityFromContext(ctx context.Context) WritePriority {
	p, _ := ctx.Value(writePriorityKey{}).(WritePriority)
	return p
}

// AIMDWriteGuardConfig uses defaults for zero fields. Caller cancellation is
// neutral; IsCongestionError classifies other errors (all by default).
type AIMDWriteGuardConfig struct {
	MinLimit                int              `json:"minLimit,omitempty"`
	InitialLimit            int              `json:"initialLimit,omitempty"`
	MaxLimit                int              `json:"maxLimit,omitempty"`
	SlowStartThreshold      int              `json:"slowStartThreshold,omitempty"`
	TargetRTT               time.Duration    `json:"targetRTT,omitempty"`
	Beta                    float64          `json:"beta,omitempty"`
	AdditiveStep            float64          `json:"additiveStep,omitempty"`
	InteractiveReserveRatio float64          `json:"interactiveReserveRatio,omitempty"`
	MinInteractiveReserve   int              `json:"minInteractiveReserve,omitempty"`
	RetryAfter              time.Duration    `json:"retryAfter,omitempty"`
	IsCongestionError       func(error) bool `json:"-"`
	Now                     func() time.Time `json:"-"`
}

type AIMDWriteGuardMetrics struct {
	Limit               int
	BatchLimit          int
	CWND                float64
	SlowStartThreshold  float64
	InFlight            int
	InFlightInteractive int
	InFlightBatch       int
	AllowedInteractive  uint64
	AllowedBatch        uint64
	ShedInteractive     uint64
	ShedBatch           uint64
	Increases           uint64
	Decreases           uint64
	LastRTT             time.Duration
}

// AIMDWriteGuard shares one adaptive concurrency window across both lanes.
// Batch writes stop short of the full window to leave room for interactive work.
type AIMDWriteGuard struct {
	cfg AIMDWriteGuardConfig

	mu      sync.Mutex
	metrics AIMDWriteGuardMetrics
	epoch   uint64
}

func NewAIMDWriteGuard(cfg AIMDWriteGuardConfig) (*AIMDWriteGuard, error) {
	cfg.MinLimit = cmp.Or(cfg.MinLimit, 4)
	cfg.MaxLimit = cmp.Or(cfg.MaxLimit, 128)
	if cfg.MinLimit < 0 || cfg.MinLimit > cfg.MaxLimit {
		return nil, errors.New("write limits must be positive and ordered")
	}
	if cfg.InitialLimit < 0 || cfg.SlowStartThreshold < 0 || cfg.MinInteractiveReserve < 0 {
		return nil, errors.New("initial limit, slow-start threshold and reserve must be non-negative")
	}
	if cfg.TargetRTT < 0 || cfg.RetryAfter < 0 {
		return nil, errors.New("target RTT and retry delay must be non-negative")
	}
	if cfg.Beta < 0 || cfg.Beta >= 1 || math.IsNaN(cfg.Beta) {
		return nil, errors.New("write backoff factor must be between zero and one")
	}
	if cfg.AdditiveStep < 0 || math.IsNaN(cfg.AdditiveStep) || math.IsInf(cfg.AdditiveStep, 0) {
		return nil, errors.New("write additive step must be finite and positive")
	}
	if cfg.InteractiveReserveRatio < 0 || cfg.InteractiveReserveRatio >= 1 || math.IsNaN(cfg.InteractiveReserveRatio) {
		return nil, errors.New("interactive reserve ratio must be in [0, 1)")
	}
	cfg.InitialLimit = min(cfg.MaxLimit, max(cfg.MinLimit, cmp.Or(cfg.InitialLimit, 16)))
	cfg.SlowStartThreshold = min(cfg.MaxLimit, max(cfg.MinLimit, cmp.Or(cfg.SlowStartThreshold, cfg.MaxLimit/2)))
	cfg.TargetRTT = cmp.Or(cfg.TargetRTT, 25*time.Millisecond)
	cfg.Beta = cmp.Or(cfg.Beta, 0.7)
	cfg.AdditiveStep = cmp.Or(cfg.AdditiveStep, 1)
	cfg.InteractiveReserveRatio = cmp.Or(cfg.InteractiveReserveRatio, 0.25)
	cfg.MinInteractiveReserve = cmp.Or(cfg.MinInteractiveReserve, 1)
	cfg.RetryAfter = cmp.Or(cfg.RetryAfter, time.Second)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	g := &AIMDWriteGuard{cfg: cfg}
	g.metrics.SlowStartThreshold = float64(cfg.SlowStartThreshold)
	g.setWindow(float64(cfg.InitialLimit))
	return g, nil
}

// Only a change in the whole-slot limit can change the reserve.
func (g *AIMDWriteGuard) setWindow(cwnd float64) {
	m := &g.metrics
	m.CWND = cwnd
	limit := g.cfg.MaxLimit
	if cwnd < float64(limit) {
		limit = max(g.cfg.MinLimit, int(math.Floor(cwnd)))
	}
	if limit != m.Limit {
		reserve := max(g.cfg.MinInteractiveReserve, int(math.Ceil(float64(limit)*g.cfg.InteractiveReserveRatio)))
		m.Limit = limit
		m.BatchLimit = max(1, limit-reserve)
	}
}

func (g *AIMDWriteGuard) Acquire(ctx context.Context) (release func(rtt time.Duration, err error), err error) {
	return g.AcquirePriority(ctx, WritePriorityFromContext(ctx))
}

// AcquirePriority returns an idempotent release. A negative RTT measures the
// time holding the slot instead of using a caller-supplied sample.
func (g *AIMDWriteGuard) AcquirePriority(ctx context.Context, priority WritePriority) (release func(rtt time.Duration, err error), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	batch := priority == PriorityBatch
	g.mu.Lock()
	m := &g.metrics
	if m.InFlight >= m.Limit || batch && m.InFlight >= m.BatchLimit {
		if batch {
			m.ShedBatch++
		} else {
			m.ShedInteractive++
		}
		g.mu.Unlock()
		return nil, &WriteCapacityExceededError{
			Reason: WriteShedConcurrency, RetryAfter: g.cfg.RetryAfter, Message: "controller write concurrency limit reached",
		}
	}
	m.InFlight++
	if batch {
		m.AllowedBatch++
		m.InFlightBatch++
	} else {
		m.AllowedInteractive++
		m.InFlightInteractive++
	}
	admittedEpoch := g.epoch
	g.mu.Unlock()

	admittedAt := g.cfg.Now()
	var once sync.Once
	return func(rtt time.Duration, err error) {
		once.Do(func() {
			if rtt < 0 {
				rtt = max(0, g.cfg.Now().Sub(admittedAt))
			}
			g.finishWrite(batch, admittedEpoch, rtt, err)
		})
	}, nil
}

func (g *AIMDWriteGuard) finishWrite(batch bool, admittedEpoch uint64, rtt time.Duration, err error) {
	canceled := errors.Is(err, context.Canceled)
	congested := rtt > g.cfg.TargetRTT
	if !congested && err != nil && !canceled {
		congested = g.cfg.IsCongestionError == nil || g.cfg.IsCongestionError(err)
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	m := &g.metrics
	m.InFlight--
	if batch {
		m.InFlightBatch--
	} else {
		m.InFlightInteractive--
	}
	m.LastRTT = rtt
	if canceled {
		return
	}
	if congested {
		// A stall can affect every outstanding write. Back off once for the
		// entire cohort, but let the very next admission signal a new stall.
		if admittedEpoch == g.epoch {
			g.epoch++
			g.setWindow(max(float64(g.cfg.MinLimit), m.CWND*g.cfg.Beta))
			m.SlowStartThreshold = m.CWND
			m.Decreases++
		}
		return
	}
	if m.CWND < float64(g.cfg.MaxLimit) {
		step := 1.0
		if m.CWND >= m.SlowStartThreshold {
			step = g.cfg.AdditiveStep / m.CWND
		}
		g.setWindow(min(float64(g.cfg.MaxLimit), m.CWND+step))
		m.Increases++
	}
}

func (g *AIMDWriteGuard) Snapshot() AIMDWriteGuardMetrics {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.metrics
}

func (g *AIMDWriteGuard) Execute(ctx context.Context, fn func(context.Context) error) error {
	return g.ExecutePriority(ctx, WritePriorityFromContext(ctx), fn)
}

func (g *AIMDWriteGuard) ExecutePriority(ctx context.Context, priority WritePriority, fn func(context.Context) error) (err error) {
	release, err := g.AcquirePriority(ctx, priority)
	if err != nil {
		return err
	}
	defer func() { release(-1, err) }()
	return fn(ctx)
}

func (g *AIMDWriteGuard) WrapWriteHandler(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			next(w, r)
			return
		}
		priority := WritePriorityFromContext(r.Context())
		if strings.EqualFold(r.Header.Get("X-Write-Priority"), "batch") {
			priority = PriorityBatch
		}
		release, err := g.AcquirePriority(r.Context(), priority)
		if err != nil {
			var shed *WriteCapacityExceededError
			if !errors.As(err, &shed) {
				reject(w, http.StatusRequestTimeout, err.Error())
				return
			}
			seconds := shed.RetryAfterSeconds()
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			writeJSON(w, shed.HTTPStatus(), map[string]any{
				"code":              shed.HTTPStatus(),
				"message":           shed.Message,
				"reason":            string(shed.Reason),
				"retryAfterSeconds": seconds,
			})
			return
		}
		defer func() { release(-1, r.Context().Err()) }()
		next(w, r)
	}
}

func (g *AIMDWriteGuard) Middleware(next http.Handler) http.Handler {
	return g.WrapWriteHandler(next.ServeHTTP)
}
