package server

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

// A store caller can supply its own RTT and error. The static guard only
// measures latency; its public, single-argument release remains unchanged.
type controllerWriteGuard interface {
	Acquire(context.Context) (func(time.Duration, error), error)
	Execute(context.Context, func(context.Context) error) error
	WrapWriteHandler(http.HandlerFunc) http.HandlerFunc
	wrapWriteHandler(http.HandlerFunc, func()) http.HandlerFunc
	Middleware(http.Handler) http.Handler
	Snapshot() WriteGuardMetrics
}

type staticAdmission struct{ *WriteGuard }
type aimdAdmission struct{ *AIMDWriteGuard }

func (cfg WriteGuardConfig) validate() error {
	switch cfg.Mode {
	case "", "static":
		return cfg.normalizeStatic()
	case "aimd":
		_, err := cfg.newAIMD()
		return err
	default:
		return errors.New("mode must be empty, static or aimd")
	}
}

func (cfg WriteGuardConfig) newAIMD() (*AIMDWriteGuard, error) {
	if cfg.MaxConcurrentWrites != 0 || cfg.WritesPerSecond != 0 || cfg.Burst != 0 || cfg.MaxStoreWriteLatency != 0 ||
		cfg.LatencyWindowSize != 0 || cfg.MinLatencySamples != 0 || cfg.LatencyOpenDuration != 0 {
		return nil, errors.New("static concurrency, rate and latency settings cannot be used with mode aimd")
	}
	return NewAIMDWriteGuard(AIMDWriteGuardConfig{
		MinLimit: cfg.MinLimit, InitialLimit: cfg.InitialLimit, MaxLimit: cfg.MaxLimit,
		TargetRTT: cfg.TargetRTT, Now: cfg.Now,
	})
}

func newControllerWriteGuard(cfg WriteGuardConfig) (controllerWriteGuard, error) {
	if cfg.Mode == "aimd" {
		g, err := cfg.newAIMD()
		if err != nil {
			return nil, err
		}
		return aimdAdmission{g}, nil
	}
	g, err := NewWriteGuard(cfg)
	if err != nil {
		return nil, err
	}
	return staticAdmission{g}, nil
}

func (g staticAdmission) Acquire(ctx context.Context) (func(time.Duration, error), error) {
	release, err := g.WriteGuard.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	return func(rtt time.Duration, _ error) { release(rtt) }, nil
}

func (g aimdAdmission) Snapshot() WriteGuardMetrics {
	m := g.AIMDWriteGuard.Snapshot()
	return WriteGuardMetrics{
		Allowed: m.AllowedInteractive + m.AllowedBatch, ShedConcurrency: m.ShedInteractive + m.ShedBatch,
		InFlight: int64(m.InFlight),
	}
}

var errGuardedWrite = errors.New("controller write failed")
var errWriteRefused = errors.New("write not attempted")

// HTTP handlers report store failures through their response, not a Go return
// value. Keep request body deadline control available through the wrapper.
type writeOutcome struct {
	http.ResponseWriter
	err error
}

func (w *writeOutcome) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// A failed store write can still return a live sandbox or a retryable 503.
func recordWriteError(w http.ResponseWriter, err error) {
	if outcome, ok := w.(*writeOutcome); ok {
		outcome.err = err
	}
}

func (w *writeOutcome) WriteHeader(status int) {
	switch status {
	case http.StatusInternalServerError, http.StatusGatewayTimeout:
		w.err = errGuardedWrite
	case http.StatusNotImplemented, http.StatusServiceUnavailable:
		// Placement and capacity refusals say nothing about store latency.
		if w.err == nil {
			w.err = errWriteRefused
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *writeOutcome) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if err != nil {
		w.err = err
	}
	return n, err
}

func (g *AIMDWriteGuard) wrapWriteHandler(next http.HandlerFunc, onShed func()) http.HandlerFunc {
	return wrapWriteHandler(next, onShed, func(w http.ResponseWriter, r *http.Request) error {
		priority := WritePriorityFromContext(r.Context())
		if strings.EqualFold(r.Header.Get("X-Write-Priority"), "batch") {
			priority = PriorityBatch
		}
		release, err := g.AcquirePriority(r.Context(), priority)
		if err != nil {
			return err
		}
		outcome := &writeOutcome{ResponseWriter: w}
		defer func() { release(-1, cmp.Or(r.Context().Err(), outcome.err)) }()
		next(outcome, r)
		return nil
	})
}

// The caller holds d.mu or is initializing the router. Publish an owned
// snapshot together with the directory's label and fence changes.
func (d *executionRouter) setNodeTaints(taints map[string][]NodeTaint) {
	var snapshot map[string][]NodeTaint
	if len(taints) != 0 {
		snapshot = make(map[string][]NodeTaint, len(taints))
		for id, entries := range taints {
			snapshot[id] = slices.Clone(entries)
		}
	}
	d.nodeTaints = snapshot
}

// Keep taints out of the shared eligible set: tolerations are request-specific.
func (d *executionRouter) schedulingReady(n *executionNode) bool {
	if n.draining || n.fenced(d.nodeFailover) || n.templateCatchup.replay || n.policyUnknown || n.policyDirectoryInvalid ||
		n.info.PolicyVersion != n.policyVersion || !n.policyCustodyMatches(&n.info) {
		return false
	}
	if len(n.conditions) == 0 {
		return true
	}
	ok, _ := NodeConditionsAllowScheduling(n.conditions)
	return ok
}

// A pinned route identifies an existing owner, not permission to create on it.
func (d *executionRouter) admits(n *executionNode) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.byID[n.config.ID] == n && d.allowsScheduling(n, nil)
}

// The caller holds router.mu, including when rechecking after a probe.
func (d *executionRouter) allowsScheduling(n *executionNode, tolerations []Toleration) bool {
	if !d.schedulingReady(n) {
		return false
	}
	taints := d.nodeTaints[n.config.ID]
	return len(taints) == 0 || ToleratesAllNoSchedule(taints, tolerations)
}

func (d *executionRouter) softTaints(n *executionNode, tolerations []Toleration) int {
	if taints := d.nodeTaints[n.config.ID]; len(taints) != 0 {
		return UntoleratedPreferNoSchedule(taints, tolerations)
	}
	return 0
}

// A configured legacy default is compatible but is not a positive cache
// report. Only advertised ready templates earn the affinity bonus.
func (n *executionNode) hasCachedTemplate(id string) bool {
	if len(n.heartbeat.ReadyTemplates) == 0 && len(n.info.TemplateCatalog) == 0 {
		return false
	}
	_, ready := n.templateFor(id)
	return ready
}

func (d *executionRouter) chooseCapacityP2C(r *capacityRequest, now time.Time, trace bool) (capacityRank, *p2cTrace) {
	var best capacityRank
	for _, n := range r.nodes[:r.count] {
		rank, ok := d.rankCapacity(n, r, now)
		if !ok {
			continue
		}
		if best.node == nil {
			best = rank
			continue
		}
		better, branch := compareCapacityFit(rank, best)
		if branch == "" {
			branch = "cost"
			order := cmp.Compare(rank.p2cCost(r.templateID), best.p2cCost(r.templateID))
			if order == 0 {
				branch, order = "startup", rank.startup.compare(best.startup)
			}
			if order == 0 {
				branch, order = "softTaints", cmp.Compare(rank.softTaints, best.softTaints)
			}
			better = order < 0
			if order == 0 {
				branch, better = "draw", p2cDraw(d.p2cDraw, 2) == 1
			}
		}
		if better {
			best, rank = rank, best
		}
		if trace && now.Sub(d.lastP2CTrace) >= time.Second {
			d.lastP2CTrace = now
			return best, &p2cTrace{winner: best.evidence(), runnerUp: rank.evidence(), branch: branch}
		}
		return best, nil
	}
	return best, nil
}
