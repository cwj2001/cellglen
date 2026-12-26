package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
)

type sandboxMetricsRuntime struct {
	metrics *observability.SandboxMetrics
	sink    *observability.SandboxMetricsSink
	cancel  context.CancelFunc
	done    chan struct{}
}

func (a *Agent) startSandboxMetrics() error {
	cfg := a.cfg.SandboxMetrics
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	if !a.resources.SandboxCgroupMetricsEnabled() {
		return errors.New("sandboxMetrics requires enrolled nodeResources.runtimeCPU")
	}
	sink, err := observability.OpenSandboxMetricsSink(cfg)
	if err != nil {
		return err
	}
	r, start := a.prepareSandboxMetrics(sink, cfg.SampleInterval())
	a.runtimePolicy.sandboxMetrics.Store(r)
	start()
	return nil
}

func (a *Agent) prepareSandboxMetrics(sink *observability.SandboxMetricsSink, interval time.Duration) (*sandboxMetricsRuntime, func()) {
	ctx, cancel := context.WithCancel(a.lifeCtx)
	r := &sandboxMetricsRuntime{metrics: observability.NewSandboxMetrics(a.cfg.ID, sink), sink: sink, cancel: cancel, done: make(chan struct{})}
	source := sandboxMetricsSource{journal: a.journal.reader(), node: a.cfg.ID, incarnation: a.Incarnation(), home: a.cfg.Worker.Home, sample: a.resources.SampleSandboxCgroup}
	// Close joins the sampler with a deadline rather than holding up a.wg on host reads.
	return r, func() { go r.run(ctx, source, interval) }
}

func (r *sandboxMetricsRuntime) Close(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.cancel()
	var waitErr error
	select {
	case <-r.done:
	case <-ctx.Done():
		waitErr = ctx.Err()
	}
	sinkErr := r.sink.Close(ctx)
	if waitErr == nil || errors.Is(sinkErr, waitErr) {
		return sinkErr
	}
	return errors.Join(waitErr, sinkErr)
}

func (r *sandboxMetricsRuntime) WritePrometheus(w io.Writer) error {
	if r == nil {
		return nil
	}
	return r.metrics.WritePrometheus(w)
}

type sandboxMetricsSource struct {
	journal                 *sql.DB
	node, incarnation, home string
	sample                  func(context.Context, string, string) (worker.SandboxCgroupMetrics, bool, error)
}

func (r *sandboxMetricsRuntime) run(ctx context.Context, source sandboxMetricsSource, interval time.Duration) {
	defer close(r.done)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}
		r.sweep(ctx, source)
		timer.Reset(interval)
	}
}

func (r *sandboxMetricsRuntime) sweep(ctx context.Context, source sandboxMetricsSource) {
	complete := false
	defer func() { r.metrics.FinishSweep(complete) }()
	var last, end string
	if err := source.journal.QueryRowContext(ctx, `SELECT COALESCE(MAX(id),'') FROM bindings WHERE kind='instance' AND phase IN ('ready','paused')`).Scan(&end); err != nil {
		if ctx.Err() == nil {
			r.metrics.Drop()
		}
		return
	}
	const pageSize = 128
	var page [pageSize]sandboxMetricsBinding
	for last < end {
		n, err := source.bindings(ctx, page[:], last, end)
		if err != nil {
			if ctx.Err() == nil {
				r.metrics.Drop()
			}
			return
		}
		if n == 0 {
			break
		}
		for _, b := range page[:n] {
			if ctx.Err() != nil {
				return
			}
			if !identifier.MatchString(b.sid) || !core.ValidStaticTemplateID(b.template) {
				r.metrics.Drop()
				continue
			}
			m, live, err := source.sample(ctx, b.sid, source.home)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				r.metrics.Drop()
				continue
			}
			if !live {
				continue
			}
			r.metrics.Observe(observability.SandboxMetricsSample{
				Time: time.Now().UTC(), SandboxID: b.sid, TemplateID: b.template,
				CPUUsageUS: m.CPUUsageUS, CPUUsageDeltaUS: m.CPUAccountedUS, CPUIntervalUsageUS: m.CPUUsageDeltaUS,
				CPUThrottledUS: m.CPUThrottledUS, CPUThrottledRatio: m.CPUThrottledRatio,
				MemoryCurrentBytes: m.MemoryCurrentBytes, MemoryPeakBytes: m.MemoryPeakBytes, PIDsCurrent: m.PIDsCurrent,
				IO: (*observability.SandboxMetricsIO)(m.IO), IODelta: (*observability.SandboxMetricsIO)(m.IODelta),
			})
		}
		last = page[n-1].sid
	}
	complete = ctx.Err() == nil
}

type sandboxMetricsBinding struct{ sid, template string }

// Close each bounded journal page before doing any host I/O. Never copy private
// payloads (which can contain credentials) into the sampler or the sink.
func (s sandboxMetricsSource) bindings(ctx context.Context, page []sandboxMetricsBinding, last, end string) (int, error) {
	rows, err := s.journal.QueryContext(ctx, `SELECT id,json_extract(CAST(payload AS TEXT),'$.templateId')
		FROM bindings WHERE kind='instance' AND phase IN ('ready','paused') AND id>? AND id<=?
		AND json_extract(CAST(payload AS TEXT),'$.id')=id
		AND json_extract(CAST(payload AS TEXT),'$.owner.nodeId')=?
		AND json_extract(CAST(payload AS TEXT),'$.owner.incarnation')=?
		AND json_type(CAST(payload AS TEXT),'$.owner.generation')='integer'
		AND json_extract(CAST(payload AS TEXT),'$.owner.generation')>0
		ORDER BY id LIMIT ?`, last, end, s.node, s.incarnation, len(page))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var template sql.NullString
		if err := rows.Scan(&page[n].sid, &template); err != nil {
			return 0, err
		}
		page[n].template = template.String
		n++
	}
	return n, rows.Err()
}
