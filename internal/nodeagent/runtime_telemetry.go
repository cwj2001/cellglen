package nodeagent

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"time"

	"github.com/cwj2001/cellglen/internal/observability"
)

func (a *Agent) validateRuntimeTelemetry(c Config) error {
	if err := c.validateTelemetry(); err != nil {
		return err
	}
	if o := c.OTLP; o != nil {
		pinned := a.cfg.OTLP
		if o.CAFile != "" || o.HeadersFile != "" || len(o.Headers) != 0 {
			if pinned == nil || o.Endpoint != pinned.Endpoint ||
				o.CAFile != "" && o.CAFile != pinned.CAFile ||
				o.HeadersFile != "" && o.HeadersFile != pinned.HeadersFile ||
				len(o.Headers) != 0 && !reflect.DeepEqual(o.Headers, pinned.Headers) {
				return errors.New("reload cannot change pinned OTLP credentials or their destination")
			}
		}
	}
	if s := c.EventSink; s != nil {
		var jsonlPath, outboxDir string
		if pinned := a.cfg.EventSink; pinned != nil {
			jsonlPath, outboxDir = pinned.JSONLPath, pinned.OutboxDir
		}
		if s.JSONLPath != "" && s.JSONLPath != jsonlPath {
			return errors.New("reload cannot change pinned eventSink jsonlPath")
		}
		if s.OutboxDir != outboxDir {
			return errors.New("reload cannot change pinned eventSink outboxDir")
		}
	}
	if s := c.SandboxMetrics; s != nil {
		if s.JSONLPath != "" && (a.cfg.SandboxMetrics == nil || s.JSONLPath != a.cfg.SandboxMetrics.JSONLPath) {
			return errors.New("reload cannot change pinned sandboxMetrics jsonlPath")
		}
		if s.Enabled && !a.resources.SandboxCgroupMetricsEnabled() {
			return errors.New("sandboxMetrics requires enrolled nodeResources.runtimeCPU")
		}
	}
	return nil
}

func (a *Agent) prepareRuntimeTelemetry(old, next *Config) (commit, abort func(), err error) {
	p := &a.runtimePolicy
	otlpChanged := !reflect.DeepEqual(old.OTLP, next.OTLP)
	// Colocated mode with no node-level EventSink config delegates eventSink lifecycle
	// to the embedding controller (which installs and reloads a.SetEventSink directly).
	sinkChanged := !reflect.DeepEqual(old.EventSink, next.EventSink) && !(a.local && a.cfg.EventSink == nil)
	metricsChanged := !reflect.DeepEqual(old.SandboxMetrics, next.SandboxMetrics)
	var collector *observability.OTLPExporter
	var events *observability.AsyncEventSink
	var metrics *sandboxMetricsRuntime
	var samples *observability.SandboxMetricsSink
	var startMetrics, commitEvents, commitSamples, abortSamples func()

	abort = func() {
		if abortSamples != nil {
			abortSamples()
		}
		if metrics != nil {
			metrics.cancel() // the prepared sampler was never started
		}
		closeRuntimeTelemetry(collector, events, nil, samples)
	}
	if otlpChanged {
		collector, err = next.OTLP.Open("cellglen-node-agent")
		if err != nil {
			return nil, nil, err
		}
	}
	if sinkChanged && next.EventSink != nil {
		c := next.EventSink
		a.mu.Lock()
		oldSink, owned := a.eventSink.Load(), a.ownsEventSink
		a.mu.Unlock()
		switch {
		case c.OutboxDir != "":
			var previous *observability.AsyncEventSink
			if owned && old.EventSink != nil && old.EventSink.OutboxDir != "" {
				previous = oldSink
			}
			events, commitEvents, err = observability.PrepareOutboxReload(previous, c.OutboxDir,
				observability.NewHTTPBatchBackend(c.HTTPEndpoint, nil, nil), c.asyncOptions())
		case owned && old.EventSink != nil && c.JSONLPath != "" && c.JSONLPath == old.EventSink.JSONLPath:
			events, commitEvents, err = oldSink.PrepareJSONLReload(c.MaxBytes, c.MaxBackups, c.asyncOptions())
		default:
			events, err = c.open()
		}
		if err != nil {
			abort()
			return nil, nil, err
		}
	}
	if c := next.SandboxMetrics; metricsChanged && c != nil && c.Enabled {
		if prev := p.sandboxMetrics.Load(); prev != nil && old.SandboxMetrics != nil && c.JSONLPath != "" && c.JSONLPath == old.SandboxMetrics.JSONLPath {
			samples, commitSamples, abortSamples, err = prev.sink.PrepareJSONLReload(c)
		} else {
			samples, err = observability.OpenSandboxMetricsSink(c)
		}
		if err != nil {
			abort()
			return nil, nil, err
		}
		metrics, startMetrics = a.prepareSandboxMetrics(samples, c.SampleInterval())
	}

	return func() {
		var retiredCollector *observability.OTLPExporter
		var retiredSink *observability.AsyncEventSink
		var retiredMetrics *sandboxMetricsRuntime
		if otlpChanged {
			retiredCollector = p.otlp.Swap(collector)
		}
		if sinkChanged {
			if commitEvents != nil {
				commitEvents()
			}
			a.mu.Lock()
			oldSink := a.eventSink.Swap(events)
			if a.ownsEventSink {
				retiredSink = oldSink
			}
			a.ownsEventSink = events != nil
			a.mu.Unlock()
		}
		if metricsChanged {
			retiredMetrics = p.sandboxMetrics.Swap(metrics)
			if retiredMetrics != nil {
				retiredMetrics.cancel()
			}
			if commitSamples != nil {
				commitSamples()
			}
			if startMetrics != nil {
				startMetrics()
			}
		}
		closeRuntimeTelemetry(retiredCollector, retiredSink, retiredMetrics, nil)
	}, abort, nil
}

func closeRuntimeTelemetry(collector *observability.OTLPExporter, events *observability.AsyncEventSink, metrics *sandboxMetricsRuntime, samples *observability.SandboxMetricsSink) {
	if collector == nil && events == nil && metrics == nil && samples == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := errors.Join(metrics.Close(ctx), samples.Close(ctx), collector.Close(ctx))
	if events != nil {
		err = errors.Join(err, events.Close(ctx))
	}
	if err != nil {
		slog.Warn("retired node telemetry did not drain cleanly", "error", err)
	}
}
