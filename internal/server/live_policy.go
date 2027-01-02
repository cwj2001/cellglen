package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"reflect"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
)

// A generation owns all controller-side consumers. Existing requests may
// finish on the old generation; neither the router nor the authority moves.
type controllerRuntime struct {
	cfg              Config
	writes, metadata controllerWriteGuard
	otlp             *observability.OTLPExporter
	sink             *observability.AsyncEventSink
	bindings         map[string]core.Storage
	data             *datagateway.Handler
	handler          http.Handler
}

func (s *sandboxGateway) liveConfig() *Config {
	if current := s.runtime.Load(); current != nil {
		return &current.cfg
	}
	return &s.cfg
}
func (s *sandboxGateway) currentOTLP() *observability.OTLPExporter {
	if current := s.runtime.Load(); current != nil {
		return current.otlp
	}
	return s.otlp
}
func (s *sandboxGateway) currentSink() *observability.AsyncEventSink {
	if current := s.runtime.Load(); current != nil {
		return current.sink
	}
	return s.eventSink
}
func (s *sandboxGateway) currentBindings() map[string]core.Storage {
	if current := s.runtime.Load(); current != nil {
		return current.bindings
	}
	return s.bindings
}
func (s *sandboxGateway) traceHandler(name string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.currentOTLP().TraceHandler(name, next)(w, r) }
}

func isAdaptiveAIMD(c *WriteGuardConfig) bool {
	return c != nil && c.Mode == "aimd" && (c.MaxLimit == 0 || c.MinLimit != c.MaxLimit)
}

func guards(c *WriteGuardConfig, pgMaxOpenConns int) (controllerWriteGuard, controllerWriteGuard, error) {
	if c == nil {
		return nil, nil, nil
	}
	creates := *c
	if creates.Mode == "aimd" && creates.TargetRTT == 0 {
		creates.TargetRTT = 1500 * time.Millisecond
	}
	write, err := newControllerWriteGuard(creates)
	if err != nil {
		return nil, nil, err
	}
	meta := *c
	if pgMaxOpenConns > 0 && isAdaptiveAIMD(c) {
		// A persisted policy may target a larger pool on another replica.
		pgCap := max(1, pgMaxOpenConns*3/4)
		if meta.MinLimit > pgCap {
			slog.Warn("clamping metadata guard minimum to PostgreSQL pool ceiling",
				"minLimit", meta.MinLimit, "pgCap", pgCap, "postgresMaxOpenConns", pgMaxOpenConns)
		}
		meta.MinLimit = min(cmp.Or(meta.MinLimit, 4), pgCap)
		meta.MaxLimit = min(cmp.Or(meta.MaxLimit, 128), pgCap)
		// NewAIMDWriteGuard clamps the initial window and slow-start threshold to these bounds.
		meta.InitialLimit = cmp.Or(meta.InitialLimit, pgMaxOpenConns/2)
	}
	metadata, err := newControllerWriteGuard(meta)
	return write, metadata, err
}

func (d *executionRouter) burstTracker(id string) *BurstPressureTracker {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if n := d.byID[id]; n != nil {
		return d.nodeBurst(n)
	}
	return d.burst
}

func (d *executionRouter) nodeBurst(n *executionNode) *BurstPressureTracker {
	if a := d.scoped[n.config.ID]; a != nil && a.burst != nil {
		return a.burst
	}
	return d.burst
}

func assign[T any](target *T, override *T) {
	if override != nil {
		*target = *override
	}
}

func overlayController(c *Config, p controlstreams.PolicyBundle) error {
	if d := p.DataPlane; d != nil {
		assign(&c.SandboxDomain, d.SandboxDomain)
		assign(&c.TCPDomain, d.TCPDomain)
		if d.PublicAppPorts != nil {
			c.PublicAppPorts = d.PublicAppPorts
		}
		if d.AllowedWebSocketOrigins != nil {
			c.AllowedWebSocketOrigins = d.AllowedWebSocketOrigins
		}
	}
	if g := p.Governance; g != nil {
		assign(&c.MaxConcurrentCreates, g.MaxConcurrentCreates)
		assign(&c.MaxInstances, g.MaxInstances)
		assign(&c.MaxAsyncQueued, g.MaxAsyncQueued)
		assign(&c.DefaultTimeoutSeconds, g.DefaultTimeoutSeconds)
		assign(&c.MaxTimeoutSeconds, g.MaxTimeoutSeconds)
		if g.WriteGuard != nil {
			c.WriteGuard = nil
			if err := json.Unmarshal(g.WriteGuard, &c.WriteGuard); err != nil {
				return err
			}
		}
		if g.BurstPressure != nil {
			c.BurstPressure = nil
			if err := json.Unmarshal(g.BurstPressure, &c.BurstPressure); err != nil {
				return err
			}
		}
	}
	if o := p.Observability; o != nil {
		assign(&c.PhaseTrace, o.PhaseTrace)
		if o.OTLP != nil {
			pinned := c.OTLP
			c.OTLP = nil
			if err := json.Unmarshal(o.OTLP, &c.OTLP); err != nil {
				return err
			}
			if pinned != nil && c.OTLP != nil && pinned.Endpoint == c.OTLP.Endpoint {
				c.OTLP.CAFile, c.OTLP.HeadersFile, c.OTLP.Headers = pinned.CAFile, pinned.HeadersFile, pinned.Headers
			}
		}
		if o.EventSink != nil {
			pinned := c.EventSink
			c.EventSink = nil
			if err := json.Unmarshal(o.EventSink, &c.EventSink); err != nil {
				return err
			}
			if next := c.EventSink; next != nil {
				if next.JSONLPath != "" || next.OutboxDir != "" || next.hasHTTPExportFiles() {
					return errors.New("eventSink policy cannot supply host paths")
				}
				if pinned != nil {
					next.OutboxDir = pinned.OutboxDir
					if next.HTTPEndpoint == "" {
						next.JSONLPath, next.HTTPEndpoint = pinned.JSONLPath, pinned.HTTPEndpoint
					}
					if pinned.hasHTTPExportFiles() {
						if next.HTTPEndpoint != pinned.HTTPEndpoint {
							return errors.New("eventSink policy cannot redirect a credentialed destination")
						}
						next.HeadersFile, next.CAFile = pinned.HeadersFile, pinned.CAFile
					}
				}
			}
		}
	}
	if c.DefaultTimeoutSeconds < 1 || c.MaxTimeoutSeconds < c.DefaultTimeoutSeconds || c.MaxTimeoutSeconds > 86400 {
		return errors.New("invalid effective timeout limits")
	}
	var err error
	if c.SandboxDomain, err = guestproxy.NormalizeSandboxDomain(c.SandboxDomain); err != nil {
		return err
	}
	if c.TCPDomain, _, err = c.tcpAdvertisedEndpoint(); err != nil {
		return err
	}
	if c.PublicAppPorts, err = guestproxy.NormalizePublicAppPorts(c.PublicAppPorts); err != nil {
		return err
	}
	if err = c.OTLP.Validate(); err != nil {
		return err
	}
	return c.EventSink.validate()
}

func closeReplacedTelemetry(oldOTLP, newOTLP *observability.OTLPExporter, oldSink, newSink *observability.AsyncEventSink) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var err error
	if oldOTLP != nil && oldOTLP != newOTLP {
		err = oldOTLP.Close(ctx)
	}
	if oldSink != nil && oldSink != newSink {
		err = errors.Join(err, oldSink.Close(ctx))
	}
	return err
}

// Construct every fallible resource before appending the revision. Static
// credentials and listener configuration are not part of the overlay.
func (s *Server) prepareControllerPolicy(p controlstreams.PolicyBundle, local *Config, snap *policySnapshot) (func(), func(), error) {
	targets, err := s.scopedAdmissions(snap, p)
	if err != nil {
		return nil, nil, err
	}
	s.router.mu.RLock()
	cfg := s.cfg
	s.router.mu.RUnlock()
	old := s.liveConfig()
	// Aliases are local configuration, not part of the published policy overlay.
	cfg.TemplateAliases = old.TemplateAliases
	if local != nil {
		cfg.TemplateAliases = maps.Clone(local.TemplateAliases)
		if v := local.EventSink; v != nil {
			if v.JSONLPath != "" && (cfg.EventSink == nil || v.JSONLPath != cfg.EventSink.JSONLPath) {
				return nil, nil, errors.New("reload cannot change pinned event path")
			}
			pinnedOutbox := ""
			if cfg.EventSink != nil {
				pinnedOutbox = cfg.EventSink.OutboxDir
			}
			if v.OutboxDir != pinnedOutbox {
				return nil, nil, errors.New("reload cannot change pinned event outbox directory")
			}
			pinned := cfg.EventSink
			if (v.hasHTTPExportFiles() || pinned.hasHTTPExportFiles()) && (pinned == nil ||
				v.HTTPEndpoint != pinned.HTTPEndpoint || v.HeadersFile != pinned.HeadersFile || v.CAFile != pinned.CAFile) {
				return nil, nil, errors.New("reload cannot change pinned eventSink credentials or their destination")
			}
		}
		if v := local.OTLP; v != nil && (len(v.Headers) > 0 || v.CAFile != "" || v.HeadersFile != "") && (cfg.OTLP == nil || v.Endpoint != cfg.OTLP.Endpoint || v.CAFile != cfg.OTLP.CAFile || v.HeadersFile != cfg.OTLP.HeadersFile || !reflect.DeepEqual(v.Headers, cfg.OTLP.Headers)) {
			return nil, nil, errors.New("reload cannot redirect pinned telemetry credentials")
		}
		cfg.SandboxDomain, cfg.TCPDomain, cfg.PublicAppPorts, cfg.AllowedWebSocketOrigins = local.SandboxDomain, local.TCPDomain, local.PublicAppPorts, local.AllowedWebSocketOrigins
		cfg.MaxConcurrentCreates, cfg.MaxInstances, cfg.MaxAsyncQueued = local.MaxConcurrentCreates, local.MaxInstances, local.MaxAsyncQueued
		cfg.DefaultTimeoutSeconds, cfg.MaxTimeoutSeconds = local.DefaultTimeoutSeconds, local.MaxTimeoutSeconds
		cfg.WriteGuard, cfg.BurstPressure = local.WriteGuard, local.BurstPressure
		cfg.PhaseTrace, cfg.OTLP, cfg.EventSink = local.PhaseTrace, local.OTLP, local.EventSink
	}
	if err := overlayController(&cfg, p); err != nil {
		return nil, nil, err
	}
	state := &controllerRuntime{cfg: cfg, bindings: s.bindings, otlp: s.currentOTLP(), sink: s.currentSink(), writes: s.writeGuard, metadata: s.metadataGuard}
	if prev := s.runtime.Load(); prev != nil {
		state.writes, state.metadata = prev.writes, prev.metadata
	}
	if d := p.DataPlane; d != nil && d.StorageBindings != nil {
		state.bindings = make(map[string]core.Storage, len(d.StorageBindings))
		for _, b := range d.StorageBindings {
			storage, ok := s.bindings[b.ID]
			if !ok && len(cfg.Nodes) == 0 && !cfg.NodeRegistry.enabled() {
				return nil, nil, errors.New("unknown host binding")
			}
			state.bindings[b.ID] = storage
		}
	}
	if !reflect.DeepEqual(old.WriteGuard, cfg.WriteGuard) {
		pgMaxOpenConns, _ := cfg.postgresPool()
		state.writes, state.metadata, err = guards(cfg.WriteGuard, pgMaxOpenConns)
		if err != nil {
			return nil, nil, err
		}
	}
	oldOTLP, oldSink := state.otlp, state.sink
	abort := func() { _ = closeReplacedTelemetry(state.otlp, oldOTLP, state.sink, oldSink) }
	if !reflect.DeepEqual(old.OTLP, cfg.OTLP) {
		state.otlp, err = cfg.OTLP.Open("cellglen-server")
		if err != nil {
			return nil, nil, err
		}
	}
	var commitSink func()
	// A local reload re-reads rotated credentials at the same pinned paths.
	if v := cfg.EventSink; !reflect.DeepEqual(old.EventSink, v) || local != nil && v.hasHTTPExportFiles() {
		switch {
		case v != nil && v.OutboxDir != "":
			var previous *observability.AsyncEventSink
			if old.EventSink != nil && old.EventSink.OutboxDir == v.OutboxDir {
				previous = oldSink
			}
			target, openErr := observability.OpenHTTPBatchBackend(v.HTTPEndpoint, v.HeadersFile, v.CAFile)
			if openErr != nil {
				abort()
				return nil, nil, openErr
			}
			state.sink, commitSink, err = observability.PrepareOutboxReload(previous, v.OutboxDir, target, eventSinkOptions())
			if err != nil {
				_ = target.Close()
			}
		case v != nil && v.JSONLPath != "" && old.EventSink != nil && old.EventSink.JSONLPath == v.JSONLPath:
			state.sink, commitSink, err = oldSink.PrepareJSONLReload(v.MaxBytes, v.MaxBackups, eventSinkOptions())
		default:
			state.sink, err = v.open()
		}
		if err != nil {
			abort()
			return nil, nil, err
		}
	}
	data := s.dataHandler.Load()
	if data == nil {
		data = s.initDataHandler()
	}
	next := data.WithPolicy(cfg.dataHandlerOptions(state.otlp))
	state.data = &next
	if s.routeHandler != nil {
		state.handler = s.WithHealthProbes(state.otlp.HTTPHandler(s.routeHandler, true))
	}
	return func() {
		s.router.mu.Lock()
		if !reflect.DeepEqual(old.BurstPressure, cfg.BurstPressure) {
			s.router.burst = nil
			if cfg.BurstPressure != nil {
				s.router.burst = NewBurstPressureTracker(*cfg.BurstPressure)
			}
		}
		if snap != nil {
			s.router.scoped = targets
		}
		n := s.router.byID["local"]
		s.router.mu.Unlock()
		if commitSink != nil {
			commitSink()
		}
		s.runtime.Store(state)
		s.red.SetEventSink(state.sink)
		if n != nil && state.sink != oldSink {
			if a, ok := n.service.(*nodeagent.Agent); ok {
				a.SetEventSink(state.sink)
			}
		}
		_ = closeReplacedTelemetry(oldOTLP, state.otlp, oldSink, state.sink)
	}, abort, nil
}
