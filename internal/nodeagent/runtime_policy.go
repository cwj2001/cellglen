package nodeagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/configjson"
	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The startup config and storage custody remain immutable. Only admission
// policy is published here; existing grants still use their pinned resources.
type nodeRuntimePolicy struct {
	current        atomic.Pointer[nodeRuntimeSettings]
	otlp           atomic.Pointer[observability.OTLPExporter]
	sandboxMetrics atomic.Pointer[sandboxMetricsRuntime]
	balloonNotify  chan struct{} // initialized before starting the balloon loop
	demoterStarted bool          // guarded by Agent.mu
	demoterRetired chan struct{} // guarded by Agent.mu
}

type nodeRuntimeSettings struct {
	limits           Config
	bindings         map[string]controlstreams.StorageBindingMetadata // nil inherits startup custody
	templateQoS      map[string]qos.WorkloadQoS                       // immutable once published
	instanceOverride bool
	demotionOverride bool
}

// ValidateRuntimePolicy checks the node-typed wire fields without opening host
// resources. Envelope, scalar protocol bounds and controller-only fields are
// validated separately by controlstreams.
func ValidateRuntimePolicy(p controlstreams.PolicyBundle) error {
	_, err := decodeRuntimePolicy(p)
	return err
}

func decodeRuntimePolicy(p controlstreams.PolicyBundle) (Config, error) {
	var c Config
	if g := p.Governance; g != nil {
		if err := decodeNodePolicyObject(g.StartupOverflow, "startupOverflow", &c.NodeResources.StartupOverflow, func(v *worker.StartupOverflowConfig, raw []byte) error {
			return configjson.DecodeFields(raw, map[string]any{"mode": &v.Mode, "maxQueued": &v.MaxQueued, "maxWaitSeconds": &v.MaxWaitSeconds})
		}); err != nil {
			return c, err
		}
		if _, err := worker.NormalizeStartupOverflow(c.NodeResources.StartupOverflow); err != nil {
			return c, err
		}
		if err := decodeNodePolicyObject(g.PSI, "psi", &c.PSI, func(v *PSIConfig, raw []byte) error {
			return configjson.DecodeFields(raw, map[string]any{
				"enabled":             &v.Enabled,
				"memoryElevatedEnter": &v.MemoryElevatedEnter, "memoryElevatedExit": &v.MemoryElevatedExit,
				"memoryHighEnter": &v.MemoryHighEnter, "memoryHighExit": &v.MemoryHighExit, "memoryFullHighEnter": &v.MemoryFullHighEnter,
				"ioElevatedEnter": &v.IOElevatedEnter, "ioElevatedExit": &v.IOElevatedExit,
				"ioHighEnter": &v.IOHighEnter, "ioHighExit": &v.IOHighExit, "ioFullHighEnter": &v.IOFullHighEnter,
				"fastFallRatio": &v.FastFallRatio,
			})
		}); err != nil {
			return c, err
		}
		if c.PSI != nil {
			if _, err := NewPSIPressureController(c.PSI.PSIPressureConfig); err != nil {
				return c, err
			}
		}
		if err := decodeNodePolicyObject(g.BalloonReclaim, "balloonReclaim", &c.BalloonReclaim, (*BalloonReclaimConfig).UnmarshalJSON); err != nil {
			return c, err
		}
		if c.BalloonReclaim != nil {
			v := *c.BalloonReclaim
			if err := v.normalize(); err != nil {
				return c, err
			}
		}
		if err := decodeNodePolicyObject(g.TieredDemotion, "tieredDemotion", &c.TieredDemotion, (*TieredDemoterConfig).UnmarshalJSON); err != nil {
			return c, err
		}
		if c.TieredDemotion != nil {
			if err := c.TieredDemotion.Validate(); err != nil {
				return c, err
			}
		}
	}
	if o := p.Observability; o != nil {
		if err := json.Unmarshal(defaultPolicyJSON(o.OTLP), &c.OTLP); err != nil {
			return c, errors.New("invalid otlp policy")
		}
		if v := c.OTLP; v != nil && (v.CAFile != "" || v.HeadersFile != "" || len(v.Headers) != 0) {
			return c, errors.New("otlp policy cannot supply host files or credentials")
		}
		if err := c.OTLP.Validate(); err != nil {
			return c, err
		}
		if err := json.Unmarshal(defaultPolicyJSON(o.SandboxMetrics), &c.SandboxMetrics); err != nil {
			return c, errors.New("invalid sandboxMetrics policy")
		}
		if c.SandboxMetrics != nil && c.SandboxMetrics.JSONLPath != "" {
			return c, errors.New("sandboxMetrics policy cannot supply a host file")
		}
		if err := decodeNodePolicyObject(o.EventSink, "eventSink", &c.EventSink, func(v *EventSinkConfig, raw []byte) error {
			return configjson.DecodeFields(raw, map[string]any{
				"maxBytes": &v.MaxBytes, "maxBackups": &v.MaxBackups, "httpEndpoint": &v.HTTPEndpoint,
				"queueSize": &v.QueueSize, "batchSize": &v.BatchSize, "flushIntervalMs": &v.FlushIntervalMs,
			})
		}); err != nil {
			return c, err
		}
		if s := c.EventSink; s != nil {
			if s.MaxBytes < 0 || s.MaxBackups < 0 || s.MaxBackups > 63 || s.QueueSize < 0 || s.QueueSize > 65536 ||
				s.BatchSize < 0 || s.BatchSize > 4096 || s.FlushIntervalMs < 0 || s.FlushIntervalMs > 60000 {
				return c, errors.New("invalid eventSink policy bounds")
			}
			if s.HTTPEndpoint != "" {
				u, err := url.Parse(s.HTTPEndpoint)
				if len(s.HTTPEndpoint) > 2048 || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
					u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(s.HTTPEndpoint, "#\r\n\t ") {
					return c, errors.New("invalid eventSink policy endpoint")
				}
			}
		}
		c.PhaseTrace = o.PhaseTrace
	}
	return c, nil
}

func defaultPolicyJSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("null")
	}
	return raw
}

func decodeNodePolicyObject[T any](raw json.RawMessage, field string, dst **T, decode func(*T, []byte) error) error {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	v := new(T)
	if err := decode(v, raw); err != nil {
		return fmt.Errorf("invalid %s policy", field)
	}
	*dst = v
	return nil
}

func (a *Agent) publicAppPorts() []int {
	if p := a.runtimePolicy.current.Load(); p != nil {
		return p.limits.PublicAppPorts
	}
	return a.cfg.PublicAppPorts
}

func (a *Agent) maxInstancesLocked() int {
	if p := a.runtimePolicy.current.Load(); p != nil && p.instanceOverride {
		return p.limits.MaxInstances
	}
	return a.policy.MaxInstances
}

func (a *Agent) maxAsyncQueued() int {
	if p := a.runtimePolicy.current.Load(); p != nil {
		return p.limits.MaxAsyncQueued
	}
	return a.cfg.MaxAsyncQueued
}

func (a *Agent) storageAdmissionAllowed(id string) bool {
	if p := a.runtimePolicy.current.Load(); p != nil && p.bindings != nil && id != "" {
		_, ok := p.bindings[id]
		return ok
	}
	return true
}

// templateQoS returns the current policy for a canonical template ID. Treat its
// nested limits as read-only, like the rest of the published runtime settings.
func (a *Agent) templateQoS(templateID string) qos.WorkloadQoS {
	if p := a.runtimePolicy.current.Load(); p != nil {
		return p.templateQoS[templateID]
	}
	return qos.WorkloadQoS{}
}

func (a *Agent) runtimeSettings(p controlstreams.PolicyBundle, local *Config) (*nodeRuntimeSettings, bool, error) {
	state := &nodeRuntimeSettings{limits: a.cfg}
	c := &state.limits
	overflowOverride := local != nil
	if local != nil {
		// SIGHUP changes only local settings, not signed/stream state.
		if previous := a.runtimePolicy.current.Load(); previous != nil {
			state.templateQoS = previous.templateQoS
		}
		c.PublicAppPorts = local.PublicAppPorts
		c.MaxInstances, c.MaxAsyncQueued = local.MaxInstances, local.MaxAsyncQueued
		c.MaxConcurrentGuestRequests, c.AutoPauseRetentionSeconds = local.MaxConcurrentGuestRequests, local.AutoPauseRetentionSeconds
		c.PSI, c.BalloonReclaim, c.TieredDemotion = local.PSI, local.BalloonReclaim, local.TieredDemotion
		c.PhaseTrace, c.OTLP, c.EventSink, c.SandboxMetrics = local.PhaseTrace, local.OTLP, local.EventSink, local.SandboxMetrics
		c.NodeResources.StartupOverflow = local.NodeResources.StartupOverflow
		state.instanceOverride, state.demotionOverride = true, true
		state.bindings = make(map[string]controlstreams.StorageBindingMetadata, len(local.StorageBindings))
		for _, b := range local.StorageBindings {
			if pinned, ok := a.storageBindings[b.ID]; !ok || !reflect.DeepEqual(pinned, b.Storage) {
				return nil, false, errors.New("reload cannot change pinned storage configuration")
			}
			state.bindings[b.ID] = controlstreams.StorageBindingMetadata{ID: b.ID, ReadOnly: true}
		}
	} else {
		v, err := decodeRuntimePolicy(p)
		if err != nil {
			return nil, false, err
		}
		if d := p.DataPlane; d != nil {
			if d.PublicAppPorts != nil {
				c.PublicAppPorts = d.PublicAppPorts
			}
			if d.StorageBindings != nil {
				state.bindings = make(map[string]controlstreams.StorageBindingMetadata, min(len(a.storageBindings), len(d.StorageBindings)))
				for _, binding := range d.StorageBindings {
					// Fleet policy may name bindings on other nodes. Never enroll
					// an unknown ID or relax the native read-only dataset mount.
					if _, ok := a.storageBindings[binding.ID]; ok {
						binding.ReadOnly = true
						state.bindings[binding.ID] = binding
					}
				}
			}
		}
		if g := p.Governance; g != nil {
			if len(g.TemplateQoS) != 0 {
				state.templateQoS = make(map[string]qos.WorkloadQoS, len(g.TemplateQoS))
				for _, policy := range g.TemplateQoS {
					state.templateQoS[policy.TemplateID] = policy.QoS.Clone()
				}
			}
			if g.MaxInstances != nil {
				c.MaxInstances, state.instanceOverride = *g.MaxInstances, true
			}
			if g.MaxAsyncQueued != nil {
				c.MaxAsyncQueued = *g.MaxAsyncQueued
				if c.MaxAsyncQueued == 0 {
					c.MaxAsyncQueued = max(64, 4*min(1024, c.MaxInstances))
				}
			}
			if g.MaxConcurrentGuestRequests != nil {
				c.MaxConcurrentGuestRequests = *g.MaxConcurrentGuestRequests
			}
			if g.AutoPauseRetentionSeconds != nil {
				c.AutoPauseRetentionSeconds = *g.AutoPauseRetentionSeconds
			}
			if g.StartupOverflow != nil {
				c.NodeResources.StartupOverflow, overflowOverride = v.NodeResources.StartupOverflow, true
			}
			if g.BalloonReclaim != nil {
				c.BalloonReclaim = v.BalloonReclaim
			}
			if g.PSI != nil {
				c.PSI = v.PSI
				if c.PSI != nil && a.cfg.PSI != nil {
					c.PSI.CgroupRoot = a.cfg.PSI.CgroupRoot
				}
			}
			if g.TieredDemotion != nil {
				c.TieredDemotion, state.demotionOverride = v.TieredDemotion, true
			}
		}
		if o := p.Observability; o != nil {
			if o.PhaseTrace != nil {
				value := *o.PhaseTrace
				c.PhaseTrace = &value
			}
			if o.OTLP != nil {
				c.OTLP = v.OTLP
				if c.OTLP != nil && a.cfg.OTLP != nil && c.OTLP.Endpoint == a.cfg.OTLP.Endpoint {
					c.OTLP.CAFile = a.cfg.OTLP.CAFile
					c.OTLP.HeadersFile, c.OTLP.Headers = a.cfg.OTLP.HeadersFile, a.cfg.OTLP.Headers
				}
			}
			if o.SandboxMetrics != nil {
				c.SandboxMetrics = v.SandboxMetrics
				if c.SandboxMetrics != nil && a.cfg.SandboxMetrics != nil {
					c.SandboxMetrics.JSONLPath = a.cfg.SandboxMetrics.JSONLPath
				}
			}
			if o.EventSink != nil && !(a.local && a.cfg.EventSink == nil) {
				c.EventSink = v.EventSink
				// Stream 2 can tune delivery, but only startup selects host paths.
				if next, pinned := c.EventSink, a.cfg.EventSink; next != nil && pinned != nil {
					next.OutboxDir = pinned.OutboxDir
					next.HeadersFile, next.CAFile = pinned.HeadersFile, pinned.CAFile
					if next.HTTPEndpoint == "" {
						next.JSONLPath, next.HTTPEndpoint = pinned.JSONLPath, pinned.HTTPEndpoint
					}
				}
			}
		}
	}
	var err error
	c.PublicAppPorts, err = guestproxy.NormalizePublicAppPorts(c.PublicAppPorts)
	if err != nil {
		return nil, false, err
	}
	for _, port := range c.PublicAppPorts {
		if _, ok := slices.BinarySearch(a.cfg.HTTPPorts, port); !ok {
			return nil, false, errors.New("publicAppPorts must be declared in the node's httpPorts")
		}
	}
	if c.MaxInstances < 1 || c.MaxAsyncQueued < 1 || c.MaxAsyncQueued > 4096 || c.MaxConcurrentGuestRequests < 0 ||
		c.AutoPauseRetentionSeconds < 0 || int64(c.AutoPauseRetentionSeconds) > math.MaxInt64/int64(time.Second) {
		return nil, false, errors.New("invalid node runtime limits")
	}
	if c.PSI != nil && c.PSI.Enabled && psiRoot(c.PSI) != psiRoot(a.cfg.PSI) {
		return nil, false, errors.New("reload cannot change pinned PSI cgroupRoot")
	}
	if err := a.validateRuntimeTelemetry(*c); err != nil {
		return nil, false, err
	}
	return state, overflowOverride, nil
}

func psiRoot(c *PSIConfig) string {
	if c == nil {
		return ""
	}
	return c.CgroupRoot
}

// prepareRuntimePolicy is serialized with stream/SIGHUP transactions and
// shutdown by the caller, but never opens resources under Agent.mu.
func (a *Agent) prepareRuntimePolicy(p controlstreams.PolicyBundle, local *Config) (commit, abort func(), err error) {
	a.mu.Lock()
	closed, legacyDemotion := a.closed, a.policy.TieredDemotion
	a.mu.Unlock()
	if closed {
		return nil, nil, net.ErrClosed
	}
	next, overflowOverride, err := a.runtimeSettings(p, local)
	if err != nil {
		return nil, nil, err
	}
	old := &a.cfg
	previous := a.runtimePolicy.current.Load()
	if previous != nil {
		old = &previous.limits
	}
	c := &next.limits
	startup, err := a.resources.PrepareStartupOverflow(c.NodeResources.StartupOverflow, overflowOverride)
	if err != nil {
		return nil, nil, err
	}
	psiChanged := !reflect.DeepEqual(old.PSI, c.PSI)
	var psi *PSIPressureController
	if psiChanged && c.PSI != nil && c.PSI.Enabled {
		psi, err = NewPSIPressureController(c.PSI.PSIPressureConfig)
		if err != nil {
			return nil, nil, err
		}
	}
	balloonChanged := old.BalloonReclaim != c.BalloonReclaim && !reflect.DeepEqual(old.BalloonReclaim, c.BalloonReclaim)
	var balloon *BalloonReclaimController
	var balloonCfg *BalloonReclaimConfig
	if balloonChanged && c.BalloonReclaim != nil {
		if driver, ok := a.engine.(BalloonDriver); ok {
			cfg := *c.BalloonReclaim
			if cfg.Now == nil {
				cfg.Now = a.wallTime
			}
			balloon, err = NewBalloonReclaimController(driver, cfg)
			if err != nil {
				return nil, nil, err
			}
			balloonCfg = &balloon.cfg
		} else {
			return nil, nil, errors.New("balloonReclaim requires a balloon-capable engine")
		}
	}
	demotionChanged := !reflect.DeepEqual(old.TieredDemotion, c.TieredDemotion) || next.demotionOverride != (previous != nil && previous.demotionOverride)
	var demoter *TieredDemoter
	if demotionChanged {
		cfg := c.TieredDemotion
		if !next.demotionOverride && legacyDemotion != nil {
			cfg = legacyDemotion
		}
		demoter, err = a.newDemoter(cfg)
		if err != nil {
			return nil, nil, err
		}
	}
	telemetry, abort, err := a.prepareRuntimeTelemetry(old, c, local != nil)
	if err != nil {
		return nil, nil, err
	}
	return func() {
		if balloonChanged {
			if active := a.balloonController(); active != nil {
				active.applyPolicy(balloonCfg)
			} else if balloon != nil {
				a.SetBalloonController(balloon)
			}
		}
		if psiChanged {
			a.SetPSIController(psi, psiRoot(c.PSI))
		}
		a.mu.Lock()
		a.runtimePolicy.current.Store(next)
		startup()
		a.guestTransport.setLimit(c.MaxConcurrentGuestRequests)
		if !slices.Equal(old.PublicAppPorts, c.PublicAppPorts) {
			a.revokeDisallowedPublicAppsLocked(c.PublicAppPorts)
		}
		if balloonChanged {
			select {
			case a.runtimePolicy.balloonNotify <- struct{}{}:
			default:
			}
		}
		if demotionChanged {
			a.replaceRuntimeDemoterLocked(demoter)
		}
		a.refreshStartupWorkersLocked()
		a.cacheInfoEnvelope()
		a.mu.Unlock()
		telemetry()
	}, abort, nil
}
