package controlstreams

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/configjson"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

// Decoder extensions are observational only. Never silently drop a host path
// before validating a policy (including one received from a newer controller).
func checkFields(d *json.Decoder, depth int, parent string, strict bool) error {
	if depth > 32 {
		return errors.New("excessive policy nesting")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	if parent == "templateQoS" && t != json.Delim('[') {
		return errors.New("templateQoS must be an array")
	}
	switch t {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for d.More() {
			t, err := d.Token()
			if err != nil {
				return err
			}
			key := t.(string)
			k := strings.ToLower(key)
			if seen[k] || strings.HasSuffix(k, "file") || strings.HasSuffix(k, "path") || strings.HasSuffix(k, "dir") || k == "cgrouproot" || k == "headers" || k == "secret" {
				return errors.New("duplicate or host-only policy field")
			}
			seen[k] = true
			// Only reserve names at the corresponding schema position, not
			// in arbitrary maps such as canary selectors.
			var child string
			switch {
			case depth == 0 && k == "governance":
				child = "governance"
			case parent == "governance" && strings.EqualFold(key, "templateQoS"):
				if strict && key != "templateQoS" {
					return errors.New("expected canonical templateQoS field")
				}
				child = "templateQoS"
			case strict && parent == "templateQoS[]" && key != "templateId" && key != "qos":
				return errors.New("invalid templateQoS entry field")
			}
			if err := checkFields(d, depth+1, child, strict); err != nil {
				return err
			}
		}
		_, err = d.Token()
	case json.Delim('['):
		var elem string
		if parent == "templateQoS" {
			elem = "templateQoS[]"
		}
		for d.More() {
			if err := checkFields(d, depth+1, elem, strict); err != nil {
				return err
			}
		}
		_, err = d.Token()
	}
	return err
}

type policyFields PolicyBundle

func decodePolicy(raw []byte, strict bool, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := checkFields(d, 0, "", strict); err != nil {
		return err
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	if strict {
		d.DisallowUnknownFields()
	}
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid policy JSON")
	}
	return nil
}

// DecodePolicy is strict at operator ingress. Wire and disk readers may accept
// additive fields but must enforce the same deny list and envelope grammar.
func DecodePolicy(raw []byte, strict bool) (PolicyBundle, error) {
	var p PolicyBundle
	err := decodePolicy(raw, strict, (*policyFields)(&p))
	if err == nil {
		err = normalizeBalloonReclaim(p.Governance, strict)
	}
	return p, err
}

// v0.9.1 persisted an ineffective runtime knob. Drop only that exact boolean
// from old revisions; keep sibling fields and leave fresh declarations strict.
func normalizeBalloonReclaim(g *GovernancePolicy, strict bool) error {
	if g == nil || len(g.BalloonReclaim) == 0 || g.BalloonReclaim[0] != '{' {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(g.BalloonReclaim, &fields); err != nil {
		return err
	}
	const retired = "enableFreePageReporting"
	value, found := fields[retired]
	if !found {
		return nil
	}
	if strict {
		return errors.New("balloonReclaim.enableFreePageReporting has been removed")
	}
	if !bytes.Equal(value, []byte("true")) && !bytes.Equal(value, []byte("false")) {
		return errors.New("legacy balloonReclaim.enableFreePageReporting must be a boolean")
	}
	delete(fields, retired)
	var err error
	g.BalloonReclaim, err = json.Marshal(fields)
	return err
}

func (p *PolicyBundle) UnmarshalJSON(raw []byte) error {
	next, err := DecodePolicy(raw, false)
	if err == nil {
		*p = next
	}
	return err
}

// PolicyLogEntry is stored in the controller's journal, not sent to consumers.
// A refresh only republishes the effective policy after node labels change.
type PolicyLogEntry struct {
	PolicyBundle
	RefreshOnly bool
}

type policyLogFields struct {
	policyFields
	RefreshOnly bool `json:"refreshOnly,omitempty"`
}

func (p PolicyLogEntry) validateRefresh() error {
	if !p.RefreshOnly {
		return nil
	}
	if p.Revision <= 1 || p.Scope.Kind != ScopeCluster || p.ParentRevision != 0 ||
		p.RollbackToRevision != 0 || p.DataPlane != nil || p.EgressBrokerRoutes != nil ||
		p.Governance != nil || p.Observability != nil {
		return errors.New("invalid policy refresh")
	}
	return ValidatePolicy(p.PolicyBundle)
}

func (p PolicyLogEntry) MarshalJSON() ([]byte, error) {
	if err := p.validateRefresh(); err != nil {
		return nil, err
	}
	return json.Marshal(policyLogFields{policyFields(p.PolicyBundle), p.RefreshOnly})
}

func (p *PolicyLogEntry) UnmarshalJSON(raw []byte) error {
	var fields policyLogFields
	if err := decodePolicy(raw, false, &fields); err != nil {
		return err
	}
	if err := normalizeBalloonReclaim(fields.Governance, false); err != nil {
		return err
	}
	next := PolicyLogEntry{PolicyBundle: PolicyBundle(fields.policyFields), RefreshOnly: fields.RefreshOnly}
	if err := next.validateRefresh(); err != nil {
		return err
	}
	*p = next
	return nil
}

func (p PolicyBundle) Routes() []egressbroker.CredentialRouteConfig {
	out := make([]egressbroker.CredentialRouteConfig, len(p.EgressBrokerRoutes))
	for i, r := range p.EgressBrokerRoutes {
		out[i] = egressbroker.CredentialRouteConfig{
			Name: r.Name, Origin: r.Origin, Secretless: r.Secretless, SecretRef: r.SecretRef,
			HeaderName: r.HeaderName, HeaderPrefix: r.HeaderPrefix, EnvVar: r.EnvVar,
			RequirePlaceholder: r.RequirePlaceholder, AllowedMethods: r.AllowedMethods,
			AllowedPathPrefixes: r.AllowedPathPrefixes, AllowWebSockets: r.AllowWebSockets, CAPEM: r.CAPEM,
			AllowPrivateUpstream: r.AllowPrivateUpstream, AllowedPrivateCIDRs: r.AllowedPrivateCIDRs,
		}
	}
	return out
}

func (s PolicyScope) Valid() bool {
	switch s.Kind {
	case ScopeCluster:
		return s.NodeID == "" && len(s.Selector) == 0
	case ScopeNode:
		return name.MatchString(s.NodeID) && len(s.Selector) == 0
	case ScopeCanary:
		if s.NodeID != "" || len(s.Selector) == 0 || len(s.Selector) > 64 {
			return false
		}
		for k, v := range s.Selector {
			if k == "" || v == "" || len(k) > 253 || len(v) > 128 || strings.ContainsAny(k+v, "\x00\n\r") {
				return false
			}
		}
		return true
	}
	return false
}

func (s PolicyScope) Matches(id string, labels map[string]string) bool {
	switch s.Kind {
	case ScopeCluster:
		return true
	case ScopeNode:
		return s.NodeID == id
	case ScopeCanary:
		for k, v := range s.Selector {
			if labels[k] != v {
				return false
			}
		}
		return len(s.Selector) > 0
	}
	return false
}

func ValidatePolicy(p PolicyBundle) error {
	if p.SchemaVersion != 1 || p.ClusterID == "" || p.Revision == 0 || p.ParentRevision >= p.Revision ||
		p.RollbackToRevision != 0 && (p.RollbackToRevision >= p.Revision || p.ParentRevision != p.RollbackToRevision) ||
		!p.Scope.Valid() {
		return errors.New("invalid policy envelope")
	}
	if d := p.DataPlane; d != nil {
		if d.SandboxDomain != nil {
			if _, err := guestproxy.NormalizeSandboxDomain(*d.SandboxDomain); err != nil {
				return err
			}
		}
		if d.TCPDomain != nil {
			if domain, err := guestproxy.NormalizeSandboxDomain(*d.TCPDomain); err != nil || len(domain) > 189 {
				return errors.New("invalid TCP domain")
			}
		}
		if _, err := guestproxy.NormalizePublicAppPorts(d.PublicAppPorts); err != nil {
			return err
		}
		for _, origin := range d.AllowedWebSocketOrigins {
			if origin == "" || guestproxy.ValidateWebSocketOrigin(origin, []string{origin}, "") != nil {
				return errors.New("invalid WebSocket origin")
			}
		}
		seen := make(map[string]bool, len(d.StorageBindings))
		for _, b := range d.StorageBindings {
			if !name.MatchString(b.ID) || seen[b.ID] || len(b.Label) > 128 || strings.ContainsAny(b.Label, "/\\\x00\n\r") {
				return errors.New("invalid storage binding metadata")
			}
			seen[b.ID] = true
		}
	}
	for _, r := range p.EgressBrokerRoutes {
		if r.Secretless && r.SecretRef != "" || !r.Secretless && !name.MatchString(r.SecretRef) {
			return errors.New("invalid route credential reference")
		}
	}
	if len(p.EgressBrokerRoutes) != 0 {
		if err := egressbroker.ValidateStreamRoutes(p.Routes()); err != nil {
			return err
		}
	}
	if g := p.Governance; g != nil {
		outside := func(n *int, lo, hi int) bool { return n != nil && (*n < lo || *n > hi) }
		if outside(g.MaxConcurrentCreates, 0, 4096) || outside(g.MaxInstances, 1, 1<<30) || outside(g.MaxAsyncQueued, 0, 4096) || outside(g.MaxConcurrentGuestRequests, 0, 1<<20) || outside(g.AutoPauseRetentionSeconds, 0, 1<<33) || outside(g.DefaultTimeoutSeconds, 1, 86400) || outside(g.MaxTimeoutSeconds, 1, 86400) || g.MaxTimeoutSeconds != nil && g.DefaultTimeoutSeconds != nil && *g.MaxTimeoutSeconds < *g.DefaultTimeoutSeconds {
			return errors.New("invalid governance limits")
		}
		if len(g.TemplateQoS) > 4096 {
			return errors.New("too many templateQoS entries")
		}
		if len(g.TemplateQoS) != 0 {
			seen := make(map[string]struct{}, len(g.TemplateQoS))
			for _, policy := range g.TemplateQoS {
				if _, dup := seen[policy.TemplateID]; dup || !core.ValidStaticTemplateID(policy.TemplateID) {
					return errors.New("invalid or duplicate templateQoS templateId")
				}
				if err := policy.QoS.Validate(); err != nil {
					return err
				}
				seen[policy.TemplateID] = struct{}{}
			}
		}
		if err := validateAdmission(g); err != nil {
			return err
		}
	}
	return nil
}

// Nodes also check controller admission settings, without importing server or
// constructing controller-side limiters. Durations retain the local JSON grammar.
func validateAdmission(g *GovernancePolicy) error {
	if len(g.WriteGuard) > 0 && string(g.WriteGuard) != "null" {
		var mode string
		var concurrent, burst, window, samples, low, initial, high int
		var rate float64
		var latency, cooldown, rtt time.Duration
		err := configjson.DecodeFields(g.WriteGuard, map[string]any{"mode": &mode, "maxConcurrentWrites": &concurrent, "writesPerSecond": &rate, "burst": &burst, "maxStoreWriteLatency": &latency, "latencyWindowSize": &window, "minLatencySamples": &samples, "latencyOpenDuration": &cooldown, "minLimit": &low, "initialLimit": &initial, "maxLimit": &high, "targetRTT": &rtt})
		if err != nil || mode != "" && mode != "static" && mode != "aimd" || min(concurrent, burst, window, samples, low, initial, high) < 0 || window > 1<<20 || rate < 0 || min(latency, cooldown, rtt) < 0 || window > 0 && samples > window || high > 0 && max(low, initial) > high || initial > 0 && initial < low || mode != "aimd" && (low != 0 || initial != 0 || high != 0 || rtt != 0) {
			return errors.New("invalid write guard")
		}
	}
	if len(g.BurstPressure) > 0 && string(g.BurstPressure) != "null" {
		var low, high, penalty int
		var rate, ceiling float64
		var halfLife, idle time.Duration
		err := configjson.DecodeFields(g.BurstPressure, map[string]any{"softInFlight": &low, "hardInFlight": &high, "maxPenaltyBps": &penalty, "rateHalfLife": &halfLife, "softRatePerSec": &rate, "hardRatePerSec": &ceiling, "idleEvictAfter": &idle})
		if err != nil || min(low, high, penalty) < 0 || penalty > 10000 || min(rate, ceiling) < 0 || min(halfLife, idle) < 0 || high > 0 && low >= high || ceiling > 0 && rate >= ceiling {
			return errors.New("invalid burst pressure")
		}
	}
	return nil
}

// Heads keeps one full declaration per scope. Within a layer the newest
// matching declaration wins; an explicit [] clears an inherited grant.
type Heads map[string]PolicyBundle

func (h Heads) Put(p PolicyBundle) {
	key, _ := json.Marshal(p.Scope)
	h[string(key)] = p
}

func (h Heads) Effective(id string, labels map[string]string) PolicyBundle {
	out := h.EffectiveView(id, labels)
	if g := out.Governance; g != nil {
		g.TemplateQoS = slices.Clone(g.TemplateQoS)
		for i := range g.TemplateQoS {
			g.TemplateQoS[i].QoS = g.TemplateQoS[i].QoS.Clone()
		}
	}
	return out
}

// EffectiveView builds the same overlay but borrows list contents from the
// immutable heads. Controller projections may drop lists, not edit their items.
func (h Heads) EffectiveView(id string, labels map[string]string) PolicyBundle {
	var latest PolicyBundle
	var matches []PolicyBundle
	for _, p := range h {
		if p.Revision > latest.Revision {
			latest = p
		}
		if p.Scope.Matches(id, labels) {
			matches = append(matches, p)
		}
	}
	slices.SortFunc(matches, func(a, b PolicyBundle) int {
		layer := func(s PolicyScope) int {
			switch s.Kind {
			case ScopeCluster:
				return 0
			case ScopeCanary:
				return 1
			}
			return 2
		}
		if d := layer(a.Scope) - layer(b.Scope); d != 0 {
			return d
		}
		if a.Revision < b.Revision {
			return -1
		}
		if a.Revision > b.Revision {
			return 1
		}
		return 0
	})
	var out PolicyBundle
	for _, p := range matches {
		if p.EgressBrokerRoutes != nil {
			out.EgressBrokerRoutes = p.EgressBrokerRoutes
		}
		if d := p.DataPlane; d != nil {
			if out.DataPlane == nil {
				out.DataPlane = new(DataPlanePolicy)
			}
			x := out.DataPlane
			if d.SandboxDomain != nil {
				x.SandboxDomain = d.SandboxDomain
			}
			if d.TCPDomain != nil {
				x.TCPDomain = d.TCPDomain
			}
			if d.PublicAppPorts != nil {
				x.PublicAppPorts = d.PublicAppPorts
			}
			if d.AllowedWebSocketOrigins != nil {
				x.AllowedWebSocketOrigins = d.AllowedWebSocketOrigins
			}
			if d.StorageBindings != nil {
				x.StorageBindings = d.StorageBindings
			}
		}
		if g := p.Governance; g != nil {
			if out.Governance == nil {
				out.Governance = new(GovernancePolicy)
			}
			x := out.Governance
			if g.WriteGuard != nil {
				x.WriteGuard = g.WriteGuard
			}
			if g.BurstPressure != nil {
				x.BurstPressure = g.BurstPressure
			}
			if g.MaxConcurrentCreates != nil {
				x.MaxConcurrentCreates = g.MaxConcurrentCreates
			}
			if g.MaxInstances != nil {
				x.MaxInstances = g.MaxInstances
			}
			if g.MaxAsyncQueued != nil {
				x.MaxAsyncQueued = g.MaxAsyncQueued
			}
			if g.DefaultTimeoutSeconds != nil {
				x.DefaultTimeoutSeconds = g.DefaultTimeoutSeconds
			}
			if g.MaxTimeoutSeconds != nil {
				x.MaxTimeoutSeconds = g.MaxTimeoutSeconds
			}
			if g.StartupOverflow != nil {
				x.StartupOverflow = g.StartupOverflow
			}
			if g.BalloonReclaim != nil {
				x.BalloonReclaim = g.BalloonReclaim
			}
			if g.PSI != nil {
				x.PSI = g.PSI
			}
			if g.TieredDemotion != nil {
				x.TieredDemotion = g.TieredDemotion
			}
			if g.MaxConcurrentGuestRequests != nil {
				x.MaxConcurrentGuestRequests = g.MaxConcurrentGuestRequests
			}
			if g.AutoPauseRetentionSeconds != nil {
				x.AutoPauseRetentionSeconds = g.AutoPauseRetentionSeconds
			}
			if g.TemplateQoS != nil {
				x.TemplateQoS = g.TemplateQoS
			}
		}
		if o := p.Observability; o != nil {
			if out.Observability == nil {
				out.Observability = new(ObservabilityPolicy)
			}
			x := out.Observability
			if o.PhaseTrace != nil {
				x.PhaseTrace = o.PhaseTrace
			}
			if o.OTLP != nil {
				x.OTLP = o.OTLP
			}
			if o.EventSink != nil {
				x.EventSink = o.EventSink
			}
			if o.SandboxMetrics != nil {
				x.SandboxMetrics = o.SandboxMetrics
			}
		}
	}
	out.SchemaVersion, out.ClusterID, out.Revision, out.IssuedAt, out.ParentRevision = latest.SchemaVersion, latest.ClusterID, latest.Revision, latest.IssuedAt, latest.ParentRevision
	out.Scope = PolicyScope{Kind: ScopeCluster}
	if id != "" {
		out.Scope = PolicyScope{Kind: ScopeNode, NodeID: id}
	}
	return out
}

func (h Heads) With(p PolicyBundle) Heads {
	next := maps.Clone(h)
	next.Put(p)
	return next
}
