package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

const (
	maxPolicyPorts  = 128
	maxPolicyRanges = 32
)

type PortRange struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// HTTPPortPolicy is a routing ceiling for authenticated apps and explicit TCP
// grants. It never changes the separate publicAppPorts authentication opt-in.
// Mode "" inherits the node's configured HTTP ports; an empty allowlist denies all.
type HTTPPortPolicy struct {
	Mode   string      `json:"mode,omitempty"`
	Ports  []int       `json:"ports,omitempty"`
	Ranges []PortRange `json:"ranges,omitempty"`
}

func appPort(port int) bool { return port > 0 && port <= 65535 && port != core.EnvdPort }

func (p HTTPPortPolicy) Validate() error {
	invalid := errors.New("invalid HTTP port policy")
	switch p.Mode {
	case "", "any_app":
		if len(p.Ports) != 0 || len(p.Ranges) != 0 {
			return invalid
		}
	case "allowlist":
		if len(p.Ports) > maxPolicyPorts || len(p.Ranges) > maxPolicyRanges {
			return invalid
		}
		for _, port := range p.Ports {
			if !appPort(port) {
				return invalid
			}
		}
		for _, r := range p.Ranges {
			if r.Min < 1 || r.Max > 65535 || r.Min > r.Max || r.Min <= core.EnvdPort && core.EnvdPort <= r.Max {
				return invalid
			}
		}
	default:
		return invalid
	}
	return nil
}

func (p *HTTPPortPolicy) clone() *HTTPPortPolicy {
	if p == nil {
		return nil
	}
	return &HTTPPortPolicy{Mode: p.Mode, Ports: slices.Clone(p.Ports), Ranges: slices.Clone(p.Ranges)}
}

// Allows evaluates a validated, explicit policy. Inheritance needs the static
// list and is resolved by AllowsHTTPPort on the node observation.
func (p HTTPPortPolicy) Allows(port int) bool {
	if !appPort(port) {
		return false
	}
	if p.Mode != "allowlist" {
		return p.Mode == "any_app"
	}
	if slices.Contains(p.Ports, port) {
		return true
	}
	for _, r := range p.Ranges {
		if r.Min <= port && port <= r.Max {
			return true
		}
	}
	return false
}

func allowsAppPort(policy *HTTPPortPolicy, static []int, port int) bool {
	if policy != nil && policy.Mode != "" {
		return policy.Allows(port)
	}
	_, ok := slices.BinarySearch(static, port)
	return ok && appPort(port)
}

func (info *NodeInfo) AllowsHTTPPort(port int) bool {
	if !info.DynamicHTTPPorts && info.HTTPPortPolicy != nil {
		return false
	}
	return allowsAppPort(info.HTTPPortPolicy, info.HTTPPorts, port)
}

func (a *Agent) allowsAppPortLocked(port int) bool {
	return allowsAppPort(a.policy.HTTPPortPolicy, a.cfg.HTTPPorts, port)
}

// Singletons share the same bounded interval projection as ranges. Envd is
// independently published by the worker, never authorized here as an app.
func (a *Agent) publishedTCPRangesLocked() []egress.PortRange {
	p := a.policy.HTTPPortPolicy
	ports := a.cfg.HTTPPorts
	var ranges []PortRange
	if p != nil {
		switch p.Mode {
		case "any_app":
			return []egress.PortRange{{1, 65535}}
		case "allowlist":
			ports, ranges = p.Ports, p.Ranges
		}
	}
	out := make([]egress.PortRange, 0, len(ports)+len(ranges))
	for _, port := range ports {
		out = append(out, egress.PortRange{uint16(port), uint16(port)})
	}
	for _, r := range ranges {
		out = append(out, egress.PortRange{uint16(r.Min), uint16(r.Max)})
	}
	return out
}

func (a *Agent) withPublishedTCPRanges(ctx context.Context) context.Context {
	if a.directPeer == nil {
		return ctx
	}
	a.mu.Lock()
	ranges := a.publishedTCPRangesLocked()
	a.mu.Unlock()
	return worker.WithPublishedTCPRanges(ctx, ranges)
}

func (a *Agent) withPublishedTCPRangesLocked(ctx context.Context) context.Context {
	if a.directPeer == nil {
		return ctx
	}
	return worker.WithPublishedTCPRanges(ctx, a.publishedTCPRangesLocked())
}

type publishedPortEngine interface {
	UpdatePublishedPorts(context.Context, core.Instance, []uint16, []egress.PortRange) error
}

// Pending targets are committed with the policy. A lost reply or failed
// helper call can be retried at the same revision, without repeatedly
// advancing generations on slots that already completed.
func (a *Agent) reconcilePublishedPortsLocked(ctx context.Context) response {
	engine, ok := a.directPeer.(publishedPortEngine)
	if !ok {
		return response{}
	}
	version := a.policy.Version
	var ranges []egress.PortRange
	var cursor string
	var result response
	for {
		var key string
		err := a.journal.reader().QueryRowContext(ctx, "SELECT key FROM authority WHERE key GLOB 'publishTCP:*' AND key>? ORDER BY key LIMIT 1", cursor).Scan(&key)
		if errors.Is(err, sql.ErrNoRows) {
			return result
		}
		if err != nil || a.closed {
			return pending()
		}
		cursor = key
		id := strings.TrimPrefix(key, "publishTCP:")
		if a.active[id] {
			// A busy or failing VM must not prevent updating unrelated slots.
			result = pending()
			continue
		}
		i, phase, err := a.journal.instanceContext(ctx, id)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return pending()
		}
		switch {
		case errors.Is(err, sql.ErrNoRows), bindingTerminal(phase):
			// No live binding can need this publication.
		case phase == "ready" || phase == "paused":
			if i.ID != id || i.Owner.Generation == 0 || i.Owner != a.owner(i.Owner.Generation) || a.custodyUnknown[id] || a.egressIntegrityFencedLocked(id) {
				result = pending()
				continue
			}
			if ranges == nil {
				ranges = a.publishedTCPRangesLocked()
				ctx = worker.WithPublishedReceiptObserver(ctx, a.reattachEgressAudit)
			}
			// Reserve just this binding. The helper and its receipt observers
			// must run outside mu; unrelated sandboxes remain accessible.
			a.active[id] = true
			a.mu.Unlock()
			err = engine.UpdatePublishedPorts(ctx, i, []uint16{core.EnvdPort}, ranges)
			a.mu.Lock()
			delete(a.active, id)
			if errors.Is(err, firecracker.ErrNetworkIntegrity) {
				_ = a.fenceEgressIntegrityLocked(id)
			}
			if a.policy.Version != version || a.closed {
				return pending()
			}
			if err != nil || a.custodyUnknown[id] || a.egressIntegrityFencedLocked(id) {
				result = pending()
				continue
			}
		case phase == "hibernated" || phase == "remote-hibernated":
			// There is no live slot to refresh. Keep a previously queued
			// publication until the binding resumes or is retired.
			continue
		default:
			// Being inactive is not proof that an unsettled binding has no
			// namespace or won't return to a serving phase. Retry after it settles.
			result = pending()
			continue
		}
		if _, err := a.journal.db.ExecContext(ctx, "DELETE FROM authority WHERE key=?", key); err != nil {
			return pending()
		}
	}
}

// requestedAppPorts checks the complete sandbox declaration. A TCP grant is
// scoped to its original execution; it is not a grant to a restored child.
func requestedAppPorts(req CreateRequest, limit int) ([]int, bool) {
	var apps []int
	if raw, ok := req.Metadata[guestproxy.HTTPPortsMetadata]; ok {
		if json.Unmarshal([]byte(raw), &apps) != nil || apps == nil {
			return nil, false
		}
		var err error
		apps, err = guestproxy.NormalizeSandboxHTTPPorts(apps, limit)
		if err != nil {
			return nil, false
		}
	}
	if grant, ok := req.Metadata[guestproxy.TCPPortsMetadata]; ok {
		id, raw, _ := strings.Cut(grant, ":")
		var tcp []uint16
		if id != req.ID || json.Unmarshal([]byte(raw), &tcp) != nil || len(tcp) == 0 {
			return nil, false
		}
		if _, err := guestproxy.NormalizeTCPPorts(tcp); err != nil {
			return nil, false
		}
		for _, port := range tcp {
			apps = append(apps, int(port))
		}
		slices.Sort(apps)
		apps = slices.Compact(apps)
	}
	return apps, true
}

// Direct bindings are immutable evidence, not an expansion of the live policy.
// Preserve small inherited declarations for old peers and checkpoint readers.
func (a *Agent) directGuestPortsLocked(req CreateRequest, captured []int) ([]int, bool) {
	apps, ok := requestedAppPorts(req, maxPolicyPorts)
	if !ok || len(apps) > maxPolicyPorts {
		return nil, false
	}
	for _, port := range apps {
		if !a.allowsAppPortLocked(port) {
			return nil, false
		}
	}
	if captured != nil {
		for _, port := range captured {
			if port != core.EnvdPort && !a.allowsAppPortLocked(port) {
				return nil, false
			}
		}
		return captured, true
	}
	if p := a.policy.HTTPPortPolicy; (p == nil || p.Mode == "") && len(a.cfg.HTTPPorts) <= PlacementMaxHTTPPorts {
		apps = a.cfg.HTTPPorts
	}
	guests, err := core.DeclaredGuestPorts(apps)
	return guests, err == nil
}
