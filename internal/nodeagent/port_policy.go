package nodeagent

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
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
