package datagateway

import (
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"net"
	"net/url"
	"strings"
)

// NormalizeConfigFields validates the configured listener and immutable node
// directory without reading TLS material or making clients.
func NormalizeConfigFields(cfg Config) (Config, error) {
	if !identifier.MatchString(cfg.ClusterID) || !identifier.MatchString(cfg.GatewayIdentity) || len(cfg.Nodes) == 0 {
		return cfg, errors.New("gateway requires cluster, gateway identity and pinned nodes")
	}
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return cfg, errors.New("gateway listen must be host:port")
	}
	if cfg.MaxConcurrentTCPTunnels < 0 {
		return cfg, errors.New("maxConcurrentTCPTunnels must not be negative")
	}
	var err error
	cfg.SandboxDomain, err = guestproxy.NormalizeSandboxDomain(cfg.SandboxDomain)
	if err != nil {
		return cfg, err
	}
	cfg.PublicAppPorts, err = guestproxy.NormalizePublicAppPorts(cfg.PublicAppPorts)
	if err != nil {
		return cfg, err
	}
	nodes := make(map[string]bool, len(cfg.Nodes))
	identities := make(map[string]bool, len(cfg.Nodes))
	origins := make(map[string]bool, len(cfg.Nodes))
	tags := make(map[string]bool, len(cfg.Nodes))
	for _, n := range cfg.Nodes {
		if !identifier.MatchString(n.ID) || !identifier.MatchString(n.Identity) || n.Identity == cfg.GatewayIdentity || !identifier.MatchString(n.Incarnation) || nodes[n.ID] || identities[n.Identity] {
			return cfg, errors.New("conflicting or incomplete gateway node identity")
		}
		u, err := url.Parse(n.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Opaque != "" || u.ForceQuery {
			return cfg, errors.New("gateway node requires fixed HTTPS origin")
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		origin := net.JoinHostPort(strings.ToLower(u.Hostname()), port)
		if origins[origin] {
			return cfg, errors.New("conflicting gateway node origin")
		}
		tag := core.ExecutionRouteTag(n.ID, n.Incarnation, cfg.ClusterID)
		if tags[tag] {
			return cfg, errors.New("gateway execution route collision")
		}
		nodes[n.ID], identities[n.Identity], origins[origin], tags[tag] = true, true, true, true
	}
	return cfg, nil
}
