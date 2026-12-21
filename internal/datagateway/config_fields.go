package datagateway

import (
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"net"
	"net/url"
	"strings"
)

// NormalizeConfigFields validates the listener and initial node directory
// without reading TLS material or making clients.
func NormalizeConfigFields(cfg Config) (Config, error) {
	_, err := normalizeGatewayConfig(&cfg)
	return cfg, err
}

func normalizeGatewayConfig(cfg *Config) (nodeDirectory, error) {
	if !identifier.MatchString(cfg.ClusterID) || !identifier.MatchString(cfg.GatewayIdentity) || len(cfg.Nodes) == 0 {
		return nil, errors.New("gateway requires cluster, gateway identity and pinned nodes")
	}
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return nil, errors.New("gateway listen must be host:port")
	}
	if cfg.MaxConcurrentTCPTunnels < 0 {
		return nil, errors.New("maxConcurrentTCPTunnels must not be negative")
	}
	var err error
	cfg.SandboxDomain, err = guestproxy.NormalizeSandboxDomain(cfg.SandboxDomain)
	if err != nil {
		return nil, err
	}
	cfg.PublicAppPorts, err = guestproxy.NormalizePublicAppPorts(cfg.PublicAppPorts)
	if err != nil {
		return nil, err
	}
	return validateNodes(cfg.Nodes, cfg.ClusterID, cfg.GatewayIdentity)
}

func validateNodes(nodes []Node, clusterID, gatewayIdentity string) (nodeDirectory, error) {
	ids := make(map[string]bool, len(nodes))
	identities := make(map[string]bool, len(nodes))
	origins := make(map[string]bool, len(nodes))
	byTag := make(nodeDirectory, len(nodes))
	for _, n := range nodes {
		if !identifier.MatchString(n.ID) || !identifier.MatchString(n.Identity) || n.Identity == gatewayIdentity || !identifier.MatchString(n.Incarnation) || ids[n.ID] || identities[n.Identity] {
			return nil, errors.New("conflicting or incomplete gateway node identity")
		}
		u, err := url.Parse(n.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Opaque != "" || u.ForceQuery {
			return nil, errors.New("gateway node requires fixed HTTPS origin")
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		origin := net.JoinHostPort(strings.ToLower(u.Hostname()), port)
		if origins[origin] {
			return nil, errors.New("conflicting gateway node origin")
		}
		tag := core.ExecutionRouteTag(n.ID, n.Incarnation, clusterID)
		if _, exists := byTag[tag]; exists {
			return nil, errors.New("gateway execution route collision")
		}
		ids[n.ID], identities[n.Identity], origins[origin] = true, true, true
		byTag[tag] = nodeEntry{node: n}
	}
	return byTag, nil
}
