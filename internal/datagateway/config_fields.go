package datagateway

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/store"
)

// NormalizeConfigFields validates the listener and initial node directory
// without reading TLS material or making clients.
func NormalizeConfigFields(cfg Config) (Config, error) {
	if _, err := cfg.metricsDigest(); err != nil {
		return cfg, err
	}
	_, err := normalizeGatewayConfig(&cfg)
	return cfg, err
}

// Validate both sources without opening runtime files during offline checks.
// Only a static key has a digest before the gateway starts.
func (cfg *Config) metricsDigest() (*[sha256.Size]byte, error) {
	if path := cfg.MetricsTokenFile; path != "" {
		if cfg.MetricsAPIKeySHA256 != "" {
			return nil, errors.New("metricsTokenFile and metricsApiKeySha256 are mutually exclusive")
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, errors.New("metricsTokenFile must be a canonical absolute path")
		}
	}
	if cfg.MetricsAPIKeySHA256 == "" {
		return nil, nil
	}
	var digest [sha256.Size]byte
	if len(cfg.MetricsAPIKeySHA256) == hex.EncodedLen(len(digest)) {
		if _, err := hex.Decode(digest[:], []byte(cfg.MetricsAPIKeySHA256)); err == nil {
			return &digest, nil
		}
	}
	return nil, errors.New("metricsApiKeySha256 must be a SHA256 hex digest")
}

func (cfg *Config) normalizeScopedPortCookie() error {
	site, err := guestproxy.NormalizeScopedPortCookieSameSite(cfg.ScopedPortCookieSameSite,
		cfg.PublicTLS.CertFile != "" && cfg.PublicTLS.KeyFile != "" && !cfg.ScopedPortCookieInsecure)
	cfg.ScopedPortCookieSameSite = site
	return err
}

func normalizeGatewayConfig(cfg *Config) (nodeDirectory, error) {
	if err := cfg.normalizeScopedPortCookie(); err != nil {
		return nil, err
	}
	var err error
	if cfg.ManagementBodyTimeoutSeconds, err = managementjson.NormalizeAllowanceSeconds(cfg.ManagementBodyTimeoutSeconds); err != nil {
		return nil, err
	}
	if !identifier.MatchString(cfg.ClusterID) || !identifier.MatchString(cfg.GatewayIdentity) {
		return nil, errors.New("gateway requires clusterId and gatewayIdentity")
	}
	if err := normalizeDirectoryFields(cfg); err != nil {
		return nil, err
	}
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return nil, errors.New("gateway listen must be host:port")
	}
	if cfg.MaxConcurrentTCPTunnels < 0 {
		return nil, errors.New("maxConcurrentTCPTunnels must not be negative")
	}
	cfg.SandboxDomain, err = guestproxy.NormalizeSandboxDomain(cfg.SandboxDomain)
	if err != nil {
		return nil, err
	}
	if cfg.TCPTLSListen != "" {
		if cfg.DirectoryMode == "controller" && cfg.TCPDomain == "" && cfg.SandboxDomain == "" {
			// Listen without accepting handshakes until policy supplies a suffix.
			_, err = tcpListenerPort(cfg.TCPTLSListen)
		} else {
			cfg.TCPDomain, _, err = TCPListenerEndpoint(cfg.TCPTLSListen, cfg.TCPDomain, cfg.SandboxDomain)
		}
		if err != nil {
			return nil, err
		}
		if cfg.TCPTLS != nil && (cfg.TCPTLS.CertFile == "" || cfg.TCPTLS.KeyFile == "") {
			return nil, errors.New("tcpTls requires certFile and keyFile")
		}
	}
	cfg.PublicAppPorts, err = guestproxy.NormalizePublicAppPorts(cfg.PublicAppPorts)
	if err != nil {
		return nil, err
	}
	if err := ValidateWebSocketOrigins(cfg.AllowedWebSocketOrigins); err != nil {
		return nil, err
	}
	return validateNodes(cfg.Nodes, nil, cfg.ClusterID, cfg.GatewayIdentity)
}

// TCPListenerEndpoint resolves the same public suffix and numeric listener
// port for a gateway and its minting controller. Port zero is bind-only.
func TCPListenerEndpoint(listen, domain, sandboxDomain string) (string, uint16, error) {
	port, err := tcpListenerPort(listen)
	if err != nil {
		return "", 0, err
	}
	if domain == "" {
		domain = sandboxDomain
	}
	domain, err = NormalizeTCPDomain(domain)
	if err != nil {
		return "", 0, errors.New("tcpTlsListen requires a valid TCP or sandbox domain")
	}
	return domain, port, nil
}

func tcpListenerPort(listen string) (uint16, error) {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 0, errors.New("tcpTlsListen must be host:port")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return 0, errors.New("invalid tcpTlsListen port")
	}
	return uint16(n), nil
}

// NormalizeTCPDomain requires a DNS suffix with room for the signed SNI label.
func NormalizeTCPDomain(domain string) (string, error) {
	domain, err := guestproxy.NormalizeSandboxDomain(domain)
	if err != nil || domain == "" || len(domain) > 253-64 {
		return "", errors.New("invalid TCP domain")
	}
	return domain, nil
}

// ValidateWebSocketOrigins applies the ingress grammar to each explicit grant.
// An absent Origin is valid on a request, never as an allowlist entry.
func ValidateWebSocketOrigins(origins []string) error {
	for _, origin := range origins {
		if origin == "" || guestproxy.ValidateWebSocketOrigin(origin, []string{origin}, "") != nil {
			return errors.New("allowedWebSocketOrigins must contain only bare HTTP or HTTPS origins")
		}
	}
	return nil
}

func normalizeDirectoryFields(cfg *Config) error {
	registry := cfg.NodeRegistry != nil && cfg.NodeRegistry.Enabled
	if cfg.NodeRegistry != nil {
		poll := cfg.NodeRegistry.PollIntervalSeconds
		if poll < 0 || uint64(poll) > uint64((1<<63-1)/time.Second) {
			return errors.New("nodeRegistry.pollIntervalSeconds must be non-negative and representable as a duration")
		}
	}
	if cfg.DirectoryMode == "" {
		cfg.DirectoryMode = "static"
		if registry {
			cfg.DirectoryMode = "postgres"
		}
	}
	pgFields := cfg.PostgresDSNFile != "" || cfg.PostgresSchema != "" || cfg.PostgresTLSPolicy != ""
	switch cfg.DirectoryMode {
	case "controller":
		if pgFields || registry || len(cfg.Nodes) != 0 {
			return errors.New("controller directory mode forbids PostgreSQL, an enabled nodeRegistry and pinned nodes")
		}
		if dir := cfg.LKGDir; dir != "" && (!filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/") {
			return errors.New("lkgDir must be a canonical absolute directory")
		}
		if err := controlstreams.ValidateBootstrap(cfg.ControlPlaneURLs, cfg.ControllerIdentities, cfg.StreamVerifyKeys); err != nil {
			return err
		}
		return validateGatewayControllers(cfg.ControlPlaneURLs, cfg.ControllerIdentities, cfg.GatewayIdentity)
	case "static":
		if len(cfg.Nodes) == 0 {
			return errors.New("gateway requires pinned nodes or an enabled nodeRegistry")
		}
		if registry {
			return errors.New("static directory mode forbids an enabled nodeRegistry")
		}
	case "postgres":
		if cfg.PostgresDSNFile == "" {
			return errors.New("nodeRegistry requires postgresDsnFile")
		}
	default:
		return errors.New("directoryMode must be static, postgres or controller")
	}
	if len(cfg.ControlPlaneURLs) != 0 || len(cfg.ControllerIdentities) != 0 || len(cfg.StreamVerifyKeys) != 0 || cfg.LKGDir != "" {
		return errors.New("gateway stream options require controller directory mode")
	}
	if cfg.PostgresDSNFile == "" {
		if pgFields {
			return errors.New("postgresSchema and postgresTlsPolicy require postgresDsnFile")
		}
		return nil
	}
	if !filepath.IsAbs(cfg.PostgresDSNFile) || filepath.Clean(cfg.PostgresDSNFile) != cfg.PostgresDSNFile {
		return errors.New("postgresDsnFile must be a canonical absolute path")
	}
	var err error
	cfg.PostgresSchema, err = store.NormalizeSchemaName(cfg.PostgresSchema)
	if err != nil {
		return err
	}
	cfg.PostgresTLSPolicy, err = store.NormalizeTLSPolicy(cfg.PostgresTLSPolicy)
	return err
}

func validateNodes(static, dynamic []Node, clusterID, gatewayIdentity string) (nodeDirectory, error) {
	count := len(static) + len(dynamic)
	ids := make(map[string]bool, count)
	identities := make(map[string]bool, count)
	origins := make(map[string]bool, count)
	byTag := make(nodeDirectory, count)
	for _, nodes := range [2][]Node{static, dynamic} {
		for _, n := range nodes {
			if !identifier.MatchString(n.ID) || !identifier.MatchString(n.Identity) || n.Identity == gatewayIdentity || !identifier.MatchString(n.Incarnation) || ids[n.ID] || identities[n.Identity] {
				return nil, errors.New("conflicting or incomplete gateway node identity")
			}
			origin, err := nodeOrigin(n.URL)
			if err != nil {
				return nil, err
			}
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
	}
	return byTag, nil
}

func validateGatewayControllers(origins []string, roles []controlstreams.RoleIdentity, gatewayIdentity string) error {
	if len(origins) == 0 || len(roles) == 0 {
		return errors.New("gateway requires controller origins and roles")
	}
	for _, role := range roles {
		if role.CommonName == gatewayIdentity {
			return errors.New("gateway identity must not be a controller role")
		}
	}
	for _, origin := range origins {
		if _, err := nodeOrigin(origin); err != nil {
			return errors.New("gateway controller requires a valid HTTPS origin")
		}
	}
	return nil
}

func nodeOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Opaque != "" || u.ForceQuery {
		return "", errors.New("gateway node requires fixed HTTPS origin")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	} else {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", errors.New("gateway node requires a valid HTTPS origin port")
		}
		port = strconv.FormatUint(n, 10)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	}
	return net.JoinHostPort(host, port), nil
}
