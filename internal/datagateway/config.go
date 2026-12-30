package datagateway

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"golang.org/x/sys/unix"
)

// Config configures the gateway's public listener, TLS identity, and owner
// directory. Registry-backed deployments can supplement or replace static pins.
type Config struct {
	Listen                       string                        `json:"listen"`
	ManagementBodyTimeoutSeconds int                           `json:"managementBodyTimeoutSeconds,omitempty"`
	SandboxDomain                string                        `json:"sandboxDomain,omitempty"`
	PublicAppPorts               []int                         `json:"publicAppPorts,omitempty"`
	AllowedWebSocketOrigins      []string                      `json:"allowedWebSocketOrigins,omitempty"`
	AllowScopedPortCookie        bool                          `json:"allowScopedPortCookie,omitempty"`
	ScopedPortCookieSameSite     string                        `json:"scopedPortCookieSameSite,omitempty"`
	ScopedPortCookieInsecure     bool                          `json:"-"`
	MaxConcurrentTCPTunnels      int                           `json:"maxConcurrentTCPTunnels,omitempty"`
	MetricsAPIKeySHA256          string                        `json:"metricsApiKeySha256,omitempty"`
	MetricsTokenFile             string                        `json:"metricsTokenFile,omitempty"`
	PublicTLS                    PublicTLS                     `json:"publicTls"`
	TCPTLSListen                 string                        `json:"tcpTlsListen,omitempty"`
	TCPDomain                    string                        `json:"tcpDomain,omitempty"`
	TCPTLS                       *PublicTLS                    `json:"tcpTls,omitempty"`
	ClusterID                    string                        `json:"clusterId"`
	GatewayIdentity              string                        `json:"gatewayIdentity"`
	ControlPlaneURLs             []string                      `json:"controlPlaneUrls,omitempty"`
	ControllerIdentities         []controlstreams.RoleIdentity `json:"controllerIdentities,omitempty"`
	StreamVerifyKeys             map[string]string             `json:"streamVerifyKeys,omitempty"`
	DirectoryMode                string                        `json:"directoryMode,omitempty"`
	LKGDir                       string                        `json:"lkgDir,omitempty"`
	TLS                          nodeagent.TLSFiles            `json:"tls"`
	Nodes                        []Node                        `json:"nodes"`
	PostgresDSNFile              string                        `json:"postgresDsnFile,omitempty"`
	PostgresSchema               string                        `json:"postgresSchema,omitempty"`
	PostgresTLSPolicy            string                        `json:"postgresTlsPolicy,omitempty"`
	NodeRegistry                 *NodeRegistryConfig           `json:"nodeRegistry,omitempty"`
}

type NodeRegistryConfig struct {
	Enabled             bool `json:"enabled,omitempty"`
	PollIntervalSeconds int  `json:"pollIntervalSeconds,omitempty"`
}

type PublicTLS struct {
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
}

// Node pins an operator-provided HTTPS origin and persisted incarnation, either
// from static configuration or from the operator-managed registry.
type Node struct {
	ID          string `json:"id"`
	Incarnation string `json:"incarnation"`
	Identity    string `json:"identity"`
	URL         string `json:"url"`
}

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,100}$`)

func privateFile(path string, maxBytes int64) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("cannot open gateway private file")
	}
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size > maxBytes {
		f.Close()
		return nil, errors.New("gateway private file requires owned regular0600 single-link bounded file")
	}
	return f, nil
}

// Load reads only an owned regular0600 file and rejects unknown fields. Full
// identity/TLS validation is performed by New before any listener is opened.
func Load(path string) (Config, error) {
	var cfg Config
	f, err := privateFile(path, 2<<20)
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	limited := &io.LimitedReader{R: f, N: (2 << 20) + 1}
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cfg) != nil || decoder.Decode(new(any)) != io.EOF || limited.N == 0 {
		return Config{}, errors.New("invalid gateway configuration")
	}
	if err := observability.ValidatePrometheusAuth(cfg.MetricsAPIKeySHA256, cfg.MetricsTokenFile); err != nil {
		return Config{}, err
	}
	if cfg.ManagementBodyTimeoutSeconds, err = managementjson.NormalizeAllowanceSeconds(cfg.ManagementBodyTimeoutSeconds); err != nil {
		return Config{}, err
	}
	if err := cfg.normalizeScopedPortCookie(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func publicTLS(files PublicTLS) (*tls.Config, *core.CertReloader, error) {
	cert, err := core.NewServiceCertReloader(files.CertFile, files.KeyFile, nil)
	if err != nil {
		return nil, nil, errors.New("invalid gateway public TLS identity")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: cert.GetCertificate}, cert, nil
}
