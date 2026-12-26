package nodeagent

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sys/unix"
)

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,100}$`)

type TLSFiles struct {
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
	CAFile   string `json:"caFile"`
	live     *tlsIdentity
}

type tlsIdentity struct {
	cert   *core.CertReloader
	roots  *x509.CertPool
	verify func(*tls.Certificate) error
}

type PSIConfig struct {
	Enabled    bool   `json:"enabled,omitempty"`
	CgroupRoot string `json:"cgroupRoot,omitempty"`
	PSIPressureConfig
}

type EventSinkConfig struct {
	JSONLPath       string `json:"jsonlPath,omitempty"`
	MaxBytes        int64  `json:"maxBytes,omitempty"`
	MaxBackups      int    `json:"maxBackups,omitempty"`
	HTTPEndpoint    string `json:"httpEndpoint,omitempty"`
	QueueSize       int    `json:"queueSize,omitempty"`
	BatchSize       int    `json:"batchSize,omitempty"`
	FlushIntervalMs int    `json:"flushIntervalMs,omitempty"`
}

func (c *EventSinkConfig) open() (*observability.AsyncEventSink, error) {
	if c == nil || c.JSONLPath == "" && c.HTTPEndpoint == "" {
		return nil, nil
	}
	var backend observability.Backend
	if c.JSONLPath != "" {
		file, err := observability.NewJSONLFileBackend(c.JSONLPath, c.MaxBytes, c.MaxBackups)
		if err != nil {
			return nil, err
		}
		backend = file
	} else {
		backend = observability.NewHTTPBatchBackend(c.HTTPEndpoint, nil, nil)
	}
	return observability.NewAsyncEventSink(backend, observability.AsyncSinkOptions{
		QueueSize: c.QueueSize, BatchSize: c.BatchSize, FlushInterval: time.Duration(c.FlushIntervalMs) * time.Millisecond,
	}), nil
}

type Config struct {
	ID                           string                              `json:"id"`
	StateDir                     string                              `json:"stateDir"`
	Listen                       string                              `json:"listen"`
	ControlPlaneURL              string                              `json:"controlPlaneUrl"`
	ControlPlaneURLs             []string                            `json:"controlPlaneUrls,omitempty"`
	ControllerIdentity           string                              `json:"controllerIdentity"`
	DataGatewayIdentities        []string                            `json:"dataGatewayIdentities,omitempty"`
	MetricsIdentity              string                              `json:"metricsIdentity,omitempty"`
	ClusterID                    string                              `json:"clusterId"`
	TemplateID                   string                              `json:"templateId"`
	TLS                          TLSFiles                            `json:"tls"`
	Worker                       worker.Config                       `json:"worker"`
	NodeResources                worker.NodeResourceConfig           `json:"nodeResources"`
	BootIDReader                 func() (string, error)              `json:"-"`
	StorageBindings              []core.StorageBinding               `json:"storageBindings"`
	CheckpointStore              *checkpointstore.Config             `json:"checkpointStore,omitempty"`
	EnableRangeUFFDRestore       bool                                `json:"enableRangeUffdRestore,omitempty"`
	SharedChunkCacheBytes        int64                               `json:"sharedChunkCacheBytes,omitempty"`
	Volumes                      *VolumeNodeConfig                   `json:"volumes,omitempty"`
	TieredDemotion               *TieredDemoterConfig                `json:"tieredDemotion,omitempty"`
	BalloonReclaim               *BalloonReclaimConfig               `json:"balloonReclaim,omitempty"`
	PSI                          *PSIConfig                          `json:"psi,omitempty"`
	Conditions                   *NodeConditionConfig                `json:"conditions,omitempty"`
	EventSink                    *EventSinkConfig                    `json:"eventSink,omitempty"`
	OTLP                         *observability.OTLPConfig           `json:"otlp,omitempty"`
	SandboxMetrics               *observability.SandboxMetricsConfig `json:"sandboxMetrics,omitempty"`
	TemplateStore                *templatebuild.StoreConfig          `json:"templateStore,omitempty"`
	TemplateCacheDir             string                              `json:"templateCacheDir,omitempty"`
	EgressBroker                 *egressbroker.Config                `json:"egressBroker,omitempty"`
	DynamicRulesKeyFile          string                              `json:"dynamicRulesKeyFile,omitempty"`
	DynamicRulesKey              []byte                              `json:"-"`
	HeartbeatIntervalSeconds     int                                 `json:"heartbeatIntervalSeconds"`
	ManagementBodyTimeoutSeconds int                                 `json:"managementBodyTimeoutSeconds"`
	PortMin                      int                                 `json:"portMin"`
	PortMax                      int                                 `json:"portMax"`
	HTTPPorts                    []int                               `json:"httpPorts,omitempty"`
	PublicAppPorts               []int                               `json:"publicAppPorts,omitempty"`
	MaxInstances                 int                                 `json:"maxInstances"`
	MaxAsyncQueued               int                                 `json:"maxAsyncQueued,omitempty"`
	MaxSnapshots                 int                                 `json:"maxSnapshots"`
	AutoPauseRetentionSeconds    int                                 `json:"autoPauseRetentionSeconds,omitempty"`

	// MaxConcurrentGuestRequests bounds live node-to-guest requests; zero uses 64.
	// This transient forwarding limit is not part of durable execution identity.
	MaxConcurrentGuestRequests int `json:"maxConcurrentGuestRequests,omitempty"`
}

func (Config) String() string               { return "nodeagent.Config{[REDACTED]}" }
func (c Config) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, c.String()) }
func (c Config) LogValue() slog.Value       { return slog.StringValue(c.String()) }

// Advertise the worker's pinned export policy, never its filesystem paths.
func (c *Config) sharedFSExports() map[string]bool {
	cfg := c.Worker.SharedFS
	if cfg == nil || !cfg.Enabled || len(cfg.Exports) == 0 {
		return nil
	}
	exports := make(map[string]bool, len(cfg.Exports))
	for _, export := range cfg.Exports {
		exports[export.Name] = export.ReadOnly
	}
	return exports
}

type ClientConfig struct {
	Address            string        `json:"address"`
	TLS                TLSFiles      `json:"tls"`
	NodeID             string        `json:"nodeId"`
	Incarnation        string        `json:"incarnation"`
	ControllerIdentity string        `json:"controllerIdentity"`
	ClusterID          string        `json:"clusterId"`
	Worker             worker.Config `json:"worker"`
	Generation         uint64        `json:"generation,omitempty"`
}

const maximumNodeConfigBytes = 2 << 20

func privateFile(name string) (*os.File, error) {
	f, e := os.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, errors.New("cannot open private file")
	}
	var s unix.Stat_t
	if unix.Fstat(int(f.Fd()), &s) != nil || s.Mode&unix.S_IFMT != unix.S_IFREG || s.Mode&0777 != 0600 || s.Uid != uint32(os.Geteuid()) || s.Nlink != 1 {
		f.Close()
		return nil, errors.New("private file requires owned regular0600 single-link file")
	}
	return f, nil
}

func loadDynamicRulesKey(c Config) ([]byte, error) {
	if c.DynamicRulesKeyFile == "" {
		return bytes.Clone(c.DynamicRulesKey), nil
	}
	f, err := privateFile(c.DynamicRulesKeyFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const size = egressbroker.RulesEnvelopeKeySize
	// Leave room for CRLF and one byte to detect oversized inputs.
	raw, err := io.ReadAll(io.LimitReader(f, 2*size+3))
	defer clear(raw)
	if err != nil {
		return nil, err
	}
	if len(raw) == size { // Raw keys may themselves end in a newline.
		return bytes.Clone(raw), nil
	}
	if text := bytes.TrimRight(raw, "\r\n"); len(raw) <= 2*size+2 && len(text) == 2*size {
		key := make([]byte, size)
		if _, err := hex.Decode(key, text); err == nil {
			return key, nil
		}
		clear(key)
	}
	return nil, errors.New("dynamic rules key must be 32 raw bytes or 64 hexadecimal characters")
}

func Load(path string) (Config, error) {
	f, e := privateFile(path)
	if e != nil {
		return Config{}, e
	}
	defer f.Close()
	return decodeNodeConfig(io.LimitReader(f, maximumNodeConfigBytes))
}

func decodeNodeConfig(source io.Reader) (Config, error) {
	var c Config
	d := json.NewDecoder(source)
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil {
		return c, errors.New("invalid node agent configuration")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return c, errors.New("invalid node agent configuration")
	}
	if err := c.validateTelemetry(); err != nil {
		return c, err
	}
	if c.AutoPauseRetentionSeconds < 0 {
		return c, errors.New("autoPauseRetentionSeconds must not be negative")
	}
	if c.SharedChunkCacheBytes < 0 {
		return c, errors.New("sharedChunkCacheBytes must not be negative")
	}
	if c.MaxConcurrentGuestRequests < 0 {
		return c, errors.New("invalid maximum concurrent guest requests")
	}
	var err error
	c.ManagementBodyTimeoutSeconds, err = managementjson.NormalizeAllowanceSeconds(c.ManagementBodyTimeoutSeconds)
	return c, err
}
func endpoint(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("node endpoint must be fixed HTTPS origin")
	}
	u.Path = ""
	return u, nil
}

// NewReloaderTLS binds one identity to all copies of files before constructing
// listeners or transports. Trust roots and the exact role are pinned at startup.
func NewReloaderTLS(files *TLSFiles, own string, usages ...x509.ExtKeyUsage) (*core.CertReloader, error) {
	if own == "" {
		return nil, errors.New("TLS identity required")
	}
	if len(usages) == 0 {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	id, err := loadTLSIdentity(*files, own, usages)
	if err != nil {
		return nil, err
	}
	files.live = id
	return id.cert, nil
}

func loadTLSIdentity(c TLSFiles, own string, usages []x509.ExtKeyUsage) (*tlsIdentity, error) {
	data, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, errors.New("cannot load node TLS trust")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, errors.New("invalid node TLS trust")
	}
	verify := func(pair *tls.Certificate) error {
		if cn := pair.Leaf.Subject.CommonName; cn == "" || own != "" && cn != own {
			return errors.New("TLS certificate role identity mismatch")
		}
		opts := x509.VerifyOptions{Roots: roots}
		if len(pair.Certificate) > 1 {
			opts.Intermediates = x509.NewCertPool()
			for _, der := range pair.Certificate[1:] {
				issuer, err := x509.ParseCertificate(der)
				if err != nil {
					return errors.New("invalid TLS certificate chain")
				}
				opts.Intermediates.AddCert(issuer)
			}
		}
		// Verify accepts any listed usage; a dual-role leaf must support both.
		for _, usage := range usages {
			opts.KeyUsages = []x509.ExtKeyUsage{usage}
			if _, err := pair.Leaf.Verify(opts); err != nil {
				return errors.New("untrusted TLS certificate or incorrect role usage")
			}
		}
		return nil
	}
	cert, err := core.NewServiceCertReloader(c.CertFile, c.KeyFile, verify)
	if err != nil {
		return nil, err
	}
	return &tlsIdentity{cert: cert, roots: roots, verify: verify}, nil
}

func tlsMaterial(c TLSFiles, own string) (*tls.Config, error) {
	id := c.live
	if id == nil {
		var err error
		id, err = loadTLSIdentity(c, own, nil)
		if err != nil {
			return nil, err
		}
	}
	cert, err := id.cert.GetCertificate(nil)
	if err != nil || own != "" && cert.Leaf.Subject.CommonName != own {
		return nil, errors.New("TLS certificate role identity mismatch")
	}
	tc := &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: id.roots, ClientCAs: id.roots,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		GetCertificate: id.cert.GetCertificate, GetClientCertificate: id.cert.GetClientCertificate,
	}
	// Offline callers inspect the leaf. Live listeners must leave Certificates
	// empty so that even IP clients without SNI consult GetCertificate.
	if c.live == nil {
		tc.Certificates = []tls.Certificate{*cert}
	}
	return tc, nil
}

// ServerTLS permits public clients without certificates; private handlers must
// independently require a verified certificate and the configured role.
func ServerTLS(c TLSFiles) (*tls.Config, error) {
	tc, e := tlsMaterial(c, "")
	if e == nil {
		tc.ClientAuth = tls.VerifyClientCertIfGiven
		tc.GetClientCertificate = nil
	}
	return tc, e
}
func ClientTLS(c TLSFiles, ownIdentity string) (*tls.Config, error) {
	if ownIdentity == "" {
		return nil, errors.New("TLS identity required")
	}
	return tlsMaterial(c, ownIdentity)
}

var errTLSPeerRoleMismatch = errors.New("TLS peer role mismatch")

// InjectTraceparent propagates the current server span to a node request.
func InjectTraceparent(r *http.Request) {
	if tc, ok := observability.TraceContextFromContext(r.Context()); ok {
		if r.Header == nil {
			r.Header = make(http.Header)
		}
		_ = observability.InjectTraceparent(r.Header, tc)
	}
}

func transport(c TLSFiles, own, peer string) (*http.Transport, error) {
	// Validate against the pinned roots and roles without publishing a
	// rotation outside the service's reload transaction.
	if c.live != nil {
		if _, err := core.NewServiceCertReloader(c.CertFile, c.KeyFile, c.live.verify); err != nil {
			return nil, err
		}
	}
	tc, e := ClientTLS(c, own)
	if e != nil {
		return nil, e
	}
	tc.VerifyConnection = func(s tls.ConnectionState) error {
		if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || s.PeerCertificates[0].Subject.CommonName != peer {
			return errTLSPeerRoleMismatch
		}
		return nil
	}
	// A custom TLS config needs ForceAttemptHTTP2. The server's SETTINGS,
	// not the transport's idle connection pool, determine the stream limit.
	return &http.Transport{
		TLSClientConfig: tc, ForceAttemptHTTP2: true,
		// Retire idle connections before peers close them, especially for non-retryable creates.
		MaxIdleConns: 128, MaxIdleConnsPerHost: 64, IdleConnTimeout: 30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}, nil
}

// Resolve the longest existing prefix, including dangling symlinks (which
// fail closed), before MkdirAll can follow an alias into another authority.
func resolveTemplatePath(path string) (string, error) {
	parent := path
	for {
		_, err := os.Lstat(parent)
		if err == nil {
			resolved, err := filepath.EvalSymlinks(parent)
			if err != nil {
				return "", err
			}
			return filepath.Join(resolved, path[len(parent):]), nil
		}
		if !os.IsNotExist(err) || filepath.Dir(parent) == parent {
			return "", err
		}
		parent = filepath.Dir(parent)
	}
}

func protectedDir(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("agent stateDir must be canonical absolute path")
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		return errors.New("cannot create agent private directory")
	}
	var s unix.Stat_t
	if unix.Lstat(dir, &s) != nil || s.Mode&unix.S_IFMT != unix.S_IFDIR || s.Mode&0777 != 0700 || s.Uid != uint32(os.Geteuid()) {
		return errors.New("agent stateDir requires owned directory0700")
	}
	return nil
}
