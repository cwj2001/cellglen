package nodeagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/keyring"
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
	cert *core.CertReloader
	own  string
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
	OutboxDir       string `json:"outboxDir,omitempty"`
	HeadersFile     string `json:"headersFile,omitempty"`
	CAFile          string `json:"caFile,omitempty"`
	QueueSize       int    `json:"queueSize,omitempty"`
	BatchSize       int    `json:"batchSize,omitempty"`
	FlushIntervalMs int    `json:"flushIntervalMs,omitempty"`
}

func (c *EventSinkConfig) hasHTTPExportFiles() bool {
	return c != nil && (c.HeadersFile != "" || c.CAFile != "")
}

func (c *EventSinkConfig) asyncOptions() observability.AsyncSinkOptions {
	return observability.AsyncSinkOptions{
		QueueSize: c.QueueSize, BatchSize: c.BatchSize, FlushInterval: time.Duration(c.FlushIntervalMs) * time.Millisecond,
	}
}

func (c *EventSinkConfig) open() (*observability.AsyncEventSink, error) {
	if c == nil || c.JSONLPath == "" && c.HTTPEndpoint == "" {
		return nil, nil
	}
	var backend observability.Backend
	var err error
	if c.JSONLPath != "" {
		backend, err = observability.NewJSONLFileBackend(c.JSONLPath, c.MaxBytes, c.MaxBackups)
	} else {
		target, openErr := observability.OpenHTTPBatchBackend(c.HTTPEndpoint, c.HeadersFile, c.CAFile)
		if openErr != nil {
			return nil, openErr
		}
		backend = target
		if c.OutboxDir != "" {
			backend, err = observability.NewDurableOutboxBackend(c.OutboxDir, target)
			if err != nil {
				_ = target.Close()
			}
		}
	}
	if err != nil {
		return nil, err
	}
	return observability.NewAsyncEventSink(backend, c.asyncOptions()), nil
}

// StandbyPoolConfig bounds the local, startup-only warm standby pool.
type StandbyPoolConfig struct {
	Enabled          bool                    `json:"enabled"`
	MaxTotalStandbys int                     `json:"maxTotalStandbys"`
	MaxMemoryBytes   int64                   `json:"maxMemoryBytes"`
	IdleTTLSeconds   int                     `json:"idleTTLSeconds"`
	Templates        []StandbyTemplateConfig `json:"templates"`
}

type StandbyTemplateConfig struct {
	TemplateID  string `json:"templateId"`
	TargetCount int    `json:"targetCount"`
}

type Config struct {
	ID                           string                              `json:"id"`
	StateDir                     string                              `json:"stateDir"`
	Listen                       string                              `json:"listen"`
	ControlPlaneURL              string                              `json:"controlPlaneUrl"`
	ControlPlaneURLs             []string                            `json:"controlPlaneUrls,omitempty"`
	ControllerIdentity           string                              `json:"controllerIdentity"`
	ControllerIdentities         []controlstreams.RoleIdentity       `json:"controllerIdentities,omitempty"`
	StreamVerifyKeys             map[string]string                   `json:"streamVerifyKeys,omitempty"`
	LKGDir                       string                              `json:"lkgDir,omitempty"`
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
	StandbyPool                  *StandbyPoolConfig                  `json:"standbyPool,omitempty"`
	PSI                          *PSIConfig                          `json:"psi,omitempty"`
	Conditions                   *NodeConditionConfig                `json:"conditions,omitempty"`
	PhaseTrace                   *bool                               `json:"phaseTrace,omitempty"`
	EventSink                    *EventSinkConfig                    `json:"eventSink,omitempty"`
	OTLP                         *observability.OTLPConfig           `json:"otlp,omitempty"`
	SandboxMetrics               *observability.SandboxMetricsConfig `json:"sandboxMetrics,omitempty"`
	TemplateStore                *templatebuild.StoreConfig          `json:"templateStore,omitempty"`
	TemplateCacheDir             string                              `json:"templateCacheDir,omitempty"`      // Legacy extraction root; Firecracker stores new bundles in Worker.Home.
	TemplateCacheMaxBytes        int64                               `json:"templateCacheMaxBytes,omitempty"` // Zero uses the disk quota cache budget, if enabled.
	EgressBroker                 *egressbroker.Config                `json:"egressBroker,omitempty"`
	DynamicRulesKeyFile          string                              `json:"dynamicRulesKeyFile,omitempty"`
	DynamicRulesKey              []byte                              `json:"-"`
	StreamCredentialProvider     egressbroker.CredentialProvider     `json:"-"`
	HeartbeatIntervalSeconds     int                                 `json:"heartbeatIntervalSeconds"`
	UnexpectedExitSweepSeconds   int                                 `json:"unexpectedExitSweepSeconds,omitempty"`
	ManagementBodyTimeoutSeconds int                                 `json:"managementBodyTimeoutSeconds"`
	PortMin                      int                                 `json:"portMin"`
	PortMax                      int                                 `json:"portMax"`
	HTTPPorts                    []int                               `json:"httpPorts,omitempty"`
	PublicAppPorts               []int                               `json:"publicAppPorts,omitempty"`
	MaxInstances                 int                                 `json:"maxInstances"`
	MaxAsyncQueued               int                                 `json:"maxAsyncQueued,omitempty"`
	MaxSnapshots                 int                                 `json:"maxSnapshots"`
	AutoPauseRetentionSeconds    int                                 `json:"autoPauseRetentionSeconds,omitempty"`

	// MaxConcurrentGuestRequests sets normal node-to-guest capacity; zero uses 256.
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

func loadDynamicRulesKey(c Config) (*keyring.Ring, error) {
	if c.DynamicRulesKeyFile == "" {
		if len(c.DynamicRulesKey) == 0 {
			return nil, nil
		}
		return keyring.Legacy(c.DynamicRulesKey)
	}
	f, err := privateFile(c.DynamicRulesKeyFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, keyring.FileLimit+1))
	defer clear(raw)
	if err != nil {
		return nil, err
	}
	ring, err := keyring.Parse(raw, func(b []byte) []byte { return bytes.TrimRight(b, "\r\n") }, 2*keyring.KeySize+2)
	if err != nil {
		return nil, errors.New("dynamic rules key file must contain 32 raw bytes, 64 hex characters or a valid JSON keyring")
	}
	return ring, nil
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
	if err := c.Conditions.Validate(); err != nil {
		return c, err
	}
	if err := c.ValidateExecutionTuning(); err != nil {
		return c, err
	}
	if c.AutoPauseRetentionSeconds < 0 {
		return c, errors.New("autoPauseRetentionSeconds must not be negative")
	}
	if c.SharedChunkCacheBytes < 0 {
		return c, errors.New("sharedChunkCacheBytes must not be negative")
	}
	if c.TemplateCacheMaxBytes < 0 {
		return c, errors.New("templateCacheMaxBytes must not be negative")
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

// NewReloaderTLS binds a reloadable identity and trust bundle to files before
// callers copy it into TLS listeners or transports.
func NewReloaderTLS(files *TLSFiles, own string, usages ...x509.ExtKeyUsage) (*core.CertReloader, error) {
	if own == "" {
		return nil, errors.New("TLS identity required")
	}
	if len(usages) == 0 {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	return bindTLSIdentity(files, own, exactTLSRole(own), usages)
}

// NewReloaderTLSWithRoles requires both controller roles on a single serving
// and dial-out certificate. A credential matching only one role is not used.
func NewReloaderTLSWithRoles(files *TLSFiles, own string, serverMatch, clientMatch func(*x509.Certificate) bool) (*core.CertReloader, error) {
	if own == "" || serverMatch == nil || clientMatch == nil {
		return nil, errors.New("TLS identity and both role matchers required")
	}
	return bindTLSIdentity(files, own, func(cert *x509.Certificate) bool {
		return serverMatch(cert) && clientMatch(cert)
	}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
}

func bindTLSIdentity(files *TLSFiles, own string, match func(*x509.Certificate) bool, usages []x509.ExtKeyUsage) (*core.CertReloader, error) {
	id, err := loadTLSIdentity(*files, own, match, usages)
	if err != nil {
		return nil, err
	}
	files.live = id
	return id.cert, nil
}

func exactTLSRole(own string) func(*x509.Certificate) bool {
	return func(cert *x509.Certificate) bool {
		cn := cert.Subject.CommonName
		return cn != "" && (own == "" || cn == own)
	}
}

func loadTLSIdentity(c TLSFiles, own string, match func(*x509.Certificate) bool, usages []x509.ExtKeyUsage) (*tlsIdentity, error) {
	verify := func(pair *tls.Certificate, roots *x509.CertPool) error {
		if pair.Leaf.IsCA || !match(pair.Leaf) {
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
		// Verify accepts any listed usage; verify each required usage separately.
		for _, usage := range usages {
			opts.KeyUsages = []x509.ExtKeyUsage{usage}
			if _, err := pair.Leaf.Verify(opts); err != nil {
				return errors.New("untrusted TLS certificate or incorrect role usage")
			}
		}
		return nil
	}
	cert, err := core.NewTrustedServiceCertReloader(c.CertFile, c.KeyFile, c.CAFile, verify)
	if err != nil {
		return nil, err
	}
	return &tlsIdentity{cert: cert, own: own}, nil
}

func tlsMaterial(c TLSFiles, own string) (*tls.Config, error) {
	id := c.live
	if id == nil {
		var err error
		id, err = loadTLSIdentity(c, own, exactTLSRole(own), nil)
		if err != nil {
			return nil, err
		}
	} else if own != "" && own != id.own {
		return nil, errors.New("TLS certificate role identity mismatch")
	}
	cert, roots := id.cert.TLSMaterial()
	tc := &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: roots, ClientCAs: roots,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		GetCertificate: id.cert.GetCertificate, GetClientCertificate: id.cert.GetClientCertificate,
	}
	// Offline callers inspect the leaf; they do not have a reload owner.
	if c.live == nil {
		tc.Certificates = []tls.Certificate{*cert}
		return tc, nil
	}
	// Keep server ALPN off the reusable template. A plain HTTP/1 client may
	// also clone it for its pinned trust pool.
	tc.SessionTicketsDisabled = true // A resumed session must not bypass CA removal.
	tc.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		cert, roots := id.cert.TLSMaterial()
		next := tc.Clone()
		if next.NextProtos == nil {
			next.NextProtos = []string{"h2", "http/1.1"}
		}
		next.GetConfigForClient = nil
		next.GetCertificate = nil
		next.Certificates = []tls.Certificate{*cert}
		next.ClientCAs, next.RootCAs = roots, roots
		return next, nil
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
	tc, err := tlsMaterial(c, ownIdentity)
	if err != nil {
		return nil, err
	}
	tc.GetConfigForClient = nil
	tc.NextProtos = nil // The client transport sets ALPN for the protocols it supports.
	return tc, nil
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
	if peer == "" {
		return nil, errTLSPeerRoleMismatch
	}
	return ControllerTransport(c, own, exactTLSRole(peer))
}

// ControllerTransport dials a specific peer role over HTTPS. Each new TLS
// handshake gets the live local identity and roots, while standard TLS chain,
// hostname (including IP SAN), and key-usage validation remain enabled.
func ControllerTransport(files TLSFiles, own string, match func(*x509.Certificate) bool) (*http.Transport, error) {
	if match == nil {
		return nil, errTLSPeerRoleMismatch
	}
	// Reject invalid pending files without publishing a rotation.
	if files.live != nil {
		if err := files.live.cert.ValidateFiles(); err != nil {
			return nil, err
		}
	}
	tc, err := ClientTLS(files, own)
	if err != nil {
		return nil, err
	}
	tc.VerifyConnection = func(s tls.ConnectionState) error {
		if len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || s.PeerCertificates[0].IsCA || !match(s.PeerCertificates[0]) {
			return errTLSPeerRoleMismatch
		}
		return nil
	}
	tr := &http.Transport{
		TLSClientConfig: tc, ForceAttemptHTTP2: true,
		// Retire idle connections before peers close them, especially for non-retryable creates.
		MaxIdleConns: 128, MaxIdleConnsPerHost: 64, IdleConnTimeout: 30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	configureLiveTransport(files, tr)
	return tr, nil
}

// Bind the actual transport, not a base transport whose clone may have been
// configured for a different ALPN list (e.g. HTTP/1.1 upgrades).
func configureLiveTransport(files TLSFiles, tr *http.Transport) {
	if files.live == nil {
		return
	}
	id := files.live
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		dial := tr.DialContext
		if dial == nil {
			dial = (&net.Dialer{}).DialContext
		}
		raw, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		cert, roots := id.cert.TLSMaterial()
		next := tr.TLSClientConfig.Clone()
		if next.ServerName == "" {
			next.ServerName = host
		}
		next.RootCAs = roots
		next.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
		if tr.TLSHandshakeTimeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, tr.TLSHandshakeTimeout)
			defer cancel()
		}
		conn := tls.Client(raw, next)
		err = conn.HandshakeContext(ctx)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		return conn, nil
	}
	id.cert.TrackTransport(tr)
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
