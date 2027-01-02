package templatebuild

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/cwj2001/cellglen/internal/fctemplate"
)

const (
	builderStatusPath    = "/internal/v1/status"
	builderProfileHeader = "X-CellGlen-Builder-Profile"
	builderBuildsPath    = "/internal/v1/builds"
	builderContentType   = "application/x-ndjson"
	builderProbeTimeout  = 2 * time.Second
	maxBuilderRequest    = 2 << 20
	maxBuilderStatus     = 4 << 10
	maxBuilderEvent      = maxBundleManifestBytes + 16<<10
)

type RemoteBuilderTLSConfig struct {
	CAFile             string `json:"caFile"`
	CertFile           string `json:"certFile"`
	KeyFile            string `json:"keyFile"`
	ControllerIdentity string `json:"controllerIdentity"`
	BuilderIdentity    string `json:"builderIdentity"`
}

type RemoteBuilderPoolConfig struct {
	Endpoints []string               `json:"endpoints"`
	TLS       RemoteBuilderTLSConfig `json:"tls"`
}

// BuilderProfile is the subset of producer capabilities that changes an
// image's content address. Slot availability is deliberately not part of it.
type BuilderProfile struct {
	Arch        string
	OCINative   bool
	VolumeSlots int
	Balloon     bool
	Vsock       bool
}

type BuilderStatusResponse struct {
	BuilderID      string `json:"builderID"`
	TotalSlots     int    `json:"totalSlots"`
	AvailableSlots int    `json:"availableSlots"`
	Draining       bool   `json:"draining"`
	Arch           string `json:"arch,omitempty"`
	OCINative      bool   `json:"ociNative,omitempty"`
	VolumeSlots    int    `json:"volumeSlots,omitempty"`
	Balloon        bool   `json:"balloon,omitempty"`
	Vsock          bool   `json:"vsock,omitempty"`
}

type RemoteBuildWireRequest struct {
	BuildID string    `json:"buildID"`
	Spec    BuildSpec `json:"spec"`
}

// MarshalJSON keeps metadata-only fields off the strict builder protocol.
func (r RemoteBuildWireRequest) MarshalJSON() ([]byte, error) {
	type wire RemoteBuildWireRequest
	r.Spec.HasBuildArgs, r.Spec.HasDockerfile, r.Spec.DockerfileSHA256 = false, false, ""
	return json.Marshal(wire(r))
}

type RemoteBuildStreamEvent struct {
	Type     string          `json:"type"`
	Line     string          `json:"line,omitempty"`
	Code     string          `json:"code,omitempty"`
	Message  string          `json:"message,omitempty"`
	Manifest *BundleManifest `json:"manifest,omitempty"`
}

func (c RemoteBuilderTLSConfig) validate() error {
	if !canonicalPath(c.CAFile) || !canonicalPath(c.CertFile) || !canonicalPath(c.KeyFile) {
		return errors.New("builder TLS requires absolute canonical CA, certificate and key file paths")
	}
	for _, identity := range [...]string{c.BuilderIdentity, c.ControllerIdentity} {
		if identity == "" || len(identity) > 255 || strings.TrimSpace(identity) != identity || strings.ContainsFunc(identity, unicode.IsControl) {
			return errors.New("invalid builder TLS identity")
		}
	}
	if c.BuilderIdentity == c.ControllerIdentity {
		return errors.New("builder and controller TLS identities must differ")
	}
	return nil
}

func (c RemoteBuilderTLSConfig) tlsConfig(server bool) (*tls.Config, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	ca, err := os.ReadFile(c.CAFile)
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("cannot load builder TLS CA")
	}
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, errors.New("cannot load builder TLS certificate and key")
	}
	own, peer := c.ControllerIdentity, c.BuilderIdentity
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	if server {
		own, peer = peer, own
		cfg.ClientAuth, cfg.ClientCAs = tls.RequireAndVerifyClientCert, roots
	} else {
		cfg.RootCAs = roots
	}
	leaf := cert.Leaf
	if leaf == nil {
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
	}
	if err != nil || leaf.Subject.CommonName != own {
		return nil, errors.New("builder TLS certificate does not match its configured identity")
	}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if !verifiedBuilderPeer(&cs, peer) {
			return errors.New("unexpected builder TLS peer identity")
		}
		return nil
	}
	return cfg, nil
}

func verifiedBuilderPeer(cs *tls.ConnectionState, identity string) bool {
	return cs != nil && len(cs.VerifiedChains) != 0 && cs.PeerCertificates[0].Subject.CommonName == identity
}

func builderEndpoint(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("builder endpoint must be an HTTPS origin without credentials, path, query or fragment")
	}
	return "https://" + u.Host, nil
}

func (c RemoteBuilderPoolConfig) validate() error {
	if len(c.Endpoints) == 0 {
		return errors.New("remote builder pool requires at least one endpoint")
	}
	seen := make(map[string]struct{}, len(c.Endpoints))
	for _, raw := range c.Endpoints {
		endpoint, err := builderEndpoint(raw)
		if err != nil {
			return err
		}
		if _, ok := seen[endpoint]; ok {
			return errors.New("duplicate remote builder endpoint")
		}
		seen[endpoint] = struct{}{}
	}
	return c.TLS.validate()
}

// RemotePoolBuilder selects and dispatches to a pool of mutually authenticated builders.
type RemotePoolBuilder struct {
	endpoints []string
	client    *http.Client
	profile   atomic.Pointer[profileObservation]
}

type profileObservation struct {
	profile BuilderProfile
	at      time.Time
}

var _ PublishedBuilder = (*RemotePoolBuilder)(nil)

func NewRemotePoolBuilder(cfg RemoteBuilderPoolConfig) (*RemotePoolBuilder, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	tlsConfig, err := cfg.TLS.tlsConfig(false)
	if err != nil {
		return nil, err
	}
	endpoints := make([]string, len(cfg.Endpoints))
	for i, raw := range cfg.Endpoints {
		endpoints[i], _ = builderEndpoint(raw)
	}
	transport := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: builderProbeTimeout}).DialContext,
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    builderProbeTimeout,
		ForceAttemptHTTP2:      true,
		ResponseHeaderTimeout:  10 * time.Second,
		IdleConnTimeout:        90 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &RemotePoolBuilder{endpoints: endpoints, client: &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (b *RemotePoolBuilder) probe(ctx context.Context, endpoint string) BuilderStatusResponse {
	ctx, cancel := context.WithTimeout(ctx, builderProbeTimeout)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+builderStatusPath, nil)
	if err != nil {
		return BuilderStatusResponse{}
	}
	r.Header.Set(builderProfileHeader, "1")
	res, err := b.client.Do(r)
	if err != nil {
		return BuilderStatusResponse{}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return BuilderStatusResponse{}
	}
	var status BuilderStatusResponse
	if err := decodeBuilderJSON(res.Body, maxBuilderStatus, &status); err != nil ||
		!ValidBuildID(status.BuilderID) || status.TotalSlots < 1 || status.AvailableSlots < 0 || status.AvailableSlots > status.TotalSlots {
		return BuilderStatusResponse{}
	}
	if status.Draining {
		status.AvailableSlots = 0
	}
	return status
}

type builderCandidate struct {
	endpoint string
	status   BuilderStatusResponse
}

func (b *RemotePoolBuilder) probePool(ctx context.Context) []builderCandidate {
	candidates := make([]builderCandidate, len(b.endpoints))
	var probes sync.WaitGroup
	for i, endpoint := range b.endpoints {
		probes.Go(func() {
			candidates[i] = builderCandidate{endpoint, b.probe(ctx, endpoint)}
		})
	}
	probes.Wait()
	return candidates
}

// Include full and draining builders: availability can change between a
// lookup and dispatch. Legacy daemons can still run ordinary builds, but
// guessing their architecture or disk recipe would poison image identities.
func (b *RemotePoolBuilder) recordProfile(candidates []builderCandidate) (BuilderProfile, error) {
	var profile BuilderProfile
	for _, c := range candidates {
		s := c.status
		if s.BuilderID == "" {
			continue
		}
		p := BuilderProfile{Arch: s.Arch, OCINative: s.OCINative, VolumeSlots: s.VolumeSlots, Balloon: s.Balloon, Vsock: s.Vsock}
		if p.Arch == "" || p.VolumeSlots < 0 || p.VolumeSlots > 8 || profile.Arch != "" && profile != p {
			b.profile.Store(nil)
			return BuilderProfile{}, errors.New("remote builders have missing or conflicting image profiles")
		}
		profile = p
	}
	if profile.Arch == "" {
		return BuilderProfile{}, errors.New("remote builder profile unavailable")
	}
	b.profile.Store(&profileObservation{profile: profile, at: time.Now()})
	return profile, nil
}

// BuilderProfile reuses recent status observations on the create hot path.
// BuildAndPublish always checks fresh observations before sending a job.
func (b *RemotePoolBuilder) BuilderProfile(ctx context.Context) (BuilderProfile, error) {
	if p := b.profile.Load(); p != nil && time.Since(p.at) < 5*time.Second {
		return p.profile, nil
	}
	candidates := b.probePool(ctx)
	if err := ctx.Err(); err != nil {
		return BuilderProfile{}, err
	}
	return b.recordProfile(candidates)
}

func (b *RemotePoolBuilder) BuildAndPublish(ctx context.Context, req BuildRequest, logf func(string)) (BundleManifest, error) {
	return b.buildAndPublish(ctx, req, newBuildArgRedactor(req.Spec.BuildArgs), logf)
}

func (b *RemotePoolBuilder) buildAndPublish(ctx context.Context, req BuildRequest, redact *buildArgRedactor, logf func(string)) (BundleManifest, error) {
	candidates := b.probePool(ctx)
	if err := ctx.Err(); err != nil {
		return BundleManifest{}, err
	}
	profile, profileErr := b.recordProfile(candidates)
	spec := req.Spec
	_, digest, pinned := strings.Cut(spec.BaseImage, "@")
	if pinned && spec.Alias == spec.TemplateID && len(spec.TemplateID) == len("tpl-")+64 && strings.HasPrefix(spec.TemplateID, "tpl-") &&
		spec.IsPureOCI() {
		if profileErr != nil {
			return BundleManifest{}, profileErr
		}
		id, err := ComputeOCITemplateID(profile.ImageKey(spec, digest))
		if err != nil || id != spec.TemplateID {
			return BundleManifest{}, errors.New("remote image builder profile changed before dispatch")
		}
	}
	rand.Shuffle(len(candidates), func(i, j int) { candidates[i], candidates[j] = candidates[j], candidates[i] })
	slices.SortStableFunc(candidates, func(a, b builderCandidate) int { return b.status.AvailableSlots - a.status.AvailableSlots })
	payload, err := json.Marshal(RemoteBuildWireRequest{BuildID: req.BuildID, Spec: req.Spec})
	if err != nil {
		return BundleManifest{}, err
	}
	if len(payload) > maxBuilderRequest {
		return BundleManifest{}, fmt.Errorf("%w: remote build request exceeds size limit", ErrInvalidSpec)
	}
	for _, candidate := range candidates {
		if candidate.status.AvailableSlots == 0 {
			break
		}
		if spec.Preset == fctemplate.CodeInterpreterPresetName && candidate.status.Vsock {
			continue
		}
		manifest, retry, err := b.dispatch(ctx, candidate.endpoint, req, payload, redact, logf)
		if !retry {
			return manifest, err
		}
	}
	return BundleManifest{}, errors.New("no remote builder has an available slot")
}

func (b *RemotePoolBuilder) dispatch(ctx context.Context, endpoint string, req BuildRequest, payload []byte, redact *buildArgRedactor, logf func(string)) (BundleManifest, bool, error) {
	var connected atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }}
	r, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, endpoint+builderBuildsPath, bytes.NewReader(payload))
	if err != nil {
		return BundleManifest{}, false, err
	}
	// Never replay a possibly transmitted POST, even on a transport's retry path.
	r.GetBody = nil
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", builderContentType)
	res, err := b.client.Do(r)
	if ctx.Err() != nil {
		if res != nil {
			res.Body.Close()
		}
		return BundleManifest{}, false, ctx.Err()
	}
	if err != nil {
		// A reused connection can fail after sending part or all of the POST.
		// GotConn is the last universally safe cutoff before a write begins.
		return BundleManifest{}, !connected.Load(), fmt.Errorf("dispatch remote builder: %w", safeRemoteBuildError(redact, err))
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusServiceUnavailable {
		// The daemon returns 503 only before accepting a build. After acceptance
		// all results, failures included, are sent on the 200 NDJSON stream.
		return BundleManifest{}, true, nil
	}
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != builderContentType {
		return BundleManifest{}, false, fmt.Errorf("remote builder refused request (HTTP %d)", res.StatusCode)
	}
	scan := bufio.NewScanner(res.Body)
	scan.Buffer(make([]byte, 4096), maxBuilderEvent)
	for scan.Scan() {
		var event RemoteBuildStreamEvent
		if err := json.Unmarshal(scan.Bytes(), &event); err != nil {
			return BundleManifest{}, false, fmt.Errorf("decode remote builder event: %w", safeRemoteBuildError(redact, err))
		}
		switch event.Type {
		case "log":
			if logf != nil {
				logf(redact.replacePossiblyClipped(event.Line))
			}
		case "heartbeat":
		case "error":
			// Even peers that predate producer-side redaction must not be
			// able to echo request arguments back through the controller.
			return BundleManifest{}, false, fmt.Errorf("remote builder failed (%s): %s", redact.replace(event.Code), redact.replacePossiblyClipped(event.Message))
		case "result":
			if event.Manifest == nil {
				return BundleManifest{}, false, errors.New("remote builder result has no manifest")
			}
			if err := checkPublishedManifest(*event.Manifest, req.Spec.TemplateID, req.BuildID, maxBundleBytes); err != nil {
				return BundleManifest{}, false, fmt.Errorf("invalid remote builder manifest: %w", safeRemoteBuildError(redact, err))
			}
			return *event.Manifest, false, nil
		default:
			return BundleManifest{}, false, errors.New("unknown remote builder event")
		}
	}
	if err := scan.Err(); err != nil {
		return BundleManifest{}, false, fmt.Errorf("read remote build stream: %w", safeRemoteBuildError(redact, err))
	}
	return BundleManifest{}, false, errors.New("remote build stream ended without a result")
}

// Protocol and transport errors can also include peer-supplied text. Do not
// expose the original through Unwrap if it had to be scrubbed.
func safeRemoteBuildError(redact *buildArgRedactor, err error) error {
	if redact == nil {
		return err
	}
	msg := err.Error()
	if safe := redact.replace(msg); safe != msg {
		for _, cause := range [...]error{context.Canceled, context.DeadlineExceeded} {
			if errors.Is(err, cause) {
				return remoteBuildContextError{message: safe, cause: cause}
			}
		}
		return errors.New(safe)
	}
	return err
}

type remoteBuildContextError struct {
	message string
	cause   error
}

func (e remoteBuildContextError) Error() string        { return e.message }
func (e remoteBuildContextError) Is(target error) bool { return e.cause == target }

func decodeBuilderJSON(r io.Reader, maxBytes int64, v any) error {
	bounded := &io.LimitedReader{R: r, N: maxBytes + 1}
	d := json.NewDecoder(bounded)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF || bounded.N <= 0 {
		return errors.New("trailing data or size limit exceeded in builder JSON")
	}
	return nil
}
