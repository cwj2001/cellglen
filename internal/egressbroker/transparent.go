package egressbroker

import (
	"context"
	"crypto"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
)

var (
	// ErrUnauthorized indicates the sandbox request failed live authorization
	// (unknown slot, wrong generation, suspended, deleted, or integrity fenced).
	ErrUnauthorized = errors.New("egress_broker_unauthorized")
	// ErrLeaseExpired indicates the sandbox lease has expired.
	ErrLeaseExpired = errors.New("egress_broker_lease_expired")
	// ErrRouteDenied indicates the requested TLS SNI hostname is not granted
	// to this sandbox; the TLS handshake is aborted before completion.
	ErrRouteDenied = errors.New("egress_broker_route_denied")
)

// AuthGrant represents live per-handshake or per-request authorization for one sandbox.
type AuthGrant struct {
	SandboxID     string
	Owner         core.ExecutionOwner
	PolicyDigest  string
	AllowedRoutes []string
	// Placeholders maps routeName -> expected per-sandbox placeholder value
	// (populated for routes with auto-generated cg_ph_<24-hex> or static placeholders).
	Placeholders map[string]string
	// DynamicRoutes holds RAM-only per-sandbox E2B network.rules transform entries.
	DynamicRoutes []DynamicRoute
	// AllowedDomains, DomainDeny, DeniedPrefixes, and EffectiveRules mirror the
	// sandbox's root-derived captured egress policy so wildcard dynamic rules
	// can never bypass domain denies, numeric denyOut CIDRs, or root ceilings.
	AllowedDomains []egress.DomainRule
	DomainDeny     []string
	DeniedPrefixes []netip.Prefix
	EffectiveRules []egress.Rule
	// CA is this sandbox's in-RAM ephemeral CA used to mint leaf certs for granted SNIs.
	CA        *EphemeralCA
	ExpiresAt time.Time
	// StreamCtx, when non-nil, is cancelled immediately on lease expiry
	// (timerfd), deletion, suspension, integrity fence, generation change, or
	// node shutdown, terminating both upstream and guest-side streaming I/O.
	StreamCtx context.Context
	// Finish releases the A1 stream registration once the request completes.
	Finish func()
}

// Authorizer validates live sandbox authority on every incoming broker handshake
// or HTTP request.
type Authorizer func(ctx context.Context) (AuthGrant, error)

// Options configures runtime dependencies for a Broker.
type Options struct {
	Resolver          IPResolver
	Clock             func() time.Time
	AuditSink         func(AuditEvent)
	HardProtected     []netip.Prefix
	TopologyProtected []netip.Prefix
	NodeID            string
	// CredentialProvider overrides the configured remote provider and remains caller-owned.
	CredentialProvider CredentialProvider
	// EnvelopeKey is an optional AES-256 key for sandbox dynamic rules.
	EnvelopeKey []byte
	// ClusterID binds rules envelopes to a cluster; defaults to NodeID.
	ClusterID string
	// SkipFileCheck skips startup secretFile/caFile probing when tests exercise
	// dynamic file faults. Production callers leave this false.
	SkipFileCheck bool
	// AllowEmptyRoutes permits initializing a Broker with zero static
	// Config.Routes so per-sandbox dynamic E2B network.rules still work.
	AllowEmptyRoutes bool
}

type compiledRoute struct {
	name                string
	origin              parsedOrigin
	headerName          string
	headerPrefix        string
	secretFile          string
	envVar              string
	requirePlaceholder  string
	allowedMethods      []string
	allowedPathPrefixes []string
	transport           *http.Transport
	client              *http.Client
}

// Broker serves operator-configured transparent selective-SNI HTTPS credential
// routes on behalf of authorized sandbox slots without ever exposing upstream
// secrets to guests.
type Broker struct {
	cfg              Config
	routes           map[string]*compiledRoute
	routesByHostPort map[hostPortKey]*compiledRoute
	routesByHost     map[string][]*compiledRoute
	routeList        []string
	dynamicTransport *http.Transport
	dynamicClient    *http.Client
	provider         CredentialProvider
	ownedProvider    *RemoteCredentialProvider
	envelopeMu       sync.RWMutex
	envelopeKey      []byte
	clusterID        string
	clock            func() time.Time
	auditSink        func(AuditEvent)
	nodeID           string
	closeOnce        sync.Once
}

// NewBroker validates cfg (including secretFile 0600 permissions and optional
// caFile PEM bundles unless opts.SkipFileCheck is set) and initializes
// per-route TLS-pinned, SSRF-protected, no-redirect HTTP transports.
func NewBroker(cfg Config, opts Options) (*Broker, error) {
	if len(opts.EnvelopeKey) != 0 && len(opts.EnvelopeKey) != RulesEnvelopeKeySize {
		return nil, errors.New("dynamic rules envelope: invalid key length")
	}
	norm, err := normalizeConfig(cfg, opts)
	if err != nil {
		return nil, err
	}
	if !opts.SkipFileCheck {
		if err := validateRouteFiles(norm); err != nil {
			return nil, err
		}
	}
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	hardDeny := make([]netip.Prefix, 0, len(norm.ProtectedPrefixes)+len(opts.HardProtected))
	hardDeny = append(hardDeny, norm.ProtectedPrefixes...)
	for _, p := range opts.HardProtected {
		if p.IsValid() && p.Addr().Zone() == "" && !p.Addr().Is4In6() {
			hardDeny = append(hardDeny, p.Masked())
		}
	}
	extraProtected := make([]netip.Prefix, 0, len(opts.TopologyProtected))
	for _, p := range opts.TopologyProtected {
		if p.IsValid() && p.Addr().Zone() == "" && !p.Addr().Is4In6() {
			extraProtected = append(extraProtected, p.Masked())
		}
	}

	routes := make(map[string]*compiledRoute, len(norm.Routes))
	routesByHostPort := make(map[hostPortKey]*compiledRoute, len(norm.Routes))
	routesByHost := make(map[string][]*compiledRoute, len(norm.Routes))
	routeList := make([]string, 0, len(norm.Routes))
	respHeaderTimeout := time.Duration(norm.UpstreamTimeoutSeconds) * time.Second
	dialTimeout := min(10*time.Second, respHeaderTimeout)

	for _, r := range norm.Routes {
		orig, err := parseHTTPSOrigin(r.Origin)
		if err != nil {
			return nil, err
		}
		var rootCAs *x509.CertPool
		if r.CAFile != "" {
			rootCAs, err = loadCABundle(r.CAFile)
			if err != nil {
				return nil, err
			}
		}
		dialCtx := newRouteDialer(
			orig.host,
			orig.port,
			hardDeny,
			extraProtected,
			r.AllowPrivateUpstream,
			r.AllowedPrivateCIDRs,
			opts.Resolver,
			dialTimeout,
		)
		tr := &http.Transport{
			Proxy:                 nil, // Never read HTTP_PROXY/HTTPS_PROXY environment variables.
			DialContext:           dialCtx,
			ForceAttemptHTTP2:     true,
			DisableCompression:    true,
			MaxIdleConns:          64,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: respHeaderTimeout,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: false,
				ServerName:         orig.host,
				RootCAs:            rootCAs,
			},
		}
		client := &http.Client{
			Transport: tr,
			// NEVER follow redirects: upstream 301/302/307/308 responses must
			// never inherit injected credentials to another origin.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		cr := &compiledRoute{
			name:                r.Name,
			origin:              orig,
			headerName:          r.HeaderName,
			headerPrefix:        r.HeaderPrefix,
			secretFile:          r.SecretFile,
			envVar:              r.EnvVar,
			requirePlaceholder:  r.RequirePlaceholder,
			allowedMethods:      slices.Clone(r.AllowedMethods),
			allowedPathPrefixes: slices.Clone(r.AllowedPathPrefixes),
			transport:           tr,
			client:              client,
		}
		routes[r.Name] = cr
		routesByHostPort[hostPortKey{host: orig.host, port: orig.portNum}] = cr
		routesByHost[orig.host] = append(routesByHost[orig.host], cr)
		routeList = append(routeList, r.Name)
	}
	var dynamicRootCAs *x509.CertPool
	if norm.DynamicCAFile != "" {
		dynamicRootCAs, err = loadCABundleWithSystem(norm.DynamicCAFile)
		if err != nil {
			return nil, err
		}
	}
	dynamicTransport := &http.Transport{
		Proxy: nil, // Never read HTTP_PROXY/HTTPS_PROXY environment variables.
		DialContext: newDynamicDialer(
			hardDeny,
			extraProtected,
			len(norm.DynamicAllowedPrivateCIDRs) > 0,
			norm.DynamicAllowedPrivateCIDRs,
			opts.Resolver,
			dialTimeout,
		),
		// Disable connection reuse (both HTTP/1.1 keep-alive and HTTP/2 pooling)
		// on the shared dynamic transport so per-sandbox denyOut checks in
		// newDynamicDialer are enforced on every upstream request without
		// cross-sandbox connection pooling bypasses.
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
		DisableCompression:    true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: respHeaderTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: false,
			RootCAs:            dynamicRootCAs,
		},
	}
	dynamicClient := &http.Client{
		Transport: dynamicTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	provider := opts.CredentialProvider
	var ownedProvider *RemoteCredentialProvider
	if provider == nil && norm.CredentialProvider != nil {
		pCfg := *norm.CredentialProvider
		if pCfg.Now == nil {
			pCfg.Now = clock
		}
		ownedProvider, err = newRemoteCredentialProvider(pCfg, hardDeny, opts.Resolver)
		if err != nil {
			return nil, err
		}
		provider = ownedProvider
	}
	clusterID := opts.ClusterID
	if clusterID == "" {
		clusterID = opts.NodeID
	}
	return &Broker{
		cfg:              norm,
		routes:           routes,
		routesByHostPort: routesByHostPort,
		routesByHost:     routesByHost,
		routeList:        routeList,
		dynamicTransport: dynamicTransport,
		dynamicClient:    dynamicClient,
		provider:         provider,
		ownedProvider:    ownedProvider,
		envelopeKey:      slices.Clone(opts.EnvelopeKey),
		clusterID:        clusterID,
		clock:            clock,
		auditSink:        opts.AuditSink,
		nodeID:           opts.NodeID,
	}, nil
}

// MaxInFlightPerSlot returns the configured per-slot concurrency bound.
func (b *Broker) MaxInFlightPerSlot() int { return b.cfg.MaxInFlightPerSlot }

// RouteNames returns a sorted copy of configured route slugs.
func (b *Broker) RouteNames() []string { return slices.Clone(b.routeList) }

// HasAllRoutes reports whether every requested route name is configured.
func (b *Broker) HasAllRoutes(names []string) bool {
	for _, n := range names {
		if _, ok := b.routes[n]; !ok {
			return false
		}
	}
	return true
}

// PortsForRoutes returns the sorted unique origin TCP ports for the granted
// credential routes (e.g. [443] or [443, 19443]), bounded by
// egress.MaxCredentialBrokerPorts.
func (b *Broker) PortsForRoutes(names []string) ([]uint16, error) {
	if len(names) == 0 {
		return nil, nil
	}
	ports := make([]uint16, 0, len(names))
	for _, name := range names {
		r, ok := b.routes[name]
		if !ok {
			return nil, errors.New("unknown credential route")
		}
		ports = append(ports, r.origin.portNum)
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	if len(ports) > egress.MaxCredentialBrokerPorts {
		return nil, errors.New("credential broker port count exceeds limit")
	}
	return ports, nil
}

// SyntheticHostsForRoutes maps each granted credential route's lowercase
// canonical origin hostname to target (typically 172.30.0.1).
func (b *Broker) SyntheticHostsForRoutes(names []string, target netip.Addr) (map[string]netip.Addr, error) {
	if len(names) == 0 {
		return nil, nil
	}
	if !target.IsValid() || !target.Is4() || target.Is4In6() || target.Zone() != "" || target.IsUnspecified() || target.IsMulticast() {
		return nil, errors.New("valid IPv4 synthetic target required")
	}
	out := make(map[string]netip.Addr, len(names))
	for _, name := range names {
		r, ok := b.routes[name]
		if !ok {
			return nil, errors.New("unknown credential route")
		}
		out[r.origin.host] = target
	}
	return out, nil
}

// GenerateSandboxPlaceholders builds fresh per-sandbox placeholder tokens and
// guest env var mappings for granted routes. Real secrets never appear here.
// Returns an error if two granted routes collide on the same EnvVar name.
func (b *Broker) GenerateSandboxPlaceholders(names []string) (placeholders map[string]string, envVars map[string]string, err error) {
	if len(names) == 0 {
		return nil, nil, nil
	}
	placeholders = make(map[string]string)
	envVars = make(map[string]string)
	for _, name := range names {
		r, ok := b.routes[name]
		if !ok {
			return nil, nil, errors.New("unknown credential route")
		}
		ph := r.requirePlaceholder
		if ph == "" && r.envVar != "" {
			ph, err = GeneratePlaceholder()
			if err != nil {
				return nil, nil, err
			}
		}
		if ph != "" {
			placeholders[r.name] = ph
		}
		if r.envVar != "" {
			if _, exists := envVars[r.envVar]; exists {
				return nil, nil, errors.New("conflicting envVar across granted credential routes")
			}
			envVars[r.envVar] = ph
		}
	}
	if len(placeholders) == 0 {
		placeholders = nil
	}
	if len(envVars) == 0 {
		envVars = nil
	}
	return placeholders, envVars, nil
}

// HasEnvelopeKey reports whether the broker can use a configured rules key.
func (b *Broker) HasEnvelopeKey() bool {
	b.envelopeMu.RLock()
	defer b.envelopeMu.RUnlock()
	return len(b.envelopeKey) == RulesEnvelopeKeySize
}

// SealDynamicRoutes encrypts routes for this broker's cluster and sandbox.
func (b *Broker) SealDynamicRoutes(sandboxID string, routes []DynamicRoute) ([]byte, error) {
	b.envelopeMu.RLock()
	defer b.envelopeMu.RUnlock()
	return SealDynamicRoutes(b.envelopeKey, b.clusterID, sandboxID, routes)
}

// OpenDynamicRoutes authenticates and opens this sandbox's rules envelope.
func (b *Broker) OpenDynamicRoutes(sandboxID string, envelope []byte) ([]DynamicRoute, error) {
	b.envelopeMu.RLock()
	defer b.envelopeMu.RUnlock()
	return OpenDynamicRoutes(b.envelopeKey, b.clusterID, sandboxID, envelope)
}

// Close wipes the rules key and closes the broker's provider and idle connections.
func (b *Broker) Close() {
	b.closeOnce.Do(func() {
		b.envelopeMu.Lock()
		clear(b.envelopeKey)
		b.envelopeKey = nil
		b.envelopeMu.Unlock()
		if b.ownedProvider != nil {
			_ = b.ownedProvider.Close()
		}
		for _, r := range b.routes {
			r.transport.CloseIdleConnections()
		}
		if b.dynamicTransport != nil {
			b.dynamicTransport.CloseIdleConnections()
		}
	})
}

func (b *Broker) emitAudit(ev AuditEvent) {
	if b.auditSink == nil {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = b.clock().UTC()
	}
	ev.NodeID = b.nodeID
	b.auditSink(sanitizeAuditEvent(ev))
}

func writeBrokerError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":    status,
		"message": message,
	})
}

func (b *Broker) hasGrantedRouteForHost(sni string, allowedRoutes []string) bool {
	candidates := b.routesByHost[sni]
	for _, r := range candidates {
		if slices.Contains(allowedRoutes, r.name) {
			return true
		}
	}
	return false
}

func mintSlotLeafCert(ctx context.Context, ca *EphemeralCA, sni string, now time.Time) (*tls.Certificate, error) {
	if ca.now != nil {
		now = ca.nowUTC()
	}
	leaf, err := ca.mintLeafCertAt(sni, now.UTC(), ctx != nil)
	if err == nil && ctx != nil {
		context.AfterFunc(ctx, func() { ca.releaseLeaf(leaf) })
	}
	return leaf, err
}

// TLS signs after GetConfigForClient returns. Synchronize signing with key
// retirement instead of handing TLS a private key that renewal can wipe.
type slotLeafSigner struct {
	ca   *EphemeralCA
	leaf *tls.Certificate
}

func (s *slotLeafSigner) Public() crypto.PublicKey { return s.leaf.Leaf.PublicKey }

func (s *slotLeafSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.ca.mu.RLock()
	defer s.ca.mu.RUnlock()
	key, ok := s.leaf.PrivateKey.(crypto.Signer)
	if !ok || s.ca.closed {
		return nil, errors.New("ephemeral leaf key retired")
	}
	return key.Sign(random, digest, opts)
}

// TLSConfigForSlot returns a selective-SNI *tls.Config for one sandbox slot.
// During every TLS ClientHello, GetConfigForClient verifies live sandbox
// authorization and ensures the requested SNI belongs to a route granted to
// this sandbox before minting a leaf certificate from this sandbox's ephemeral
// CA. Missing or ungranted SNIs abort the TLS handshake immediately with
// ErrRouteDenied and emit a non-secret deny audit event.
func (b *Broker) TLSConfigForSlot(handshakeAuth Authorizer) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sanitizedSNI := SanitizeAuditHost(hello.ServerName)
			abortHandshake := func(grant AuthGrant, host, reason string) (*tls.Config, error) {
				b.emitAudit(AuditEvent{
					SandboxID:  grant.SandboxID,
					Generation: grant.Owner.Generation,
					RuleID:     "broker:denied",
					Host:       host,
					Verdict:    "deny",
					Reason:     reason,
				})
				return nil, ErrRouteDenied
			}
			if handshakeAuth == nil {
				return abortHandshake(AuthGrant{}, sanitizedSNI, "unauthorized")
			}
			ctx := hello.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			grant, err := handshakeAuth(ctx)
			defer ClearDynamicRoutes(grant.DynamicRoutes)
			if grant.Finish != nil {
				defer grant.Finish()
			}
			if err != nil {
				reason := "unauthorized"
				if errors.Is(err, ErrLeaseExpired) {
					reason = "lease_expired"
				}
				return abortHandshake(grant, sanitizedSNI, reason)
			}
			now := b.clock()
			if grant.SandboxID == "" || grant.Owner.Generation == 0 || grant.ExpiresAt.IsZero() || !now.Before(grant.ExpiresAt) {
				return abortHandshake(grant, sanitizedSNI, "lease_expired")
			}
			sni, err := egress.CanonicalDomainName(hello.ServerName)
			dynAllowed := err == nil && hasDynamicRouteForHost(grant.DynamicRoutes, sni) && !egress.DomainDenied(sni, grant.AllowedDomains, grant.DomainDeny)
			if err != nil || (!b.hasGrantedRouteForHost(sni, grant.AllowedRoutes) && !dynAllowed) {
				return abortHandshake(grant, sanitizedSNI, "sni_not_granted")
			}
			if grant.CA == nil {
				return abortHandshake(grant, sni, "ca_unavailable")
			}
			leaf, err := mintSlotLeafCert(hello.Context(), grant.CA, sni, now)
			if err != nil {
				return abortHandshake(grant, sni, "ca_unavailable")
			}
			return &tls.Config{
				MinVersion: tls.VersionTLS12,
				Certificates: []tls.Certificate{{
					Certificate: leaf.Certificate,
					Leaf:        leaf.Leaf,
					PrivateKey:  &slotLeafSigner{ca: grant.CA, leaf: leaf},
				}},
				NextProtos: []string{"http/1.1"},
			}, nil
		},
	}
}

func parseRequestHostPort(rawHost string) (host string, port uint16, err error) {
	if rawHost == "" || len(rawHost) > 300 || hasASCIIControl(rawHost) || strings.TrimSpace(rawHost) != rawHost || strings.ContainsAny(rawHost, "/\\@") {
		return "", 0, errors.New("invalid Host header")
	}
	hostPart := rawHost
	port = 443
	if strings.Contains(rawHost, ":") {
		h, p, splitErr := net.SplitHostPort(rawHost)
		if splitErr != nil || h == "" || p == "" {
			return "", 0, errors.New("invalid Host header port")
		}
		n, convErr := strconv.Atoi(p)
		if convErr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return "", 0, errors.New("invalid Host header port")
		}
		hostPart = h
		port = uint16(n)
	}
	canonical, err := egress.CanonicalDomainName(hostPart)
	if err != nil {
		return "", 0, errors.New("invalid Host header hostname")
	}
	return canonical, port, nil
}

// parseTransparentRequestPath validates an origin-form request path for
// transparent brokering, rejecting proxy-form URLs, path traversal segments
// (., ..), encoded traversal (%2e, %2f, %5c, %00), backslashes, empty segments
// (//), fragments, and control characters.
func parseTransparentRequestPath(r *http.Request) (upstreamEscaped, upstreamDecoded string, err error) {
	if r.URL == nil || r.URL.Scheme != "" || r.URL.Host != "" || r.URL.Opaque != "" {
		return "", "", errors.New("origin-form path required")
	}
	rawPath := r.URL.EscapedPath()
	if r.RequestURI != "" {
		uriPath := r.RequestURI
		if qIdx := strings.IndexByte(uriPath, '?'); qIdx >= 0 {
			uriPath = uriPath[:qIdx]
		}
		if uriPath == "" || uriPath[0] != '/' {
			return "", "", errors.New("origin-form request URI required")
		}
		rawPath = uriPath
	}
	if rawPath == "" || rawPath[0] != '/' || !utf8.ValidString(rawPath) || hasASCIIControl(rawPath) {
		return "", "", errors.New("invalid request path")
	}
	if strings.ContainsAny(rawPath, "\\#") || strings.Contains(rawPath, "//") {
		return "", "", errors.New("invalid path separator")
	}
	lowerRaw := strings.ToLower(rawPath)
	for _, forbidden := range []string{"%2e", "%2f", "%5c", "%00"} {
		if strings.Contains(lowerRaw, forbidden) {
			return "", "", errors.New("encoded path traversal or delimiter forbidden")
		}
	}
	if rawPath == "/" {
		return "/", "/", nil
	}
	rest := rawPath[1:]
	segments := strings.Split(rest, "/")
	decodedSegments := make([]string, 0, len(segments))
	for _, seg := range segments {
		unesc, err := url.PathUnescape(seg)
		if err != nil || !utf8.ValidString(unesc) || hasASCIIControl(unesc) {
			return "", "", errors.New("invalid path segment")
		}
		if strings.ContainsAny(unesc, "/\\") || unesc == "." || unesc == ".." {
			return "", "", errors.New("path traversal segment rejected")
		}
		decodedSegments = append(decodedSegments, unesc)
	}
	return "/" + rest, "/" + strings.Join(decodedSegments, "/"), nil
}

// matchAllowedPathPrefix enforces canonical segment-boundary prefix matching:
//   - "/" matches any canonical path starting with "/"
//   - "/v1/" matches "/v1/" and "/v1/anything" (NOT "/v1")
//   - "/v1/chat" matches "/v1/chat" and "/v1/chat/completions" (NOT "/v1/chat2")
func matchAllowedPathPrefix(canonicalPath string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, prefix := range prefixes {
		if prefix == "/" {
			if strings.HasPrefix(canonicalPath, "/") {
				return true
			}
			continue
		}
		if strings.HasSuffix(prefix, "/") {
			if strings.HasPrefix(canonicalPath, prefix) {
				return true
			}
			continue
		}
		if canonicalPath == prefix || strings.HasPrefix(canonicalPath, prefix+"/") {
			return true
		}
	}
	return false
}

var hopByHopHeaders = map[string]struct{}{
	"connection":          {},
	"proxy-connection":    {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
}

func connectionListedHeaders(h http.Header) map[string]struct{} {
	var extra map[string]struct{}
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			name := strings.ToLower(strings.TrimSpace(tok))
			if name == "" {
				continue
			}
			if extra == nil {
				extra = make(map[string]struct{})
			}
			extra[name] = struct{}{}
		}
	}
	return extra
}

func headerValuesCaseInsensitive(h http.Header, target string) []string {
	var vals []string
	for k, vs := range h {
		if strings.EqualFold(k, target) {
			vals = append(vals, vs...)
		}
	}
	return vals
}

func copyFilteredHeaders(dst, src http.Header, stripHeader string) {
	connHeaders := connectionListedHeaders(src)
	for k, vals := range src {
		lk := strings.ToLower(k)
		if _, hop := hopByHopHeaders[lk]; hop {
			continue
		}
		if _, listed := connHeaders[lk]; listed {
			continue
		}
		if stripHeader != "" && strings.EqualFold(k, stripHeader) {
			continue
		}
		if lk == "host" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func (b *Broker) expectedPlaceholder(route *compiledRoute, grantPlaceholders map[string]string) (string, bool) {
	if route.requirePlaceholder != "" {
		return route.requirePlaceholder, true
	}
	if route.envVar != "" {
		return grantPlaceholders[route.name], true
	}
	return "", false
}

// containsCrossRoutePlaceholder reports whether any request header, raw query,
// decoded query key/value, or decoded path contains a placeholder belonging to
// a different credential route granted to this sandbox.
func (b *Broker) containsCrossRoutePlaceholder(r *http.Request, upstreamDecoded string, targetRoute string, grant AuthGrant) bool {
	var foreign []string
	for _, otherName := range grant.AllowedRoutes {
		if otherName == targetRoute {
			continue
		}
		otherRoute, ok := b.routes[otherName]
		if !ok {
			continue
		}
		ph, required := b.expectedPlaceholder(otherRoute, grant.Placeholders)
		if required && ph != "" {
			foreign = append(foreign, ph)
		}
	}
	if len(foreign) == 0 {
		return false
	}
	containsForeign := func(s string) bool {
		if s == "" {
			return false
		}
		for _, fp := range foreign {
			if strings.Contains(s, fp) {
				return true
			}
		}
		return false
	}
	containsForeignFold := func(s string) bool {
		if s == "" {
			return false
		}
		lower := strings.ToLower(s)
		for _, fp := range foreign {
			if strings.Contains(lower, strings.ToLower(fp)) {
				return true
			}
		}
		return false
	}
	for k, vals := range r.Header {
		// HTTP header names are case-insensitive and canonicalized by net/http
		// (e.g. X-Leak-cg_ph_... -> X-Leak-Cg_ph_...), so match case-insensitively.
		if containsForeignFold(k) {
			return true
		}
		for _, v := range vals {
			if containsForeign(v) {
				return true
			}
		}
	}
	if containsForeign(upstreamDecoded) || containsForeign(r.URL.RawQuery) {
		return true
	}
	if r.URL.RawQuery != "" {
		// Always scan all decoded keys/values even if url.ParseQuery also reports
		// a malformed percent-escape in another parameter (e.g. ?bad=%ZZ&leak=%63g_ph_...).
		parsed, _ := url.ParseQuery(r.URL.RawQuery)
		for k, vals := range parsed {
			if containsForeign(k) {
				return true
			}
			for _, v := range vals {
				if containsForeign(v) {
					return true
				}
			}
		}
	}
	return false
}

// HandlerForSlot returns an http.Handler bound to one slot's live authorizer
// for transparent selective-SNI TLS brokering.
func (b *Broker) HandlerForSlot(auth Authorizer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.serveTransparentRequest(w, r, auth)
	})
}

func (b *Broker) serveTransparentRequest(w http.ResponseWriter, r *http.Request, auth Authorizer) {
	audit := AuditEvent{
		RuleID: "broker:denied",
		Method: r.Method,
		Path:   "/",
	}
	deny := func(status int, reason, msg string) {
		ev := audit
		ev.Status = status
		ev.Verdict = "deny"
		ev.Reason = reason
		b.emitAudit(ev)
		writeBrokerError(w, status, msg)
	}

	if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.ServerName == "" {
		deny(http.StatusForbidden, "sni_not_granted", "egress broker requires TLS with SNI")
		return
	}
	sni, err := egress.CanonicalDomainName(r.TLS.ServerName)
	if err != nil {
		audit.Host = SanitizeAuditHost(r.TLS.ServerName)
		deny(http.StatusForbidden, "sni_not_granted", "egress broker invalid SNI")
		return
	}
	audit.Host = sni

	if auth == nil {
		deny(http.StatusForbidden, "unauthorized", "egress broker authorization unavailable")
		return
	}

	// 1. Reject forbidden proxy/tunnel methods before authorization work.
	if _, ok := supportedMethods[r.Method]; !ok {
		deny(http.StatusMethodNotAllowed, "method_not_allowed", "egress broker method not permitted")
		return
	}

	// 2. Authorize live sandbox identity, generation, lease, phase, and A1 stream custody.
	grant, err := auth(r.Context())
	defer ClearDynamicRoutes(grant.DynamicRoutes)
	audit.SandboxID = grant.SandboxID
	audit.Generation = grant.Owner.Generation
	if err != nil {
		if errors.Is(err, ErrLeaseExpired) {
			deny(http.StatusGone, "lease_expired", "sandbox lease expired")
			return
		}
		deny(http.StatusForbidden, "unauthorized", "egress broker authorization denied")
		return
	}
	if grant.Finish != nil {
		defer grant.Finish()
	}

	now := b.clock()
	if grant.SandboxID == "" || grant.Owner.Generation == 0 || grant.ExpiresAt.IsZero() || !now.Before(grant.ExpiresAt) {
		deny(http.StatusGone, "lease_expired", "sandbox lease expired")
		return
	}

	// 3. Enforce strict SNI == HTTP Host + port matching (anti-domain-fronting & port confusion).
	reqHost, reqPort, hostErr := parseRequestHostPort(r.Host)
	audit.Port = reqPort
	if hostErr != nil || !strings.EqualFold(reqHost, sni) {
		deny(http.StatusForbidden, "host_sni_mismatch", "egress broker Host header does not match TLS SNI")
		return
	}

	route, ok := b.routesByHostPort[hostPortKey{host: sni, port: reqPort}]
	staticGranted := ok && slices.Contains(grant.AllowedRoutes, route.name)
	var dynRoute DynamicRoute
	var dynGranted bool
	if !staticGranted {
		if !egress.DomainDenied(sni, grant.AllowedDomains, grant.DomainDeny) {
			dynRoute, dynGranted = MatchDynamicRoute(grant.DynamicRoutes, sni, reqPort)
		}
	}
	if !staticGranted && !dynGranted {
		deny(http.StatusForbidden, "route_not_granted", "egress broker route not permitted")
		return
	}
	if staticGranted {
		audit.Route = route.name
		audit.RuleID = "broker:" + route.name
	} else {
		audit.Route = "dynamic"
		audit.RuleID = "broker:dynamic"
	}

	// 4. Validate canonical origin-form path & query.
	upstreamEscaped, upstreamDecoded, pathErr := parseTransparentRequestPath(r)
	if pathErr != nil {
		deny(http.StatusBadRequest, "invalid_path", "egress broker invalid request path")
		return
	}
	audit.Path = upstreamDecoded
	if !utf8.ValidString(r.URL.RawQuery) || hasASCIIControl(r.URL.RawQuery) {
		deny(http.StatusBadRequest, "invalid_path", "egress broker invalid request query")
		return
	}

	// 5. Enforce route-level method and path prefix allowlists (static routes).
	if staticGranted {
		if len(route.allowedMethods) > 0 && !slices.Contains(route.allowedMethods, r.Method) {
			deny(http.StatusForbidden, "method_not_allowed", "egress broker HTTP method not allowed for route")
			return
		}
		if !matchAllowedPathPrefix(upstreamDecoded, route.allowedPathPrefixes) {
			deny(http.StatusForbidden, "path_not_allowed", "egress broker path not allowed for route")
			return
		}
	}

	// 6. Cross-route placeholder exfiltration guard (CVE-2026-136998 defense)
	//    runs before malformed-query rejection so ?bad=%ZZ&leak=%63g_ph_...
	//    is always flagged as exfiltration rather than silently downgraded.
	targetRouteName := ""
	if staticGranted {
		targetRouteName = route.name
	}
	if b.containsCrossRoutePlaceholder(r, upstreamDecoded, targetRouteName, grant) {
		deny(http.StatusForbidden, "cross_route_placeholder_exfiltration", "egress broker cross-route placeholder exfiltration blocked")
		return
	}
	if r.URL.RawQuery != "" {
		if _, qErr := url.ParseQuery(r.URL.RawQuery); qErr != nil {
			deny(http.StatusBadRequest, "invalid_path", "egress broker invalid request query")
			return
		}
	}

	// 7. Target placeholder verification (static RequirePlaceholder or per-sandbox cg_ph_...).
	if staticGranted {
		if expectedPh, required := b.expectedPlaceholder(route, grant.Placeholders); required {
			if expectedPh == "" {
				deny(http.StatusForbidden, "placeholder_mismatch", "egress broker placeholder required")
				return
			}
			wantVal := route.headerPrefix + expectedPh
			vals := headerValuesCaseInsensitive(r.Header, route.headerName)
			if len(vals) != 1 || subtle.ConstantTimeCompare([]byte(vals[0]), []byte(wantVal)) != 1 {
				deny(http.StatusForbidden, "placeholder_mismatch", "egress broker placeholder mismatch")
				return
			}
		}
	}

	// 8. Check declared request body size before resolving any credentials.
	if r.ContentLength > b.cfg.MaxRequestBodyBytes {
		deny(http.StatusRequestEntityTooLarge, "body_too_large", "egress broker request body too large")
		return
	}

	// 9. Bind credential resolution and upstream I/O to the request, lease and A1 stream.
	reqCtx, cancelReq := context.WithDeadline(r.Context(), grant.ExpiresAt)
	defer cancelReq()
	var revoked atomic.Bool
	if grant.StreamCtx != nil {
		if grant.StreamCtx.Err() != nil {
			deny(http.StatusForbidden, "revoked", "egress broker authorization revoked")
			return
		}
		stopStream := context.AfterFunc(grant.StreamCtx, func() {
			revoked.Store(true)
			cancelReq()
		})
		defer stopStream()
	}

	reqHostHeader := sni
	if staticGranted {
		reqHostHeader = route.origin.requestHost
	} else if reqPort != 443 {
		reqHostHeader = net.JoinHostPort(sni, strconv.Itoa(int(reqPort)))
	}
	targetURL := &url.URL{
		Scheme:   "https",
		Host:     reqHostHeader,
		Path:     upstreamDecoded,
		RawPath:  upstreamEscaped,
		RawQuery: r.URL.RawQuery,
	}
	var body io.Reader
	if r.Body != nil && r.Body != http.NoBody {
		body = http.MaxBytesReader(w, r.Body, b.cfg.MaxRequestBodyBytes)
	}
	if !staticGranted {
		// When sni is not explicitly permitted by a domain rule (i.e., authorized
		// via broad internet Effective rules), enforce EffectiveRules on EVERY
		// resolved upstream IP — automatically enforcing root egress.protected,
		// per-sandbox denyOut CIDRs, and root Allowlist bounds.
		enforceEff := len(grant.EffectiveRules) > 0 && !egress.DomainAllowsTCP443(sni, grant.AllowedDomains, grant.DomainDeny)
		if len(grant.DeniedPrefixes) > 0 || enforceEff {
			reqCtx = withDynamicDialPolicy(reqCtx, dynamicDialPolicy{
				deniedPrefixes:   grant.DeniedPrefixes,
				effectiveRules:   grant.EffectiveRules,
				enforceEffective: enforceEff,
			})
		}
	}
	outReq, err := http.NewRequestWithContext(reqCtx, r.Method, targetURL.String(), body)
	if err != nil {
		deny(http.StatusBadRequest, "invalid_path", "egress broker invalid upstream request")
		return
	}
	outReq.URL = targetURL
	outReq.Host = reqHostHeader
	outReq.ContentLength = r.ContentLength

	// 10. Resolve only the winning route's credential, never a guest-selected header.
	redactSecrets := make([]string, 0, 2*(len(dynRoute.Headers)+1))
	recordHeader := func(val string) {
		redactSecrets = append(redactSecrets, val)
		if _, tok, ok := strings.Cut(val, " "); ok && len(tok) >= 8 {
			redactSecrets = append(redactSecrets, tok)
		}
	}
	var injectName, injectValue string
	if staticGranted && route.secretFile != "" {
		secret, err := readSecretFile(route.secretFile)
		if err != nil {
			deny(http.StatusServiceUnavailable, "secret_unavailable", "egress broker credential unavailable")
			return
		}
		injectName, injectValue = route.headerName, string(secret)
		clear(secret)
		redactSecrets = append(redactSecrets, injectValue)
	} else if staticGranted || dynRoute.ProviderRoute != "" {
		if b.provider == nil {
			deny(http.StatusServiceUnavailable, "secret_unavailable", "egress broker credential unavailable")
			return
		}
		providerRoute := dynRoute.ProviderRoute
		if staticGranted {
			providerRoute = route.name
		}
		cred, err := b.provider.Resolve(reqCtx, CredentialRequest{
			SandboxID: grant.SandboxID, Route: providerRoute, Host: sni, Method: r.Method,
		})
		if err != nil || !validHeaderToken(cred.HeaderName) || len(cred.HeaderValue) == 0 ||
			(staticGranted && route.headerName != "" && !strings.EqualFold(route.headerName, cred.HeaderName)) {
			clear(cred.HeaderValue)
			deny(http.StatusServiceUnavailable, "secret_unavailable", "egress broker credential unavailable")
			return
		}
		injectName, injectValue = cred.HeaderName, string(cred.HeaderValue)
		clear(cred.HeaderValue)
		recordHeader(injectValue)
	}

	var client *http.Client
	if staticGranted {
		copyFilteredHeaders(outReq.Header, r.Header, injectName)
		outReq.Header.Set(injectName, route.headerPrefix+injectValue)
		client = route.client
	} else {
		stripSet := make(map[string]struct{}, len(dynRoute.Headers)+1)
		if injectName != "" {
			stripSet[strings.ToLower(injectName)] = struct{}{}
		}
		for k := range dynRoute.Headers {
			stripSet[strings.ToLower(k)] = struct{}{}
		}
		copyFilteredHeadersStripSet(outReq.Header, r.Header, stripSet)
		for k, v := range dynRoute.Headers {
			val := string(v)
			outReq.Header.Set(k, val)
			recordHeader(val)
		}
		if injectName != "" {
			outReq.Header.Set(injectName, injectValue)
		}
		client = b.dynamicClient
	}
	// DisableCompression prevents the transport adding gzip, not a guest requesting it.
	outReq.Header.Del("Accept-Encoding")
	defer clear(redactSecrets)

	resp, err := client.Do(outReq)
	if err != nil {
		if revoked.Load() || (grant.StreamCtx != nil && grant.StreamCtx.Err() != nil) {
			deny(http.StatusForbidden, "revoked", "egress broker authorization revoked")
			return
		}
		if reqCtx.Err() != nil && r.Context().Err() == nil {
			deny(http.StatusGone, "lease_expired", "sandbox lease expired")
			return
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			deny(http.StatusRequestEntityTooLarge, "body_too_large", "egress broker request body too large")
			return
		}
		if errors.Is(err, ErrSSRFBlocked) {
			deny(http.StatusForbidden, "ssrf_blocked", "egress broker destination blocked by protection policy")
			return
		}
		deny(http.StatusBadGateway, "upstream_error", "egress broker upstream unavailable")
		return
	}
	defer resp.Body.Close()

	// Ensure cancellation aborts any blocked read on resp.Body immediately.
	stopBodyClose := context.AfterFunc(reqCtx, func() {
		_ = resp.Body.Close()
	})
	defer stopBodyClose()

	redactBody := len(redactSecrets) > 0 && r.Method != http.MethodHead && resp.StatusCode >= 200 &&
		resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified
	if redactBody {
		// An upstream can still send an unsolicited encoding. Never relay opaque
		// bytes that the plaintext redactor cannot inspect.
		for _, encoding := range resp.Header.Values("Content-Encoding") {
			if encoding != "" && !strings.EqualFold(encoding, "identity") {
				deny(http.StatusBadGateway, "upstream_error", "egress broker unsupported upstream encoding")
				return
			}
		}
	}
	copyFilteredHeaders(w.Header(), resp.Header, "")
	if redactBody {
		// Replacing an echoed credential can change the length of a streamed body.
		w.Header().Del("Content-Length")
	}
	for _, secret := range redactSecrets {
		if secret == "" {
			continue
		}
		for _, values := range w.Header() {
			for i, value := range values {
				values[i] = strings.ReplaceAll(value, secret, "[REDACTED]")
			}
		}
	}
	w.WriteHeader(resp.StatusCode)
	allowEv := audit
	allowEv.Status = resp.StatusCode
	allowEv.UpstreamStatus = resp.StatusCode
	allowEv.Verdict = "allow"
	allowEv.Reason = "allowed"
	b.emitAudit(allowEv)

	abortStream := func(reason string) {
		ev := audit
		ev.Status = resp.StatusCode
		ev.UpstreamStatus = resp.StatusCode
		ev.Verdict = "deny"
		ev.Reason = reason
		b.emitAudit(ev)
		panic(http.ErrAbortHandler)
	}
	checkStreamAbort := func() {
		if revoked.Load() || (grant.StreamCtx != nil && grant.StreamCtx.Err() != nil) {
			abortStream("revoked")
		}
		if reqCtx.Err() != nil && r.Context().Err() == nil {
			abortStream("lease_expired")
		}
	}

	flusher, canFlush := w.(http.Flusher)
	if canFlush {
		flusher.Flush()
	}

	if resp.Body == http.NoBody {
		return
	}
	streamReader := RedactingReader(resp.Body, redactSecrets, "[REDACTED]")
	if rr, ok := streamReader.(*redactingReader); ok {
		// A revoked or disconnected stream may never reach the reader's EOF cleanup.
		defer func() {
			clear(rr.buf)
			clear(rr.secrets)
		}()
	}
	buf := make([]byte, 32<<10)
	defer clear(buf)
	for {
		checkStreamAbort()
		if reqCtx.Err() != nil {
			return
		}
		n, readErr := streamReader.Read(buf)
		if n > 0 {
			checkStreamAbort()
			if reqCtx.Err() != nil {
				return
			}
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				checkStreamAbort()
				if redactBody {
					abortStream("downstream_error")
				}
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if readErr != nil {
			checkStreamAbort()
			if redactBody && readErr != io.EOF {
				// A normal return would terminate the chunked response as a success.
				abortStream("upstream_error")
			}
			return
		}
	}
}
