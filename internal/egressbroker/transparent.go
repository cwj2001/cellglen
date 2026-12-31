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
	"syscall"
	"time"
	"unicode/utf8"
	"weak"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/keyring"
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

const routeGrantMismatch = "route_grant_mismatch"

// AuthGrant represents live per-handshake or per-request authorization for one sandbox.
type AuthGrant struct {
	AuditIdentity AuditIdentity
	SandboxID     string
	Owner         core.ExecutionOwner
	PolicyDigest  string
	AllowedRoutes []string
	// RouteGrants is the immutable per-name binding captured at admission.
	RouteGrants map[string]egress.CredentialRouteGrant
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
	Resolver IPResolver
	// DialContext supplies the TCP connector, after the broker has validated every DNS answer.
	DialContext       func(context.Context, string, string) (net.Conn, error)
	Clock             func() time.Time
	AuditSink         func(AuditEvent)
	HardProtected     []netip.Prefix
	TopologyProtected []netip.Prefix
	NodeID            string
	// CredentialProvider overrides the configured remote provider and remains caller-owned.
	CredentialProvider CredentialProvider
	// StreamCredentialProvider is only available to named Stream 2 vault
	// references, never to host files or sandbox-submitted provider rules.
	StreamCredentialProvider CredentialProvider
	// EnvelopeKey is an optional AES-256 key for sandbox dynamic rules.
	EnvelopeKey []byte
	// EnvelopeKeyring replaces the legacy single envelope key when configured.
	EnvelopeKeyring *keyring.Ring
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
	fromStream          bool
	origin              parsedOrigin
	headerName          string
	headerPrefix        string
	secretFile          string
	secretless          bool
	secretRef           string
	envVar              string
	requirePlaceholder  string
	allowedMethods      []string
	allowedPathPrefixes []string
	allowWebSockets     bool
	h1Client            *http.Client
	transport           *http.Transport
	client              *http.Client
}

// Broker serves operator-configured transparent selective-SNI HTTPS credential
// routes on behalf of authorized sandbox slots without ever exposing upstream
// secrets to guests.
type Broker struct {
	cfg               Config
	table             atomic.Pointer[routeTable]
	staticTable       *routeTable
	streamTable       *routeTable
	routeMu           sync.Mutex
	retiredTransports []weak.Pointer[http.Transport]
	closed            atomic.Bool
	control           controlDeny
	hardDeny          []netip.Prefix
	topologyProtected []netip.Prefix
	resolver          IPResolver
	dialDeps          dialDependencies
	dynamic           dynamicPool
	provider          CredentialProvider
	streamProvider    CredentialProvider
	ownedProvider     *RemoteCredentialProvider
	envelopeMu        sync.RWMutex
	envelopeKey       []byte
	envelopeKeyring   *keyring.Ring
	clusterID         string
	clock             func() time.Time
	auditSink         func(AuditEvent)
	nodeID            string
	closeOnce         sync.Once
}

// NewBroker validates cfg (including secretFile 0600 permissions and optional
// caFile PEM bundles unless opts.SkipFileCheck is set) and initializes
// per-route TLS-pinned, SSRF-protected, no-redirect HTTP transports.
func NewBroker(cfg Config, opts Options) (*Broker, error) {
	if len(opts.EnvelopeKey) != 0 && (len(opts.EnvelopeKey) != RulesEnvelopeKeySize || opts.EnvelopeKeyring != nil) {
		return nil, errors.New("dynamic rules envelope: configure one valid key source")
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

	b := &Broker{
		cfg:               norm,
		hardDeny:          hardDeny,
		topologyProtected: extraProtected,
		resolver:          opts.Resolver,
		clock:             clock,
		auditSink:         opts.AuditSink,
		nodeID:            opts.NodeID,
	}
	b.dialDeps = dialDependencies{connect: opts.DialContext, control: &b.control}
	b.staticTable, err = b.compileRouteTable(norm.Routes, false)
	if err != nil {
		return nil, err
	}
	b.cfg.Routes = nil
	b.streamTable = &routeTable{}
	b.table.Store(b.staticTable)

	respHeaderTimeout := time.Duration(norm.UpstreamTimeoutSeconds) * time.Second
	dialTimeout := min(10*time.Second, respHeaderTimeout)
	var dynamicRootCAs *x509.CertPool
	if norm.DynamicCAFile != "" {
		dynamicRootCAs, err = loadCABundleWithSystem(norm.DynamicCAFile)
		if err != nil {
			return nil, err
		}
	}
	b.dynamic.roots = dynamicRootCAs
	b.dynamic.dial = newDynamicDialer(hardDeny, extraProtected,
		len(norm.DynamicAllowedPrivateCIDRs) > 0, norm.DynamicAllowedPrivateCIDRs,
		opts.Resolver, dialTimeout, b.dialDeps)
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
	b.provider = provider
	b.streamProvider = opts.StreamCredentialProvider
	b.ownedProvider = ownedProvider
	b.envelopeKey = slices.Clone(opts.EnvelopeKey)
	b.envelopeKeyring = opts.EnvelopeKeyring.Clone()
	b.clusterID = clusterID
	return b, nil
}

// MaxInFlightPerSlot returns the configured per-slot concurrency bound.
func (b *Broker) MaxInFlightPerSlot() int { return b.cfg.MaxInFlightPerSlot }

// RouteNames returns a sorted copy of configured route slugs.
func (b *Broker) RouteNames() []string { return slices.Clone(b.table.Load().routeList) }

// HasAllRoutes reports whether every requested route name is configured.
func (b *Broker) HasAllRoutes(names []string) bool {
	routes := b.table.Load().routes
	for _, n := range names {
		if _, ok := routes[n]; !ok {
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
	routes := b.table.Load().routes
	for _, name := range names {
		r, ok := routes[name]
		if !ok {
			return nil, errors.New("unknown credential route")
		}
		ports = append(ports, r.origin.portNum)
	}
	return normalizeRoutePorts(ports)
}

func normalizeRoutePorts(ports []uint16) ([]uint16, error) {
	slices.Sort(ports)
	ports = slices.Compact(ports)
	if len(ports) > egress.MaxCredentialBrokerPorts {
		return nil, errors.New("credential broker port count exceeds limit")
	}
	return ports, nil
}

// SyntheticHostsForRoutes maps each available granted route's lowercase origin
// hostname to target. A retired route does not remove other synthetic names.
func (b *Broker) SyntheticHostsForRoutes(names []string, target netip.Addr) (map[string]netip.Addr, error) {
	if len(names) == 0 {
		return nil, nil
	}
	if !target.IsValid() || !target.Is4() || target.Is4In6() || target.Zone() != "" || target.IsUnspecified() || target.IsMulticast() {
		return nil, errors.New("valid IPv4 synthetic target required")
	}
	out := make(map[string]netip.Addr, len(names))
	routes := b.table.Load().routes
	for _, name := range names {
		if r := routes[name]; r != nil {
			out[r.origin.host] = target
		}
	}
	return out, nil
}

// GenerateSandboxPlaceholders builds fresh per-sandbox placeholder tokens and
// guest env var mappings for granted routes. Real secrets never appear here.
// Returns an error if two granted routes collide on the same EnvVar name.
func (b *Broker) GenerateSandboxPlaceholders(names []string) (map[string]string, map[string]string, error) {
	return b.generateSandboxPlaceholders(names, true)
}

// GenerateAvailableSandboxPlaceholders preserves runtime custody of a previously
// installed capture even if an operator has since retired some of its routes.
// Fresh requests must instead use GenerateSandboxPlaceholders.
func (b *Broker) GenerateAvailableSandboxPlaceholders(names []string) (map[string]string, map[string]string, error) {
	return b.generateSandboxPlaceholders(names, false)
}

func (b *Broker) generateSandboxPlaceholders(names []string, requireAll bool) (map[string]string, map[string]string, error) {
	var out RouteAdmission
	routes := b.table.Load().routes
	for _, name := range names {
		r := routes[name]
		if r == nil {
			if requireAll {
				return nil, nil, errors.New("unknown credential route")
			}
			continue
		}
		if err := out.addPlaceholder(r); err != nil {
			return nil, nil, err
		}
	}
	return out.Placeholders, out.EnvVars, nil
}

// HasEnvelopeKey reports whether the broker can use a configured rules key.
func (b *Broker) HasEnvelopeKey() bool {
	b.envelopeMu.RLock()
	defer b.envelopeMu.RUnlock()
	return b.envelopeKeyring != nil || len(b.envelopeKey) == RulesEnvelopeKeySize
}

// SealDynamicRoutes encrypts routes for this broker's cluster and sandbox.
func (b *Broker) SealDynamicRoutes(sandboxID string, routes []DynamicRoute) ([]byte, error) {
	b.envelopeMu.RLock()
	defer b.envelopeMu.RUnlock()
	if b.envelopeKeyring != nil {
		return SealDynamicRoutesWithKeyring(b.envelopeKeyring, b.clusterID, sandboxID, routes)
	}
	return SealDynamicRoutes(b.envelopeKey, b.clusterID, sandboxID, routes)
}

// OpenDynamicRoutes authenticates and opens this sandbox's rules envelope.
func (b *Broker) OpenDynamicRoutes(sandboxID string, envelope []byte) ([]DynamicRoute, error) {
	b.envelopeMu.RLock()
	defer b.envelopeMu.RUnlock()
	if b.envelopeKeyring != nil {
		return OpenDynamicRoutesWithKeyring(b.envelopeKeyring, b.clusterID, sandboxID, envelope)
	}
	return OpenDynamicRoutes(b.envelopeKey, b.clusterID, sandboxID, envelope)
}

// ReloadEnvelopeKeyring replaces the rules key source with a broker-owned clone.
// A nil ring disables envelope operations. A closed broker stays disabled.
func (b *Broker) ReloadEnvelopeKeyring(ring *keyring.Ring) {
	b.envelopeMu.Lock()
	defer b.envelopeMu.Unlock()
	if b.closed.Load() {
		return
	}
	b.replaceEnvelopeKeyring(ring)
}

// replaceEnvelopeKeyring requires envelopeMu to be held for writing.
func (b *Broker) replaceEnvelopeKeyring(ring *keyring.Ring) {
	next := ring.Clone()
	clear(b.envelopeKey)
	b.envelopeKey = nil
	b.envelopeKeyring.Clear()
	b.envelopeKeyring = next
}

// Close wipes the rules key and closes the broker's provider and idle connections.
func (b *Broker) Close() {
	b.closeOnce.Do(func() {
		b.envelopeMu.Lock()
		b.closed.Store(true)
		b.replaceEnvelopeKeyring(nil)
		b.envelopeMu.Unlock()
		if b.ownedProvider != nil {
			_ = b.ownedProvider.Close()
		}
		b.routeMu.Lock()
		b.closeRouteIdleConnections()
		b.retiredTransports = nil
		b.routeMu.Unlock()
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
	writeBrokerErrorReason(w, status, message, "")
}

func writeBrokerErrorReason(w http.ResponseWriter, status int, message, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Reason  string `json:"reason,omitempty"`
	}{status, message, reason})
}

func classifyUpstreamError(err error) string {
	var timed net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timed) && timed.Timeout() {
		return "upstream_timeout_error"
	}
	var dns *net.DNSError
	if errors.Is(err, errUpstreamDNS) || errors.As(err, &dns) {
		return "upstream_dns_error"
	}
	var verification *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var header tls.RecordHeaderError
	var alert tls.AlertError
	if errors.As(err, &verification) || errors.As(err, &authority) || errors.As(err, &invalid) ||
		errors.As(err, &hostname) || errors.As(err, &header) || errors.As(err, &alert) ||
		strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "server gave HTTP response to HTTPS client") {
		return "upstream_tls_error"
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" || errors.Is(err, errUpstreamDial) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return "upstream_dial_error"
	}
	return "upstream_error"
}

func (table *routeTable) hasGrantedRouteForHost(sni string, grant AuthGrant) (allowed, mismatch bool) {
	for _, r := range table.routesByHost[sni] {
		if !slices.Contains(grant.AllowedRoutes, r.name) {
			continue
		}
		bound, ok := grant.RouteGrants[r.name]
		// An entirely legacy grant may complete TLS so HTTP can explicitly
		// deny use of a Stream 2 route. Local name-only routes remain usable.
		if len(grant.RouteGrants) == 0 || ok && bound.Name == r.name && bound.Origin == r.origin.canonical {
			return true, false
		}
		mismatch = true
	}
	if !mismatch {
		// Reserve previously granted origins even if the route moved or was
		// deleted, rather than letting a wildcard route pick up the request.
		for _, bound := range grant.RouteGrants {
			host, _, _ := strings.Cut(strings.TrimPrefix(bound.Origin, "https://"), ":")
			if host == sni {
				mismatch = true
				break
			}
		}
	}
	return false, mismatch
}

func (r *compiledRoute) matchesGrant(grant AuthGrant) bool {
	if len(grant.RouteGrants) == 0 {
		return !r.fromStream
	}
	bound, ok := grant.RouteGrants[r.name]
	return ok && bound == r.credentialGrant()
}

func hasBoundOrigin(grant AuthGrant, host string, port uint16) bool {
	if len(grant.RouteGrants) == 0 {
		return false
	}
	origin := "https://" + host
	if port != 443 {
		origin += ":" + strconv.Itoa(int(port))
	}
	for _, bound := range grant.RouteGrants {
		if bound.Origin == origin {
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
	protos := []string{"http/1.1"}
	if b.cfg.EnableDynamicHTTP2 {
		protos = []string{"h2", "http/1.1"}
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: protos,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sanitizedSNI := SanitizeAuditHost(hello.ServerName)
			abortHandshake := func(grant AuthGrant, host, reason string) (*tls.Config, error) {
				b.emitAudit(AuditEvent{
					AuditIdentity: grant.AuditIdentity,
					SandboxID:     grant.SandboxID,
					Generation:    grant.Owner.Generation,
					RuleID:        "broker:denied",
					Host:          host,
					Verdict:       "deny",
					Reason:        reason,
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
			if err != nil || b.control.blocksHost(sni) {
				return abortHandshake(grant, sanitizedSNI, "sni_not_granted")
			}
			allowed, mismatch := b.table.Load().hasGrantedRouteForHost(sni, grant)
			if mismatch {
				return abortHandshake(grant, sni, routeGrantMismatch)
			}
			if !allowed && (!hasDynamicRouteForHost(grant.DynamicRoutes, sni) || egress.DomainDenied(sni, grant.AllowedDomains, grant.DomainDeny)) {
				return abortHandshake(grant, sni, "sni_not_granted")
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
				NextProtos: protos,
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

func (b *Broker) matchesPlaceholder(route *compiledRoute, h http.Header, grant AuthGrant) bool {
	ph, required := b.expectedPlaceholder(route, grant.Placeholders)
	if !required {
		return true
	}
	values := headerValuesCaseInsensitive(h, route.headerName)
	return ph != "" && len(values) == 1 &&
		subtle.ConstantTimeCompare([]byte(values[0]), []byte(route.headerPrefix+ph)) == 1
}

// A single granted route retains the original order of path, exfiltration and
// placeholder checks. For shared origins, disambiguate before applying policy.
func (b *Broker) selectRoute(candidates []*compiledRoute, h http.Header, grant AuthGrant) (*compiledRoute, bool, string) {
	var first, matched *compiledRoute
	granted, matches := 0, 0
	for _, route := range candidates {
		if !slices.Contains(grant.AllowedRoutes, route.name) {
			continue
		}
		granted++
		if granted == 1 {
			first = route
			continue
		}
		if granted == 2 && b.matchesPlaceholder(first, h, grant) {
			matched, matches = first, 1
		}
		if b.matchesPlaceholder(route, h, grant) {
			matched = route
			matches++
		}
	}
	if granted < 2 {
		return first, false, ""
	}
	switch matches {
	case 0:
		return nil, false, "placeholder_mismatch"
	case 1:
		return matched, true, ""
	default:
		return nil, false, "ambiguous_placeholder"
	}
}

// Session placeholders can outlive a removed or edited route. Inspect both
// their original values and the live table's required placeholders.
func (table *routeTable) staticPlaceholders(grant AuthGrant, target string) []string {
	var foreign []string
	for name, ph := range grant.Placeholders {
		if name != target && ph != "" {
			foreign = append(foreign, ph)
		}
	}
	for _, name := range grant.AllowedRoutes {
		if route := table.routes[name]; name != target && route != nil && route.requirePlaceholder != "" && route.requirePlaceholder != grant.Placeholders[name] {
			foreign = append(foreign, route.requirePlaceholder)
		}
	}
	return foreign
}

// Named routes retain exact single-header selection. No dynamic placeholder
// belongs to the selected named route.
func (table *routeTable) containsCrossRoutePlaceholder(r *http.Request, upstreamDecoded string, targetRoute string, grant AuthGrant) bool {
	foreign := table.staticPlaceholders(grant, targetRoute)
	for _, dynamic := range grant.DynamicRoutes {
		for _, sub := range dynamic.Substitutions {
			foreign = append(foreign, sub.Placeholder)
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
		if status == http.StatusBadGateway || reason == routeGrantMismatch {
			writeBrokerErrorReason(w, status, msg, reason)
		} else {
			writeBrokerError(w, status, msg)
		}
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

	// 1. Snapshot the live identity even for forbidden methods. Do not
	// reconstruct it from the listener when the audit event completes.
	grant, err := auth(r.Context())
	defer ClearDynamicRoutes(grant.DynamicRoutes)
	if grant.Finish != nil {
		defer grant.Finish()
	}
	audit.AuditIdentity = grant.AuditIdentity
	audit.SandboxID = grant.SandboxID
	audit.Generation = grant.Owner.Generation
	if _, ok := supportedMethods[r.Method]; !ok {
		deny(http.StatusMethodNotAllowed, "method_not_allowed", "egress broker method not permitted")
		return
	}

	// 2. Require live sandbox authorization before selecting a route.
	if err != nil {
		if errors.Is(err, ErrLeaseExpired) {
			deny(http.StatusGone, "lease_expired", "sandbox lease expired")
			return
		}
		deny(http.StatusForbidden, "unauthorized", "egress broker authorization denied")
		return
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

	if b.control.blocksHost(sni) {
		deny(http.StatusForbidden, "ssrf_blocked", "egress broker destination blocked by protection policy")
		return
	}
	table := b.table.Load()
	candidates := table.routesByHostPort[hostPortKey{host: sni, port: reqPort}]
	route, verified, reason := b.selectRoute(candidates, r.Header, grant)
	if reason != "" {
		deny(http.StatusForbidden, reason, "egress broker requires exactly one matching placeholder")
		return
	}
	staticGranted := route != nil
	if staticGranted && !route.matchesGrant(grant) ||
		!staticGranted && hasBoundOrigin(grant, sni, reqPort) {
		deny(http.StatusForbidden, routeGrantMismatch, "egress broker credential route grant does not match")
		return
	}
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
	targetURL := &url.URL{Scheme: "https", Path: upstreamDecoded, RawPath: upstreamEscaped, RawQuery: r.URL.RawQuery}
	var substitutions *substitutionPlan
	if !staticGranted && HasSubstitutions(grant.DynamicRoutes) {
		substitutions = table.planSubstitutions(grant, dynRoute, r.Method, upstreamDecoded)
		if d := substitutions.checkHeaders(r.Header, dynRoute.Headers); d != nil {
			deny(d.status, d.reason, d.message)
			return
		}
		if d := substitutions.rewritePath(targetURL); d != nil {
			deny(d.status, d.reason, d.message)
			return
		}
		if targetURL.RawQuery != "" {
			query, d := substitutions.rewritePairs(targetURL.RawQuery, SurfaceQuery, 64<<10)
			if d != nil {
				deny(d.status, d.reason, d.message)
				return
			}
			if query != nil {
				targetURL.RawQuery = string(query)
				clear(query)
			}
		}
	} else {
		targetRouteName := ""
		if staticGranted {
			targetRouteName = route.name
		}
		if table.containsCrossRoutePlaceholder(r, upstreamDecoded, targetRouteName, grant) {
			deny(foreignPlaceholder.status, foreignPlaceholder.reason, foreignPlaceholder.message)
			return
		}
		if r.URL.RawQuery != "" {
			if _, qErr := url.ParseQuery(r.URL.RawQuery); qErr != nil {
				deny(http.StatusBadRequest, "invalid_path", "egress broker invalid request query")
				return
			}
		}
	}

	// 7. Target placeholder verification (static RequirePlaceholder or per-sandbox cg_ph_...).
	if staticGranted && !verified && !b.matchesPlaceholder(route, r.Header, grant) {
		deny(http.StatusForbidden, "placeholder_mismatch", "egress broker placeholder mismatch")
		return
	}

	ws := isWebSocketUpgrade(r)
	_, wantsUpgrade := connectionListedHeaders(r.Header)["upgrade"]
	if wantsUpgrade || len(r.Header.Values("Upgrade")) != 0 {
		if !ws || staticGranted && !route.allowWebSockets || !staticGranted && !b.cfg.AllowDynamicWebSockets {
			deny(http.StatusForbidden, "upgrade_denied", "egress broker protocol upgrade not permitted")
			return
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
	targetURL.Host = reqHostHeader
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
	outReq, err := http.NewRequestWithContext(reqCtx, r.Method, "https://"+reqHostHeader, body)
	if err != nil {
		deny(http.StatusBadRequest, "invalid_path", "egress broker invalid upstream request")
		return
	}
	outReq.URL = targetURL
	outReq.Host = reqHostHeader
	outReq.ContentLength = r.ContentLength

	// 10. Resolve only the winning route's credential, never a guest-selected header.
	redactSecrets := make([]string, 0, 2*(len(dynRoute.Headers)+1))
	recordHeader := func(val string, minLen int) {
		if len(val) >= minLen {
			redactSecrets = appendSecretRedactions(redactSecrets, val)
		}
		if _, tok, ok := strings.Cut(val, " "); ok && len(tok) >= minLen {
			redactSecrets = appendSecretRedactions(redactSecrets, tok)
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
		recordHeader(injectValue, MinStaticRedactSecretBytes)
	} else if staticGranted && !route.secretless || !staticGranted && dynRoute.ProviderRoute != "" {
		provider := b.provider
		stream := staticGranted && route.fromStream && b.streamProvider != nil
		if stream {
			provider = b.streamProvider
		}
		if provider == nil {
			deny(http.StatusServiceUnavailable, "secret_unavailable", "egress broker credential unavailable")
			return
		}
		providerRoute := dynRoute.ProviderRoute
		if staticGranted {
			providerRoute = route.secretRef
			if providerRoute == "" {
				providerRoute = route.name
			}
		}
		q := CredentialRequest{SandboxID: grant.SandboxID, Route: providerRoute, Host: sni, Method: r.Method}
		if stream {
			q.RouteName = route.name
			q.Port = reqPort
		} else if staticGranted && route.fromStream {
			// The external provider's legacy protocol receives lowercase
			// refs and does not use the controller's named-origin binding.
			q.Route = strings.ToLower(q.Route)
		}
		cred, err := provider.Resolve(reqCtx, q)
		if err != nil || !validHeaderToken(cred.HeaderName) || len(cred.HeaderValue) == 0 ||
			(staticGranted && route.headerName != "" && !strings.EqualFold(route.headerName, cred.HeaderName)) {
			clear(cred.HeaderValue)
			deny(http.StatusServiceUnavailable, "secret_unavailable", "egress broker credential unavailable")
			return
		}
		injectName, injectValue = cred.HeaderName, string(cred.HeaderValue)
		clear(cred.HeaderValue)
		recordHeader(injectValue, MinStaticRedactSecretBytes)
	}

	var client *http.Client
	if staticGranted {
		copyFilteredHeaders(outReq.Header, r.Header, injectName)
		if !route.secretless {
			outReq.Header.Set(injectName, route.headerPrefix+injectValue)
		}
		client = route.client
		if ws {
			client = route.h1Client
		}
	} else {
		stripSet := make(map[string]struct{}, len(dynRoute.Headers)+1)
		if injectName != "" {
			stripSet[strings.ToLower(injectName)] = struct{}{}
		}
		for k := range dynRoute.Headers {
			stripSet[strings.ToLower(k)] = struct{}{}
		}
		copyFilteredHeadersStripSet(outReq.Header, r.Header, stripSet)
		if substitutions != nil {
			if d := substitutions.rewriteHeaders(outReq.Header); d != nil {
				deny(d.status, d.reason, d.message)
				return
			}
		}
		for k, v := range dynRoute.Headers {
			val := string(v)
			outReq.Header.Set(k, val)
			if dynRoute.SecretHeaders == nil || slices.Contains(dynRoute.SecretHeaders, strings.ToLower(k)) {
				recordHeader(val, MinDynamicRedactSecretBytes)
			}
		}
		if injectName != "" {
			outReq.Header.Set(injectName, injectValue)
		}
		entry := b.dynamicClientFor(grant)
		if entry == nil {
			deny(http.StatusForbidden, "revoked", "egress broker authorization revoked")
			return
		}
		defer entry.release()
		client = entry.httpClient
		if ws {
			client = entry.h1Client
		}
	}
	var bufferedBody []byte
	if substitutions != nil {
		var d *substitutionDenial
		bufferedBody, d = substitutions.bufferBody(reqCtx, w, r, grant, b.cfg.MaxRequestBodyBytes)
		if d != nil {
			if r.ProtoMajor == 1 && (d.status == http.StatusRequestEntityTooLarge || reqCtx.Err() != nil) {
				w.Header().Set("Connection", "close")
			}
			deny(d.status, d.reason, d.message)
			return
		}
		redactSecrets = substitutions.redactions(redactSecrets)
	}
	defer clear(redactSecrets)
	redactSecrets = distinctRedactionPatterns(redactSecrets)
	if len(redactSecrets) > MaxRedactPatternsPerRoute {
		clear(bufferedBody)
		deny(http.StatusForbidden, "redaction_limit", "egress broker credential redaction limit exceeded")
		return
	}
	if ws {
		setWebSocketUpgrade(outReq.Header)
	}
	// Transport.DisableCompression alone does not filter guest preferences.
	if len(redactSecrets) != 0 && r.Method != http.MethodHead && !b.cfg.AllowCompressedUpstream {
		outReq.Header.Del("Accept-Encoding")
	} else {
		filterAcceptEncoding(outReq.Header)
	}

	resp, cancelUpstream, err := b.doUpstream(client, outReq, bufferedBody)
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
		deny(http.StatusBadGateway, classifyUpstreamError(err), "egress broker upstream unavailable")
		return
	}
	if cancelUpstream != nil {
		defer cancelUpstream()
	}
	allow := func() {
		ev := audit
		ev.Status, ev.UpstreamStatus = resp.StatusCode, resp.StatusCode
		ev.Verdict, ev.Reason = "allow", "allowed"
		b.emitAudit(ev)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		upstream, ok := resp.Body.(io.ReadWriteCloser)
		if !ws || !ok || len(resp.Header.Values("Upgrade")) != 1 || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
			_ = resp.Body.Close()
			deny(http.StatusBadGateway, "upstream_error", "egress broker invalid upstream upgrade")
			return
		}
		headers := make(http.Header)
		copyFilteredHeaders(headers, resp.Header, "")
		redactHeaders(headers, redactSecrets)
		if err := relayWebSocket(reqCtx, w, upstream, headers, allow); err != nil {
			deny(http.StatusBadGateway, "upstream_error", "egress broker upgrade unavailable")
		}
		return
	}
	closeBody := sync.OnceFunc(func() { _ = resp.Body.Close() })
	defer closeBody()
	stopBodyClose := context.AfterFunc(reqCtx, closeBody)
	defer stopBodyClose()

	redactBody := len(redactSecrets) > 0 && r.Method != http.MethodHead && resp.StatusCode >= 200 &&
		resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified
	var encoding string
	if redactBody {
		var allowed bool
		encoding, allowed = upstreamEncoding(resp.Header, b.cfg.AllowCompressedUpstream)
		if !allowed {
			deny(http.StatusBadGateway, "upstream_error", "egress broker unsupported upstream encoding")
			return
		}
	}
	copyFilteredHeaders(w.Header(), resp.Header, "")
	if redactBody {
		w.Header().Del("Content-Encoding")
		w.Header().Del("Content-Length")
	}
	redactHeaders(w.Header(), redactSecrets)
	w.WriteHeader(resp.StatusCode)
	allow()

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
		if encoding != "" {
			abortStream("upstream_error")
		}
		return
	}
	var streamReader io.Reader = resp.Body
	if encoding != "" {
		decoder, err := b.decompress(resp.Body, encoding)
		if err != nil {
			checkStreamAbort()
			abortStream("upstream_error")
		}
		defer decoder.Close()
		streamReader = decoder
	}
	if redactBody {
		streamReader = newRedactingReader(streamReader, redactSecrets, "[REDACTED]")
	}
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
