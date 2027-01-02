// Package datagateway serves the sandbox HTTP data plane. Routing is a
// locator, not authorization: the execution node checks every request.
package datagateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
)

// DataTarget deliberately excludes node management and discovery capabilities.
type DataTarget interface {
	DataTarget(context.Context, string, string, int) (url.URL, http.RoundTripper, error)
}

// Resolver returns a pinned owner transport without discovery or authorization caching.
type Resolver func(string) (DataTarget, error)

type proxyBufferPool struct{ pool sync.Pool }

func (p *proxyBufferPool) Get() []byte {
	if value := p.pool.Get(); value != nil {
		return value.([]byte)
	}
	return make([]byte, 32<<10)
}
func (p *proxyBufferPool) Put(value []byte) {
	if cap(value) == 32<<10 {
		p.pool.Put(value[:32<<10])
	}
}

var streamBuffers proxyBufferPool

var strippedGatewayHeaders = [...]string{
	textproto.CanonicalMIMEHeaderKey("X-API-KEY"),
	guestproxy.HeaderTrafficAccessToken,
	textproto.CanonicalMIMEHeaderKey(nodeagent.HeaderNodeID),
	textproto.CanonicalMIMEHeaderKey(nodeagent.HeaderIncarnation),
	textproto.CanonicalMIMEHeaderKey(nodeagent.HeaderGeneration),
	textproto.CanonicalMIMEHeaderKey(nodeagent.HeaderClusterID),
	textproto.CanonicalMIMEHeaderKey(nodeagent.HeaderPublicApp),
	textproto.CanonicalMIMEHeaderKey(nodeagent.HeaderPortTokenAuth),
	nodeagent.HeaderPublicHost,
}

var sharedProxy = httputil.ReverseProxy{
	Rewrite:        rewriteProxyRequest,
	Transport:      proxyDispatchTransport{},
	BufferPool:     &streamBuffers,
	FlushInterval:  -1,
	ModifyResponse: modifyProxyResponse,
	ErrorHandler:   proxyErrorHandler,
}

const upgradeSetupTimeout = 10 * time.Second

var errUpgradeSetupTimeout = guestproxy.ErrUpgradeSetupTimeout

const (
	setupPending int32 = iota
	setupEstablished
	setupTimedOut
)

// Only setup work subscribes to expired. The request and the established
// stream keep their own cancellation and never observe setup timeout.
type setupDeadlineGate struct {
	state   atomic.Int32
	timer   *time.Timer
	expired context.Context

	finishRoundTrip context.CancelFunc // owned by the ServeHTTP goroutine
}

func newSetupDeadlineGate() *setupDeadlineGate {
	expired, expire := context.WithCancel(context.Background())
	gate := &setupDeadlineGate{expired: expired}
	gate.timer = time.AfterFunc(upgradeSetupTimeout, func() {
		if gate.state.CompareAndSwap(setupPending, setupTimedOut) {
			expire()
		}
	})
	return gate
}

func (g *setupDeadlineGate) timedOut() bool { return g.state.Load() == setupTimedOut }

func (g *setupDeadlineGate) tryEstablish() bool {
	if !g.state.CompareAndSwap(setupPending, setupEstablished) {
		return false
	}
	g.timer.Stop()
	return true
}

func (g *setupDeadlineGate) link(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(g.expired, cancel)
	if g.timedOut() {
		cancel()
	}
	return ctx, func() {
		stop()
		cancel()
	}
}

func (g *setupDeadlineGate) finish() {
	g.timer.Stop()
	if g.finishRoundTrip != nil {
		g.finishRoundTrip()
	}
}

type proxyStateKey struct{}

// Transport goroutines can retain the outbound context after ServeHTTP returns.
// Each request owns its state for that entire lifetime.
type proxyState struct {
	context.Context
	w             http.ResponseWriter
	in            *http.Request
	target        url.URL
	transport     http.RoundTripper
	binding       guestproxy.OutboundBinding
	forwardErrors *atomic.Uint64
	setup         *setupDeadlineGate
}

func (s *proxyState) Value(key any) any {
	if key == (proxyStateKey{}) {
		return s
	}
	if value, ok := s.binding.ContextValue(key); ok {
		return value
	}
	return s.Context.Value(key)
}

// NewHandler is shared by the standalone gateway and colocated controller.
// It preserves guest response headers (including CORS) and streams directly;
// there is no response buffering, lifecycle timeout, or management fallback.
func NewHandler(resolve Resolver) Handler { return NewHandlerWithOptions(resolve, HandlerOptions{}) }

type HandlerOptions struct {
	SandboxDomain            string
	PublicAppPorts           []int
	AllowedWebSocketOrigins  []string `json:"allowedWebSocketOrigins,omitempty"`
	AllowScopedPortCookie    bool     `json:"allowScopedPortCookie,omitempty"`
	ScopedPortCookieSameSite string   `json:"scopedPortCookieSameSite,omitempty"`
	ScopedPortCookieInsecure bool     `json:"-"`
	MaxConcurrentTCPTunnels  int
	OTLP                     *observability.OTLPExporter
}

type Handler struct {
	resolve   Resolver
	policy    guestproxy.InspectOptions
	tunnels   *guestproxy.TCPTunnelLimiter
	tunnelCtx context.Context
	metrics   *GatewayMetrics
	otlp      *observability.OTLPExporter
	invalid   bool
}

// NewHandlerWithOptions snapshots the routing policy. Config loaders report
// validation errors; a malformed direct construction must not enable access.
func NewHandlerWithOptions(resolve Resolver, opts HandlerOptions) Handler {
	limit := opts.MaxConcurrentTCPTunnels
	if limit == 0 {
		limit = 64
	}
	h := Handler{resolve: resolve, tunnels: guestproxy.NewTCPTunnelLimiter(limit)}.WithPolicy(opts)
	h.invalid = h.invalid || limit < 0
	return h
}

// WithPolicy replaces the request policy while preserving the route resolver,
// metrics and active tunnel permits. MaxConcurrentTCPTunnels is construction-only.
func (h Handler) WithPolicy(opts HandlerOptions) Handler {
	domain, domainErr := guestproxy.NormalizeSandboxDomain(opts.SandboxDomain)
	ports, portsErr := guestproxy.NormalizePublicAppPorts(opts.PublicAppPorts)
	site, cookieErr := guestproxy.NormalizeScopedPortCookieSameSite(opts.ScopedPortCookieSameSite, !opts.ScopedPortCookieInsecure)
	h.policy = guestproxy.InspectOptions{
		SandboxDomain: domain, PublicAppPorts: ports,
		AllowedWebSocketOrigins:  slices.Clone(opts.AllowedWebSocketOrigins),
		AllowScopedPortCookie:    opts.AllowScopedPortCookie,
		ScopedPortCookieSameSite: site,
		ScopedPortCookieInsecure: opts.ScopedPortCookieInsecure,
	}
	h.otlp = opts.OTLP
	h.invalid = domainErr != nil || portsErr != nil || cookieErr != nil || ValidateWebSocketOrigins(opts.AllowedWebSocketOrigins) != nil
	return h
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var tracked *gatewayStatusWriter
	if h.metrics != nil {
		tracked = &gatewayStatusWriter{ResponseWriter: w}
		start, method := time.Now(), r.Method
		defer func() { h.metrics.observeHTTP(method, tracked.status, time.Since(start)) }()
		w = tracked
	}
	if h.invalid {
		reject(w, http.StatusServiceUnavailable, "invalid gateway configuration")
		return
	}
	if h.policy.IsPortCookieBootstrap(r) {
		h.servePortCookieBootstrap(w, r)
		return
	}
	var validated guestproxy.ValidatedRequest
	var policyErr *guestproxy.Error
	tcp := guestproxy.IsTCPTunnelUpgrade(r)
	if tcp {
		// Never parse pipelined tunnel bytes as another HTTP request on refusal.
		w.Header().Set("Connection", "close")
		validated, policyErr = guestproxy.InspectTCPTunnel(r, h.policy.SandboxDomain)
	} else {
		validated, policyErr = guestproxy.InspectValidatedWithOptions(r, r.URL.EscapedPath(), h.policy)
	}
	if policyErr != nil {
		reject(w, policyErr.Status, policyErr.Message)
		return
	}
	selection := validated.Request()
	var completed, streamFinished bool
	if h.otlp != nil && selection.GuestPort == core.EnvdPort && (selection.Path == "/exec" || selection.Path == "/process.Process/Start") {
		ctx, span := h.otlp.Start(r.Context(), "exec")
		r = r.WithContext(ctx)
		if tracked == nil {
			tracked = &gatewayStatusWriter{ResponseWriter: w}
			w = tracked
		}
		defer func() { span.End(completed && streamFinished && tracked.status/100 == 2) }()
	}
	if selection.WebSocket && r.ProtoMajor != 1 {
		reject(w, http.StatusUpgradeRequired, "websocket upgrade requires HTTP/1.1")
		return
	}
	node, ok := h.resolveSelected(w, selection.ID)
	if !ok {
		return
	}
	var releaseTunnel func()
	if tcp {
		releaseTunnel, ok = h.tunnels.Acquire()
		if !ok {
			reject(w, http.StatusServiceUnavailable, "sandbox tunnel capacity exhausted")
			return
		}
		defer releaseTunnel() // Also covers failures before BindStreamIO.
		// Pin a Host selection for the same final check on both kinds of node.
		r.Header.Set("E2b-Sandbox-Id", selection.ID)
		r.Header.Set("E2b-Sandbox-Port", strconv.Itoa(selection.GuestPort))
	}
	if err := guestproxy.EnableFullDuplex(w, r); err != nil {
		reject(w, http.StatusServiceUnavailable, "sandbox transport unavailable")
		return
	}
	r, finishStream := guestproxy.BindStreamIO(w, r)
	defer func() {
		if tcp {
			// Acquire returns a OnceFunc. I/O is over; node cleanup may wait for admission.
			releaseTunnel()
		}
		finishStream()
		streamFinished = true
	}()
	targetCtx := r.Context()
	if tcp {
		route := h.tunnelCtx
		if pinned, ok := node.(interface{ TCPRouteContext() context.Context }); ok {
			route = pinned.TCPRouteContext()
		}
		if route != nil {
			stop := context.AfterFunc(route, func() { guestproxy.RevokeStreamIO(r.Context()) })
			defer stop()
		}
	}
	if selection.TrafficToken != "" {
		targetCtx = guestproxy.WithTrafficTokenAuth(targetCtx, selection.TrafficToken)
	} else if selection.CookieToken {
		targetCtx = guestproxy.WithPortCookieAuth(targetCtx, false)
	} else if selection.SignedFile != nil {
		targetCtx = guestproxy.WithSignedFileAuth(targetCtx, *selection.SignedFile)
	} else if selection.PublicApp {
		targetCtx = guestproxy.WithPublicAppAccess(targetCtx)
	} else if selection.GuestPort == core.EnvdPort {
		if guestproxy.IsNativeEnvdPath(selection.Path) {
			targetCtx = guestproxy.WithNativeEnvdRoute(targetCtx)
		} else if selection.Path == "/health" {
			targetCtx = guestproxy.WithEnvdHealthProbe(targetCtx)
		}
	}
	var forwardErrors *atomic.Uint64
	if h.metrics != nil {
		i := forwardHTTP
		if tcp {
			i = forwardHTTPUpgrade
		}
		forwardErrors = &h.metrics.forward[i]
	}
	var setup *setupDeadlineGate
	if selection.WebSocket || tcp {
		setup = newSetupDeadlineGate()
		defer setup.finish()
	}
	target, transport, err := func() (url.URL, http.RoundTripper, error) {
		if setup == nil {
			return node.DataTarget(targetCtx, selection.ID, selection.Token, selection.GuestPort)
		}
		targetLookupCtx, cancelLookup := setup.link(targetCtx)
		defer cancelLookup()
		return node.DataTarget(targetLookupCtx, selection.ID, selection.Token, selection.GuestPort)
	}()
	if setup != nil && setup.timedOut() {
		state := &proxyState{Context: targetCtx, forwardErrors: forwardErrors}
		proxyErrorHandler(w, r.WithContext(state), errUpgradeSetupTimeout)
		return
	}
	if err != nil {
		guestproxy.PrepareStreamResponse(r.Context(), w, nil)
		targetError(w, err, selection.GuestPort)
		return
	}
	if tcp && target.Path == "" && !guestproxy.HasTCPGrant(targetCtx) {
		reject(w, http.StatusForbidden, "sandbox TCP port is not exposed")
		return
	}
	// A local DataTarget has checked the live credentials by this point.
	// A remote target is only a route; the node has not yet seen the token.
	if h.otlp != nil && target.Path == "" && !selection.PublicApp {
		observability.MarkTraceAuthorized(targetCtx)
	}
	if selection.WebSocket || tcp {
		w = guestproxy.BindUpgradeWriter(r.Context(), w)
		if h.metrics != nil {
			gauge := &h.metrics.webSockets
			if tcp {
				gauge = &h.metrics.httpTunnels
			}
			upgrade := &gatewayUpgradeWriter{ResponseWriter: w, status: tracked, active: gauge}
			defer upgrade.finish()
			w = upgrade
		}
	}
	state := &proxyState{
		Context: targetCtx, w: w, in: r,
		target: target, transport: transport, binding: guestproxy.NewOutboundBinding(validated),
		forwardErrors: forwardErrors, setup: setup,
	}
	sharedProxy.ServeHTTP(w, r.WithContext(state))
	completed = true
}

func (h Handler) resolveSelected(w http.ResponseWriter, id string) (DataTarget, bool) {
	node, err := h.resolve(id)
	if err == nil {
		return node, true
	}
	var refusal *guestproxy.Error
	switch {
	case errors.Is(err, errIdentityUnavailable):
		reject(w, errIdentityUnavailable.Status, errIdentityUnavailable.Message)
	case errors.As(err, &refusal) && refusal.Status == http.StatusNotFound:
		reject(w, http.StatusNotFound, "sandbox not found")
	default:
		reject(w, http.StatusUnauthorized, "invalid sandbox credentials")
	}
	return nil, false
}

func rewriteProxyRequest(request *httputil.ProxyRequest) {
	state := request.In.Context().Value(proxyStateKey{}).(*proxyState)
	target, selection := state.target, state.binding.Request()
	request.SetURL(&target)
	out := request.Out
	if selection.IsTCPTunnel() {
		// Only the upgrade crosses the authenticated relay. The node transport
		// adds its own owner pins and selectors, never application headers.
		out.URL.Path, out.URL.RawPath, out.URL.RawQuery, out.URL.ForceQuery = target.Path+"/", "", "", false
		out.Header = http.Header{"Connection": {"Upgrade"}, "Upgrade": {guestproxy.TCPTunnelUpgradeProtocol}}
		out.Trailer = nil
		return
	}
	if target.Path == "" {
		out.URL.Path = selection.Path
		out.URL.RawPath = selection.RawPath
	} else {
		out.URL.Path = target.Path + selection.Path
		out.URL.RawPath = ""
		if selection.RawPath != "" {
			out.URL.RawPath = target.EscapedPath() + selection.RawPath
		}
	}
	out.URL.RawQuery = request.In.URL.RawQuery
	out.URL.ForceQuery = request.In.URL.ForceQuery
	out.Host = target.Host
	guestproxy.StripPrivateHeaders(out.Header, strippedGatewayHeaders[:])
	guestproxy.StripPrivateHeaders(out.Trailer, strippedGatewayHeaders[:])
	delete(out.Trailer, "X-Access-Token")
	guestproxy.StripScopedPortCookies(out.Header)
	guestproxy.StripScopedPortCookies(out.Trailer)
	if selection.GuestPort != core.EnvdPort {
		guestproxy.RewriteAppForwarding(out, request.In, "")
		if target.Path != "" {
			out.Header.Set(nodeagent.HeaderPublicHost, out.Host)
			out.Host = target.Host
		}
	}
	if selection.GuestPort != core.EnvdPort || selection.SignedFile != nil {
		delete(out.Header, "X-Access-Token")
	} else if cur := out.Header["X-Access-Token"]; len(cur) != 1 || cur[0] != selection.Token {
		out.Header["X-Access-Token"] = []string{selection.Token}
	}
	guestproxy.PrepareStreamRequest(out)
	if target.Path == "" {
		state.binding.Bind(out)
	} else if selection.GuestPort != core.EnvdPort {
		state.binding.BindAppRelay(out)
	}
}

type proxyDispatchTransport struct{}

func (proxyDispatchTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	state := r.Context().Value(proxyStateKey{}).(*proxyState)
	out := r
	if setup := state.setup; setup != nil {
		if state.target.Path != "" || !state.binding.Request().IsTCPTunnel() {
			return state.roundTripUpgrade(r)
		}
		// The local transport rechecks admission before hijacking. Keep
		// those reads cancellable without expiring its stream registration.
		lookupCtx, cancel := setup.link(r.Context())
		defer cancel()
		out = r.WithContext(guestproxy.WithTCPTunnelSetup(r.Context(), lookupCtx, setup.timedOut, setup.tryEstablish))
	}
	resp, err := state.transport.RoundTrip(out)
	if err != nil {
		if !errors.Is(err, guestproxy.ErrLocalTCPTunnelHandled) {
			if state.setup != nil && state.setup.timedOut() {
				return nil, errUpgradeSetupTimeout
			}
			state.recordForwardError()
		}
	} else if resp != nil && resp.Request == nil {
		resp.Request = r
	}
	return resp, err
}

func (s *proxyState) recordForwardError() {
	if s.forwardErrors != nil && s.Err() == nil {
		s.forwardErrors.Add(1)
	}
}

func (s *proxyState) roundTripUpgrade(r *http.Request) (*http.Response, error) {
	setup := s.setup
	ctx, cancelRT := setup.link(r.Context())
	resp, err := s.transport.RoundTrip(r.WithContext(ctx))
	if err == nil && resp.StatusCode == http.StatusSwitchingProtocols {
		err = validateUpgradeResponse(resp, s.binding.Request())
		if err == nil && setup.tryEstablish() {
			// Keep the transport request alive until ReverseProxy is done
			// with the tunnel. The proxy receives the unbounded request.
			setup.finishRoundTrip = cancelRT
			resp.Request = r
			return resp, nil
		}
	}
	if err != nil || setup.timedOut() {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		cancelRT()
		if setup.timedOut() {
			return nil, errUpgradeSetupTimeout
		}
		s.recordForwardError()
		return nil, err
	}

	// A refusal has an ordinary response body. Keep its setup timer live
	// during copying and transfer context cleanup to the body's owner.
	resp.Request = r
	if resp.Body == nil {
		resp.Body = http.NoBody
	}
	resp.Body = &cancelOnCloseReadCloser{ReadCloser: resp.Body, cancel: cancelRT}
	return resp, nil
}

func validateUpgradeResponse(response *http.Response, selection guestproxy.Request) error {
	if _, ok := response.Body.(io.ReadWriteCloser); !ok {
		return errors.New("non-writable protocol upgrade")
	}
	upgrade := response.Header.Get("Upgrade")
	validConnection := httpguts.HeaderValuesContainsToken(response.Header["Connection"], "upgrade")
	if selection.IsTCPTunnel() {
		if !validConnection || !strings.EqualFold(upgrade, guestproxy.TCPTunnelUpgradeProtocol) ||
			response.Header.Get(guestproxy.HeaderTCPTunnelVersion) != guestproxy.TCPTunnelProtocolVersion {
			return errors.New("unexpected TCP upgrade")
		}
	} else if !validConnection || !selection.WebSocket || !strings.EqualFold(upgrade, "websocket") {
		return errors.New("unexpected protocol upgrade")
	}
	return nil
}

type cancelOnCloseReadCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnCloseReadCloser) Close() error {
	defer b.cancel()
	return b.ReadCloser.Close()
}

func modifyProxyResponse(response *http.Response) error {
	state := response.Request.Context().Value(proxyStateKey{}).(*proxyState)
	// Translate only the relay's suspension refusal, not guest conflicts.
	const suspended = nodeagent.EnvdNotFoundMessage + "\n"
	if response.StatusCode == http.StatusConflict && state.target.Path != "" && state.binding.Request().GuestPort == core.EnvdPort && response.ContentLength == int64(len(suspended)) {
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			if state.setup != nil && state.setup.timedOut() {
				return errUpgradeSetupTimeout
			}
			state.recordForwardError()
			return err
		}
		response.Body = io.NopCloser(bytes.NewReader(body))
		if string(body) == suspended {
			response.StatusCode = http.StatusBadGateway
			response.Status = "502 Bad Gateway"
		}
	}
	if response.StatusCode == http.StatusSwitchingProtocols {
		selection := state.binding.Request()
		if state.setup == nil {
			if err := validateUpgradeResponse(response, selection); err != nil {
				state.recordForwardError()
				return err
			}
		}
		if selection.IsTCPTunnel() {
			state.w.Header().Del("Connection")
		}
	}
	// Only an accepted upgrade or successful forwarding on the pinned
	// relay proves access. Error replies may be pre-auth node refusals.
	if state.target.Path != "" && response.StatusCode < 400 && !state.binding.Request().PublicApp {
		observability.MarkTraceAuthorized(state.Context)
	}
	observeBody := state.forwardErrors != nil && response.StatusCode != http.StatusSwitchingProtocols && response.Body != nil && response.Body != http.NoBody
	guestproxy.PrepareServiceUnavailableResponse(state.w, state.in, response)
	guestproxy.PrepareStreamResponse(state.in.Context(), state.w, response)
	if observeBody {
		response.Body = &gatewayUpstreamBody{ReadCloser: response.Body, ctx: state.Context, errors: state.forwardErrors}
	}
	return nil
}

func proxyErrorHandler(w http.ResponseWriter, request *http.Request, err error) {
	timedOut := errors.Is(err, errUpgradeSetupTimeout)
	if timedOut {
		request.Context().Value(proxyStateKey{}).(*proxyState).recordForwardError()
	}
	if errors.Is(err, guestproxy.ErrLocalTCPTunnelHandled) {
		return
	}
	if request.Context().Err() != nil {
		panic(http.ErrAbortHandler)
	}
	guestproxy.PrepareStreamResponse(request.Context(), w, nil)
	if timedOut {
		reject(w, http.StatusGatewayTimeout, errUpgradeSetupTimeout.Error())
		return
	}
	var policy *guestproxy.Error
	if errors.As(err, &policy) {
		policy.WriteJSON(w)
		return
	}
	reject(w, http.StatusBadGateway, "sandbox transport unavailable; outcome unknown")
}

func reject(w http.ResponseWriter, status int, message string) {
	(guestproxy.Error{Status: status, Message: message}).WriteJSON(w)
}

func targetError(w http.ResponseWriter, err error, guestPort int) {
	var policy *guestproxy.Error
	var execution *nodeagent.Error
	switch {
	case errors.As(err, &policy):
		policy.WriteJSON(w)
	case errors.Is(err, nodeagent.ErrDenied):
		reject(w, 401, "invalid sandbox credentials")
	case errors.Is(err, nodeagent.ErrNotFound) || errors.As(err, &execution) && execution.Code == "expired":
		if guestPort == core.EnvdPort {
			reject(w, http.StatusBadGateway, nodeagent.EnvdNotFoundMessage)
		} else {
			reject(w, http.StatusGone, "sandbox not found")
		}
	case errors.Is(err, nodeagent.ErrConflict):
		reject(w, 409, "sandbox operation in progress")
	case errors.As(err, &execution) && execution.Code == "storage_busy":
		reject(w, 409, "storage has open handles; close them before refreshing credentials")
	case nodeagent.NotAccepted(err):
		reject(w, 503, "sandbox endpoint unavailable")
	default:
		reject(w, 502, "sandbox endpoint unavailable; outcome unknown")
	}
}
