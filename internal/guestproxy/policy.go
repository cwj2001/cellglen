// Package guestproxy validates sandbox data-plane selectors and the restricted
// envd request contract. Current node bindings, not selectors, authorize targets.
package guestproxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

// HeaderTrafficAccessToken selects sandbox HTTP application access.
const HeaderTrafficAccessToken = "E2b-Traffic-Access-Token"

type Request struct {
	ID                  string
	Token               string
	TrafficToken        string
	GuestPort           int
	Path                string
	RawPath             string
	SignedFile          *SignedFileAuth
	WebSocket           bool
	PublicApp           bool
	BootstrapPortCookie bool
	CookieToken         bool
	webSocketOrigin     string
	tcp                 *tcpBinding
	tcpSNI              *TCPSNIAuth
}

type trafficTokenAuthKey struct{}

// WithTrafficTokenAuth pins an explicit application credential independently
// of the optional X-Access-Token credential.
func WithTrafficTokenAuth(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, trafficTokenAuthKey{}, token)
}

// TrafficTokenFromContext returns the pinned application credential, if any.
func TrafficTokenFromContext(ctx context.Context) string {
	token, _ := ctx.Value(trafficTokenAuthKey{}).(string)
	return token
}

// TargetSelection recovers the authentication mode pinned by the gateway.
// A supplied token never falls back to a signed file or public app grant.
func TargetSelection(ctx context.Context, id, token string, guestPort int) Request {
	selected := Request{ID: id, Token: token, TrafficToken: TrafficTokenFromContext(ctx), GuestPort: guestPort}
	selected.pinPortCookieAuth(ctx)
	if s, ok := ctx.Value(streamIOKey{}).(*streamIO); ok {
		selected.tcp = s.tcp
		selected.WebSocket = s.tcp == nil && HasUpgradeIntent(s.original)
	}
	if auth, ok := TCPSNIAuthFromContext(ctx); ok {
		selected.tcpSNI = &auth
		if selected.tcp == nil {
			selected.tcp = &tcpBinding{}
		}
	} else if token == "" && selected.TrafficToken == "" {
		if auth, ok := SignedFileAuthFromContext(ctx); ok {
			selected.SignedFile = &auth
		} else {
			selected.PublicApp = IsPublicAppAccess(ctx)
		}
	}
	return selected
}

// CheckAccess checks the selected credentials and port against a live binding
// before either waking or forwarding. Callers must also fence the execution
// owner and, before forwarding, check readiness and lease validity.
func (r *Request) CheckAccess(i *core.Instance, publicAppPorts []int) *Error {
	return r.checkAccess(i, publicAppPorts, false, false)
}

// CheckDirectAccess replaces only the immutable mapping check with the live
// node decision. Authentication and sandbox-specific grants still apply.
func (r *Request) CheckDirectAccess(i *core.Instance, publicAppPorts []int, allowed bool) *Error {
	return r.checkAccess(i, publicAppPorts, true, allowed && validSandboxHTTPPort(r.GuestPort))
}

func (r *Request) checkAccess(i *core.Instance, publicAppPorts []int, direct, allowed bool) *Error {
	if i.ID != r.ID {
		return invalidCredentials()
	}
	var authorized bool
	switch {
	case r.TrafficToken != "":
		// The application credential is never an envd, cookie, or TCP
		// credential. A separately supplied master token must also match.
		authorized = r.tcp == nil && r.tcpSNI == nil && validSandboxHTTPPort(r.GuestPort) &&
			!r.BootstrapPortCookie && !r.CookieToken && i.AccessToken != "" &&
			MatchToken(DeriveTrafficAccessToken(i.AccessToken, i.ID), r.TrafficToken) &&
			(r.Token == "" || MatchToken(i.AccessToken, r.Token))
	case r.BootstrapPortCookie || r.CookieToken:
		authorized = r.tcp == nil && validSandboxHTTPPort(r.GuestPort) &&
			strings.HasPrefix(r.Token, "v2_") && VerifyScopedPortToken(i.AccessToken, r.Token, r.ID, r.GuestPort, time.Now()) == nil
	case r.tcpSNI != nil:
		auth := *r.tcpSNI
		authorized = r.tcp != nil && r.Token == "" && auth.SandboxID == i.ID && int(auth.Port) == r.GuestPort &&
			VerifyTCPSNI(i.AccessToken, auth, time.Now()) == nil
	case r.Token != "":
		authorized = MatchToken(i.AccessToken, r.Token)
		if !authorized && r.tcp == nil && validSandboxHTTPPort(r.GuestPort) && strings.HasPrefix(r.Token, "v2_") {
			authorized = VerifyScopedPortToken(i.AccessToken, r.Token, r.ID, r.GuestPort, time.Now()) == nil
		}
	case r.SignedFile != nil:
		authorized = r.GuestPort == core.EnvdPort && VerifySignedFile(i.AccessToken, *r.SignedFile, time.Now())
	case r.PublicApp && validSandboxHTTPPort(r.GuestPort):
		_, authorized = slices.BinarySearch(publicAppPorts, r.GuestPort)
	}
	if !authorized || r.tcp != nil && r.Token == "" && r.tcpSNI == nil {
		return invalidCredentials()
	}
	if !direct {
		allowed = i.HasGuestPort(r.GuestPort)
	}
	if !allowed {
		return &Error{Status: http.StatusForbidden, Message: "sandbox port is not exposed"}
	}
	if r.tcp != nil {
		// The execution mapping establishes a route, not a TCP grant.
		return r.tcp.authorize(i, r.GuestPort)
	}
	if validSandboxHTTPPort(r.GuestPort) && !allowsSandboxHTTPPort(i, r.GuestPort, direct) {
		return &Error{Status: http.StatusForbidden, Message: "sandbox port is not exposed"}
	}
	return nil
}

type InspectOptions struct {
	SandboxDomain            string
	PublicAppPorts           []int // Sorted, excluding envd.
	AllowedWebSocketOrigins  []string
	AllowPublicAppHeader     bool // Only for the authenticated node relay protocol and its pinned client.
	Now                      func() time.Time
	AllowScopedPortCookie    bool   `json:"allowScopedPortCookie,omitempty"`
	ScopedPortCookieSameSite string `json:"scopedPortCookieSameSite,omitempty"`
	ScopedPortCookieInsecure bool   `json:"-"`
}

func invalidCredentials() *Error {
	return &Error{Status: http.StatusUnauthorized, Message: "invalid sandbox credentials"}
}

type Error struct {
	Status    int
	Message   string
	ErrorCode string
}

func (e *Error) Error() string { return e.Message }

func (e *Error) IsTerminalFailure() bool {
	return e.Status == http.StatusGone && e.ErrorCode != ""
}

type nativeEnvdRouteKey struct{}

// WithNativeEnvdRoute marks a validated native envd route for target lookup.
func WithNativeEnvdRoute(ctx context.Context) context.Context {
	return context.WithValue(ctx, nativeEnvdRouteKey{}, true)
}

func IsNativeEnvdRoute(ctx context.Context) bool {
	v, _ := ctx.Value(nativeEnvdRouteKey{}).(bool)
	return v
}

type envdHealthProbeKey struct{}

// WithEnvdHealthProbe marks a context as an E2B envd GET /health liveness probe
// so authenticated non-running sandboxes return 502 (matching E2B isRunning()).
func WithEnvdHealthProbe(ctx context.Context) context.Context {
	return context.WithValue(ctx, envdHealthProbeKey{}, true)
}

// IsEnvdHealthProbe reports whether ctx carries WithEnvdHealthProbe.
func IsEnvdHealthProbe(ctx context.Context) bool {
	v, _ := ctx.Value(envdHealthProbeKey{}).(bool)
	return v
}

// HasSelection detects guest dispatch even when a selector is empty or invalid.
func HasSelection(r *http.Request) bool {
	if _, ok := r.Header["E2b-Sandbox-Id"]; ok {
		return true
	}
	if _, ok := r.Header["E2b-Sandbox-Port"]; ok {
		return true
	}
	if _, ok := r.Header["X-Access-Token"]; ok {
		return true
	}
	if _, ok := r.Header[HeaderTrafficAccessToken]; ok {
		return true
	}
	for key := range r.Header {
		if strings.EqualFold(key, "E2b-Sandbox-Id") || strings.EqualFold(key, "E2b-Sandbox-Port") ||
			strings.EqualFold(key, "X-Access-Token") || strings.EqualFold(key, HeaderTrafficAccessToken) {
			return true
		}
	}
	return false
}

// StripPrivateHeaders also reserves the platform namespaces for future wire
// fields. A client cannot introduce private metadata via an unknown header.
func StripPrivateHeaders(h http.Header, known []string) {
	for _, key := range known {
		delete(h, key)
	}
	for key := range h {
		if len(key) >= len("X-CellGlen-") && strings.EqualFold(key[:len("X-CellGlen-")], "X-CellGlen-") ||
			len(key) >= len("E2b-Sandbox-") && strings.EqualFold(key[:len("E2b-Sandbox-")], "E2b-Sandbox-") ||
			key != "X-Access-Token" && strings.EqualFold(key, "X-Access-Token") ||
			strings.EqualFold(key, HeaderTrafficAccessToken) || strings.EqualFold(key, "X-API-KEY") {
			delete(h, key)
		}
	}
}

// ValidatedRequest carries a successful inspection, not execution authority.
// Request returns a copy so changes cannot affect the outbound binding.
type ValidatedRequest struct {
	req      Request
	verified bool
}

func (v ValidatedRequest) Request() Request { return v.req }

// Inspect accepts an original escaped guest path, or an escaped suffix after a
// node's fixed relay prefix. The caller separately checks current owner/state.
func Inspect(r *http.Request, escapedPath string) (Request, *Error) {
	v, err := InspectValidated(r, escapedPath)
	return v.Request(), err
}

// InspectValidated retains proof of inspection for the gateway's outbound request.
func InspectValidated(r *http.Request, escapedPath string) (ValidatedRequest, *Error) {
	return InspectValidatedWithOptions(r, escapedPath, InspectOptions{})
}

func InspectWithOptions(r *http.Request, escapedPath string, opts InspectOptions) (Request, *Error) {
	if IsTCPTunnelUpgrade(r) {
		if r.Context().Value(portCookieAuthKey{}) != nil {
			return Request{}, invalidCredentials()
		}
		// The pinned data client strips all private headers before installing
		// its selectors. Restore only the version already checked at ingress.
		if s, ok := r.Context().Value(streamIOKey{}).(*streamIO); ok && s.tcp != nil {
			r.Header.Set(HeaderTCPTunnelVersion, TCPTunnelProtocolVersion)
		}
		if opts.AllowPublicAppHeader {
			if problem := pinRelayTCPSNI(r); problem != nil {
				return Request{}, problem
			}
		}
		v, err := InspectTCPTunnel(r, opts.SandboxDomain)
		selected := v.Request()
		if auth, ok := TCPSNIAuthFromContext(r.Context()); ok && err == nil {
			selected.tcpSNI = &auth
		}
		return selected, err
	}
	v, err := inspectValidated(r, escapedPath, opts, opts.AllowPublicAppHeader)
	if err == nil && v.req.WebSocket && v.req.webSocketOrigin != "" {
		bindRelayWebSocketOrigin(r, &v.req, opts.AllowPublicAppHeader)
	}
	return v.Request(), err
}

func InspectValidatedWithOptions(r *http.Request, escapedPath string, opts InspectOptions) (ValidatedRequest, *Error) {
	return inspectValidated(r, escapedPath, opts, false)
}

func inspectValidated(r *http.Request, escapedPath string, opts InspectOptions, relay bool) (ValidatedRequest, *Error) {
	ids, hasID := r.Header["E2b-Sandbox-Id"]
	ports, hasPort := r.Header["E2b-Sandbox-Port"]
	token, hasToken := strictHeader(r.Header, "X-Access-Token")
	trafficToken, hasTrafficToken := strictHeader(r.Header, HeaderTrafficAccessToken)
	req := Request{ID: singleHeader(ids), Token: token, TrafficToken: trafficToken, GuestPort: parseStrictPort(singleHeader(ports))}
	var appHost bool
	if opts.SandboxDomain != "" {
		if port, id, ok := ParseSandboxHost(r.Host, opts.SandboxDomain); ok {
			appHost = validSandboxHTTPPort(port)
			if !hasID {
				req.ID = id
			} else if req.ID != id {
				req.ID = "" // Fail closed, including on empty/duplicate selectors.
			}
			if !hasPort {
				req.GuestPort = port
			} else if req.GuestPort != port {
				req.GuestPort = 0
			}
		}
	}
	if relay {
		req.pinPortCookieAuth(r.Context())
	} else if opts.AllowScopedPortCookie && appHost {
		req.BootstrapPortCookie = escapedPath == PortCookieBootstrapPath
		if req.BootstrapPortCookie {
			if hasTrafficToken {
				return ValidatedRequest{}, invalidCredentials()
			}
			if r.Method != http.MethodGet && r.Method != http.MethodPost {
				return ValidatedRequest{}, &Error{Status: http.StatusMethodNotAllowed, Message: "method not allowed for sandbox authentication"}
			}
			if !hasToken {
				var problem *Error
				req.Token, problem = bootstrapFormToken(r)
				if problem != nil {
					return ValidatedRequest{}, problem
				}
			}
		} else if !hasToken && !hasTrafficToken {
			if c, _ := r.Cookie(opts.portCookieName()); c != nil && c.Value != "" {
				req.Token, req.CookieToken = c.Value, true
			}
		}
	}
	if !relay && req.CookieToken && !allowPortCookieOrigin(r) {
		return ValidatedRequest{}, &Error{Status: http.StatusForbidden, Message: "sandbox authentication cookie requires a same-origin request"}
	}
	req, err := inspect(r, req, escapedPath, opts, hasToken, hasTrafficToken, relay)
	if err == nil && (req.BootstrapPortCookie || req.CookieToken) &&
		opts.ScopedPortCookieSameSite == "none" && (opts.ScopedPortCookieInsecure || r.TLS == nil) {
		return ValidatedRequest{}, &Error{Status: http.StatusForbidden, Message: "sandbox authentication cookie requires secure TLS"}
	}
	return ValidatedRequest{req: req, verified: err == nil}, err
}

// Compare with the public authority before the gateway rewrites the relay host.
func allowPortCookieOrigin(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if origin, present := strictHeader(r.Header, "Origin"); present {
		return origin != "" && !connectionHasToken(r.Header, "Origin") &&
			ValidateWebSocketOriginWithDomain(origin, nil, r.Host, "", ingressScheme(r)) == nil
	}
	site, _ := strictHeader(r.Header, "Sec-Fetch-Site")
	return site == "same-origin" || site == "none"
}

// InspectWithTarget uses the transport's pinned selectors instead of headers.
func InspectWithTarget(r *http.Request, id, token string, guestPort int, escapedPath string) (Request, *Error) {
	return InspectWithTargetOptions(r, id, token, guestPort, escapedPath, InspectOptions{})
}

func InspectWithTargetOptions(r *http.Request, id, token string, guestPort int, escapedPath string, opts InspectOptions) (Request, *Error) {
	ctx := r.Context()
	trafficToken := TrafficTokenFromContext(ctx)
	headerToken, hasTrafficHeader := strictHeader(r.Header, HeaderTrafficAccessToken)
	if hasTrafficHeader && !MatchToken(trafficToken, headerToken) {
		return Request{}, invalidCredentials()
	}
	if s, ok := ctx.Value(streamIOKey{}).(*streamIO); ok && s.tcp != nil {
		if trafficToken != "" {
			return Request{}, invalidCredentials()
		}
		// Only the local transport knows the resolved guest origin. It checks
		// this address again under the same lock as lease registration.
		s.tcp.target = r.URL
		return TargetSelection(ctx, id, token, guestPort), nil
	}
	headerAccessToken, hasToken := strictHeader(r.Header, "X-Access-Token")
	if trafficToken != "" && hasToken && !MatchToken(token, headerAccessToken) {
		return Request{}, invalidCredentials()
	}
	req := Request{ID: id, Token: token, TrafficToken: trafficToken, GuestPort: guestPort}
	req.pinPortCookieAuth(ctx)
	return inspect(r, req, escapedPath, opts, hasToken, trafficToken != "", false)
}

func inspect(r *http.Request, req Request, escapedPath string, opts InspectOptions, hasToken, hasTrafficToken, relay bool) (Request, *Error) {
	if hasTrafficToken && (req.TrafficToken == "" || strings.ContainsAny(req.TrafficToken, ", \t\r\n\x00") ||
		req.GuestPort == core.EnvdPort || req.BootstrapPortCookie || req.CookieToken ||
		IsTCPTunnelUpgrade(r) || connectionHasToken(r.Header, HeaderTrafficAccessToken) || hasToken && req.Token == "") {
		return Request{}, invalidCredentials()
	}
	req.WebSocket = HasUpgradeIntent(r)
	if (req.BootstrapPortCookie || req.CookieToken) && !strings.HasPrefix(req.Token, "v2_") {
		return Request{}, invalidCredentials()
	}
	if req.BootstrapPortCookie && (escapedPath != PortCookieBootstrapPath || req.WebSocket ||
		r.Method != http.MethodGet && r.Method != http.MethodPost) {
		return Request{}, &Error{Status: http.StatusForbidden, Message: "invalid sandbox authentication request"}
	}
	if r.Method == http.MethodConnect || req.WebSocket && (req.GuestPort == core.EnvdPort || !inspectWebSocketUpgrade(r, &req, opts, relay)) {
		return Request{}, &Error{Status: http.StatusForbidden, Message: "sandbox tunnels and upgrades are not exposed"}
	}
	if !isValidIdentifier(req.ID) {
		return Request{}, invalidCredentials()
	}
	if req.GuestPort != core.EnvdPort && !validSandboxHTTPPort(req.GuestPort) {
		return Request{}, &Error{Status: http.StatusForbidden, Message: "sandbox port is not exposed"}
	}
	if req.Token == "" && !hasTrafficToken {
		// Presence pins token authentication, even for empty or repeated
		// headers. Never downgrade bad credentials to a weaker mechanism.
		if hasToken {
			return Request{}, invalidCredentials()
		}
		if req.GuestPort != core.EnvdPort {
			_, optedIn := slices.BinarySearch(opts.PublicAppPorts, req.GuestPort)
			if !optedIn && !(opts.AllowPublicAppHeader && singleHeader(r.Header.Values("X-CellGlen-Public-App")) == "1") {
				return Request{}, invalidCredentials()
			}
			req.PublicApp = true
		} else if r.URL == nil || r.URL.RawQuery == "" {
			return Request{}, invalidCredentials()
		}
	}
	if req.GuestPort != core.EnvdPort {
		pathname, err := url.PathUnescape(escapedPath)
		if err != nil || !strings.HasPrefix(pathname, "/") {
			return Request{}, &Error{Status: http.StatusBadRequest, Message: "invalid application path"}
		}
		req.Path, req.RawPath = pathname, escapedPath
		return req, nil
	}
	pathname, err := normalizedPath(escapedPath)
	if req.Token == "" {
		if err != nil || pathname != "/files" {
			return Request{}, invalidCredentials()
		}
		now := opts.Now
		if now == nil {
			now = time.Now
		}
		auth, problem := ParseSignedFileQuery(r.Method, r.URL.RawQuery, now())
		if problem != nil {
			return Request{}, problem
		}
		req.SignedFile = &auth
	}
	if err != nil || !dataRoute(r.Method, pathname) {
		return Request{}, &Error{Status: http.StatusForbidden, Message: "route is not exposed by the sandbox data plane"}
	}
	if values := r.Header["Authorization"]; len(values) > 0 {
		username, password, valid := r.BasicAuth()
		if len(values) != 1 || !valid || password != "" || username == "" || len(username) > 128 || strings.ContainsAny(username, "\r\n\x00") {
			return Request{}, &Error{Status: http.StatusBadRequest, Message: "invalid guest user selection"}
		}
		// envd uses Basic auth as a fallback when the URL omits username.
		// Do not allow an unsigned header to select another filesystem user.
		if req.SignedFile != nil && username != req.SignedFile.Username {
			return Request{}, invalidCredentials()
		}
	}
	req.Path = pathname
	return req, nil
}

type outboundBindingKey struct{}

// OutboundBinding belongs to one gateway rewrite. ReverseProxy adds tracing
// with WithContext after Rewrite, preserving the cloned URL but not the request.
type OutboundBinding struct {
	req      Request
	method   string
	boundURL *url.URL
	verified bool
	appRelay bool
}

func NewOutboundBinding(v ValidatedRequest) OutboundBinding {
	return OutboundBinding{req: v.req, verified: v.verified}
}

// Request returns the inspected selection without a second copy in proxy state.
func (b *OutboundBinding) Request() Request { return b.req }

func (b *OutboundBinding) Bind(out *http.Request) {
	if b.verified && out != nil && out.URL != nil && out.URL.Path == b.req.Path && out.URL.RawPath == b.req.RawPath {
		b.method, b.boundURL, b.appRelay = out.Method, out.URL, false
	}
}

// BindAppRelay pins the gateway's rewritten request with its private relay
// path. It carries metadata, not the final guest URL required by Bind.
func (b *OutboundBinding) BindAppRelay(out *http.Request) {
	if b.verified && out != nil && out.URL != nil && b.req.GuestPort != core.EnvdPort && !b.req.IsTCPTunnel() {
		b.method, b.boundURL, b.appRelay = out.Method, out.URL, true
	}
}

// HasValidatedAppForwarding reports that this request passed the gateway's
// ingress inspection and rewrite for the same sandbox application.
func HasValidatedAppForwarding(r *http.Request, id string, guestPort int) bool {
	b, _ := r.Context().Value(outboundBindingKey{}).(*OutboundBinding)
	return b != nil && b.verified && b.boundURL != nil && b.boundURL == r.URL && b.method == r.Method &&
		b.req.ID == id && b.req.GuestPort == guestPort && guestPort != core.EnvdPort && !b.req.IsTCPTunnel()
}

func (b *OutboundBinding) ContextValue(key any) (any, bool) {
	if key == (outboundBindingKey{}) && b.verified {
		return b, true
	}
	return nil, false
}

// MatchValidatedOutbound only reuses inspection for the bound, rewritten URL.
// The local transport must still check the origin and authorize the live grant.
func MatchValidatedOutbound(r *http.Request, id, token string, guestPort int) (Request, bool) {
	b, _ := r.Context().Value(outboundBindingKey{}).(*OutboundBinding)
	if b != nil && b.verified && !b.appRelay && b.boundURL != nil && b.boundURL == r.URL &&
		b.method == r.Method && r.URL.Path == b.req.Path && r.URL.RawPath == b.req.RawPath &&
		b.req.ID == id && b.req.GuestPort == guestPort &&
		(MatchToken(token, b.req.Token) || token == "" && b.req.Token == "" && b.req.TrafficToken != "") &&
		b.req.TrafficToken == TrafficTokenFromContext(r.Context()) &&
		!b.req.WebSocket && b.req.SignedFile == nil && !b.req.PublicApp && len(r.Header["Upgrade"]) == 0 && !connectionUpgrade(r.Header) {
		if _, hasTrafficHeader := strictHeader(r.Header, HeaderTrafficAccessToken); !hasTrafficHeader {
			return b.req, true
		}
	}
	return Request{}, false
}

// DeriveTrafficAccessToken derives the stable application credential for a
// sandbox without using the master token itself on the application data plane.
func DeriveTrafficAccessToken(accessToken, sandboxID string) string {
	mac := hmac.New(sha256.New, []byte(accessToken))
	mac.Write([]byte("cellglen-traffic-v1:" + sandboxID))
	return hex.EncodeToString(mac.Sum(nil))
}

func MatchToken(expected, provided string) bool {
	return expected != "" && len(provided) == len(expected) && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func normalizedPath(value string) (string, error) {
	for range 8 {
		decoded, err := url.PathUnescape(value)
		if err != nil {
			return "", err
		}
		if decoded == value {
			if strings.ContainsAny(value, "\\\x00") {
				return "", errors.New("invalid path")
			}
			if len(value) > 0 && value[0] == '/' && (len(value) == 1 || value[1] != '/') {
				return path.Clean(value), nil
			}
			return path.Clean("/" + strings.TrimLeft(value, "/")), nil
		}
		value = decoded
	}
	return "", errors.New("excessively encoded path")
}

// IsNativeEnvdPath distinguishes the native contract from the E2B routes.
// Call only with a validated envd path.
func IsNativeEnvdPath(pathname string) bool {
	switch pathname {
	case "/exec", "/pty", "/pty/attach", "/pty/input", "/pty/resize":
		return true
	default:
		return false
	}
}

func dataRoute(method, pathname string) bool {
	// Host-only credential broker CA management endpoints are never exposed on
	// the public sandbox data plane.
	if pathname == "/broker" || strings.HasPrefix(pathname, "/broker/") {
		return false
	}
	switch pathname {
	case "/health", "/envs", "/metrics":
		return method == http.MethodGet
	case "/files":
		return method == http.MethodGet || method == http.MethodPost
	case "/files/compose":
		return method == http.MethodPost
	case "/pty":
		return method == http.MethodGet || method == http.MethodPost || method == http.MethodDelete
	case "/pty/attach":
		return method == http.MethodGet
	}
	if method != http.MethodPost {
		return false
	}
	if IsNativeEnvdPath(pathname) {
		return true
	}
	methodName, ok := strings.CutPrefix(pathname, "/process.Process/")
	if !ok {
		methodName, ok = strings.CutPrefix(pathname, "/filesystem.Filesystem/")
	}
	return ok && methodName != "" && !strings.ContainsAny(methodName, "/%")
}

// A noncanonical map key cannot come from net/http. Reject it rather than
// silently ignoring a present or ambiguous security-sensitive header.
func strictHeader(h http.Header, canonical string) (string, bool) {
	for key := range h {
		if key != canonical && strings.EqualFold(key, canonical) {
			return "", true
		}
	}
	values, present := h[canonical]
	return singleHeader(values), present
}

func singleHeader(values []string) string {
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func isValidIdentifier(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if i == 0 || c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// Zero is outside the port range and denotes an invalid selector.
func parseStrictPort(port string) int {
	if len(port) == 0 || len(port) > 5 || port[0] == '0' {
		return 0
	}
	n := 0
	for i := range len(port) {
		digit := port[i] - '0'
		if digit > 9 {
			return 0
		}
		n = n*10 + int(digit)
	}
	if n > 65535 {
		return 0
	}
	return n
}
