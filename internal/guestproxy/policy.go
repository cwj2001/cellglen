// Package guestproxy validates sandbox data-plane selectors and the restricted
// envd request contract. Current node bindings, not selectors, authorize targets.
package guestproxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
)

type Request struct {
	ID        string
	Token     string
	GuestPort int
	Path      string
	RawPath   string
}

type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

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
	for key := range r.Header {
		if strings.EqualFold(key, "E2b-Sandbox-Id") || strings.EqualFold(key, "E2b-Sandbox-Port") || strings.EqualFold(key, "X-Access-Token") {
			return true
		}
	}
	return false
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
	req, err := inspect(r, Request{
		ID:        singleHeader(r.Header["E2b-Sandbox-Id"]),
		Token:     singleHeader(r.Header["X-Access-Token"]),
		GuestPort: parseStrictPort(singleHeader(r.Header["E2b-Sandbox-Port"])),
	}, escapedPath)
	return ValidatedRequest{req: req, verified: err == nil}, err
}

// InspectWithTarget uses the transport's pinned selectors instead of headers.
func InspectWithTarget(r *http.Request, id, token string, guestPort int, escapedPath string) (Request, *Error) {
	return inspect(r, Request{ID: id, Token: token, GuestPort: guestPort}, escapedPath)
}

func inspect(r *http.Request, req Request, escapedPath string) (Request, *Error) {
	if r.Method == http.MethodConnect || len(r.Header["Upgrade"]) != 0 {
		return Request{}, &Error{http.StatusForbidden, "sandbox tunnels and upgrades are not exposed"}
	}
	for _, value := range r.Header["Connection"] {
		for {
			token, rest, more := strings.Cut(value, ",")
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return Request{}, &Error{http.StatusForbidden, "sandbox tunnels and upgrades are not exposed"}
			}
			if !more {
				break
			}
			value = rest
		}
	}
	if !isValidIdentifier(req.ID) {
		return Request{}, &Error{http.StatusUnauthorized, "invalid sandbox credentials"}
	}
	if req.GuestPort < 1 || req.GuestPort > 65535 {
		return Request{}, &Error{http.StatusForbidden, "sandbox port is not exposed"}
	}
	if req.Token == "" {
		return Request{}, &Error{http.StatusUnauthorized, "invalid sandbox credentials"}
	}
	if req.GuestPort != core.EnvdPort {
		pathname, err := url.PathUnescape(escapedPath)
		if err != nil || !strings.HasPrefix(pathname, "/") {
			return Request{}, &Error{http.StatusBadRequest, "invalid application path"}
		}
		req.Path, req.RawPath = pathname, escapedPath
		return req, nil
	}
	pathname, err := normalizedPath(escapedPath)
	if err != nil || !dataRoute(r.Method, pathname) {
		return Request{}, &Error{http.StatusForbidden, "route is not exposed by the sandbox data plane"}
	}
	if values := r.Header["Authorization"]; len(values) > 0 {
		username, password, valid := r.BasicAuth()
		if len(values) != 1 || !valid || password != "" || username == "" || len(username) > 128 || strings.ContainsAny(username, "\r\n\x00") {
			return Request{}, &Error{http.StatusBadRequest, "invalid guest user selection"}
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
}

func NewOutboundBinding(v ValidatedRequest) OutboundBinding {
	return OutboundBinding{req: v.req, verified: v.verified}
}

func (b *OutboundBinding) Bind(out *http.Request) {
	if b.verified && out != nil && out.URL != nil && out.URL.Path == b.req.Path && out.URL.RawPath == b.req.RawPath {
		b.method = out.Method
		b.boundURL = out.URL
	}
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
	if b != nil && b.verified && b.boundURL != nil && b.boundURL == r.URL &&
		b.method == r.Method && r.URL.Path == b.req.Path && r.URL.RawPath == b.req.RawPath &&
		b.req.ID == id && b.req.GuestPort == guestPort && MatchToken(token, b.req.Token) &&
		len(r.Header["Upgrade"]) == 0 {
		return b.req, true
	}
	return Request{}, false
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
	}
	if method != http.MethodPost {
		return false
	}
	methodName, ok := strings.CutPrefix(pathname, "/process.Process/")
	if !ok {
		methodName, ok = strings.CutPrefix(pathname, "/filesystem.Filesystem/")
	}
	return ok && methodName != "" && !strings.ContainsAny(methodName, "/%")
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
