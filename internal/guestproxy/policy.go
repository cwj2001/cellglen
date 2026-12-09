// Package guestproxy validates sandbox data-plane selectors and the restricted
// envd request contract. Current node bindings, not selectors, authorize targets.
package guestproxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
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

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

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
	for key := range r.Header {
		if strings.EqualFold(key, "E2b-Sandbox-Id") || strings.EqualFold(key, "E2b-Sandbox-Port") || strings.EqualFold(key, "X-Access-Token") {
			return true
		}
	}
	return false
}

// Inspect accepts an original escaped guest path, or an escaped suffix after a
// node's fixed relay prefix. The caller separately checks current owner/state.
func Inspect(r *http.Request, escapedPath string) (Request, *Error) {
	if r.Method == http.MethodConnect || len(r.Header.Values("Upgrade")) != 0 {
		return Request{}, &Error{http.StatusForbidden, "sandbox tunnels and upgrades are not exposed"}
	}
	for _, value := range r.Header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return Request{}, &Error{http.StatusForbidden, "sandbox tunnels and upgrades are not exposed"}
			}
		}
	}
	id, ok := singleHeader(r, "E2b-Sandbox-Id")
	if !ok || !identifier.MatchString(id) {
		return Request{}, &Error{http.StatusUnauthorized, "invalid sandbox credentials"}
	}
	port, ok := singleHeader(r, "E2b-Sandbox-Port")
	guestPort, err := strconv.Atoi(port)
	if !ok || err != nil || guestPort < 1 || guestPort > 65535 || strconv.Itoa(guestPort) != port {
		return Request{}, &Error{http.StatusForbidden, "sandbox port is not exposed"}
	}
	token, ok := singleHeader(r, "X-Access-Token")
	if !ok {
		return Request{}, &Error{http.StatusUnauthorized, "invalid sandbox credentials"}
	}
	if guestPort != core.EnvdPort {
		pathname, err := url.PathUnescape(escapedPath)
		if err != nil || !strings.HasPrefix(pathname, "/") {
			return Request{}, &Error{http.StatusBadRequest, "invalid application path"}
		}
		return Request{ID: id, Token: token, GuestPort: guestPort, Path: pathname, RawPath: escapedPath}, nil
	}
	pathname, err := normalizedPath(escapedPath)
	if err != nil || !dataRoute(r.Method, pathname) {
		return Request{}, &Error{http.StatusForbidden, "route is not exposed by the sandbox data plane"}
	}
	if values := r.Header.Values("Authorization"); len(values) > 0 {
		username, password, valid := r.BasicAuth()
		if len(values) != 1 || !valid || password != "" || username == "" || len(username) > 128 || strings.ContainsAny(username, "\r\n\x00") {
			return Request{}, &Error{http.StatusBadRequest, "invalid guest user selection"}
		}
	}
	return Request{ID: id, Token: token, GuestPort: guestPort, Path: pathname}, nil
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
	for _, prefix := range []string{"/process.Process/", "/filesystem.Filesystem/"} {
		if strings.HasPrefix(pathname, prefix) {
			methodName := strings.TrimPrefix(pathname, prefix)
			return methodName != "" && !strings.ContainsAny(methodName, "/%")
		}
	}
	return false
}

func singleHeader(r *http.Request, key string) (string, bool) {
	values := r.Header.Values(key)
	if len(values) != 1 || values[0] == "" {
		return "", false
	}
	return values[0], true
}
