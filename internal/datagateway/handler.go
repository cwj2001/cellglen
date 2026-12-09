// Package datagateway serves the sandbox HTTP data plane. Routing is a
// locator, not authorization: the execution node checks every request.
package datagateway

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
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

// NewHandler is shared by the standalone gateway and colocated controller.
// It preserves guest response headers (including CORS) and streams directly;
// there is no response buffering, lifecycle timeout, or management fallback.
func NewHandler(resolve Resolver) Handler { return Handler{resolve: resolve} }

type Handler struct{ resolve Resolver }

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	selection, policyErr := guestproxy.Inspect(r, r.URL.EscapedPath())
	if policyErr != nil {
		reject(w, policyErr.Status, policyErr.Message)
		return
	}
	node, err := h.resolve(selection.ID)
	if err != nil {
		reject(w, http.StatusUnauthorized, "invalid sandbox credentials")
		return
	}
	if err := guestproxy.EnableFullDuplex(w, r); err != nil {
		reject(w, http.StatusServiceUnavailable, "sandbox transport unavailable")
		return
	}
	r, finishStream := guestproxy.BindStreamIO(w, r)
	defer finishStream()
	targetCtx := r.Context()
	if r.Method == http.MethodGet && selection.GuestPort == core.EnvdPort && selection.Path == "/health" {
		targetCtx = guestproxy.WithEnvdHealthProbe(targetCtx)
	}
	target, transport, err := node.DataTarget(targetCtx, selection.ID, selection.Token, selection.GuestPort)
	if err != nil {
		guestproxy.PrepareStreamResponse(r.Context(), w, nil)
		targetError(w, err)
		return
	}
	prefix := target.Path
	rawPrefix := target.EscapedPath()
	proxy := httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(&target)
			request.Out.URL.Path = prefix + selection.Path
			request.Out.URL.RawPath = ""
			if selection.RawPath != "" {
				request.Out.URL.RawPath = rawPrefix + selection.RawPath
			}
			request.Out.URL.RawQuery = request.In.URL.RawQuery
			request.Out.URL.ForceQuery = request.In.URL.ForceQuery
			request.Out.Host = target.Host
			for _, header := range []string{"X-API-KEY", nodeagent.HeaderNodeID, nodeagent.HeaderIncarnation, nodeagent.HeaderGeneration, nodeagent.HeaderClusterID} {
				request.Out.Header.Del(header)
			}
			request.Out.Header.Set("X-Access-Token", selection.Token)
			guestproxy.PrepareStreamRequest(request.Out)
		},
		Transport: transport, BufferPool: &streamBuffers, FlushInterval: -1,
		ModifyResponse: func(response *http.Response) error {
			guestproxy.PrepareServiceUnavailableResponse(w, r, response)
			guestproxy.PrepareStreamResponse(r.Context(), w, response)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, request *http.Request, _ error) {
			if request.Context().Err() != nil {
				panic(http.ErrAbortHandler)
			}
			guestproxy.PrepareStreamResponse(request.Context(), w, nil)
			reject(w, http.StatusBadGateway, "sandbox transport unavailable; outcome unknown")
		},
	}
	proxy.ServeHTTP(w, r)
}

func reject(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"code": status, "message": message})
}

func targetError(w http.ResponseWriter, err error) {
	var policy *guestproxy.Error
	var execution *nodeagent.Error
	switch {
	case errors.As(err, &policy):
		reject(w, policy.Status, policy.Message)
	case errors.Is(err, nodeagent.ErrDenied):
		reject(w, 401, "invalid sandbox credentials")
	case errors.Is(err, nodeagent.ErrNotFound) || errors.As(err, &execution) && execution.Code == "expired":
		reject(w, 404, "sandbox not found")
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
