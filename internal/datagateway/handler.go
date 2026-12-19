// Package datagateway serves the sandbox HTTP data plane. Routing is a
// locator, not authorization: the execution node checks every request.
package datagateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"sync"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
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
	textproto.CanonicalMIMEHeaderKey(nodeagent.HeaderNodeID),
	textproto.CanonicalMIMEHeaderKey(nodeagent.HeaderIncarnation),
	textproto.CanonicalMIMEHeaderKey(nodeagent.HeaderGeneration),
	textproto.CanonicalMIMEHeaderKey(nodeagent.HeaderClusterID),
}

var sharedProxy = httputil.ReverseProxy{
	Rewrite:        rewriteProxyRequest,
	Transport:      proxyDispatchTransport{},
	BufferPool:     &streamBuffers,
	FlushInterval:  -1,
	ModifyResponse: modifyProxyResponse,
	ErrorHandler:   proxyErrorHandler,
}

type proxyStateKey struct{}

// Transport goroutines can retain the outbound context after ServeHTTP returns.
// Each request owns its state for that entire lifetime.
type proxyState struct {
	context.Context
	w         http.ResponseWriter
	in        *http.Request
	target    url.URL
	transport http.RoundTripper
	selection guestproxy.Request
	binding   guestproxy.OutboundBinding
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
func NewHandler(resolve Resolver) Handler { return Handler{resolve: resolve} }

type Handler struct{ resolve Resolver }

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	validated, policyErr := guestproxy.InspectValidated(r, r.URL.EscapedPath())
	if policyErr != nil {
		reject(w, policyErr.Status, policyErr.Message)
		return
	}
	selection := validated.Request()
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
	state := &proxyState{
		Context: r.Context(), w: w, in: r,
		target: target, transport: transport, selection: selection,
	}
	if target.Path == "" {
		state.binding = guestproxy.NewOutboundBinding(validated)
	}
	sharedProxy.ServeHTTP(w, r.WithContext(state))
}

func rewriteProxyRequest(request *httputil.ProxyRequest) {
	state := request.In.Context().Value(proxyStateKey{}).(*proxyState)
	target, selection := state.target, state.selection
	request.SetURL(&target)
	out := request.Out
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
	for _, key := range strippedGatewayHeaders[:] {
		delete(out.Header, key)
	}
	if cur := out.Header["X-Access-Token"]; len(cur) != 1 || cur[0] != selection.Token {
		out.Header["X-Access-Token"] = []string{selection.Token}
	}
	guestproxy.PrepareStreamRequest(out)
	if target.Path == "" {
		state.binding.Bind(out)
	}
}

type proxyDispatchTransport struct{}

func (proxyDispatchTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	state := r.Context().Value(proxyStateKey{}).(*proxyState)
	resp, err := state.transport.RoundTrip(r)
	if err == nil && resp != nil && resp.Request == nil {
		resp.Request = r
	}
	return resp, err
}

func modifyProxyResponse(response *http.Response) error {
	state := response.Request.Context().Value(proxyStateKey{}).(*proxyState)
	guestproxy.PrepareServiceUnavailableResponse(state.w, state.in, response)
	guestproxy.PrepareStreamResponse(state.in.Context(), state.w, response)
	return nil
}

func proxyErrorHandler(w http.ResponseWriter, request *http.Request, _ error) {
	if request.Context().Err() != nil {
		panic(http.ErrAbortHandler)
	}
	guestproxy.PrepareStreamResponse(request.Context(), w, nil)
	reject(w, http.StatusBadGateway, "sandbox transport unavailable; outcome unknown")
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
