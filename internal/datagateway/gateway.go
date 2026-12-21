package datagateway

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

// Gateway owns only data transports and a snapshot of the node directory. New
// does not contact any node, controller or database; authorization is always live.
type Gateway struct {
	listen        string
	tls           *tls.Config
	handler       http.Handler
	clientConfig  nodeagent.DataClientConfig
	staticPins    []Node
	directoryMu   sync.Mutex
	directory     atomic.Pointer[nodeDirectory]
	revokeTunnels context.CancelFunc
}

func New(cfg Config) (*Gateway, error) {
	initial, err := normalizeGatewayConfig(&cfg)
	if err != nil {
		return nil, err
	}
	tc, err := publicTLS(cfg)
	if err != nil {
		return nil, err
	}
	g := &Gateway{
		listen: cfg.Listen, tls: tc,
		clientConfig: nodeagent.DataClientConfig{
			ClusterID: cfg.ClusterID, GatewayIdentity: cfg.GatewayIdentity, Generation: 1, TLS: cfg.TLS,
		},
	}
	if cfg.NodeRegistry != nil && cfg.NodeRegistry.Enabled {
		g.staticPins = slices.Clone(cfg.Nodes)
		if len(initial) == 0 {
			// An empty directory must not bypass startup validation of mTLS.
			if _, err := nodeagent.ClientTLS(cfg.TLS, cfg.GatewayIdentity); err != nil {
				return nil, err
			}
		}
	}
	if err := g.installNodes(nil, initial); err != nil {
		return nil, err
	}
	data := NewHandlerWithOptions(g.resolve, HandlerOptions{
		SandboxDomain: cfg.SandboxDomain, PublicAppPorts: cfg.PublicAppPorts,
		MaxConcurrentTCPTunnels: cfg.MaxConcurrentTCPTunnels,
	})
	data.tunnelCtx, g.revokeTunnels = context.WithCancel(context.Background())
	g.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if guestproxy.HasSelection(r) || guestproxy.HasHostSelection(r, data.sandboxDomain) || guestproxy.IsTCPTunnelUpgrade(r) {
			data.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodGet && r.URL.EscapedPath() == "/healthz" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		data.ServeHTTP(w, r)
	})
	return g, nil
}

func (g *Gateway) resolve(id string) (DataTarget, error) {
	if tag, managed := core.ExecutionIDTag(id); managed {
		if client := g.currentNodes()[tag].client; client != nil {
			return client, nil
		}
	}
	return nil, nodeagent.ErrNotFound
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) { g.handler.ServeHTTP(w, r) }

// Close releases outbound idle connections; the caller closes the public HTTP
// server first so active streams receive normal shutdown/cancellation semantics.
func (g *Gateway) Close() error {
	g.directoryMu.Lock()
	defer g.directoryMu.Unlock()
	if current := g.directory.Swap(nil); current != nil {
		g.revokeTunnels()
		current.closeExcept(nil)
	}
	return nil
}

// Serve binds the configured public HTTPS listener and drains on cancellation.
// No write/response timeout is imposed on streaming guest requests.
func (g *Gateway) Serve(ctx context.Context) error {
	defer g.Close()
	listener, err := net.Listen("tcp", g.listen)
	if err != nil {
		return errors.New("cannot bind gateway listener")
	}
	return g.ServeListener(ctx, listener)
}

// ServeListener takes ownership of listener, including on shutdown failure.
func (g *Gateway) ServeListener(ctx context.Context, listener net.Listener) error {
	defer g.Close()
	defer listener.Close()
	server := &http.Server{Handler: g, TLSConfig: g.tls.Clone(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 32 << 10}
	defer server.Close()
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return errors.New("gateway listener stopped")
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if server.Shutdown(shutdownCtx) != nil {
			server.Close()
			return errors.New("gateway shutdown interrupted active requests")
		}
		return nil
	}
}
