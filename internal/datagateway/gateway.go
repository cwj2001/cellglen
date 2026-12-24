package datagateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
)

// Gateway owns only data transports and a snapshot of the node directory. New
// does not contact any node, controller or database; authorization is always live.
type Gateway struct {
	listen        string
	tls           *tls.Config
	publicCert    *core.CertReloader
	tcpListen     string
	tcpDomain     string
	tcpCert       *core.CertReloader
	data          Handler
	clientCert    *core.CertReloader
	handler       http.Handler
	clientConfig  nodeagent.DataClientConfig
	staticPins    []Node
	directoryMu   sync.Mutex
	directory     atomic.Pointer[nodeDirectory]
	dataRequests  atomic.Uint64
	revokeTunnels context.CancelFunc
}

func New(cfg Config) (*Gateway, error) {
	metricsKey, err := parseMetricsAPIKey(cfg.MetricsAPIKeySHA256)
	if err != nil {
		return nil, err
	}
	initial, err := normalizeGatewayConfig(&cfg)
	if err != nil {
		return nil, err
	}
	metricsTokenFile := cfg.MetricsTokenFile
	if metricsTokenFile != "" {
		if _, err := metricsTokenHash(metricsTokenFile); err != nil {
			return nil, err
		}
	}
	tc, public, err := publicTLS(cfg.PublicTLS)
	if err != nil {
		return nil, err
	}
	client, err := nodeagent.NewReloaderTLS(&cfg.TLS, cfg.GatewayIdentity, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return nil, err
	}
	g := &Gateway{
		listen: cfg.Listen, tls: tc, publicCert: public, clientCert: client,
		clientConfig: nodeagent.DataClientConfig{
			ClusterID: cfg.ClusterID, GatewayIdentity: cfg.GatewayIdentity, Generation: 1, TLS: cfg.TLS,
		},
	}
	if cfg.TCPTLSListen != "" {
		g.tcpListen, g.tcpDomain, g.tcpCert = cfg.TCPTLSListen, cfg.TCPDomain, public
		if cfg.TCPTLS != nil {
			g.tcpCert, err = core.NewServiceCertReloader(cfg.TCPTLS.CertFile, cfg.TCPTLS.KeyFile, nil)
			if err != nil {
				return nil, errors.New("invalid gateway TCP TLS identity")
			}
		}
	}
	if cfg.NodeRegistry != nil && cfg.NodeRegistry.Enabled {
		g.staticPins = slices.Clone(cfg.Nodes)
	}
	if err := g.installNodes(nil, initial); err != nil {
		return nil, err
	}
	data := NewHandlerWithOptions(g.resolve, HandlerOptions{
		SandboxDomain: cfg.SandboxDomain, PublicAppPorts: cfg.PublicAppPorts,
		AllowedWebSocketOrigins: cfg.AllowedWebSocketOrigins,
		MaxConcurrentTCPTunnels: cfg.MaxConcurrentTCPTunnels,
	})
	data.tunnelCtx, g.revokeTunnels = context.WithCancel(context.Background())
	if cfg.MetricsAPIKeySHA256 != "" || metricsTokenFile != "" {
		data.metrics = &GatewayMetrics{}
	}
	g.data = data
	g.handler = observability.TraceparentMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if guestproxy.HasSelection(r) || guestproxy.HasHostSelection(r, data.policy.SandboxDomain) || guestproxy.IsTCPTunnelUpgrade(r) {
			if metricsTokenFile != "" {
				g.dataRequests.Add(1)
			}
			data.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodGet {
			switch r.URL.EscapedPath() {
			case "/healthz":
				w.WriteHeader(http.StatusNoContent)
				return
			case "/livez":
				nodeagent.WriteProbe(w, r, map[string]bool{"process": true})
				return
			case "/readyz":
				nodeagent.WriteProbe(w, r, map[string]bool{"nodes": len(g.currentNodes()) > 0})
				return
			case "/metrics":
				if metricsTokenFile != "" {
					g.serveMetrics(w, r, metricsTokenFile)
					return
				}
				if data.metrics != nil {
					data.metrics.serveMetrics(w, r, &metricsKey)
					return
				}
			}
		}
		data.ServeHTTP(w, r)
	}), false)
	return g, nil
}

// WatchTLS refreshes the listener and all current and future node transports.
// One invalid pair does not prevent renewal of the other identity.
func (g *Gateway) WatchTLS(ctx context.Context, interval time.Duration, hup <-chan os.Signal, onError func(error)) {
	core.WatchReload(ctx, interval, hup, g.reloadTLS, onError)
}

func (g *Gateway) reloadTLS() error {
	var tcpErr error
	if g.tcpCert != nil && g.tcpCert != g.publicCert {
		tcpErr = g.tcpCert.Reload()
	}
	return errors.Join(g.publicCert.Reload(), g.clientCert.Reload(), tcpErr)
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
	if g.tcpListen == "" {
		return g.serveHTTPS(ctx, listener)
	}
	tcp, err := net.Listen("tcp", g.tcpListen)
	if err != nil {
		return errors.New("cannot bind gateway TCP TLS listener")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- g.ServeTCPTLSListener(ctx, tcp)
		cancel()
	}()
	httpsErr := g.serveHTTPS(ctx, listener)
	cancel()
	return errors.Join(httpsErr, <-done)
}

func (g *Gateway) serveHTTPS(ctx context.Context, listener net.Listener) error {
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
