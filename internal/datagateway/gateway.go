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
	listen         string
	tls            *tls.Config
	publicCert     *core.CertReloader
	tcpListen      string
	tcpCert        *core.CertReloader
	data           Handler
	policy         atomic.Pointer[gatewayPolicy]
	control        *controllerStreams
	clientCert     *core.CertReloader
	handler        http.Handler
	clientConfig   nodeagent.DataClientConfig
	staticPins     []Node
	directoryMu    sync.Mutex
	directory      atomic.Pointer[directoryState]
	identityExpiry *time.Timer // guarded by directoryMu
	scrape         *gatewayScrape
	revokeTunnels  context.CancelFunc
	shuttingDown   atomic.Bool
	drainDelay     time.Duration
}

func New(cfg Config) (*Gateway, error) {
	tcpPolicyBase := cfg.TCPDomain
	initial, err := normalizeGatewayConfig(&cfg)
	if err != nil {
		return nil, err
	}
	scrape, err := newGatewayScrape(&cfg)
	if err != nil {
		return nil, err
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
		listen: cfg.Listen, tls: tc, publicCert: public, clientCert: client, scrape: scrape,
		clientConfig: nodeagent.DataClientConfig{
			ClusterID: cfg.ClusterID, GatewayIdentity: cfg.GatewayIdentity, Generation: 1, TLS: cfg.TLS,
		},
	}
	if cfg.TCPTLSListen != "" {
		g.tcpListen, g.tcpCert = cfg.TCPTLSListen, public
		if cfg.TCPTLS != nil {
			g.tcpCert, err = core.NewServiceCertReloader(cfg.TCPTLS.CertFile, cfg.TCPTLS.KeyFile, nil)
			if err != nil {
				return nil, errors.New("invalid gateway TCP TLS identity")
			}
		}
	}
	if cfg.DirectoryMode == "postgres" {
		g.staticPins = slices.Clone(cfg.Nodes)
	}
	base := HandlerOptions{
		SandboxDomain: cfg.SandboxDomain, PublicAppPorts: cfg.PublicAppPorts,
		AllowedWebSocketOrigins:  cfg.AllowedWebSocketOrigins,
		AllowScopedPortCookie:    cfg.AllowScopedPortCookie,
		ScopedPortCookieSameSite: cfg.ScopedPortCookieSameSite,
		ScopedPortCookieInsecure: cfg.ScopedPortCookieInsecure,
		MaxConcurrentTCPTunnels:  cfg.MaxConcurrentTCPTunnels,
	}
	data := NewHandlerWithOptions(g.resolve, base)
	data.tunnelCtx, g.revokeTunnels = context.WithCancel(context.Background())
	if scrape != nil {
		data.metrics = &scrape.traffic
	}
	g.data = data
	g.policy.Store(&gatewayPolicy{data: data, tcpDomain: cfg.TCPDomain})
	if err := g.prepareNodes(nil, initial, nil); err != nil {
		g.revokeTunnels()
		return nil, err
	}
	g.directory.Store(&directoryState{nodes: initial})
	if cfg.DirectoryMode == "controller" {
		if err := g.configureControllerStreams(cfg, base, tcpPolicyBase); err != nil {
			g.Close()
			return nil, err
		}
	}
	g.handler = observability.TraceparentMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := &g.policy.Load().data
		if guestproxy.HasSelection(r) || guestproxy.HasHostSelection(r, data.policy.SandboxDomain) || guestproxy.IsTCPTunnelUpgrade(r) {
			if g.scrape != nil {
				g.scrape.dataRequests.Add(1)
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
				directory := g.directory.Load()
				fresh := g.identityFresh(directory)
				checks := map[string]bool{
					"nodes": fresh && directory != nil && len(directory.nodes) > 0, "accepting": !g.shuttingDown.Load(),
				}
				if g.control != nil {
					checks["identity"] = fresh
				}
				nodeagent.WriteProbe(w, r, checks)
				return
			case "/metrics":
				if g.scrape != nil {
					g.serveMetrics(w, r)
					return
				}
			}
		}
		data.ServeHTTP(w, r)
	}), false)
	return g, nil
}

// WatchCredentials refreshes TLS, the optional scrape token and the controller
// stream verification keys on the same signal and timer. No other fields from
// the local configuration file are applied by this watcher.
func (g *Gateway) WatchCredentials(ctx context.Context, path string, interval time.Duration, hup <-chan os.Signal, onError func(error)) {
	reload := g.reloadTLS
	if g.control != nil {
		reload = func() error {
			tlsErr := g.reloadTLS()
			cfg, err := Load(path)
			if err != nil {
				return errors.Join(tlsErr, err)
			}
			return errors.Join(tlsErr, g.ReloadStreamVerifyKeys(cfg))
		}
	}
	core.WatchReload(ctx, interval, hup, reload, onError)
}

func (g *Gateway) reloadTLS() error {
	var tcpErr error
	if g.tcpCert != nil && g.tcpCert != g.publicCert {
		tcpErr = g.tcpCert.Reload()
	}
	return errors.Join(g.publicCert.Reload(), g.clientCert.Reload(), tcpErr, g.scrape.reloadToken())
}

var errIdentityUnavailable = &guestproxy.Error{Status: http.StatusServiceUnavailable, Message: "gateway identity snapshot unavailable"}

func (g *Gateway) resolve(id string) (DataTarget, error) {
	directory := g.directory.Load()
	if !g.identityFresh(directory) {
		return nil, errIdentityUnavailable
	}
	if tag, managed := core.ExecutionIDTag(id); managed && directory != nil {
		if client := directory.nodes[tag].client; client != nil {
			return client, nil
		}
	}
	return nil, nodeagent.ErrNotFound
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) { g.handler.ServeHTTP(w, r) }

// BeginShutdown withdraws readiness without closing the serving listeners.
func (g *Gateway) BeginShutdown() { g.shuttingDown.Store(true) }

// SetShutdownDrainDelay configures the endpoint propagation interval. Call it
// before starting the serving listeners.
func (g *Gateway) SetShutdownDrainDelay(delay time.Duration) { g.drainDelay = delay }

// Close releases outbound idle connections; the caller closes the public HTTP
// server first so active streams receive normal shutdown/cancellation semantics.
func (g *Gateway) Close() error {
	g.BeginShutdown()
	g.directoryMu.Lock()
	defer g.directoryMu.Unlock()
	g.stopIdentityExpiry()
	if current := g.directory.Swap(nil); current != nil {
		g.revokeTunnels()
		current.nodes.closeExcept(nil)
		if g.control != nil {
			g.control.transport.CloseIdleConnections()
		}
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
	var tcp net.Listener
	if g.tcpListen != "" {
		var err error
		tcp, err = net.Listen("tcp", g.tcpListen)
		if err != nil {
			return errors.New("cannot bind gateway TCP TLS listener")
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if g.control != nil {
		watchCtx := ctx
		if g.drainDelay > 0 {
			// Membership, revocations and policy still apply while serving.
			watchCtx = context.WithoutCancel(ctx)
		}
		watchCtx, stopWatches := context.WithCancel(watchCtx)
		var streams sync.WaitGroup
		defer func() {
			stopWatches()
			streams.Wait()
		}()
		g.startControllerStreams(watchCtx, &streams)
	}
	if tcp == nil {
		return g.serveHTTPS(ctx, listener, nil)
	}
	tcpCtx, stopTCP := ctx, cancel
	if g.drainDelay > 0 {
		// Keep the TCP listener open through readiness propagation too.
		tcpCtx, stopTCP = context.WithCancel(context.WithoutCancel(ctx))
	}
	done := make(chan error, 1)
	go func() {
		done <- g.ServeTCPTLSListener(tcpCtx, tcp)
		cancel()
	}()
	httpsErr := g.serveHTTPS(ctx, listener, stopTCP)
	stopTCP()
	return errors.Join(httpsErr, <-done)
}

func (g *Gateway) serveHTTPS(ctx context.Context, listener net.Listener, stopTCP context.CancelFunc) error {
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
		g.BeginShutdown()
		if g.drainDelay > 0 {
			timer := time.NewTimer(g.drainDelay)
			defer timer.Stop()
			select {
			case <-timer.C:
			case err := <-done:
				if errors.Is(err, http.ErrServerClosed) {
					return nil
				}
				return errors.New("gateway listener stopped")
			}
		}
		if stopTCP != nil {
			stopTCP()
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if server.Shutdown(shutdownCtx) != nil {
			server.Close()
			return errors.New("gateway shutdown interrupted active requests")
		}
		return nil
	}
}
