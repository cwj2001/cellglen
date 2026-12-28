package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
)

var errFencedDataTarget = errors.Join(nodeagent.ErrNotFound, &guestproxy.Error{
	Status: http.StatusNotFound, Message: "sandbox not found",
})

// isNodeFencedLocked reports whether the current owner may serve data routes.
// The caller holds s.router.mu.
func (s *sandboxGateway) isNodeFencedLocked(n *executionNode) bool {
	return n.fenced(s.cfg.NodeFailover)
}

func (s *sandboxGateway) resolveDataTarget(id string) (datagateway.DataTarget, error) {
	s.router.mu.RLock()
	tag, ok := core.ExecutionIDTag(id)
	node := s.router.byTag[tag]
	if !ok || node == nil {
		s.router.mu.RUnlock()
		return nil, nodeagent.ErrNotFound
	}
	fenced := s.isNodeFencedLocked(node)
	s.router.mu.RUnlock()
	if fenced {
		return nil, errFencedDataTarget
	}
	return s.wakeableDataTarget(node), nil
}

func (s *sandboxGateway) isDataRequest(r *http.Request) bool {
	return guestproxy.HasSelection(r) || guestproxy.HasHostSelection(r, s.liveConfig().SandboxDomain) || guestproxy.IsTCPTunnelUpgrade(r)
}

func (cfg *Config) dataHandlerOptions(otlp *observability.OTLPExporter) datagateway.HandlerOptions {
	return datagateway.HandlerOptions{
		SandboxDomain: cfg.SandboxDomain, PublicAppPorts: cfg.PublicAppPorts,
		AllowedWebSocketOrigins:  cfg.AllowedWebSocketOrigins,
		AllowScopedPortCookie:    cfg.AllowScopedPortCookie,
		ScopedPortCookieSameSite: cfg.ScopedPortCookieSameSite,
		ScopedPortCookieInsecure: cfg.ScopedPortCookieInsecure,
		MaxConcurrentTCPTunnels:  cfg.MaxConcurrentTCPTunnels,
		OTLP:                     otlp,
	}
}

func (s *sandboxGateway) initDataHandler() *datagateway.Handler {
	h := datagateway.NewHandlerWithOptions(s.resolveDataTarget, s.cfg.dataHandlerOptions(s.otlp))
	if s.dataHandler.CompareAndSwap(nil, &h) {
		return &h
	}
	return s.dataHandler.Load()
}

type tcpTLSConfig struct {
	domain string
	cert   *core.CertReloader
	watch  bool
}

func (s *Server) tcpTLSConfig() (tcpTLSConfig, error) {
	domain, _, err := datagateway.TCPListenerEndpoint(s.cfg.TCPTLSListen, s.cfg.TCPDomain, s.cfg.SandboxDomain)
	if err != nil {
		return tcpTLSConfig{}, err
	}
	// Reuse the pinned certificate, never the controller's client-auth policy.
	if h := s.cfg.hot; h != nil {
		if s.cfg.TCPTLS != nil && h.tcpCert != nil {
			return tcpTLSConfig{domain: domain, cert: h.tcpCert}, nil
		}
		if s.cfg.TCPTLS == nil && h.Cert != nil {
			return tcpTLSConfig{domain: domain, cert: h.Cert}, nil
		}
	}
	var cert *core.CertReloader
	if files := s.cfg.TCPTLS; files != nil {
		cert, err = core.NewServiceCertReloader(files.CertFile, files.KeyFile, nil)
	} else if s.cfg.TLS != nil {
		files := *s.cfg.TLS
		match := identityConfig(&s.cfg).ControllerMatches
		cert, err = nodeagent.NewReloaderTLSWithRoles(&files, s.cfg.ControllerIdentity, match, match)
	} else {
		return tcpTLSConfig{}, errors.New("colocated TCP listener requires a TLS identity")
	}
	if err != nil {
		return tcpTLSConfig{}, errors.New("invalid colocated TCP TLS identity")
	}
	return tcpTLSConfig{domain: domain, cert: cert, watch: true}, nil
}

func (s *Server) openTCPTLSListener() (net.Listener, tcpTLSConfig, error) {
	if s.cfg.TCPTLSListen == "" {
		return nil, tcpTLSConfig{}, nil
	}
	cfg, err := s.tcpTLSConfig()
	if err != nil {
		return nil, tcpTLSConfig{}, err
	}
	listener, err := net.Listen("tcp", s.cfg.TCPTLSListen)
	if err != nil {
		return nil, tcpTLSConfig{}, errors.New("cannot bind colocated TCP TLS listener")
	}
	host, _, _ := net.SplitHostPort(s.cfg.TCPTLSListen)
	s.cfg.TCPTLSListen = net.JoinHostPort(host, strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
	return listener, cfg, nil
}

func (s *Server) runTCPTLSListener(ctx context.Context, listener net.Listener, cfg tcpTLSConfig) {
	if err := s.serveTCPTLSListener(ctx, listener, cfg); err != nil && ctx.Err() == nil {
		s.reportFatalTCPListener(err)
	}
}

func (s *Server) reportFatalTCPListener(err error) {
	if !s.tcpListenerFailed.CompareAndSwap(false, true) {
		return
	}
	slog.Error("colocated TCP TLS listener failed", "error", err)
	select {
	case s.fatalErr <- err:
	default:
	}
}

// ServeTCPTLSListener serves on a caller-provided listener instead of binding one.
func (s *Server) ServeTCPTLSListener(ctx context.Context, listener net.Listener) error {
	cfg, err := s.tcpTLSConfig()
	if err != nil {
		listener.Close()
		return err
	}
	return s.serveTCPTLSListener(ctx, listener, cfg)
}

func (s *Server) serveTCPTLSListener(ctx context.Context, listener net.Listener, cfg tcpTLSConfig) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if s.wakeBaseCtx != nil {
		stop := context.AfterFunc(s.wakeBaseCtx, cancel)
		defer stop()
	}
	if cfg.watch {
		done := make(chan struct{})
		go func() {
			defer close(done)
			cfg.cert.Watch(ctx, time.Minute, nil, func(err error) {
				slog.Warn("colocated TCP TLS reload failed", "error", err)
			})
		}()
		defer func() {
			cancel()
			<-done
		}()
	}
	h := s.dataHandler.Load()
	if h == nil {
		h = s.initDataHandler()
	}
	return h.ServeDynamicTCPTLSListenerWithFatalHook(ctx, listener, func() string {
		if current := s.runtime.Load(); current != nil {
			return current.cfg.TCPDomain
		}
		return cfg.domain
	}, cfg.cert, s.reportFatalTCPListener)
}

// Only pre-forwarding readiness refusals are retryable. Never add a retry
// recommendation to an application-generated 503 after possible effects.
type targetResponseKey struct{}

func (s *sandboxGateway) proxy(w http.ResponseWriter, r *http.Request) {
	h := s.dataHandler.Load()
	if current := s.runtime.Load(); current != nil {
		h = current.data
	}
	if h == nil {
		h = s.initDataHandler()
	}
	h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), targetResponseKey{}, w)))
}
