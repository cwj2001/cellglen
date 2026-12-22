package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func (s *sandboxGateway) resolveDataTarget(id string) (datagateway.DataTarget, error) {
	node, err := s.router.resolve(id)
	if err != nil {
		return nil, err
	}
	return s.wakeableDataTarget(node), nil
}

func (s *sandboxGateway) isDataRequest(r *http.Request) bool {
	return guestproxy.HasSelection(r) || guestproxy.HasHostSelection(r, s.cfg.SandboxDomain) || guestproxy.IsTCPTunnelUpgrade(r)
}

func (s *sandboxGateway) initDataHandler() *datagateway.Handler {
	h := datagateway.NewHandlerWithOptions(s.resolveDataTarget, datagateway.HandlerOptions{
		SandboxDomain: s.cfg.SandboxDomain, PublicAppPorts: s.cfg.PublicAppPorts,
		AllowedWebSocketOrigins: s.cfg.AllowedWebSocketOrigins,
		MaxConcurrentTCPTunnels: s.cfg.MaxConcurrentTCPTunnels,
	})
	if s.dataHandler.CompareAndSwap(nil, &h) {
		return &h
	}
	return s.dataHandler.Load()
}

// ServeTCPTLSListener runs the optional colocated listener. Reuse only the
// public certificate, never the controller's client-auth/TLS role policy.
func (s *Server) ServeTCPTLSListener(ctx context.Context, listener net.Listener) error {
	domain, _, err := datagateway.TCPListenerEndpoint(s.cfg.TCPTLSListen, s.cfg.TCPDomain, s.cfg.SandboxDomain)
	if err != nil {
		listener.Close()
		return err
	}
	var cert *core.CertReloader
	if s.cfg.TCPTLS == nil && s.cfg.hot != nil {
		cert = s.cfg.hot.Cert
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if s.wakeBaseCtx != nil {
		stop := context.AfterFunc(s.wakeBaseCtx, cancel)
		defer stop()
	}
	if cert == nil {
		files := s.cfg.TCPTLS
		if files == nil && s.cfg.TLS != nil {
			files = &datagateway.PublicTLS{CertFile: s.cfg.TLS.CertFile, KeyFile: s.cfg.TLS.KeyFile}
		}
		if files == nil {
			listener.Close()
			return errors.New("colocated TCP listener requires a TLS identity")
		}
		cert, err = core.NewServiceCertReloader(files.CertFile, files.KeyFile, nil)
		if err != nil {
			listener.Close()
			return errors.New("invalid colocated TCP TLS identity")
		}
		go cert.Watch(ctx, time.Minute, nil, nil)
	}
	h := s.dataHandler.Load()
	if h == nil {
		h = s.initDataHandler()
	}
	return h.ServeTCPTLSListener(ctx, listener, domain, cert)
}

// Only pre-forwarding readiness refusals are retryable. Never add a retry
// recommendation to an application-generated 503 after possible effects.
type targetResponseKey struct{}

func (s *sandboxGateway) proxy(w http.ResponseWriter, r *http.Request) {
	h := s.dataHandler.Load()
	if h == nil {
		h = s.initDataHandler()
	}
	h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), targetResponseKey{}, w)))
}
