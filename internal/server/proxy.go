package server

import (
	"context"
	"net/http"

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
