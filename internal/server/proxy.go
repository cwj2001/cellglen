package server

import (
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
	return guestproxy.HasSelection(r) || guestproxy.HasHostSelection(r, s.cfg.SandboxDomain)
}

func (s *sandboxGateway) initDataHandler() *datagateway.Handler {
	var h datagateway.Handler
	if s.cfg.SandboxDomain != "" || len(s.cfg.PublicAppPorts) != 0 {
		h = datagateway.NewHandlerWithOptions(s.resolveDataTarget, datagateway.HandlerOptions{
			SandboxDomain: s.cfg.SandboxDomain, PublicAppPorts: s.cfg.PublicAppPorts,
		})
	} else {
		h = datagateway.NewHandler(s.resolveDataTarget)
	}
	if s.dataHandler.CompareAndSwap(nil, &h) {
		return &h
	}
	return s.dataHandler.Load()
}

func (s *sandboxGateway) proxy(w http.ResponseWriter, r *http.Request) {
	h := s.dataHandler.Load()
	if h == nil {
		h = s.initDataHandler()
	}
	h.ServeHTTP(w, r)
}
