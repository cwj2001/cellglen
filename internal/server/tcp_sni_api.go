package server

import (
	"net/http"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

// mintTCPEndpoint is the authenticated POST /v2/sandboxes/{id}/tcp-endpoint
// handler. The hostname is a short-lived bearer capability, never a URL.
func (s *Server) mintTCPEndpoint(w http.ResponseWriter, r *http.Request) {
	s.api(s.issueTCPEndpoint)(w, r)
}

func (s *Server) issueTCPEndpoint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		reject(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Port       uint16 `json:"port"`
		TTLSeconds int    `json:"ttlSeconds"`
	}
	req.TTLSeconds = 300
	if decode(w, r, &req) != nil || req.Port == 0 || req.Port == core.EnvdPort || req.TTLSeconds < 10 || req.TTLSeconds > 3600 {
		reject(w, http.StatusBadRequest, "expected an application port and ttlSeconds in 10..3600")
		return
	}
	domain, port, err := datagateway.TCPListenerEndpoint(s.cfg.TCPTLSListen, s.cfg.TCPDomain, s.cfg.SandboxDomain)
	if err != nil || port == 0 {
		reject(w, http.StatusServiceUnavailable, "TCP TLS endpoint is not configured")
		return
	}
	id := r.PathValue("id")
	node, err := s.router.resolve(id)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	i, err := node.service.Instance(r.Context(), id)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	if i.ID != id || i.State != "running" || !i.ExpiresAt.After(time.Now()) {
		reject(w, http.StatusConflict, "sandbox is not running")
		return
	}
	if !guestproxy.TCPPortExposed(&i, req.Port) {
		reject(w, http.StatusForbidden, "sandbox TCP port is not exposed")
		return
	}
	allowed := i.HasGuestPort(int(req.Port))
	if core.IsDirectPortMappings(i.Ports) {
		// A persisted mapping is not proof of the node's current policy.
		info, err := node.service.Info(r.Context())
		if err != nil {
			s.instanceError(w, err)
			return
		}
		allowed = info.AllowsHTTPPort(int(req.Port))
	}
	if !allowed {
		reject(w, http.StatusForbidden, "sandbox TCP port is not exposed")
		return
	}
	expires := time.Now().UTC().Truncate(time.Second).Add(time.Duration(req.TTLSeconds) * time.Second)
	host, err := guestproxy.MintTCPSNIHost(i.AccessToken, id, req.Port, domain, expires)
	if err != nil {
		reject(w, http.StatusServiceUnavailable, "cannot issue TCP TLS endpoint")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Host        string    `json:"host"`
		Port        uint16    `json:"port"`
		SandboxPort uint16    `json:"sandboxPort"`
		ExpiresAt   time.Time `json:"expiresAt"`
		TLS         bool      `json:"tls"`
	}{host, port, req.Port, expires, true})
}
