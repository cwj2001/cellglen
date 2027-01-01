package server

import (
	"net/http"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/managementjson"
)

func (s *Server) mintPortToken(w http.ResponseWriter, r *http.Request) {
	s.api(s.issuePortToken)(w, r)
}

func (s *Server) issuePortToken(w http.ResponseWriter, r *http.Request) {
	rawPort := r.PathValue("port")
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 || port == core.EnvdPort || rawPort[0] == '0' {
		reject(w, http.StatusBadRequest, "expected an application port")
		return
	}
	ttl := 300
	req := &struct {
		TTLSeconds *int `json:"ttlSeconds"`
	}{TTLSeconds: &ttl}
	if managementjson.DecodeOptional(w, r, &req, 64<<10) != nil || req == nil || req.TTLSeconds == nil || *req.TTLSeconds < 10 || *req.TTLSeconds > 3600 {
		reject(w, http.StatusBadRequest, "expected ttlSeconds in 10..3600")
		return
	}

	id := r.PathValue("id")
	node, err := s.router.resolve(id)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	i, err := node.service.Instance(r.Context(), id)
	if s.rejectIfFailed(w, i, err) {
		return
	}
	if err != nil {
		s.instanceError(w, err)
		return
	}
	if i.ID != id || i.State != "running" {
		reject(w, http.StatusConflict, "sandbox is not running")
		return
	}

	// Check the authenticated HTTP preview, not the separate TCP tunnel grant.
	selected := guestproxy.Request{ID: id, Token: i.AccessToken, GuestPort: int(port)}
	var problem *guestproxy.Error
	if core.IsDirectPortMappings(i.Ports) {
		info, err := node.service.Info(r.Context())
		if err != nil {
			s.instanceError(w, err)
			return
		}
		problem = selected.CheckDirectAccess(&i, nil, info.AllowsHTTPPort(selected.GuestPort))
	} else {
		problem = selected.CheckAccess(&i, nil)
	}
	now := time.Now()
	if !i.ExpiresAt.After(now) {
		reject(w, http.StatusConflict, "sandbox is not running")
		return
	}
	if problem != nil {
		reject(w, problem.Status, problem.Message)
		return
	}
	expires := now.UTC().Truncate(time.Second).Add(time.Duration(*req.TTLSeconds) * time.Second)
	token, err := guestproxy.MintScopedPortToken(i.AccessToken, id, selected.GuestPort, expires)
	if err != nil {
		reject(w, http.StatusServiceUnavailable, "cannot issue HTTP preview token")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Token     string    `json:"token"`
		Port      int       `json:"port"`
		ExpiresAt time.Time `json:"expiresAt"`
	}{token, selected.GuestPort, expires})
}
