package server

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
)

type embeddedBrokerCredentials struct{ server *Server }

func (p embeddedBrokerCredentials) Resolve(ctx context.Context, q egressbroker.CredentialRequest) (egressbroker.Credential, error) {
	return p.server.streamCredential(ctx, "local", q)
}

// A node cannot use the private provider as a general vault reader. Both the
// declaration and a live grant on this exact owner must match the request.
func (s *Server) resolveStreamCredential(w http.ResponseWriter, r *http.Request) {
	id, ok := s.streamPeer(r, peerActiveExecutionNode)
	if !ok {
		reject(w, 403, "execution certificate required")
		return
	}
	var q egressbroker.CredentialRequest
	if decode(w, r, &q) != nil || q.SandboxID == "" || q.Route == "" || q.Host == "" || q.Method == "" {
		reject(w, 400, "invalid broker request")
		return
	}
	cred, err := s.streamCredential(r.Context(), id, q)
	if err != nil {
		reject(w, 403, "grant unavailable")
		return
	}
	defer clear(cred.HeaderValue)
	writeJSON(w, 200, map[string]any{"headerName": cred.HeaderName, "headerValue": string(cred.HeaderValue), "expiresAt": cred.ExpiresAt})
}

func (s *Server) streamCredential(ctx context.Context, id string, q egressbroker.CredentialRequest) (egressbroker.Credential, error) {
	deny := egressbroker.ErrCredentialProviderUnavailable
	policy := s.policyStream.current.Load()
	if policy == nil || policy.revision == 0 {
		return egressbroker.Credential{}, deny
	}
	n, err := s.router.resolve(q.SandboxID)
	if err != nil || n.config.ID != id {
		return egressbroker.Credential{}, deny
	}
	s.router.mu.RLock()
	owner := n.info.Owner
	active := s.router.byID[id] == n && !s.isNodeFencedLocked(n) && (id == "local" || n.config.Address != "")
	s.router.mu.RUnlock()
	if !active {
		return egressbroker.Credential{}, deny
	}
	i, err := n.service.Instance(ctx, q.SandboxID)
	if err != nil || i.ID != q.SandboxID || i.Owner != owner || i.State != "running" || !time.Now().Before(i.ExpiresAt) {
		return egressbroker.Credential{}, deny
	}
	host, err := egress.CanonicalDomainName(q.Host)
	if err != nil || q.Route == "" || len(i.Egress.CredentialRouteGrants) == 0 {
		return egressbroker.Credential{}, deny
	}
	want := "https://" + host
	if q.Port != 0 && q.Port != 443 {
		want += ":" + strconv.Itoa(int(q.Port))
	}
	var header string
	for _, route := range policy.heads.EffectiveView(id, s.policyLabels(id)).EgressBrokerRoutes {
		if route.Secretless || route.SecretRef != q.Route || q.RouteName != "" && q.RouteName != route.Name ||
			len(route.AllowedMethods) != 0 && !slices.Contains(route.AllowedMethods, q.Method) {
			continue
		}
		origin, err := egress.CanonicalCredentialOrigin(route.Origin)
		if err != nil || origin != want {
			continue
		}
		grant := egress.CredentialRouteGrant{Name: route.Name, Origin: origin, SecretRef: route.SecretRef}
		if !slices.Contains(i.Egress.CredentialRouteGrants, grant) || !slices.Contains(i.Egress.CredentialRoutes, route.Name) {
			continue
		}
		// An older caller may omit the route name. Never choose between
		// different grants by iteration order.
		if header != "" {
			return egressbroker.Credential{}, deny
		}
		header = route.HeaderName
	}
	if header == "" {
		return egressbroker.Credential{}, deny
	}
	value, err := s.secrets.Resolve(ctx, q.Route)
	if err != nil {
		return egressbroker.Credential{}, deny
	}
	s.router.mu.RLock()
	current := s.router.byID[id] == n && n.info.Owner == owner && !s.isNodeFencedLocked(n)
	s.router.mu.RUnlock()
	now := time.Now()
	if !current || s.policyStream.current.Load() != policy || !now.Before(i.ExpiresAt) ||
		s.validAPIKey([]string{string(value)}) || strings.ContainsAny(string(value), "\r\n\x00") {
		clear(value)
		return egressbroker.Credential{}, deny
	}
	until := now.Add(30 * time.Second)
	if until.After(i.ExpiresAt) {
		until = i.ExpiresAt
	}
	return egressbroker.Credential{HeaderName: header, HeaderValue: value, ExpiresAt: until.UTC()}, nil
}
