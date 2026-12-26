package server

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/egressbroker"
)

type embeddedBrokerCredentials struct{ server *Server }

func (p embeddedBrokerCredentials) Resolve(ctx context.Context, q egressbroker.CredentialRequest) (egressbroker.Credential, error) {
	return p.server.streamCredential(ctx, "local", q)
}

// A node cannot use the private provider as a general vault reader. Both the
// declaration and a live grant on this exact owner must match the request.
func (s *Server) resolveStreamCredential(w http.ResponseWriter, r *http.Request) {
	id, ok := s.streamPeer(r, false)
	if !ok || id == "" || s.reservedStreamIdentity(id) {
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
	i, err := n.service.Instance(ctx, q.SandboxID)
	if err != nil || i.ID != q.SandboxID || i.Owner != n.info.Owner || i.State != "running" || !time.Now().Before(i.ExpiresAt) {
		return egressbroker.Credential{}, deny
	}
	for _, route := range s.effectivePolicy(policy, id).EgressBrokerRoutes {
		if route.Secretless || !strings.EqualFold(route.SecretRef, q.Route) || !slices.Contains(i.Egress.CredentialRoutes, route.Name) || len(route.AllowedMethods) > 0 && !slices.Contains(route.AllowedMethods, q.Method) {
			continue
		}
		origin, err := url.Parse(route.Origin)
		if err != nil || origin.Scheme != "https" || !strings.EqualFold(origin.Hostname(), q.Host) {
			continue
		}
		value, err := s.secrets.Resolve(ctx, route.SecretRef)
		if err != nil {
			break
		}
		s.router.mu.RLock()
		current := s.router.byID[id] == n && n.registryFencedAt.IsZero()
		s.router.mu.RUnlock()
		if !current || s.policyStream.current.Load() != policy || s.validAPIKey([]string{string(value)}) || strings.ContainsAny(string(value), "\r\n\x00") {
			clear(value)
			break
		}
		until := time.Now().Add(30 * time.Second)
		if until.After(i.ExpiresAt) {
			until = i.ExpiresAt
		}
		return egressbroker.Credential{HeaderName: route.HeaderName, HeaderValue: value, ExpiresAt: until.UTC()}, nil
	}
	return egressbroker.Credential{}, deny
}
