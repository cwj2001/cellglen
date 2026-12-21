package egressbroker

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/egress"
)

const (
	MaxDynamicRoutes         = egress.MaxBrokerHosts
	MaxDynamicHeadersPerHost = 16
	MaxDynamicHeaderValBytes = MaxSecretBytes
)

// DynamicRoute defines one RAM-only per-sandbox E2B network.rules transform
// entry. Values are kept as []byte so callers can clear() them on retirement.
// DynamicRoute must NEVER be persisted to worker disk, SQLite journals,
// snapshots, checkpoints, or audit logs.
type DynamicRoute struct {
	Host          string            `json:"host"`
	Port          uint16            `json:"port,omitempty"`
	ProviderRoute string            `json:"providerRoute,omitempty"`
	Headers       map[string][]byte `json:"headers,omitempty"`
}

// ValidateDynamicRoutes validates and returns a canonical deep copy of routes.
func ValidateDynamicRoutes(routes []DynamicRoute) ([]DynamicRoute, error) {
	if len(routes) == 0 {
		return nil, nil
	}
	canonical, plaintext, err := prepareDynamicRoutes(routes)
	clear(plaintext)
	return canonical, err
}

func normalizeDynamicRoutes(routes []DynamicRoute) ([]DynamicRoute, error) {
	if len(routes) == 0 {
		return nil, nil
	}
	if len(routes) > MaxDynamicRoutes {
		return nil, errors.New("too many dynamic network rules")
	}
	seenHostPort := make(map[hostPortKey]struct{}, len(routes))
	out := make([]DynamicRoute, 0, len(routes))
	remaining := maxRulesPlaintextBytes
	for _, r := range routes {
		host, err := egress.CanonicalDomainPattern(r.Host)
		if err != nil {
			return nil, errors.New("invalid dynamic rule host pattern")
		}
		port := r.Port
		if port == 0 {
			port = 443
		}
		if port != 443 {
			return nil, errors.New("dynamic network rules support only HTTPS port 443")
		}
		key := hostPortKey{host: host, port: port}
		if _, dup := seenHostPort[key]; dup {
			return nil, errors.New("duplicate dynamic network rule host")
		}
		seenHostPort[key] = struct{}{}
		if r.ProviderRoute != "" {
			r.ProviderRoute, err = egress.CanonicalCredentialRouteName(r.ProviderRoute)
			if err != nil {
				return nil, err
			}
			if len(r.Headers) > MaxDynamicHeadersPerHost {
				return nil, errors.New("too many headers in dynamic network rule")
			}
		} else if len(r.Headers) == 0 || len(r.Headers) > MaxDynamicHeadersPerHost {
			return nil, errors.New("dynamic network rule requires between 1 and 16 headers")
		}
		seenHeader := make(map[string]struct{}, len(r.Headers))
		var headers map[string][]byte
		if len(r.Headers) > 0 {
			headers = make(map[string][]byte, len(r.Headers))
		}
		for rawName, rawVal := range r.Headers {
			if !validHeaderToken(rawName) {
				return nil, errors.New("invalid or forbidden header name in dynamic network rule")
			}
			lowerName := strings.ToLower(rawName)
			if _, dup := seenHeader[lowerName]; dup {
				return nil, errors.New("duplicate header name in dynamic network rule")
			}
			seenHeader[lowerName] = struct{}{}
			if len(rawVal) == 0 || len(rawVal) > MaxDynamicHeaderValBytes {
				return nil, errors.New("invalid header value length in dynamic network rule")
			}
			// Bound copying even before accounting for JSON and base64 expansion.
			remaining -= len(rawVal)
			if remaining < 0 {
				return nil, errRulesTooLarge
			}
			for _, b := range rawVal {
				if b < 0x20 || b == 0x7f {
					return nil, errors.New("control character forbidden in dynamic network rule header value")
				}
			}
			headers[rawName] = slices.Clone(rawVal)
		}
		r.Host, r.Port, r.Headers = host, port, headers
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b DynamicRoute) int {
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		if a.Port < b.Port {
			return -1
		}
		if a.Port > b.Port {
			return 1
		}
		return 0
	})
	return out, nil
}

// CloneDynamicRoutes deep-copies routes so every consumer owns isolated secret buffers.
func CloneDynamicRoutes(routes []DynamicRoute) []DynamicRoute {
	if len(routes) == 0 {
		return nil
	}
	out := slices.Clone(routes)
	for i, r := range routes {
		if r.Headers == nil {
			continue
		}
		out[i].Headers = make(map[string][]byte, len(r.Headers))
		for k, v := range r.Headers {
			out[i].Headers[k] = slices.Clone(v)
		}
	}
	return out
}

// ClearDynamicRoutes overwrites all secret header value buffers in place and
// drops references so secrets do not linger in RAM after retirement.
func ClearDynamicRoutes(routes []DynamicRoute) {
	for i := range routes {
		for k, v := range routes[i].Headers {
			clear(v)
			delete(routes[i].Headers, k)
		}
		routes[i].Headers = nil
	}
	clear(routes)
}

// DynamicRouteHosts returns the sorted canonical host patterns referenced by routes.
func DynamicRouteHosts(routes []DynamicRoute) []string {
	if len(routes) == 0 {
		return nil
	}
	hosts := make([]string, 0, len(routes))
	for _, r := range routes {
		hosts = append(hosts, r.Host)
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

// MatchDynamicRoute selects the winning dynamic transform rule for a canonical
// TLS SNI hostname and port using E2B precedence: exact host match wins first,
// followed by the longest matching leading-wildcard suffix; rules are not merged.
func MatchDynamicRoute(routes []DynamicRoute, sni string, port uint16) (DynamicRoute, bool) {
	var bestWildcard DynamicRoute
	bestLen := 0
	for _, r := range routes {
		rPort := r.Port
		if rPort == 0 {
			rPort = 443
		}
		if rPort != port {
			continue
		}
		if r.Host == sni {
			return r, true
		}
		if strings.HasPrefix(r.Host, "*.") && egress.DomainMatches(sni, r.Host) {
			if len(r.Host) > bestLen {
				bestLen = len(r.Host)
				bestWildcard = r
			}
		}
	}
	if bestLen > 0 {
		return bestWildcard, true
	}
	return DynamicRoute{}, false
}

func hasDynamicRouteForHost(routes []DynamicRoute, sni string) bool {
	for _, r := range routes {
		if r.Host == sni || (strings.HasPrefix(r.Host, "*.") && egress.DomainMatches(sni, r.Host)) {
			return true
		}
	}
	return false
}

func copyFilteredHeadersStripSet(dst, src http.Header, strip map[string]struct{}) {
	connHeaders := connectionListedHeaders(src)
	for k, vals := range src {
		lk := strings.ToLower(k)
		if _, hop := hopByHopHeaders[lk]; hop {
			continue
		}
		if _, listed := connHeaders[lk]; listed {
			continue
		}
		if _, stripped := strip[lk]; stripped {
			continue
		}
		if lk == "host" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}
