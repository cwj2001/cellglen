package egressbroker

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/egress"
)

const (
	MaxDynamicRoutes            = egress.MaxBrokerHosts
	MaxDynamicHeadersPerHost    = 16
	MaxDynamicHeaderValBytes    = MaxSecretBytes
	MinStaticRedactSecretBytes  = 4
	MinDynamicRedactSecretBytes = 8
	MaxRedactPatternsPerRoute   = 128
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
	// Omit only nil (legacy envelopes redact all). An explicit [] means
	// this route has no secret headers and must survive a seal/open cycle.
	SecretHeaders   []string                  `json:"secretHeaders,omitzero"`
	AllowWebSockets bool                      `json:"allowWebSockets,omitempty"`
	Substitutions   []PlaceholderSubstitution `json:"substitutions,omitempty"`
}

// ValidateDynamicRoutes validates and returns a canonical deep copy of routes.
func ValidateDynamicRoutes(routes []DynamicRoute) ([]DynamicRoute, error) {
	if len(routes) == 0 {
		return nil, nil
	}
	canonical, plaintext, err := prepareDynamicRoutes(routes)
	clear(plaintext)
	if err != nil {
		return nil, err
	}
	for i := range canonical {
		cloneDynamicRouteSecrets(&canonical[i])
	}
	return canonical, nil
}

// normalizeDynamicRoutes copies selectors but borrows secrets until admission succeeds.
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
	var seenSubstitutions substitutionNames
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
			if len(r.Substitutions) != 0 {
				return nil, errors.New("provider route cannot use dynamic substitutions")
			}
			r.ProviderRoute, err = egress.CanonicalCredentialRouteName(r.ProviderRoute)
			if err != nil {
				return nil, err
			}
		} else if len(r.Headers) == 0 && len(r.Substitutions) == 0 {
			return nil, errors.New("dynamic network rule requires headers or substitutions")
		}
		if len(r.Headers) > MaxDynamicHeadersPerHost {
			return nil, errors.New("too many headers in dynamic network rule")
		}
		if len(r.Substitutions) > MaxDynamicSubstitutionsPerHost || len(seenSubstitutions.placeholders)+len(r.Substitutions) > MaxDynamicSubstitutions {
			return nil, errors.New("too many dynamic substitutions")
		}
		seenHeader := make(map[string]struct{}, len(r.Headers))
		for rawName, rawVal := range r.Headers {
			// A configured dynamic credential is distinct from a guest's
			// hop-by-hop proxy header, which is never copied from the guest.
			if !validHeaderToken(rawName) && !strings.EqualFold(rawName, "Proxy-Authorization") {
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
			// Bound marshaling before accounting for JSON and base64 expansion.
			remaining -= len(rawName) + len(rawVal)
			if remaining < 0 {
				return nil, errRulesTooLarge
			}
			for _, b := range rawVal {
				if b < 0x20 || b == 0x7f {
					return nil, errors.New("control character forbidden in dynamic network rule header value")
				}
			}
		}
		if len(r.SecretHeaders) > MaxDynamicHeadersPerHost {
			return nil, errors.New("too many secret headers in dynamic network rule")
		}
		r.SecretHeaders = slices.Clone(r.SecretHeaders)
		for i, name := range r.SecretHeaders {
			name = strings.ToLower(name)
			if _, ok := seenHeader[name]; !ok {
				return nil, errors.New("unknown secret header in dynamic network rule")
			}
			r.SecretHeaders[i] = name
		}
		slices.Sort(r.SecretHeaders)
		r.SecretHeaders = slices.Compact(r.SecretHeaders)
		if len(r.Substitutions) != 0 {
			r.Substitutions = slices.Clone(r.Substitutions)
			for i, sub := range r.Substitutions {
				if err := seenSubstitutions.add(sub); err != nil {
					return nil, err
				}
				r.Substitutions[i], err = normalizeSubstitution(sub, seenHeader, &remaining)
				if err != nil {
					return nil, err
				}
			}
		} else {
			r.Substitutions = nil
		}
		if len(r.Headers) == 0 {
			r.Headers = nil
		}
		r.Host, r.Port = host, port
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
	for i := range out {
		r := &out[i]
		r.SecretHeaders = slices.Clone(r.SecretHeaders)
		r.Substitutions = slices.Clone(r.Substitutions)
		for j := range r.Substitutions {
			sub := &r.Substitutions[j]
			sub.Methods = slices.Clone(sub.Methods)
			sub.PathPrefixes = slices.Clone(sub.PathPrefixes)
			sub.Surfaces = slices.Clone(sub.Surfaces)
			sub.HeaderNames = slices.Clone(sub.HeaderNames)
			sub.QueryParams = slices.Clone(sub.QueryParams)
		}
		cloneDynamicRouteSecrets(r)
	}
	return out
}

func cloneDynamicRouteSecrets(r *DynamicRoute) {
	if r.Headers != nil {
		headers := make(map[string][]byte, len(r.Headers))
		for k, v := range r.Headers {
			headers[k] = slices.Clone(v)
		}
		r.Headers = headers
	}
	for i := range r.Substitutions {
		r.Substitutions[i].Secret = slices.Clone(r.Substitutions[i].Secret)
	}
}

// ClearDynamicRoutes overwrites secret buffers in place and drops their references.
func ClearDynamicRoutes(routes []DynamicRoute) {
	for i := range routes {
		for k, v := range routes[i].Headers {
			clear(v)
			delete(routes[i].Headers, k)
		}
		for j := range routes[i].Substitutions {
			clear(routes[i].Substitutions[j].Secret)
		}
		clear(routes[i].Substitutions)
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
