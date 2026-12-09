package egress

import (
	"fmt"
	"net/netip"
	"slices"
)

// CanonicalCredentialRouteName validates a canonical lowercase credential route
// slug used in policy ceilings/requests and transparent SNI credential brokering.
func CanonicalCredentialRouteName(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > MaxCredentialRouteNameLength {
		return "", fmt.Errorf("invalid credential route name")
	}
	first := raw[0]
	if !((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')) {
		return "", fmt.Errorf("invalid credential route name")
	}
	for i := 1; i < len(raw); i++ {
		c := raw[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return "", fmt.Errorf("invalid credential route name")
		}
	}
	return raw, nil
}

// NormalizeCredentialRoutes validates, sorts, and deduplicates credential route
// names. Empty input normalizes to nil so non-broker policies remain byte-identical.
func NormalizeCredentialRoutes(in []string) ([]string, error) {
	if len(in) > MaxCredentialRoutes {
		return nil, ErrExpansion
	}
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		name, err := CanonicalCredentialRouteName(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// StripCredentialRoutes returns a canonical Captured policy with all credential
// route grants removed from both the captured projection and embedded request,
// recomputing Digest. Captures without credential routes are returned unchanged.
func StripCredentialRoutes(c Captured) (Captured, error) {
	if err := ValidateCaptured(c); err != nil {
		return Captured{}, err
	}
	if !c.HasCredentialRoutes() && len(c.BrokerHosts) == 0 {
		return c, nil
	}
	out := c
	out.CredentialRoutes = nil
	out.BrokerHosts = nil
	out.Request.CredentialRoutes = nil
	if out.Request.Native != nil {
		n := *out.Request.Native
		n.CredentialRoutes = nil
		out.Request.Native = &n
	}
	out.Digest = ""
	out.Digest = digest(out)
	if err := ValidateCaptured(out); err != nil {
		return Captured{}, err
	}
	return out, nil
}

// WithCredentialRoutes returns a canonical Captured policy preserving base's
// L3/L4/DNS/domain/infrastructure grants while replacing any credential routes
// with the explicit caller-supplied grant (or none when routes is empty).
// Callers must still authorize the resulting capture against the destination
// ceiling via CheckRestore / Resolve before execution.
func WithCredentialRoutes(base Captured, routes []string) (Captured, error) {
	out, err := StripCredentialRoutes(base)
	if err != nil {
		return Captured{}, err
	}
	normal, err := NormalizeCredentialRoutes(routes)
	if err != nil {
		return Captured{}, err
	}
	if len(normal) == 0 {
		return out, nil
	}
	out.CredentialRoutes = normal
	if out.Request.Native != nil {
		n := *out.Request.Native
		n.CredentialRoutes = slices.Clone(normal)
		out.Request.Native = &n
	} else {
		out.Request.CredentialRoutes = slices.Clone(normal)
	}
	out.Digest = ""
	out.Digest = digest(out)
	if err := ValidateCaptured(out); err != nil {
		return Captured{}, err
	}
	return out, nil
}

// SameBasePolicy reports whether a and b represent the exact same underlying
// L3/L4/DNS/domain/infrastructure captured policy ignoring credential route grants.
func SameBasePolicy(a, b Captured) bool {
	sa, errA := StripCredentialRoutes(a)
	if errA != nil {
		return false
	}
	sb, errB := StripCredentialRoutes(b)
	if errB != nil {
		return false
	}
	return sa.Digest == sb.Digest
}

const MaxBrokerHosts = 32

// NormalizeBrokerHosts validates, sorts, and deduplicates canonical exact or
// leading-wildcard DNS patterns for dynamic E2B network.rules brokering.
// Overly broad wildcards (* or *.tld) are rejected by CanonicalDomainPattern.
func NormalizeBrokerHosts(in []string) ([]string, error) {
	if len(in) > MaxBrokerHosts {
		return nil, ErrExpansion
	}
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		canon, err := CanonicalDomainPattern(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid broker host pattern: %w", err)
		}
		out = append(out, canon)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// domainRuleAllowsTCP443 reports whether r grants TCP port 443.
func domainRuleAllowsTCP443(r DomainRule) bool {
	if r.Protocol != TCP {
		return false
	}
	for _, pr := range r.Ports {
		if pr[0] <= 443 && 443 <= pr[1] {
			return true
		}
	}
	return false
}

// HasBroadPublicTCP443 reports whether rules cover unrestricted public IPv4
// internet TCP 443 (>= 2^30 IPv4 addresses, i.e., a root Allow ceiling with
// allow_internet_access or allowOut:["0.0.0.0/0"], never a narrow Allowlist).
func HasBroadPublicTCP443(rules []Rule) bool {
	var total uint64
	for _, r := range rules {
		if r.Protocol != TCP || !r.CIDR.Addr().Is4() {
			continue
		}
		has443 := false
		for _, pr := range r.Ports {
			if pr[0] <= 443 && 443 <= pr[1] {
				has443 = true
				break
			}
		}
		if !has443 {
			continue
		}
		hostBits := 32 - r.CIDR.Bits()
		if hostBits >= 32 {
			return true
		}
		total += uint64(1) << uint(hostBits)
		if total >= (uint64(1) << 30) {
			return true
		}
	}
	return false
}

// EffectiveAllowsIP reports whether rules permit ip on proto:port.
func EffectiveAllowsIP(rules []Rule, ip netip.Addr, proto Protocol, port uint16) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	for _, r := range rules {
		if r.Protocol != proto || !r.CIDR.Contains(ip) {
			continue
		}
		for _, pr := range r.Ports {
			if pr[0] <= port && port <= pr[1] {
				return true
			}
		}
	}
	return false
}

// BrokerHostAllowed reports whether a canonical host pattern (exact or *.suffix)
// is permitted on TCP 443 by captured's workload allow rules (either explicit
// Domains or broad public-internet Effective TCP 443, and not denied by
// DomainDeny). Enforces E2B's invariant that network.rules never grant network
// access alone and never bypass a narrow root Allowlist ceiling.
func BrokerHostAllowed(c Captured, hostPattern string) bool {
	for _, deny := range c.DomainDeny {
		if patternCoversCanonical(deny, hostPattern) {
			overridden := false
			for _, d := range c.Domains {
				if domainRuleAllowsTCP443(d) && d.Domain != deny && patternCoversCanonical(deny, d.Domain) && patternCoversCanonical(d.Domain, hostPattern) {
					overridden = true
					break
				}
			}
			if !overridden {
				return false
			}
		}
	}
	for _, d := range c.Domains {
		if domainRuleAllowsTCP443(d) && patternCoversCanonical(d.Domain, hostPattern) {
			return true
		}
	}
	return HasBroadPublicTCP443(c.Effective)
}

// WithBrokerHosts attaches canonical dynamic E2B broker host patterns to a
// captured policy, verifying every host is already permitted by base's egress
// policy, and recomputing Digest.
func WithBrokerHosts(base Captured, hosts []string) (Captured, error) {
	if err := ValidateCaptured(base); err != nil {
		return Captured{}, err
	}
	normal, err := NormalizeBrokerHosts(hosts)
	if err != nil {
		return Captured{}, err
	}
	for _, h := range normal {
		if !BrokerHostAllowed(base, h) {
			return Captured{}, ErrNotPermitted
		}
	}
	out := base
	out.BrokerHosts = normal
	out.Digest = ""
	out.Digest = digest(out)
	if err := ValidateCaptured(out); err != nil {
		return Captured{}, err
	}
	return out, nil
}
