package egress

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

func normalizeSpawnCeiling(c Ceiling) (Ceiling, error) {
	if c.Version == 0 && c.Mode == "" && !c.IPv6.Enabled && c.AllowCredentialBroker == nil &&
		len(c.Rules)+len(c.Domains)+len(c.CredentialRoutes)+len(c.ProtectedAllow)+len(c.DNSServers)+len(c.Protected)+len(c.Infrastructure)+len(c.slotIsolation) == 0 {
		c.Version, c.Mode = SchemaVersion, Deny
	}
	return normalizeCeiling(c, false)
}

// ValidateSpawnCeiling checks an operator-supplied controller ceiling without
// touching node state. Omitting the ceiling never grants network access.
func ValidateSpawnCeiling(c Ceiling) error {
	c, err := normalizeSpawnCeiling(c)
	if err != nil {
		return err
	}
	_, err = dnsRules(c)
	return err
}

func spawnBrokerOpen(c Ceiling) bool {
	return c.AllowCredentialBroker != nil && *c.AllowCredentialBroker
}

func checkSpawnSelectors(r Request, c Ceiling) error {
	if (r.Native != nil && r.Native.Mode == Allow || r.Internet != nil && *r.Internet) && c.Mode != Allow {
		return fmt.Errorf("spawn internet access exceeds ceiling: %w", ErrNotPermitted)
	}
	if !spawnBrokerOpen(c) {
		for _, route := range r.RequestedCredentialRoutes() {
			if !slices.Contains(c.CredentialRoutes, route) {
				return fmt.Errorf("spawn credential route exceeds ceiling: %w", ErrNotPermitted)
			}
		}
	}
	return nil
}

// CheckSpawnRequest refuses any broader request instead of letting Resolve
// silently clip it. Implicit grants (resolver pins and protected DNS answers)
// enabled by the cluster must fit the signed bound as well.
func CheckSpawnRequest(request Request, cluster, claims Ceiling) error {
	cluster, err := normalizeSpawnCeiling(cluster)
	if err != nil {
		return err
	}
	claims, err = normalizeSpawnCeiling(claims)
	if err != nil {
		return err
	}
	// Resolve applies the ordinary exclusions for broad internet selection.
	// Explicit positives are checked against the result, not merely for overlap.
	actual, err := Resolve(cluster, request)
	if err != nil {
		return err
	}
	if err := checkSpawnSelectors(actual.Request, cluster); err != nil {
		return err
	}
	if err := checkSpawnGrants(actual, claims); err != nil {
		return err
	}
	return checkSpawnDomainProtection(actual, cluster, claims)
}

// CheckSpawnCaptured checks a node's actual grant against a spawn ceiling. A
// capture doesn't carry the node's protected-prefix inventory; for domains we
// may rely on custom protections only when the ceiling identity is known.
func CheckSpawnCaptured(ceiling Ceiling, actual Captured) error {
	if err := ValidateCaptured(actual); err != nil {
		return err
	}
	ceiling, err := normalizeSpawnCeiling(ceiling)
	if err != nil {
		return err
	}
	if err := checkSpawnGrants(actual, ceiling); err != nil {
		return err
	}
	source := Ceiling{IPv6: IPv6{Enabled: actual.IPv6}}
	if len(actual.Domains) > 0 && len(ceiling.Protected) > 0 && actual.CeilingDigest == digest(ceiling) {
		source.Protected = ceiling.Protected
	}
	return checkSpawnDomainProtection(actual, source, ceiling)
}

func checkSpawnGrants(actual Captured, bound Ceiling) error {
	r := actual.Request
	if err := checkSpawnSelectors(r, bound); err != nil {
		return err
	}
	// BrokerHosts are dynamic credential routes; the spawn ceiling has no
	// selector with which to delegate them.
	if len(actual.BrokerHosts) > 0 {
		return fmt.Errorf("spawn dynamic broker routes are not permitted: %w", ErrNotPermitted)
	}
	var explicit []Rule
	var explicitDomains []DomainRule
	if r.Native != nil {
		explicit, explicitDomains = r.Native.Rules, r.Native.Domains
	} else {
		// E2B selectors don't name ports: workload destinations imply all
		// ordinary ports, not the separate resolver permission on port 53.
		if len(r.AllowOut) > 0 {
			var err error
			explicit, err = subtract(prefixRules(r.AllowOut), dnsPortRules())
			if err != nil {
				return err
			}
		}
		explicitDomains = subtractDomainPort53(domainRulesFromPatterns(r.AllowDomains))
	}
	if len(explicit) > 0 {
		if err := checkSpawnSubset(subset(explicit, actual.Effective), "requested numeric egress"); err != nil {
			return err
		}
	}
	if len(explicitDomains) > 0 {
		if err := checkSpawnSubset(subsetDomains(explicitDomains, actual.Domains), "requested domain egress"); err != nil {
			return err
		}
	}
	if len(actual.Effective) > 0 {
		cap, err := permitted(bound)
		if err != nil {
			return err
		}
		if err := checkSpawnSubset(subset(actual.Effective, cap), "numeric egress"); err != nil {
			return err
		}
	}
	if len(actual.Domains) > 0 && bound.Mode != Allow {
		cap, err := permittedDomains(bound)
		if err != nil {
			return err
		}
		if err := checkSpawnSubset(subsetDomains(actual.Domains, cap), "domain egress"); err != nil {
			return err
		}
	}
	if len(actual.DNS) > 0 {
		dns, err := dnsRules(bound)
		if err != nil {
			return checkSpawnSubset(err, "resolver egress")
		}
		if err := checkSpawnSubset(subset(actual.DNS, dns), "resolver egress"); err != nil {
			return err
		}
	}
	for _, check := range []struct {
		got, max []Rule
		name     string
	}{
		{actual.Infrastructure, bound.Infrastructure, "infrastructure egress"},
		{actual.ProtectedAllow, bound.ProtectedAllow, "protected exceptions"},
		{actual.DomainProtectedAllow, bound.ProtectedAllow, "protected domain exceptions"},
	} {
		if len(check.got) > 0 {
			if err := checkSpawnSubset(subset(check.got, check.max), check.name); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkSpawnSubset(err error, scope string) error {
	if errors.Is(err, ErrIncompatible) {
		return fmt.Errorf("spawn %s exceeds ceiling: %w", scope, ErrNotPermitted)
	}
	return err
}

func checkSpawnDomainProtection(actual Captured, source, bound Ceiling) error {
	if len(actual.Domains) == 0 || len(bound.Protected)+len(bound.slotIsolation) == 0 && (bound.IPv6.Enabled || !source.IPv6.Enabled) {
		return nil
	}
	blocked, err := subtract(prefixRules(bound.Protected), bound.ProtectedAllow)
	if err != nil {
		return err
	}
	blocked = append(blocked, prefixRules(bound.slotIsolation)...)
	if !bound.IPv6.Enabled && source.IPv6.Enabled {
		blocked = append(blocked, prefixRules([]netip.Prefix{netip.MustParsePrefix("::/0")})...)
	}
	// Reuse the domain port, address family and net denyOut projection. Here
	// its candidate set is all destinations the bound would forbid.
	mask := source
	mask.ProtectedAllow = blocked
	potential, err := domainProtectedExceptions(mask, actual.Request, actual.Domains)
	if err != nil || len(potential) == 0 {
		return err
	}
	sourceBlocked, err := subtract(protected(source), actual.DomainProtectedAllow)
	if err != nil {
		return err
	}
	return checkSpawnSubset(subset(potential, sourceBlocked), "domain destinations")
}

// IntersectSpawnCeilings attenuates a delegated ceiling. The zero value is
// deny, including credential routes. Restrictions survive serialization, and
// no ordinary workload grant can become a protected exception.
func IntersectSpawnCeilings(parent, requested Ceiling) (Ceiling, error) {
	parent, err := normalizeSpawnCeiling(parent)
	if err != nil {
		return Ceiling{}, err
	}
	requested, err = normalizeSpawnCeiling(requested)
	if err != nil {
		return Ceiling{}, err
	}
	open := spawnBrokerOpen(parent) && spawnBrokerOpen(requested)
	result := Ceiling{
		Version:               SchemaVersion,
		Mode:                  Deny,
		IPv6:                  IPv6{Enabled: parent.IPv6.Enabled && requested.IPv6.Enabled},
		AllowCredentialBroker: &open,
	}
	switch {
	case spawnBrokerOpen(parent):
		result.CredentialRoutes = requested.CredentialRoutes
	case spawnBrokerOpen(requested):
		result.CredentialRoutes = parent.CredentialRoutes
	default:
		for _, route := range parent.CredentialRoutes {
			if slices.Contains(requested.CredentialRoutes, route) {
				result.CredentialRoutes = append(result.CredentialRoutes, route)
			}
		}
	}
	if result.Infrastructure, err = intersect(parent.Infrastructure, requested.Infrastructure); err != nil {
		return Ceiling{}, err
	}
	if parent.Mode == Deny || requested.Mode == Deny {
		return result, nil
	}
	result.Mode = Allowlist
	switch {
	case parent.Mode == Allow && requested.Mode == Allow:
		result.Mode = Allow
	case parent.Mode == Allow:
		result.Rules, result.Domains = requested.Rules, requested.Domains
	case requested.Mode == Allow:
		result.Rules, result.Domains = parent.Rules, parent.Domains
	default:
		result.Rules, err = intersect(parent.Rules, requested.Rules)
		if err != nil {
			return Ceiling{}, err
		}
		result.Domains, err = intersectDomainRules(parent.Domains, requested.Domains)
		if err != nil {
			return Ceiling{}, err
		}
	}
	if !result.IPv6.Enabled {
		result.Rules = slices.DeleteFunc(result.Rules, func(r Rule) bool { return r.CIDR.Addr().Is6() })
	}
	if result.ProtectedAllow, err = intersect(parent.ProtectedAllow, requested.ProtectedAllow); err != nil {
		return Ceiling{}, err
	}
	// Slot isolation itself is not serialized in a Ceiling. Persist it as
	// protection of the same prefixes with no overridable exceptions.
	var slot []netip.Prefix
	if len(parent.slotIsolation)+len(requested.slotIsolation) > 0 {
		slot = slices.Concat(parent.slotIsolation, requested.slotIsolation)
		result.ProtectedAllow, err = subtract(result.ProtectedAllow, prefixRules(slot))
		if err != nil {
			return Ceiling{}, err
		}
	}
	result.Protected = slices.Concat(parent.Protected, requested.Protected, slot)
	if len(parent.DNSServers)+len(requested.DNSServers) > 0 {
		if err := intersectSpawnDNS(&result, parent, requested); err != nil {
			return Ceiling{}, err
		}
	}
	return normalizeCeiling(result, false)
}

func intersectSpawnDNS(result *Ceiling, parent, requested Ceiling) error {
	for _, c := range []Ceiling{parent, requested} {
		if _, err := dnsRules(c); err != nil {
			return err
		}
	}
	for _, pin := range parent.DNSServers {
		if !slices.Contains(requested.DNSServers, pin) {
			continue
		}
		candidate := *result
		candidate.DNSServers = []netip.Addr{pin}
		if _, err := dnsRules(candidate); errors.Is(err, ErrIncompatible) {
			// A protection declared on either side applies to the result, but
			// neither side can grant the other's protected resolver exception.
			continue
		} else if err != nil {
			return err
		}
		result.DNSServers = append(result.DNSServers, pin)
	}
	return nil
}
