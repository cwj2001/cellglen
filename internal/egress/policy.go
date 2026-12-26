package egress

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
)

// Protection table version 1. Metadata literals are listed explicitly even when
// a larger protected prefix covers them. Topology adds globally routed host and
// control addresses; this static table is never a substitute for that inventory.
var protectedTable = []string{
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
	"169.254.0.0/16", "100.64.0.0/10", "169.254.169.254/32",
	"fc00::/7", "fe80::/10", "::1/128", "fd00:ec2::254/128",
}

// These destinations cannot be made workload or infrastructure grants. Besides
// nonunicast destinations, transition/translation ranges are excluded so numeric
// IPv6 grants cannot act as an unexamined IPv4 protection bypass.
var invalidTable = []string{
	"0.0.0.0/8", "224.0.0.0/3", "::/128", "ff00::/8", "100::/64",
	"::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16",
}

func table(in []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// ProtectedPrefixes returns a fresh copy of the reviewed static table.
func ProtectedPrefixes() []netip.Prefix { return table(protectedTable) }

// InvalidPrefixes returns a fresh copy of the nonunicast and transition ranges
// that may never be granted or dialed as workload or broker destinations.
func InvalidPrefixes() []netip.Prefix { return table(invalidTable) }

func digest(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func same(a, b any) bool { x, _ := json.Marshal(a); y, _ := json.Marshal(b); return bytes.Equal(x, y) }
func validDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
}

func normalizePrefixes(in []netip.Prefix, limit int) ([]netip.Prefix, error) {
	if len(in) > limit {
		return nil, ErrExpansion
	}
	var out []netip.Prefix
	for _, p := range in {
		q, err := prefix(p)
		if err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if n := a.Addr().Compare(b.Addr()); n != 0 {
			return n
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out), nil
}

func normalizeSelection(s Selection, declaration bool) (Selection, error) {
	cr, err := NormalizeCredentialRoutes(s.CredentialRoutes)
	if err != nil {
		return Selection{}, err
	}
	if s.Mode == "" && len(cr) > 0 && len(s.Rules) == 0 && len(s.Domains) == 0 {
		s.Mode = Deny
	}
	if s.Mode != Deny && s.Mode != Allow && s.Mode != Allowlist {
		return Selection{}, fmt.Errorf("invalid egress mode")
	}
	if s.Mode != Allowlist && (len(s.Rules) > 0 || len(s.Domains) > 0) {
		return Selection{}, fmt.Errorf("rules require allowlist mode")
	}
	r, err := canonical(s.Rules, declaration)
	if err != nil {
		return Selection{}, err
	}
	d, err := canonicalDomainRules(s.Domains, declaration, nil)
	if err != nil {
		return Selection{}, err
	}
	s.Rules = r
	s.Domains = d
	s.CredentialRoutes = cr
	return s, nil
}

func normalizeRequest(r Request, declaration bool) (Request, error) {
	if r.Native != nil && (r.Internet != nil || r.NetworkPresent || r.AllowOut != nil || r.DenyOut != nil || r.AllowDomains != nil || r.DenyDomains != nil || len(r.CredentialRoutes) > 0) {
		return Request{}, fmt.Errorf("mixed egress selectors")
	}
	var err error
	if r.Native != nil {
		s, e := normalizeSelection(*r.Native, declaration)
		if e != nil {
			return Request{}, e
		}
		r.Native = &s
	}
	if r.CredentialRoutes, err = NormalizeCredentialRoutes(r.CredentialRoutes); err != nil {
		return Request{}, err
	}
	if r.Internet != nil {
		b := *r.Internet
		r.Internet = &b
	}
	if r.AllowOut, err = normalizePrefixes(r.AllowOut, MaxRules); err != nil {
		return Request{}, err
	}
	if r.AllowDomains, err = normalizeDomainPatterns(r.AllowDomains); err != nil {
		return Request{}, err
	}
	if r.DenyOut, err = normalizePrefixes(r.DenyOut, MaxRules); err != nil {
		return Request{}, err
	}
	if r.DenyDomains, err = normalizeDomainPatterns(r.DenyDomains); err != nil {
		return Request{}, err
	}
	if r.Infrastructure, err = canonicalEndpoints(r.Infrastructure, declaration); err != nil {
		return Request{}, err
	}
	return r, nil
}

func normalizeCeiling(c Ceiling, declaration bool) (Ceiling, error) {
	if c.Version != SchemaVersion {
		return Ceiling{}, fmt.Errorf("unsupported egress configuration version")
	}
	if c.Mode != Deny && c.Mode != Allow && c.Mode != Allowlist {
		return Ceiling{}, fmt.Errorf("invalid egress mode")
	}
	s, err := normalizeSelection(Selection{Mode: c.Mode, Rules: c.Rules, Domains: c.Domains, CredentialRoutes: c.CredentialRoutes}, declaration)
	if err != nil {
		return Ceiling{}, err
	}
	c.Rules = s.Rules
	c.Domains = s.Domains
	c.CredentialRoutes = s.CredentialRoutes
	if c.ProtectedAllow, err = canonical(c.ProtectedAllow, declaration); err != nil {
		return Ceiling{}, err
	}
	for _, r := range c.ProtectedAllow {
		if r.CIDR.Bits() == 0 {
			return Ceiling{}, fmt.Errorf("catch-all protected exception")
		}
	}
	if c.Infrastructure, err = canonical(c.Infrastructure, declaration); err != nil {
		return Ceiling{}, err
	}
	limit := maxProtectionPrefixes
	if declaration {
		limit = MaxRules
	}
	if c.Protected, err = normalizePrefixes(c.Protected, limit); err != nil {
		return Ceiling{}, err
	}
	if c.slotIsolation, err = normalizePrefixes(c.slotIsolation, MaxRules+2); err != nil {
		return Ceiling{}, err
	}
	if len(c.DNSServers) > MaxResolvers {
		return Ceiling{}, fmt.Errorf("too many resolvers")
	}
	var dns []netip.Addr
	for _, a := range c.DNSServers {
		a, err = address(a)
		if err != nil {
			return Ceiling{}, err
		}
		if !c.IPv6.Enabled && a.Is6() {
			return Ceiling{}, fmt.Errorf("IPv6 resolver requires IPv6")
		}
		for _, p := range c.slotIsolation {
			if p.Contains(a) {
				return Ceiling{}, fmt.Errorf("resolver overlaps slot isolation: %w", ErrIncompatible)
			}
		}
		dns = append(dns, a)
	}
	slices.SortFunc(dns, func(a, b netip.Addr) int { return a.Compare(b) })
	c.DNSServers = slices.Compact(dns)
	if !c.IPv6.Enabled {
		for _, rs := range [][]Rule{c.Rules, c.ProtectedAllow, c.Infrastructure} {
			for _, r := range rs {
				if r.CIDR.Addr().Is6() {
					return Ceiling{}, fmt.Errorf("IPv6 grant requires IPv6")
				}
			}
		}
	}
	return c, nil
}

func requested(r Request) ([]Rule, error) {
	if r.Native != nil {
		switch r.Native.Mode {
		case Deny:
			return nil, nil
		case Allow:
			return all(true), nil
		case Allowlist:
			return r.Native.Rules, nil
		}
	}
	var base []Rule
	if r.Internet != nil && *r.Internet {
		base = all(true)
	}
	base, err := subtract(base, prefixRules(r.DenyOut))
	if err != nil {
		return nil, err
	}
	return canonical(appendRules(base, prefixRules(r.AllowOut)), false)
}

func protected(c Ceiling) []Rule { return prefixRules(append(ProtectedPrefixes(), c.Protected...)) }

func workloadExclusions(slotIsolation []netip.Prefix) []netip.Prefix {
	return append(InvalidPrefixes(), slotIsolation...)
}

func overlapsDestinations(rules []Rule, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		for _, r := range rules {
			if p.Overlaps(r.CIDR) {
				return true
			}
		}
	}
	return false
}

func permitted(c Ceiling) ([]Rule, error) {
	var base []Rule
	switch c.Mode {
	case Allow:
		base = all(c.IPv6.Enabled)
	case Allowlist:
		base = c.Rules
	case Deny:
		return nil, nil
	}
	base, err := subtract(base, protected(c))
	if err != nil {
		return nil, err
	}
	base, err = canonical(appendRules(base, c.ProtectedAllow), false)
	if err != nil {
		return nil, err
	}
	base, err = subtract(base, prefixRules(workloadExclusions(c.slotIsolation)))
	if err != nil {
		return nil, err
	}
	// Broad workload permission cannot implicitly authorize arbitrary resolvers.
	base, err = subtract(base, dnsPortRules())
	if err != nil {
		return nil, err
	}
	resolvers, err := dnsRules(c)
	if err != nil {
		return nil, err
	}
	return canonical(appendRules(base, resolvers), false)
}

// InspectCeiling returns the same canonical identity and numeric grants used
// by Resolve, without making a tenant request or creating a capture.
func InspectCeiling(ceiling Ceiling) (string, []Rule, error) {
	c, err := normalizeCeiling(ceiling, false)
	if err != nil {
		return "", nil, err
	}
	grants, err := permitted(c)
	if err != nil {
		return "", nil, err
	}
	return digest(c), grants, nil
}

func subset(a, b []Rule) error {
	rest, err := subtract(a, b)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return ErrIncompatible
	}
	return nil
}

func dnsRules(c Ceiling) ([]Rule, error) {
	var out []Rule
	for _, a := range c.DNSServers {
		for _, p := range []Protocol{TCP, UDP} {
			out = append(out, Rule{netip.PrefixFrom(a, a.BitLen()), p, []PortRange{{53, 53}}})
		}
	}
	rs, err := canonicalEndpoints(out, false)
	if err != nil {
		return nil, err
	}
	// Resolver configuration is an explicit DNS ceiling, but cannot bypass a
	// protected destination without the separate operator exception.
	inProtected, err := intersect(rs, protected(c))
	if err != nil {
		return nil, err
	}
	if err = subset(inProtected, c.ProtectedAllow); err != nil {
		return nil, fmt.Errorf("resolver lacks protected exception: %w", err)
	}
	bad, err := intersect(rs, prefixRules(table(invalidTable)))
	if err != nil {
		return nil, err
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("invalid resolver destination")
	}
	return rs, nil
}

// Resolve intersects the request with the current ceiling. An explicitly
// nonempty request with an empty result is refused, not silently made deny.
// DNS is captured only when workload permissions actually exist; selected
// trusted storage remains independent of deny-workload mode.
func Resolve(ceiling Ceiling, request Request) (Captured, error) {
	c, err := normalizeCeiling(ceiling, false)
	if err != nil {
		return Captured{}, err
	}
	r, err := normalizeRequest(request, false)
	if err != nil {
		return Captured{}, err
	}
	want, err := requested(r)
	if err != nil {
		return Captured{}, err
	}
	cap, err := permitted(c)
	if err != nil {
		return Captured{}, err
	}
	effective, err := intersect(want, cap)
	if err != nil {
		return Captured{}, err
	}
	effectiveDomains, domainDeny, wantedDomains, err := resolveDomainSelection(c, r)
	if err != nil {
		return Captured{}, err
	}
	if (len(want) > 0 || wantedDomains) && len(effective) == 0 && len(effectiveDomains) == 0 {
		return Captured{}, ErrNotPermitted
	}
	wantRoutes := r.RequestedCredentialRoutes()
	if c.AllowCredentialBroker != nil && !*c.AllowCredentialBroker {
		for _, name := range wantRoutes {
			if !slices.Contains(c.CredentialRoutes, name) {
				return Captured{}, ErrNotPermitted
			}
		}
	}
	effectiveRoutes := slices.Clone(wantRoutes)
	if err = subset(r.Infrastructure, c.Infrastructure); err != nil {
		return Captured{}, fmt.Errorf("infrastructure exceeds ceiling: %w", err)
	}
	bad, err := intersect(r.Infrastructure, prefixRules(table(invalidTable)))
	if err != nil {
		return Captured{}, err
	}
	if len(bad) > 0 {
		return Captured{}, fmt.Errorf("invalid infrastructure destination")
	}
	var dns []Rule
	if len(effective) > 0 || len(effectiveDomains) > 0 {
		if len(effectiveDomains) > 0 && len(c.DNSServers) == 0 {
			return Captured{}, fmt.Errorf("domain policy requires configured resolvers: %w", ErrNotPermitted)
		}
		dns, err = dnsRules(c)
		if err != nil {
			return Captured{}, err
		}
	}
	exceptions, err := intersect(appendRules(effective, dns), c.ProtectedAllow)
	if err != nil {
		return Captured{}, err
	}
	domainExceptions, err := domainProtectedExceptions(c, r, effectiveDomains)
	if err != nil {
		return Captured{}, err
	}
	result := Captured{
		Version:              SchemaVersion,
		ProtectionVersion:    ProtectionVersion,
		CompilerVersion:      CompilerVersion,
		Request:              r,
		Effective:            effective,
		Domains:              effectiveDomains,
		DomainDeny:           domainDeny,
		DomainProtectedAllow: domainExceptions,
		CredentialRoutes:     effectiveRoutes,
		DNS:                  dns,
		Infrastructure:       r.Infrastructure,
		ProtectedAllow:       exceptions,
		IPv6:                 c.IPv6.Enabled,
		CeilingDigest:        digest(c),
	}
	result.Digest = digest(result)
	if err = ValidateCaptured(result); err != nil {
		return Captured{}, err
	}
	return result, nil
}

// ValidateCaptured is independent of today's operator file. It verifies strict
// canonical identity and internal invariants; CheckRestore also proves authority
// against the destination ceiling before any guest execution.
func ValidateCaptured(c Captured) error {
	weight := 0
	for _, rs := range [][]Rule{c.Effective, c.DNS, c.Infrastructure, c.ProtectedAllow, c.DomainProtectedAllow} {
		for _, r := range rs {
			weight += 1 + len(r.Ports)
			if weight > MaxExpansion {
				return ErrExpansion
			}
		}
	}
	for _, d := range c.Domains {
		weight += 1 + len(d.Ports)
		if weight > MaxExpansion {
			return ErrExpansion
		}
	}
	weight += len(c.DomainDeny) + len(c.CredentialRoutes) + len(c.CredentialRouteGrants)
	if weight > MaxExpansion {
		return ErrExpansion
	}
	encoded, err := json.Marshal(c)
	if err != nil || len(encoded) > MaxJSONBytes {
		return fmt.Errorf("captured egress exceeds encoding bound")
	}
	if c.Version != SchemaVersion || c.ProtectionVersion != ProtectionVersion || c.CompilerVersion != CompilerVersion {
		return fmt.Errorf("unsupported captured egress version")
	}
	if !validDigest(c.CeilingDigest) || !validDigest(c.Digest) {
		return fmt.Errorf("invalid egress digest")
	}
	original := c.Digest
	c.Digest = ""
	if digest(c) != original {
		return fmt.Errorf("captured egress digest mismatch")
	}
	c.Digest = original
	r, err := normalizeRequest(c.Request, false)
	if err != nil || !same(r, c.Request) {
		return fmt.Errorf("noncanonical captured request")
	}
	for i, rs := range [][]Rule{c.Effective, c.DNS, c.Infrastructure, c.ProtectedAllow} {
		var normal []Rule
		var e error
		if i == 1 || i == 2 {
			normal, e = canonicalEndpoints(rs, false)
		} else {
			normal, e = canonical(rs, false)
		}
		if e != nil || !same(normal, rs) {
			return fmt.Errorf("noncanonical captured rules")
		}
		if !c.IPv6 {
			for _, r := range rs {
				if r.CIDR.Addr().Is6() {
					return fmt.Errorf("captured IPv6 grant while disabled")
				}
			}
		}
	}
	want, err := requested(r)
	if err != nil {
		return err
	}
	if err = subset(c.Effective, want); err != nil {
		return fmt.Errorf("effective policy exceeds request")
	}
	if !same(c.Infrastructure, r.Infrastructure) {
		return fmt.Errorf("captured infrastructure differs from selection")
	}
	if len(c.Effective) == 0 && len(c.Domains) == 0 && len(c.DNS) > 0 {
		return fmt.Errorf("deny policy cannot grant DNS")
	}
	if err = validateCapturedDomains(c, r); err != nil {
		return err
	}
	normalRoutes, err := NormalizeCredentialRoutes(c.CredentialRoutes)
	if err != nil || !same(normalRoutes, c.CredentialRoutes) {
		return fmt.Errorf("noncanonical captured credential routes")
	}
	if !slices.Equal(c.CredentialRoutes, r.RequestedCredentialRoutes()) {
		return fmt.Errorf("captured credential routes differ from request")
	}
	if len(c.CredentialRouteGrants) > 0 {
		if len(c.CredentialRouteGrants) != len(c.CredentialRoutes) {
			return fmt.Errorf("captured credential route grants differ from selected routes")
		}
		for i, g := range c.CredentialRouteGrants {
			if g.Name != c.CredentialRoutes[i] {
				return fmt.Errorf("captured credential route grants differ from selected routes")
			}
			origin, err := CanonicalCredentialOrigin(g.Origin)
			if err != nil || origin != g.Origin {
				return fmt.Errorf("noncanonical captured credential route origin")
			}
			if g.SecretRef != "" && (g.Secretless || !ValidCredentialSecretRef(g.SecretRef)) {
				return fmt.Errorf("invalid captured credential route secret reference")
			}
		}
		var ports [MaxCredentialRoutes + 1]uint16
		if len(c.appendCredentialBrokerPorts(ports[:0])) > MaxCredentialBrokerPorts {
			return ErrExpansion
		}
	}
	normalBrokerHosts, err := NormalizeBrokerHosts(c.BrokerHosts)
	if err != nil || !same(normalBrokerHosts, c.BrokerHosts) {
		return fmt.Errorf("noncanonical captured broker hosts")
	}
	for _, h := range c.BrokerHosts {
		if !BrokerHostAllowed(c, h) {
			return fmt.Errorf("captured broker host exceeds workload egress policy")
		}
	}
	for _, r := range c.DNS {
		if r.CIDR.Bits() != r.CIDR.Addr().BitLen() || !slices.Equal(r.Ports, []PortRange{{53, 53}}) {
			return fmt.Errorf("invalid captured resolver")
		}
	}
	dnsWorkload, err := intersect(c.Effective, dnsPortRules())
	if err != nil {
		return err
	}
	if err = subset(dnsWorkload, c.DNS); err != nil {
		return fmt.Errorf("workload DNS exceeds captured resolvers")
	}
	combined := appendRules(c.Effective, c.DNS)
	if err = subset(c.ProtectedAllow, combined); err != nil {
		return fmt.Errorf("unselected protected exception")
	}
	protectedPart, err := intersect(combined, prefixRules(ProtectedPrefixes()))
	if err != nil {
		return err
	}
	if err = subset(protectedPart, c.ProtectedAllow); err != nil {
		return fmt.Errorf("unprotected captured grant")
	}
	bad, err := intersect(appendRules(combined, c.Infrastructure), prefixRules(table(invalidTable)))
	if err != nil {
		return err
	}
	if len(bad) > 0 {
		return fmt.Errorf("invalid captured destination")
	}
	return nil
}

// CheckRestore never intersects or re-resolves a capture: incompatible captures
// are refused. A broader ceiling cannot broaden the accepted semantic value.
func CheckRestore(ceiling Ceiling, captured Captured) error {
	if err := ValidateCaptured(captured); err != nil {
		return err
	}
	c, err := normalizeCeiling(ceiling, false)
	if err != nil {
		return err
	}
	if captured.IPv6 && !c.IPv6.Enabled {
		return ErrIncompatible
	}
	cap, err := permitted(c)
	if err != nil {
		return err
	}
	if err = subset(captured.Effective, cap); err != nil {
		return err
	}
	if len(captured.Domains) > 0 {
		if c.Mode == Deny {
			return ErrIncompatible
		}
		if c.Mode == Allowlist {
			capDomains, err := permittedDomains(c)
			if err != nil {
				return err
			}
			if err = subsetDomains(captured.Domains, capDomains); err != nil {
				return err
			}
		}
	}
	if len(captured.DNS) > 0 {
		dns, err := dnsRules(c)
		if err != nil {
			return err
		}
		if err = subset(captured.DNS, dns); err != nil {
			return err
		}
	}
	if err = subset(captured.ProtectedAllow, c.ProtectedAllow); err != nil {
		return err
	}
	if len(captured.DomainProtectedAllow) > 0 {
		if overlapsDestinations(captured.DomainProtectedAllow, c.slotIsolation) {
			return ErrIncompatible
		}
		if err = subset(captured.DomainProtectedAllow, c.ProtectedAllow); err != nil {
			return err
		}
	}
	if err = subset(captured.Infrastructure, c.Infrastructure); err != nil {
		return err
	}
	if c.AllowCredentialBroker != nil && !*c.AllowCredentialBroker {
		for _, route := range captured.CredentialRoutes {
			if !slices.Contains(c.CredentialRoutes, route) {
				return ErrIncompatible
			}
		}
	}
	if len(captured.BrokerHosts) > 0 {
		if c.Mode == Deny {
			return ErrIncompatible
		}
		if c.Mode == Allowlist {
			for _, h := range captured.BrokerHosts {
				allowed := false
				for _, d := range c.Domains {
					if domainRuleAllowsTCP443(d) && patternCoversCanonical(d.Domain, h) {
						allowed = true
						break
					}
				}
				if !allowed {
					return ErrIncompatible
				}
			}
		}
	}
	return nil
}

func dnsPortRules() []Rule {
	rules := all(true)
	for i := range rules {
		rules[i].Ports = []PortRange{{53, 53}}
	}
	return rules
}
