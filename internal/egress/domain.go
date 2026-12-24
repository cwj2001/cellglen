package egress

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// CanonicalDomainName validates and canonicalizes an exact ASCII DNS domain
// name (FQDN). It strips at most one trailing dot, lowercases ASCII letters,
// requires at least two valid RFC 1035/1123 LDH labels, rejects numeric IP
// literals, numeric-only TLDs, wildcards and oversized names.
//
// Both policy resolution and internal/egressdns share this function as the
// single authority for canonical domain identity.
func CanonicalDomainName(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("empty domain name")
	}
	if strings.HasSuffix(raw, "..") {
		return "", fmt.Errorf("invalid domain name")
	}
	s := strings.TrimSuffix(raw, ".")
	if s == "" || len(s) > MaxDomainLength {
		return "", fmt.Errorf("invalid domain length")
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return "", fmt.Errorf("invalid domain character")
		}
		b.WriteByte(c)
	}
	canonical := b.String()
	if _, err := netip.ParseAddr(canonical); err == nil {
		return "", fmt.Errorf("domain cannot be an IP address")
	}
	labels := strings.Split(canonical, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("domain requires at least two labels")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid domain label length")
		}
		first, last := label[0], label[len(label)-1]
		if first == '-' || last == '-' {
			return "", fmt.Errorf("invalid domain label boundary")
		}
	}
	tld := labels[len(labels)-1]
	hasLetter := false
	for i := range len(tld) {
		if tld[i] >= 'a' && tld[i] <= 'z' {
			hasLetter = true
			break
		}
	}
	if !hasLetter {
		return "", fmt.Errorf("domain TLD cannot be numeric")
	}
	return canonical, nil
}

// CanonicalDomainPattern validates and canonicalizes an exact domain or
// subdomain wildcard (*.example.com). Wildcards require at least two suffix
// labels so catch-all patterns such as "*" or "*.com" are rejected.
func CanonicalDomainPattern(raw string) (string, error) {
	if strings.HasPrefix(raw, "*.") {
		suffix, err := CanonicalDomainName(raw[2:])
		if err != nil {
			return "", err
		}
		// Any concrete matching FQDN adds at least a 1-byte label plus '.'.
		if len(suffix)+2 > MaxDomainLength {
			return "", fmt.Errorf("wildcard domain exceeds maximum length")
		}
		return "*." + suffix, nil
	}
	return CanonicalDomainName(raw)
}

func isWildcardPattern(p string) bool { return strings.HasPrefix(p, "*.") }

func domainMatchesCanonical(fqdn, pattern string) bool {
	if !isWildcardPattern(pattern) {
		return fqdn == pattern
	}
	return strings.HasSuffix(fqdn, "."+pattern[2:])
}

// DomainMatches reports whether rawFQDN matches rawPattern using canonical
// domain semantics. Invalid inputs always return false.
func DomainMatches(rawFQDN, rawPattern string) bool {
	fqdn, err := CanonicalDomainName(rawFQDN)
	if err != nil {
		return false
	}
	pattern, err := CanonicalDomainPattern(rawPattern)
	if err != nil {
		return false
	}
	return domainMatchesCanonical(fqdn, pattern)
}

// DomainDenied reports whether a concrete canonical FQDN is denied by domainDeny
// under CellGlen's most-specific-pattern precedence (a narrower positive rule in
// domains overrides a broader deny, while a narrower deny overrides a broader
// positive rule).
func DomainDenied(rawFQDN string, domains []DomainRule, domainDeny []string) bool {
	if len(domainDeny) == 0 {
		return false
	}
	fqdn, err := CanonicalDomainName(rawFQDN)
	if err != nil {
		return true
	}
	for _, d := range domainDeny {
		if !domainMatchesCanonical(fqdn, d) {
			continue
		}
		overridden := false
		for _, r := range domains {
			if r.Domain != d && patternCoversCanonical(d, r.Domain) && domainMatchesCanonical(fqdn, r.Domain) {
				overridden = true
				break
			}
		}
		if !overridden {
			return true
		}
	}
	return false
}

// DomainAllowsTCP443 reports whether a concrete canonical FQDN is explicitly
// permitted on TCP 443 by domains without being denied by domainDeny.
func DomainAllowsTCP443(rawFQDN string, domains []DomainRule, domainDeny []string) bool {
	fqdn, err := CanonicalDomainName(rawFQDN)
	if err != nil {
		return false
	}
	if DomainDenied(fqdn, domains, domainDeny) {
		return false
	}
	for _, r := range domains {
		if domainRuleAllowsTCP443(r) && domainMatchesCanonical(fqdn, r.Domain) {
			return true
		}
	}
	return false
}

// patternCoversCanonical reports whether every concrete FQDN matched by narrow
// is also matched by broad.
func patternCoversCanonical(broad, narrow string) bool {
	if broad == narrow {
		return true
	}
	if !isWildcardPattern(broad) {
		return false
	}
	bs := broad[2:]
	if isWildcardPattern(narrow) {
		return strings.HasSuffix(narrow[2:], "."+bs)
	}
	return strings.HasSuffix(narrow, "."+bs)
}

func intersectDomainPattern(a, b string) (string, bool) {
	if patternCoversCanonical(a, b) {
		return b, true
	}
	if patternCoversCanonical(b, a) {
		return a, true
	}
	return "", false
}

func normalizeDomainPatterns(in []string) ([]string, error) {
	if len(in) > MaxRules {
		return nil, ErrExpansion
	}
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		p, err := CanonicalDomainPattern(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

type domainKey struct {
	domain   string
	protocol Protocol
}

// canonicalDomainRules normalizes, merges, deduplicates and orders domain
// rules. Redundant ports already covered by a strictly broader wildcard are
// absorbed unless a deny pattern sits between the broader wildcard and the
// narrower rule.
func canonicalDomainRules(in []DomainRule, declaration bool, denyPatterns []string) ([]DomainRule, error) {
	limit := MaxExpansion
	if declaration {
		limit = MaxRules
	}
	if len(in) > limit {
		return nil, ErrExpansion
	}
	if len(in) == 0 {
		return nil, nil
	}
	merged := make(map[domainKey][]PortRange, len(in))
	for _, r := range in {
		if r.Protocol != TCP && r.Protocol != UDP {
			return nil, fmt.Errorf("only tcp and udp are supported")
		}
		dom, err := CanonicalDomainPattern(r.Domain)
		if err != nil {
			return nil, err
		}
		if len(r.Ports) > MaxExpansion {
			return nil, ErrExpansion
		}
		if len(r.Ports) == 0 || (declaration && len(r.Ports) > MaxPortRanges) {
			return nil, fmt.Errorf("explicit bounded ports required")
		}
		ps, err := ports(r.Ports)
		if err != nil {
			return nil, err
		}
		k := domainKey{domain: dom, protocol: r.Protocol}
		merged[k] = unionPorts(merged[k], ps)
	}
	keys := make([]domainKey, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	// Process broadest wildcards first so ancestor absorption is deterministic.
	slices.SortFunc(keys, func(a, b domainKey) int {
		aw, bw := isWildcardPattern(a.domain), isWildcardPattern(b.domain)
		if aw != bw {
			if aw {
				return -1
			}
			return 1
		}
		if aw && len(a.domain) != len(b.domain) {
			return len(a.domain) - len(b.domain)
		}
		if a.domain != b.domain {
			return strings.Compare(a.domain, b.domain)
		}
		return strings.Compare(string(a.protocol), string(b.protocol))
	})
	kept := make([]DomainRule, 0, len(keys))
	weight := 0
	for _, k := range keys {
		ps := merged[k]
		for _, prev := range kept {
			if prev.Protocol != k.protocol || !patternCoversCanonical(prev.Domain, k.domain) || prev.Domain == k.domain {
				continue
			}
			blockedByDeny := false
			for _, d := range denyPatterns {
				if patternCoversCanonical(prev.Domain, d) && prev.Domain != d && patternCoversCanonical(d, k.domain) {
					blockedByDeny = true
					break
				}
			}
			if !blockedByDeny {
				ps = minusPorts(ps, prev.Ports)
				if len(ps) == 0 {
					break
				}
			}
		}
		if len(ps) == 0 {
			continue
		}
		kept = append(kept, DomainRule{Domain: k.domain, Protocol: k.protocol, Ports: ps})
		weight += 1 + len(ps)
		if weight > MaxExpansion {
			return nil, ErrExpansion
		}
	}
	slices.SortFunc(kept, func(a, b DomainRule) int {
		if a.Domain != b.Domain {
			return strings.Compare(a.Domain, b.Domain)
		}
		return strings.Compare(string(a.Protocol), string(b.Protocol))
	})
	if len(kept) == 0 {
		return nil, nil
	}
	return kept, nil
}

func subtractDomainPort53(in []DomainRule) []DomainRule {
	if len(in) == 0 {
		return nil
	}
	port53 := []PortRange{{53, 53}}
	out := make([]DomainRule, 0, len(in))
	for _, r := range in {
		ps := minusPorts(r.Ports, port53)
		if len(ps) > 0 {
			out = append(out, DomainRule{Domain: r.Domain, Protocol: r.Protocol, Ports: ps})
		}
	}
	return out
}

func domainRulesFromPatterns(patterns []string) []DomainRule {
	if len(patterns) == 0 {
		return nil
	}
	out := make([]DomainRule, 0, 2*len(patterns))
	for _, p := range patterns {
		for _, proto := range []Protocol{TCP, UDP} {
			out = append(out, DomainRule{Domain: p, Protocol: proto, Ports: []PortRange{{1, 65535}}})
		}
	}
	return out
}

func intersectDomainRules(a, b []DomainRule) ([]DomainRule, error) {
	if len(a) == 0 || len(b) == 0 {
		return nil, nil
	}
	var out []DomainRule
	for _, x := range a {
		for _, y := range b {
			if x.Protocol != y.Protocol {
				continue
			}
			dom, ok := intersectDomainPattern(x.Domain, y.Domain)
			if !ok {
				continue
			}
			ps := intersectPorts(x.Ports, y.Ports)
			if len(ps) == 0 {
				continue
			}
			out = append(out, DomainRule{Domain: dom, Protocol: x.Protocol, Ports: ps})
			if len(out) > MaxExpansion {
				return nil, ErrExpansion
			}
		}
	}
	return canonicalDomainRules(out, false, nil)
}

func subsetDomains(a, b []DomainRule) error {
	for _, ra := range a {
		var covered []PortRange
		for _, rb := range b {
			if rb.Protocol == ra.Protocol && patternCoversCanonical(rb.Domain, ra.Domain) {
				covered = unionPorts(covered, rb.Ports)
			}
		}
		if len(minusPorts(ra.Ports, covered)) > 0 {
			return ErrIncompatible
		}
	}
	return nil
}

func permittedDomains(c Ceiling) ([]DomainRule, error) {
	if c.Mode != Allowlist {
		return nil, nil
	}
	return canonicalDomainRules(subtractDomainPort53(c.Domains), false, nil)
}

func canonicalDomainDeny(deny []string, domains []DomainRule) []string {
	if len(deny) == 0 || len(domains) == 0 {
		return nil
	}
	var filtered []string
	for _, d := range deny {
		strictlyUnder := false
		for _, r := range domains {
			if patternCoversCanonical(r.Domain, d) && r.Domain != d {
				strictlyUnder = true
				break
			}
		}
		if strictlyUnder {
			filtered = append(filtered, d)
		}
	}
	if len(filtered) == 0 {
		return nil
	}
	slices.Sort(filtered)
	filtered = slices.Compact(filtered)
	// Remove a narrower deny pattern if a broader deny pattern covers it without
	// any positive domain rule sitting between them.
	var out []string
	for _, d := range filtered {
		redundant := false
		for _, other := range filtered {
			if other == d || !patternCoversCanonical(other, d) {
				continue
			}
			interveningAllow := false
			for _, r := range domains {
				if patternCoversCanonical(other, r.Domain) && other != r.Domain && patternCoversCanonical(r.Domain, d) {
					interveningAllow = true
					break
				}
			}
			if !interveningAllow {
				redundant = true
				break
			}
		}
		if !redundant {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func resolveDomainSelection(c Ceiling, r Request) (domains []DomainRule, deny []string, wanted bool, err error) {
	capDomains, err := permittedDomains(c)
	if err != nil {
		return nil, nil, false, err
	}
	clipToCeiling := func(want []DomainRule) ([]DomainRule, error) {
		want = subtractDomainPort53(want)
		if len(want) == 0 || c.Mode == Deny {
			return nil, nil
		}
		if c.Mode == Allow {
			return canonicalDomainRules(want, false, nil)
		}
		return intersectDomainRules(want, capDomains)
	}
	if r.Native != nil {
		switch r.Native.Mode {
		case Deny:
			return nil, nil, false, nil
		case Allow:
			if c.Mode == Allowlist && len(capDomains) > 0 {
				return capDomains, nil, true, nil
			}
			return nil, nil, false, nil
		case Allowlist:
			if len(r.Native.Domains) == 0 {
				return nil, nil, false, nil
			}
			eff, err := clipToCeiling(r.Native.Domains)
			return eff, nil, true, err
		}
	}
	internet := r.Internet != nil && *r.Internet
	if internet && c.Mode == Allow && len(r.DenyDomains) > 0 {
		return nil, nil, true, fmt.Errorf("domain deny cannot be enforced over unrestricted numeric allow ceiling: %w", ErrNotPermitted)
	}
	var baseline []DomainRule
	if internet && c.Mode == Allowlist {
		baseline = slices.Clone(capDomains)
	}
	var survivingBaseline []DomainRule
	for _, b := range baseline {
		coveredByDeny := false
		for _, d := range r.DenyDomains {
			if patternCoversCanonical(d, b.Domain) {
				coveredByDeny = true
				break
			}
		}
		if !coveredByDeny {
			survivingBaseline = append(survivingBaseline, b)
		}
	}
	var survivingDeny []string
	if internet && len(survivingBaseline) > 0 {
		for _, d := range r.DenyDomains {
			for _, b := range survivingBaseline {
				if patternCoversCanonical(b.Domain, d) && b.Domain != d {
					survivingDeny = append(survivingDeny, d)
					break
				}
			}
		}
	}
	allowClipped, err := clipToCeiling(domainRulesFromPatterns(r.AllowDomains))
	if err != nil {
		return nil, nil, false, err
	}
	// Explicit allowDomains override denyDomains for any covered pattern.
	if len(survivingDeny) > 0 && len(allowClipped) > 0 {
		var keptDeny []string
		for _, d := range survivingDeny {
			overridden := false
			for _, a := range allowClipped {
				if patternCoversCanonical(a.Domain, d) {
					overridden = true
					break
				}
			}
			if !overridden {
				keptDeny = append(keptDeny, d)
			}
		}
		survivingDeny = keptDeny
	}
	combinedRaw := make([]DomainRule, 0, len(survivingBaseline)+len(allowClipped))
	combinedRaw = append(combinedRaw, survivingBaseline...)
	combinedRaw = append(combinedRaw, allowClipped...)
	finalDeny := canonicalDomainDeny(survivingDeny, combinedRaw)
	finalDomains, err := canonicalDomainRules(combinedRaw, false, finalDeny)
	if err != nil {
		return nil, nil, false, err
	}
	finalDeny = canonicalDomainDeny(finalDeny, finalDomains)
	wanted = len(r.AllowDomains) > 0 || (internet && c.Mode == Allowlist && len(capDomains) > 0)
	return finalDomains, finalDeny, wanted, nil
}

// domainProtectedExceptions captures the subset of ceiling.ProtectedAllow whose
// protocol/ports can actually be exercised by effectiveDomains (excluding port
// 53, invalid and slot destinations, and net caller numeric denyOut).
func domainProtectedExceptions(c Ceiling, r Request, effectiveDomains []DomainRule) ([]Rule, error) {
	if len(effectiveDomains) == 0 || len(c.ProtectedAllow) == 0 {
		return nil, nil
	}
	var portMask []Rule
	for _, proto := range []Protocol{TCP, UDP} {
		var ps []PortRange
		for _, d := range effectiveDomains {
			if d.Protocol == proto {
				ps = unionPorts(ps, d.Ports)
			}
		}
		if len(ps) == 0 {
			continue
		}
		portMask = append(portMask, Rule{CIDR: netip.MustParsePrefix("0.0.0.0/0"), Protocol: proto, Ports: ps})
		if c.IPv6.Enabled {
			portMask = append(portMask, Rule{CIDR: netip.MustParsePrefix("::/0"), Protocol: proto, Ports: ps})
		}
	}
	ex, err := intersect(c.ProtectedAllow, portMask)
	if err != nil {
		return nil, err
	}
	ex, err = subtract(ex, prefixRules(workloadExclusions(c.slotIsolation)))
	if err != nil {
		return nil, err
	}
	ex, err = subtract(ex, dnsPortRules())
	if err != nil {
		return nil, err
	}
	netDeny, err := requestNetNumericDeny(r)
	if err != nil {
		return nil, err
	}
	if len(netDeny) > 0 {
		ex, err = subtract(ex, netDeny)
		if err != nil {
			return nil, err
		}
	}
	return ex, nil
}

func requestNetNumericDeny(r Request) ([]Rule, error) {
	if r.Native != nil || len(r.DenyOut) == 0 {
		return nil, nil
	}
	return subtract(prefixRules(r.DenyOut), prefixRules(r.AllowOut))
}

// DomainGrantsForName evaluates the frozen captured domain allowlist and
// exclusions for rawName. It returns the canonical FQDN and the merged
// protocol/port grants authorized for that name before destination IP checks.
func (c Captured) DomainGrantsForName(rawName string) (string, []DomainPortGrant, bool) {
	if len(c.Domains) == 0 {
		return "", nil, false
	}
	name, err := CanonicalDomainName(rawName)
	if err != nil {
		return "", nil, false
	}
	var tcpPorts, udpPorts []PortRange
	for _, r := range c.Domains {
		if !domainMatchesCanonical(name, r.Domain) {
			continue
		}
		blocked := false
		for _, d := range c.DomainDeny {
			if domainMatchesCanonical(name, d) && patternCoversCanonical(r.Domain, d) {
				blocked = true
				break
			}
		}
		if blocked {
			continue
		}
		if r.Protocol == TCP {
			tcpPorts = unionPorts(tcpPorts, r.Ports)
		} else if r.Protocol == UDP {
			udpPorts = unionPorts(udpPorts, r.Ports)
		}
	}
	var grants []DomainPortGrant
	if len(tcpPorts) > 0 {
		grants = append(grants, DomainPortGrant{Protocol: TCP, Ports: tcpPorts})
	}
	if len(udpPorts) > 0 {
		grants = append(grants, DomainPortGrant{Protocol: UDP, Ports: udpPorts})
	}
	if len(grants) == 0 {
		return "", nil, false
	}
	return name, grants, true
}

// DomainDestinationPolicy binds an immutable Captured domain policy to the
// current node's authoritative protection inventory and protected-exception
// ceiling so resolved DNS addresses can be authorized into exact leases.
type DomainDestinationPolicy struct {
	captured       Captured
	protected      []netip.Prefix
	excluded       []netip.Prefix
	protectedAllow []Rule
	netNumericDeny []Rule
}

// NewDomainDestinationPolicy validates captured against ceiling and freezes an
// immutable destination-address authorizer with the combined static, ceiling
// and extraProtected (topology host/slot/control/gateway) protection tables.
func NewDomainDestinationPolicy(ceiling Ceiling, captured Captured, extraProtected []netip.Prefix) (*DomainDestinationPolicy, error) {
	c, err := normalizeCeiling(ceiling, false)
	if err != nil {
		return nil, err
	}
	extra, err := normalizePrefixes(extraProtected, maxProtectionPrefixes)
	if err != nil {
		return nil, err
	}
	if len(extra) > 0 {
		c.Protected = append(slices.Clone(c.Protected), extra...)
		c.Protected, err = normalizePrefixes(c.Protected, maxProtectionPrefixes)
		if err != nil {
			return nil, err
		}
	}
	if err := CheckRestore(c, captured); err != nil {
		return nil, err
	}
	staticProt := ProtectedPrefixes()
	combinedProtected := make([]netip.Prefix, 0, len(staticProt)+len(c.Protected))
	combinedProtected = append(combinedProtected, staticProt...)
	combinedProtected = append(combinedProtected, c.Protected...)
	protAllow, err := intersect(captured.DomainProtectedAllow, c.ProtectedAllow)
	if err != nil {
		return nil, err
	}
	protAllow, err = subtract(protAllow, prefixRules(table(invalidTable)))
	if err != nil {
		return nil, err
	}
	protAllow, err = subtract(protAllow, dnsPortRules())
	if err != nil {
		return nil, err
	}
	netDeny, err := requestNetNumericDeny(captured.Request)
	if err != nil {
		return nil, err
	}
	if len(netDeny) > 0 {
		protAllow, err = subtract(protAllow, netDeny)
		if err != nil {
			return nil, err
		}
	}
	return &DomainDestinationPolicy{
		captured:       captured,
		protected:      combinedProtected,
		excluded:       workloadExclusions(c.slotIsolation),
		protectedAllow: protAllow,
		netNumericDeny: netDeny,
	}, nil
}

// NewDomainDestinationPolicyForTopology validates topology and derives the
// authoritative host/slot/control/gateway protection prefixes before building
// the destination authorizer.
func NewDomainDestinationPolicyForTopology(ceiling Ceiling, captured Captured, top Topology) (*DomainDestinationPolicy, error) {
	ps, err := topologyProtection(top)
	if err != nil {
		return nil, err
	}
	if captured.IPv6 != top.Guest6.IsValid() {
		return nil, fmt.Errorf("IPv6 policy requires matching routed topology")
	}
	return NewDomainDestinationPolicy(ceiling.WithSlotIsolation(top), captured, ps)
}

// ReconstructDomainDestinationPolicyForTopology builds an immutable destination
// authorizer for an already-applied, root-owned slot capture without re-running
// admission CheckRestore against today's ceiling or captured.Effective. Like
// Reconstruct vs Compile, it grants no new admission/install authority; callers
// must first prove exact slot/receipt/enforcement custody. It still enforces
// ValidateCaptured, static ProtectedPrefixes, current extraProtected (operator
// Protected prefixes), current topology protection (host/slot/control/gateway),
// non-overridable slot isolation, invalid/transition tables, caller denyOut,
// and only the slot's frozen DomainProtectedAllow exceptions.
func ReconstructDomainDestinationPolicyForTopology(captured Captured, extraProtected []netip.Prefix, top Topology) (*DomainDestinationPolicy, error) {
	if err := ValidateCaptured(captured); err != nil {
		return nil, err
	}
	ps, err := topologyProtection(top)
	if err != nil {
		return nil, err
	}
	if captured.IPv6 != top.Guest6.IsValid() {
		return nil, fmt.Errorf("IPv6 policy requires matching routed topology")
	}
	isolation := top.SlotIsolation()
	if overlapsDestinations(captured.Effective, isolation) || overlapsDestinations(captured.DNS, isolation) {
		return nil, ErrIncompatible
	}
	extra, err := normalizePrefixes(extraProtected, maxProtectionPrefixes)
	if err != nil {
		return nil, err
	}
	staticProt := ProtectedPrefixes()
	combinedProtected := make([]netip.Prefix, 0, len(staticProt)+len(extra)+len(ps))
	combinedProtected = append(combinedProtected, staticProt...)
	combinedProtected = append(combinedProtected, extra...)
	combinedProtected = append(combinedProtected, ps...)

	protAllow := slices.Clone(captured.DomainProtectedAllow)
	if len(protAllow) > 0 {
		protAllow, err = subtract(protAllow, prefixRules(table(invalidTable)))
		if err != nil {
			return nil, err
		}
		protAllow, err = subtract(protAllow, dnsPortRules())
		if err != nil {
			return nil, err
		}
	}
	netDeny, err := requestNetNumericDeny(captured.Request)
	if err != nil {
		return nil, err
	}
	if len(netDeny) > 0 && len(protAllow) > 0 {
		protAllow, err = subtract(protAllow, netDeny)
		if err != nil {
			return nil, err
		}
	}
	return &DomainDestinationPolicy{
		captured:       captured,
		protected:      combinedProtected,
		excluded:       workloadExclusions(isolation),
		protectedAllow: protAllow,
		netNumericDeny: netDeny,
	}, nil
}

// Captured returns a defensive copy of the frozen policy bound to this
// destination authorizer.
func (p *DomainDestinationPolicy) Captured() Captured { return p.captured }

// IPv6Enabled reports whether the frozen capture permits IPv6 egress.
func (p *DomainDestinationPolicy) IPv6Enabled() bool { return p.captured.IPv6 }

// AllowsName checks whether rawName is permitted by the frozen domain policy.
func (p *DomainDestinationPolicy) AllowsName(rawName string) (string, bool) {
	name, _, ok := p.captured.DomainGrantsForName(rawName)
	return name, ok
}

// GrantsForName returns the canonical name and protocol/port grants for rawName
// prior to destination address checks.
func (p *DomainDestinationPolicy) GrantsForName(rawName string) (string, []DomainPortGrant, bool) {
	return p.captured.DomainGrantsForName(rawName)
}

// AuthorizeAddress derives the exact endpoint rules permitted when rawName
// resolves to addr. It refuses invalid, IPv4-mapped IPv6, disabled-IPv6,
// slot, caller-denied (denyOut minus allowOut), and protected destinations
// without a matching exception.
func (p *DomainDestinationPolicy) AuthorizeAddress(rawName string, addr netip.Addr) ([]Rule, error) {
	_, grants, ok := p.captured.DomainGrantsForName(rawName)
	if !ok {
		return nil, ErrNotPermitted
	}
	// Reject invalid, zoned, and IPv4-mapped IPv6 addresses BEFORE any unmapping
	// so AAAA responses cannot smuggle ::ffff:169.254.169.254 past IPv6 checks.
	if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return nil, ErrNotPermitted
	}
	if addr.Is6() && !p.captured.IPv6 {
		return nil, ErrNotPermitted
	}
	for _, bad := range p.excluded {
		if bad.Contains(addr) {
			return nil, ErrNotPermitted
		}
	}
	for _, denied := range p.netNumericDeny {
		if denied.CIDR.Contains(addr) {
			return nil, ErrNotPermitted
		}
	}
	exact := netip.PrefixFrom(addr, addr.BitLen())
	candidates := make([]Rule, 0, len(grants))
	for _, g := range grants {
		candidates = append(candidates, Rule{CIDR: exact, Protocol: g.Protocol, Ports: slices.Clone(g.Ports)})
	}
	isProtected := false
	for _, prot := range p.protected {
		if prot.Contains(addr) {
			isProtected = true
			break
		}
	}
	if isProtected {
		var err error
		candidates, err = intersect(candidates, p.protectedAllow)
		if err != nil {
			return nil, err
		}
	}
	if len(candidates) == 0 {
		return nil, ErrNotPermitted
	}
	return canonicalEndpoints(candidates, false)
}

func validateCapturedDomains(c Captured, r Request) error {
	if len(c.Domains) == 0 {
		if len(c.DomainDeny) > 0 || len(c.DomainProtectedAllow) > 0 {
			return fmt.Errorf("domain exclusions or exceptions require domain rules")
		}
		return nil
	}
	if len(c.DNS) == 0 {
		return fmt.Errorf("domain policy requires captured resolvers")
	}
	normDeny, err := normalizeDomainPatterns(c.DomainDeny)
	if err != nil || !same(normDeny, c.DomainDeny) {
		return fmt.Errorf("noncanonical captured domain exclusions")
	}
	expectedDeny := canonicalDomainDeny(c.DomainDeny, c.Domains)
	if !same(expectedDeny, c.DomainDeny) {
		return fmt.Errorf("noncanonical captured domain exclusions")
	}
	normDomains, err := canonicalDomainRules(c.Domains, false, c.DomainDeny)
	if err != nil || !same(normDomains, c.Domains) {
		return fmt.Errorf("noncanonical captured domain rules")
	}
	if !same(subtractDomainPort53(c.Domains), c.Domains) {
		return fmt.Errorf("captured domain rule cannot grant port 53")
	}
	if len(c.DomainProtectedAllow) > 0 {
		normProt, err := canonical(c.DomainProtectedAllow, false)
		if err != nil || !same(normProt, c.DomainProtectedAllow) {
			return fmt.Errorf("noncanonical captured domain protected exceptions")
		}
		for _, pr := range c.DomainProtectedAllow {
			if pr.CIDR.Bits() == 0 {
				return fmt.Errorf("catch-all domain protected exception")
			}
			if !c.IPv6 && pr.CIDR.Addr().Is6() {
				return fmt.Errorf("captured IPv6 domain exception while disabled")
			}
		}
		badProt, err := intersect(c.DomainProtectedAllow, prefixRules(table(invalidTable)))
		if err != nil {
			return err
		}
		if len(badProt) > 0 {
			return fmt.Errorf("invalid captured domain protected exception")
		}
		dnsProt, err := intersect(c.DomainProtectedAllow, dnsPortRules())
		if err != nil {
			return err
		}
		if len(dnsProt) > 0 {
			return fmt.Errorf("domain protected exception cannot grant port 53")
		}
		netDeny, err := requestNetNumericDeny(r)
		if err != nil {
			return err
		}
		if len(netDeny) > 0 {
			deniedProt, err := intersect(c.DomainProtectedAllow, netDeny)
			if err != nil {
				return err
			}
			if len(deniedProt) > 0 {
				return fmt.Errorf("domain protected exception conflicts with denyOut")
			}
		}
		var protoPorts [2][]PortRange
		for _, d := range c.Domains {
			if d.Protocol == TCP {
				protoPorts[0] = unionPorts(protoPorts[0], d.Ports)
			} else {
				protoPorts[1] = unionPorts(protoPorts[1], d.Ports)
			}
		}
		for _, pr := range c.DomainProtectedAllow {
			idx := 0
			if pr.Protocol == UDP {
				idx = 1
			}
			if len(minusPorts(pr.Ports, protoPorts[idx])) > 0 {
				return fmt.Errorf("unselected domain protected exception")
			}
		}
	}
	if r.Native != nil {
		if len(c.DomainDeny) > 0 {
			return fmt.Errorf("native selection cannot carry domain exclusions")
		}
		switch r.Native.Mode {
		case Deny:
			return fmt.Errorf("effective domain policy exceeds deny request")
		case Allowlist:
			if err := subsetDomains(c.Domains, subtractDomainPort53(r.Native.Domains)); err != nil {
				return fmt.Errorf("effective domain policy exceeds request")
			}
		}
		return nil
	}
	internet := r.Internet != nil && *r.Internet
	if !internet {
		if len(c.DomainDeny) > 0 {
			return fmt.Errorf("explicit domain allowlist cannot carry baseline exclusions")
		}
		wantDomains, err := canonicalDomainRules(subtractDomainPort53(domainRulesFromPatterns(r.AllowDomains)), false, nil)
		if err != nil {
			return err
		}
		if err := subsetDomains(c.Domains, wantDomains); err != nil {
			return fmt.Errorf("effective domain policy exceeds request")
		}
		return nil
	}
	// Internet baseline with E2B selectors: verify every non-overridden
	// request denyDomain remains enforced and no unrequested deny was invented.
	coveredByAllow := func(pat string) bool {
		for _, a := range r.AllowDomains {
			if patternCoversCanonical(a, pat) {
				return true
			}
		}
		return false
	}
	for _, cd := range c.DomainDeny {
		fromReq := false
		for _, rd := range r.DenyDomains {
			if patternCoversCanonical(rd, cd) {
				fromReq = true
				break
			}
		}
		if !fromReq || coveredByAllow(cd) {
			return fmt.Errorf("captured domain exclusion does not match request")
		}
	}
	for _, rd := range r.DenyDomains {
		if coveredByAllow(rd) {
			continue
		}
		for _, dom := range c.Domains {
			if patternCoversCanonical(rd, dom.Domain) && !coveredByAllow(dom.Domain) {
				return fmt.Errorf("effective domain policy violates request denyDomains")
			}
			if patternCoversCanonical(dom.Domain, rd) && dom.Domain != rd {
				enforced := false
				for _, cd := range c.DomainDeny {
					if patternCoversCanonical(cd, rd) {
						enforced = true
						break
					}
				}
				if !enforced {
					return fmt.Errorf("captured policy dropped request domain exclusion")
				}
			}
		}
	}
	return nil
}
