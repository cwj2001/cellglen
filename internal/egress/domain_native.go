package egress

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

var domainSetNamePattern = regexp.MustCompile(`^cg_dp?[46]_[0-9]{4}$`)

// ValidDomainSetName reports whether name matches the strict compiler-private
// nftables timeout set naming convention.
func ValidDomainSetName(name string) bool {
	return domainSetNamePattern.MatchString(name)
}

func domainRuleSetID(domain, family string, protocol Protocol, ports []PortRange, protected bool) string {
	return digest(struct {
		Class     string      `json:"class"`
		Domain    string      `json:"domain"`
		Family    string      `json:"family"`
		Protocol  Protocol    `json:"protocol"`
		Ports     []PortRange `json:"ports"`
		Protected bool        `json:"protected,omitempty"`
	}{
		Class:     "domain",
		Domain:    domain,
		Family:    family,
		Protocol:  protocol,
		Ports:     ports,
		Protected: protected,
	})
}

// ProjectDomainSets deterministically projects an immutable Captured policy's
// domain rules into bounded per-rule/address-family nftables timeout set specs.
// For numeric-only captures it returns (nil, nil).
//
// When Captured.DomainProtectedAllow narrows a domain rule's ports for a
// protected destination, an additional protected-scoped timeout set carrying
// the exact intersected port set is emitted so mapping a protected IP never
// broadens ports beyond DomainProtectedAllow.
func ProjectDomainSets(captured Captured) ([]DomainSetSpec, error) {
	if err := ValidateCaptured(captured); err != nil {
		return nil, err
	}
	if len(captured.Domains) == 0 {
		return nil, nil
	}
	families := []string{"ipv4"}
	if captured.IPv6 {
		families = append(families, "ipv6")
	}
	var specs []DomainSetSpec
	for i, d := range captured.Domains {
		for _, fam := range families {
			prefix := "cg_d4_"
			if fam == "ipv6" {
				prefix = "cg_d6_"
			}
			spec := DomainSetSpec{
				Name:     fmt.Sprintf("%s%04d", prefix, i),
				Family:   fam,
				Domain:   d.Domain,
				Protocol: d.Protocol,
				Ports:    slices.Clone(d.Ports),
				MaxSize:  MaxDomainSetElements,
				RuleID:   domainRuleSetID(d.Domain, fam, d.Protocol, d.Ports, false),
			}
			specs = append(specs, spec)
			if len(specs) > MaxExpansion {
				return nil, ErrExpansion
			}
		}
	}

	// Emit exact port-narrowed protected-domain sets when DomainProtectedAllow
	// restricts a domain rule's ports so protected leases never over-grant.
	if len(captured.DomainProtectedAllow) > 0 {
		type protKey struct {
			domain   string
			family   string
			protocol Protocol
			portsKey string
		}
		seen := make(map[protKey]struct{})
		var protIdx [2]int // 0=ipv4, 1=ipv6
		for _, d := range captured.Domains {
			for _, pr := range captured.DomainProtectedAllow {
				if pr.Protocol != d.Protocol {
					continue
				}
				ps := intersectPorts(d.Ports, pr.Ports)
				if len(ps) == 0 || slices.Equal(ps, d.Ports) {
					continue
				}
				fam := "ipv4"
				idxSlot := 0
				prefix := "cg_dp4_"
				if pr.CIDR.Addr().Is6() {
					fam = "ipv6"
					idxSlot = 1
					prefix = "cg_dp6_"
				}
				k := protKey{
					domain:   d.Domain,
					family:   fam,
					protocol: d.Protocol,
					portsKey: fmt.Sprint(ps),
				}
				if _, dup := seen[k]; dup {
					continue
				}
				seen[k] = struct{}{}
				specs = append(specs, DomainSetSpec{
					Name:      fmt.Sprintf("%s%04d", prefix, protIdx[idxSlot]),
					Family:    fam,
					Domain:    d.Domain,
					Protocol:  d.Protocol,
					Ports:     ps,
					MaxSize:   MaxDomainSetElements,
					Protected: true,
					RuleID:    domainRuleSetID(d.Domain, fam, d.Protocol, ps, true),
				})
				protIdx[idxSlot]++
				if len(specs) > MaxExpansion {
					return nil, ErrExpansion
				}
			}
		}
	}
	return specs, nil
}

// MapDomainLease authorizes (lease.Domain, lease.Address) through dp and maps
// the resulting exact permissions onto the compiler-generated timeout sets for
// dp.Captured(). It never trusts unverified caller-supplied lease.Address or
// lease.Rules: any unauthorized destination (protected, invalid, IPv4-mapped,
// topology-protected, denyOut, or disabled IPv6) or any caller lease.Rules
// broader than dp.AuthorizeAddress fails closed. Every chosen set's ports are a
// strict subset of the authorized ports (zero privilege broadening), and the
// union of chosen sets must cover 100% of the authorized ports.
func MapDomainLease(dp *DomainDestinationPolicy, lease DomainLease) ([]DomainSetGrant, error) {
	if dp == nil {
		return nil, ErrNotPermitted
	}
	captured := dp.captured
	specs, err := ProjectDomainSets(captured)
	if err != nil {
		return nil, err
	}
	if len(specs) == 0 {
		return nil, ErrNotPermitted
	}
	canonicalName, err := CanonicalDomainName(lease.Domain)
	if err != nil {
		return nil, err
	}
	if lease.ExpiresAt.IsZero() {
		return nil, ErrNotPermitted
	}
	// Independently re-derive authoritative destination rules from dp so no
	// caller can smuggle protected/invalid/denyOut addresses or broader ports.
	authRules, err := dp.AuthorizeAddress(canonicalName, lease.Address)
	if err != nil {
		return nil, err
	}
	effectiveRules := authRules
	if len(lease.Rules) > 0 {
		normRules, err := canonicalEndpoints(lease.Rules, false)
		if err != nil {
			return nil, err
		}
		exactPrefix := netip.PrefixFrom(lease.Address, lease.Address.BitLen())
		for _, r := range normRules {
			if r.CIDR != exactPrefix {
				return nil, fmt.Errorf("domain lease rule does not match lease address: %w", ErrNotPermitted)
			}
		}
		if err := subset(normRules, authRules); err != nil {
			return nil, fmt.Errorf("domain lease rules exceed destination authorization: %w", ErrNotPermitted)
		}
		effectiveRules = normRules
	}
	fam := "ipv4"
	if lease.Address.Is6() {
		fam = "ipv6"
	}
	authByProto := make(map[Protocol][]PortRange, 2)
	for _, r := range effectiveRules {
		authByProto[r.Protocol] = unionPorts(authByProto[r.Protocol], r.Ports)
	}

	// Find active domain patterns for canonicalName respecting DomainDeny.
	activeDomains := make(map[string]struct{})
	for _, r := range captured.Domains {
		if !domainMatchesCanonical(canonicalName, r.Domain) {
			continue
		}
		blocked := false
		for _, d := range captured.DomainDeny {
			if domainMatchesCanonical(canonicalName, d) && patternCoversCanonical(r.Domain, d) {
				blocked = true
				break
			}
		}
		if !blocked {
			activeDomains[r.Domain] = struct{}{}
		}
	}
	if len(activeDomains) == 0 {
		return nil, ErrNotPermitted
	}

	var grants []DomainSetGrant
	seenSet := make(map[string]struct{})
	for _, proto := range []Protocol{TCP, UDP} {
		wantPorts := authByProto[proto]
		if len(wantPorts) == 0 {
			continue
		}
		// Collect eligible specs whose domain is active for canonicalName,
		// family/protocol match, and ports are a strict subset of wantPorts.
		var covered []PortRange
		for _, spec := range specs {
			if spec.Family != fam || spec.Protocol != proto {
				continue
			}
			if _, ok := activeDomains[spec.Domain]; !ok {
				continue
			}
			// Never choose a set that grants any port outside wantPorts.
			if len(minusPorts(spec.Ports, wantPorts)) > 0 {
				continue
			}
			// Only add a set if it covers ports not already covered.
			if len(minusPorts(spec.Ports, covered)) == 0 {
				continue
			}
			if _, dup := seenSet[spec.Name]; dup {
				continue
			}
			seenSet[spec.Name] = struct{}{}
			covered = unionPorts(covered, spec.Ports)
			grants = append(grants, DomainSetGrant{
				SetName:   spec.Name,
				Family:    fam,
				Address:   lease.Address,
				ExpiresAt: lease.ExpiresAt,
			})
		}
		if len(minusPorts(wantPorts, covered)) > 0 {
			return nil, fmt.Errorf("no exact domain timeout set covers authorized %s ports: %w", proto, ErrNotPermitted)
		}
	}
	if len(grants) == 0 {
		return nil, ErrNotPermitted
	}
	slices.SortFunc(grants, func(a, b DomainSetGrant) int {
		return strings.Compare(a.SetName, b.SetName)
	})
	return grants, nil
}

// CompileDomainProjection validates ceiling, captured and topology and renders
// the complete deterministic nftables transaction including domain timeout
// sets. Delegates directly to Compile.
func CompileDomainProjection(ceiling Ceiling, captured Captured, t Topology) (RulesetPlan, error) {
	return Compile(ceiling, captured, t)
}

// ReconstructDomainProjection derives the deterministic nftables projection
// (including domain timeout sets) of an already applied root-owned capture
// without consulting today's admission ceiling. Delegates directly to
// Reconstruct.
func ReconstructDomainProjection(captured Captured, t Topology) (RulesetPlan, error) {
	return Reconstruct(captured, t)
}
