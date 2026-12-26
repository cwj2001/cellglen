package egressbroker

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
)

var (
	// ErrSSRFBlocked indicates an upstream destination IP violated protected,
	// metadata, slot-network, or invalid-destination policy.
	ErrSSRFBlocked = errors.New("egress_broker_ssrf_blocked")
)

// neverAllowPrefixes are unconditionally forbidden as upstream destinations
// even when allowPrivateUpstream is true: cloud metadata endpoints and
// CellGlen internal slot networks can never be targeted by the broker.
var neverAllowPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("172.30.0.0/30"),
	netip.MustParsePrefix("10.200.0.0/16"),
}

var (
	invalidUpstreamPrefixes   = egress.InvalidPrefixes()
	protectedUpstreamPrefixes = egress.ProtectedPrefixes()
	errUpstreamDNS            = errors.New("egress_broker_dns_unavailable")
	errUpstreamDial           = errors.New("egress_broker_upstream_dial_failed")
)

// IPResolver abstracts DNS lookup for deterministic SSRF/rebind testing.
type IPResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// IPResolverFunc adapts a function to IPResolver.
type IPResolverFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (f IPResolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

func overlapsNeverAllow(p netip.Prefix) bool {
	for _, denied := range neverAllowPrefixes {
		if p.Overlaps(denied) {
			return true
		}
	}
	for _, invalid := range invalidUpstreamPrefixes {
		if p.Overlaps(invalid) {
			return true
		}
	}
	return false
}

// ValidateDestinationIP verifies one resolved IP address against:
//  1. Unconditional never-allow list (cloud metadata, slot subnets, invalid/4in6/multicast)
//  2. Unconditional operator hard-deny prefixes (Config.ProtectedPrefixes, non-loopback control-plane pins)
//  3. Default protected prefixes (egress.ProtectedPrefixes() + topology extraProtected),
//     which may only be permitted when allowPrivate is true and ip matches allowedPrivateCIDRs.
func ValidateDestinationIP(ip netip.Addr, hardDeny, extraProtected []netip.Prefix, allowPrivate bool, allowedPrivateCIDRs []netip.Prefix) error {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() {
		return ErrSSRFBlocked
	}
	for _, p := range neverAllowPrefixes {
		if p.Contains(ip) {
			return ErrSSRFBlocked
		}
	}
	for _, p := range invalidUpstreamPrefixes {
		if p.Contains(ip) {
			return ErrSSRFBlocked
		}
	}
	for _, p := range hardDeny {
		if p.Contains(ip) {
			return ErrSSRFBlocked
		}
	}
	isProtected := false
	for _, p := range protectedUpstreamPrefixes {
		if p.Contains(ip) {
			isProtected = true
			break
		}
	}
	if !isProtected {
		for _, p := range extraProtected {
			if p.Contains(ip) {
				isProtected = true
				break
			}
		}
	}
	if !isProtected {
		return nil
	}
	if !allowPrivate {
		return ErrSSRFBlocked
	}
	for _, allowed := range allowedPrivateCIDRs {
		if allowed.Contains(ip) {
			return nil
		}
	}
	return ErrSSRFBlocked
}

// systemIPResolver wraps a host IPResolver (defaulting to net.DefaultResolver)
// to work around golang/go#53607 on Linux where LookupNetIP(ctx, "ip", host)
// returns IPv4-mapped IPv6 addresses (::ffff:127.0.0.1) for /etc/hosts IPv4
// entries without unmapping them.
//
// Querying "ip4" strictly reads IPv4 A records and IPv4 /etc/hosts entries, so
// unmapping 4-in-6 addresses there is safe. Querying "ip6" never calls Unmap(),
// so any malicious DNS AAAA ::ffff:... record remains Is4In6() == true and
// still fails closed in ValidateDestinationIP.
type systemIPResolver struct {
	base IPResolver
}

func (r systemIPResolver) LookupNetIP(ctx context.Context, _ string, host string) ([]netip.Addr, error) {
	base := r.base
	if base == nil {
		base = net.DefaultResolver
	}
	var (
		v4, v6     []netip.Addr
		err4, err6 error
		wg         sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		v4, err4 = base.LookupNetIP(ctx, "ip4", host)
	}()
	go func() {
		defer wg.Done()
		v6, err6 = base.LookupNetIP(ctx, "ip6", host)
	}()
	wg.Wait()

	out := make([]netip.Addr, 0, len(v4)+len(v6))
	for _, ip := range v4 {
		if ip.Is4In6() {
			ip = ip.Unmap()
		}
		out = append(out, ip)
	}
	out = append(out, v6...)
	if len(out) > 0 {
		return out, nil
	}
	if err4 != nil {
		return nil, err4
	}
	if err6 != nil {
		return nil, err6
	}
	return nil, errUpstreamDNS
}

type dialContextFunc = func(context.Context, string, string) (net.Conn, error)

type dialDependencies struct {
	connect          dialContextFunc
	control          *controlDeny
	providerLoopback bool
}

func (d dialDependencies) connector(timeout time.Duration) dialContextFunc {
	if d.connect != nil {
		return d.connect
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext
}

func (d dialDependencies) validate(ip netip.Addr, hard, topology []netip.Prefix, allowPrivate bool, allowed []netip.Prefix) error {
	if d.control != nil && d.control.blocksIP(ip) {
		return ErrSSRFBlocked
	}
	// An explicit literal loopback address may identify a host-configured
	// credential provider, never a guest route or DNS result.
	if d.providerLoopback && ip.IsLoopback() && !ip.Is4In6() {
		for _, p := range hard {
			if p.Contains(ip) {
				return ErrSSRFBlocked
			}
		}
		return nil
	}
	return ValidateDestinationIP(ip, hard, topology, allowPrivate, allowed)
}

func resolveUpstream(ctx context.Context, resolver IPResolver, host string) ([]netip.Addr, error) {
	addrs, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, errors.Join(errUpstreamDNS, err)
	}
	if len(addrs) == 0 {
		return nil, errUpstreamDNS
	}
	return addrs, nil
}

// newRouteDialer constructs a DialContext pinned strictly to originHost:originPort.
// It resolves DNS once, validates EVERY returned address (failing closed if any
// address violates SSRF/metadata/protected policy), and dials the validated IP
// literal directly so DNS rebinding cannot redirect the connection.
func newRouteDialer(
	originHost, originPort string,
	hardDeny []netip.Prefix,
	extraProtected []netip.Prefix,
	allowPrivate bool,
	allowedPrivateCIDRs []netip.Prefix,
	resolver IPResolver,
	dialTimeout time.Duration,
	deps dialDependencies,
) dialContextFunc {
	if resolver == nil {
		resolver = systemIPResolver{base: net.DefaultResolver}
	}
	hardDenyCopy := slices.Clone(hardDeny)
	protectedCopy := slices.Clone(extraProtected)
	allowedCopy := slices.Clone(allowedPrivateCIDRs)
	connect := deps.connector(dialTimeout)

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch network {
		case "tcp", "tcp4", "tcp6":
		default:
			return nil, ErrSSRFBlocked
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || port != originPort || host != originHost || deps.control != nil && deps.control.blocksHost(host) {
			return nil, ErrSSRFBlocked
		}

		var addrs []netip.Addr
		if literal, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{literal}
		} else {
			resolved, err := resolveUpstream(ctx, resolver, host)
			if err != nil {
				return nil, err
			}
			addrs = resolved
		}

		// Fail closed if ANY resolved IP violates protected/metadata policy
		// (prevents split-answer DNS rebinding).
		for _, ip := range addrs {
			if err := deps.validate(ip, hardDenyCopy, protectedCopy, allowPrivate, allowedCopy); err != nil {
				return nil, err
			}
		}

		var lastErr error
		for _, ip := range addrs {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			conn, err := connect(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errUpstreamDial
	}
}

type dynamicDialPolicyKey struct{}

type dynamicDialPolicy struct {
	deniedPrefixes   []netip.Prefix
	effectiveRules   []egress.Rule
	enforceEffective bool
}

func withDynamicDialPolicy(ctx context.Context, p dynamicDialPolicy) context.Context {
	return context.WithValue(ctx, dynamicDialPolicyKey{}, p)
}

func dynamicDialPolicyFrom(ctx context.Context) (dynamicDialPolicy, bool) {
	p, ok := ctx.Value(dynamicDialPolicyKey{}).(dynamicDialPolicy)
	return p, ok
}

// newDynamicDialer constructs a DialContext for per-sandbox E2B dynamic
// network.rules HTTPS destinations. Unlike newRouteDialer, it allows any
// canonical DNS hostname granted by the sandbox's live AuthGrant.DynamicRoutes,
// while enforcing the exact same DNS-rebinding and SSRF/metadata/slot defenses:
// rejecting raw IP literals, resolving DNS once, failing closed if ANY resolved
// IP violates protected/metadata/hard-deny policy, per-sandbox denyOut prefixes,
// or root-derived Effective rules, and dialing the validated IP literal directly.
func newDynamicDialer(
	hardDeny []netip.Prefix,
	extraProtected []netip.Prefix,
	allowPrivate bool,
	allowedPrivateCIDRs []netip.Prefix,
	resolver IPResolver,
	dialTimeout time.Duration,
	deps dialDependencies,
) dialContextFunc {
	if resolver == nil {
		resolver = systemIPResolver{base: net.DefaultResolver}
	}
	hardDenyCopy := slices.Clone(hardDeny)
	protectedCopy := slices.Clone(extraProtected)
	allowedCopy := slices.Clone(allowedPrivateCIDRs)
	connect := deps.connector(dialTimeout)

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch network {
		case "tcp", "tcp4", "tcp6":
		default:
			return nil, ErrSSRFBlocked
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host == "" || port == "" || port == "53" || port == "0" {
			return nil, ErrSSRFBlocked
		}
		portNum, pErr := strconv.Atoi(port)
		if pErr != nil || portNum < 1 || portNum > 65535 {
			return nil, ErrSSRFBlocked
		}
		if _, err := netip.ParseAddr(host); err == nil {
			// Dynamic rules match DNS hostnames only, never raw IP literals.
			return nil, ErrSSRFBlocked
		}
		canonicalHost, err := egress.CanonicalDomainName(host)
		if err != nil || deps.control != nil && deps.control.blocksHost(canonicalHost) {
			return nil, ErrSSRFBlocked
		}
		resolved, err := resolveUpstream(ctx, resolver, canonicalHost)
		if err != nil {
			return nil, err
		}
		pol, hasPol := dynamicDialPolicyFrom(ctx)
		for _, ip := range resolved {
			if err := deps.validate(ip, hardDenyCopy, protectedCopy, allowPrivate, allowedCopy); err != nil {
				return nil, err
			}
			if hasPol {
				for _, denied := range pol.deniedPrefixes {
					if denied.Contains(ip) {
						return nil, ErrSSRFBlocked
					}
				}
				if pol.enforceEffective && !egress.EffectiveAllowsIP(pol.effectiveRules, ip, egress.TCP, uint16(portNum)) {
					return nil, ErrSSRFBlocked
				}
			}
		}
		var lastErr error
		for _, ip := range resolved {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			conn, err := connect(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errUpstreamDial
	}
}
