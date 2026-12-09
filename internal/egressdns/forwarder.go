package egressdns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/net/dns/dnsmessage"
)

// InstallRequest carries root-derived, policy-authorized destination leases to
// be installed in the guest's namespace before any positive DNS reply is
// emitted to the guest.
type InstallRequest struct {
	Domain       string
	Leases       []egress.DomainLease
	RequestedTTL time.Duration
	ExpiresAt    time.Time
}

// InstallReceipt reports the confirmed native firewall deadline read back from
// the kernel after installing the requested leases. ConfirmedExpiresAt must be
// non-zero.
type InstallReceipt struct {
	ConfirmedExpiresAt time.Time
}

// LeaseInstaller installs bounded native firewall leases before the forwarder
// emits a positive DNS reply.
type LeaseInstaller interface {
	Install(ctx context.Context, req InstallRequest) (InstallReceipt, error)
}

// LeaseInstallerFunc adapts a function to LeaseInstaller.
type LeaseInstallerFunc func(ctx context.Context, req InstallRequest) (InstallReceipt, error)

func (f LeaseInstallerFunc) Install(ctx context.Context, req InstallRequest) (InstallReceipt, error) {
	return f(ctx, req)
}

// DefaultSyntheticTTL is the DNS TTL returned for synthetic credential-broker
// host records pointing to the fixed slot gateway (172.30.0.1).
const DefaultSyntheticTTL = 30 * time.Second

// Config configures a bounded DNS Forwarder.
type Config struct {
	Policy          *egress.DomainDestinationPolicy
	Transport       Transport
	Installer       LeaseInstaller
	SyntheticHosts  map[string]netip.Addr
	SyntheticTTL    time.Duration
	MaxTTL          time.Duration
	Clock           func() time.Time
	NextID          func() (uint16, error)
	ExecutionCutoff func() time.Time
}

// Forwarder validates guest DNS queries against an immutable domain policy,
// answers synthetic credential-broker hostnames locally in-memory without
// contacting upstream DNS or mutating nftables, forwards selected domain names
// to a pinned numeric resolver, authorizes all resolved addresses against
// protection/override rules, installs native leases before returning any
// positive reply, and ages the reply TTL against both upstream and confirmed
// native lease deadlines.
type syntheticPattern struct {
	pattern string
	addr    netip.Addr
}

type Forwarder struct {
	policy             *egress.DomainDestinationPolicy
	transport          Transport
	installer          LeaseInstaller
	syntheticHosts     map[string]netip.Addr
	syntheticWildcards []syntheticPattern
	syntheticTTL       time.Duration
	maxTTL             time.Duration
	clock              func() time.Time
	nextID             func() (uint16, error)
	executionCutoff    func() time.Time
}

func (f *Forwarder) matchSyntheticHost(canonicalName string) (netip.Addr, bool) {
	if addr, ok := f.syntheticHosts[canonicalName]; ok {
		return addr, true
	}
	for _, pat := range f.syntheticWildcards {
		if egress.DomainMatches(canonicalName, pat.pattern) {
			return pat.addr, true
		}
	}
	return netip.Addr{}, false
}

// Result describes the outcome and wire reply produced for one guest DNS query.
type Result struct {
	Reply              []byte
	RCode              dnsmessage.RCode
	CanonicalDomain    string
	InstalledAddresses []netip.Addr
	ReplyTTLSeconds    uint32
	ExpiresAt          time.Time
}

// NewForwarder constructs a validated Forwarder. When SyntheticHosts is
// non-empty and Policy is nil, the forwarder operates in synthetic-only mode
// (answering configured synthetic hostnames locally and returning REFUSED for
// all other queries without touching upstream DNS or nftables).
func NewForwarder(cfg Config) (*Forwarder, error) {
	var synthetic map[string]netip.Addr
	var syntheticWildcards []syntheticPattern
	if len(cfg.SyntheticHosts) > 0 {
		if len(cfg.SyntheticHosts) > egress.MaxCredentialRoutes+egress.MaxBrokerHosts {
			return nil, fmt.Errorf("too many synthetic hosts")
		}
		synthetic = make(map[string]netip.Addr, len(cfg.SyntheticHosts))
		for rawHost, addr := range cfg.SyntheticHosts {
			canonical, err := egress.CanonicalDomainPattern(rawHost)
			if err != nil {
				return nil, fmt.Errorf("invalid synthetic host %q: %w", rawHost, err)
			}
			if !addr.IsValid() || !addr.Is4() || addr.Is4In6() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
				return nil, fmt.Errorf("synthetic host %q requires valid IPv4 address", canonical)
			}
			if len(canonical) > 2 && canonical[0] == '*' && canonical[1] == '.' {
				syntheticWildcards = append(syntheticWildcards, syntheticPattern{pattern: canonical, addr: addr})
			} else {
				synthetic[canonical] = addr
			}
		}
		slices.SortFunc(syntheticWildcards, func(a, b syntheticPattern) int {
			if len(a.pattern) != len(b.pattern) {
				return len(b.pattern) - len(a.pattern)
			}
			if a.pattern < b.pattern {
				return -1
			}
			if a.pattern > b.pattern {
				return 1
			}
			return 0
		})
	}
	if cfg.Policy == nil && len(synthetic) == 0 && len(syntheticWildcards) == 0 {
		return nil, fmt.Errorf("domain policy is required")
	}
	if cfg.Policy != nil {
		if cfg.Transport == nil {
			return nil, fmt.Errorf("upstream DNS transport is required")
		}
		if cfg.Installer == nil {
			return nil, fmt.Errorf("native lease installer is required")
		}
	}
	syntheticTTL := cfg.SyntheticTTL
	if syntheticTTL == 0 {
		syntheticTTL = DefaultSyntheticTTL
	}
	if syntheticTTL < time.Second || syntheticTTL > MaxAllowedTTL {
		return nil, fmt.Errorf("synthetic TTL must be between 1s and %s", MaxAllowedTTL)
	}
	maxTTL := cfg.MaxTTL
	if maxTTL == 0 {
		maxTTL = DefaultMaxTTL
	}
	if maxTTL < time.Second || maxTTL > MaxAllowedTTL {
		return nil, fmt.Errorf("max TTL must be between 1s and %s", MaxAllowedTTL)
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	nextID := cfg.NextID
	if nextID == nil {
		nextID = cryptoRandID
	}
	return &Forwarder{
		policy:             cfg.Policy,
		transport:          cfg.Transport,
		installer:          cfg.Installer,
		syntheticHosts:     synthetic,
		syntheticWildcards: syntheticWildcards,
		syntheticTTL:       syntheticTTL,
		maxTTL:             maxTTL,
		clock:              clock,
		nextID:             nextID,
		executionCutoff:    cfg.ExecutionCutoff,
	}, nil
}

func cryptoRandID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

// ResolveSyntheticQuery evaluates one raw guest DNS query against synthetic
// credential-broker hosts strictly in-memory (no upstream DNS, no nftables).
// If the query matches a hostname in hosts, matched is true and res.Reply holds
// the complete DNS reply (A -> mapped IPv4, AAAA -> NOERROR NODATA).
// If fallbackRefused is true and the query is valid but not in hosts, matched
// is true and res.Reply is REFUSED (for sandboxes without domain allowlists).
// Malformed queries or unsupported record types always return matched=true with
// FORMERR/REFUSED so invalid packets never invoke privileged helpers.
func ResolveSyntheticQuery(wire []byte, tcp bool, hosts map[string]netip.Addr, ttl time.Duration, fallbackRefused bool) (res Result, matched bool, err error) {
	if len(hosts) == 0 && !fallbackRefused {
		return Result{}, false, nil
	}
	f, err := NewForwarder(Config{
		SyntheticHosts: hosts,
		SyntheticTTL:   ttl,
	})
	if err != nil {
		return Result{}, false, err
	}
	q, parseErr := ParseQuery(wire, tcp)
	if parseErr != nil {
		if errors.Is(parseErr, ErrUnsupportedQType) {
			reply, _ := BuildEmptyReply(q, dnsmessage.RCodeRefused, false)
			return Result{Reply: reply, RCode: dnsmessage.RCodeRefused}, true, parseErr
		}
		var reply []byte
		if len(wire) >= 12 {
			reply, _ = BuildEmptyReply(q, dnsmessage.RCodeFormatError, false)
		}
		return Result{Reply: reply, RCode: dnsmessage.RCodeFormatError}, true, parseErr
	}
	if _, ok := f.matchSyntheticHost(q.CanonicalName); ok {
		out, herr := f.HandleQuery(context.Background(), wire, tcp)
		return out, true, herr
	}
	if fallbackRefused {
		reply, _ := BuildEmptyReply(q, dnsmessage.RCodeRefused, false)
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeRefused,
			CanonicalDomain: q.CanonicalName,
		}, true, ErrDomainNotPermitted
	}
	return Result{CanonicalDomain: q.CanonicalName}, false, nil
}

// HandleQuery processes one raw DNS query wire message. Positive address
// replies are emitted strictly after LeaseInstaller confirms the native lease
// and strictly while the remaining lease lifetime is positive.
func (f *Forwarder) HandleQuery(ctx context.Context, wire []byte, tcp bool) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	q, err := ParseQuery(wire, tcp)
	if err != nil {
		if errors.Is(err, ErrUnsupportedQType) {
			reply, _ := BuildEmptyReply(q, dnsmessage.RCodeRefused, false)
			return Result{Reply: reply, RCode: dnsmessage.RCodeRefused}, err
		}
		var reply []byte
		if len(wire) >= 12 {
			reply, _ = BuildEmptyReply(q, dnsmessage.RCodeFormatError, false)
		}
		return Result{Reply: reply, RCode: dnsmessage.RCodeFormatError}, err
	}

	// Synthetic credential-broker hostnames resolve strictly in-memory to the
	// slot gateway (A -> 172.30.0.1, AAAA -> NOERROR NODATA) with ZERO upstream
	// DNS contact and ZERO nftables lease installation.
	if addr, ok := f.matchSyntheticHost(q.CanonicalName); ok {
		if q.Type == dnsmessage.TypeAAAA {
			reply, berr := BuildEmptyReply(q, dnsmessage.RCodeSuccess, false)
			if berr != nil {
				return Result{}, berr
			}
			return Result{
				Reply:           reply,
				RCode:           dnsmessage.RCodeSuccess,
				CanonicalDomain: q.CanonicalName,
			}, nil
		}
		tmpl, truncated, berr := buildReplyTemplate(q, []netip.Addr{addr}, q.MaxReplyBytes)
		if berr != nil || truncated {
			reply, _ := BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
			return Result{
				Reply:           reply,
				RCode:           dnsmessage.RCodeServerFailure,
				CanonicalDomain: q.CanonicalName,
			}, ErrResponseTooLarge
		}
		ttlSec := uint32(f.syntheticTTL / time.Second)
		return Result{
			Reply:           tmpl.stampTTL(ttlSec),
			RCode:           dnsmessage.RCodeSuccess,
			CanonicalDomain: q.CanonicalName,
			ReplyTTLSeconds: ttlSec,
		}, nil
	}

	// Synthetic-only mode (len(policy.Domains) == 0): refuse all other names
	// immediately with zero upstream DNS contact (prevents DNS exfiltration).
	if f.policy == nil {
		reply, _ := BuildEmptyReply(q, dnsmessage.RCodeRefused, false)
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeRefused,
			CanonicalDomain: q.CanonicalName,
		}, ErrDomainNotPermitted
	}

	// Selected-name gate runs before any upstream DNS contact.
	canonical, ok := f.policy.AllowsName(q.CanonicalName)
	if !ok {
		reply, _ := BuildEmptyReply(q, dnsmessage.RCodeRefused, false)
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeRefused,
			CanonicalDomain: q.CanonicalName,
		}, ErrDomainNotPermitted
	}

	// When IPv6 is disabled on an allowed name, answer AAAA with empty NODATA
	// locally without contacting upstream or installing any lease.
	if q.Type == dnsmessage.TypeAAAA && !f.policy.IPv6Enabled() {
		reply, berr := BuildEmptyReply(q, dnsmessage.RCodeSuccess, false)
		if berr != nil {
			return Result{}, berr
		}
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeSuccess,
			CanonicalDomain: canonical,
		}, nil
	}

	upID, err := f.nextID()
	if err != nil {
		reply, _ := BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
		return Result{Reply: reply, RCode: dnsmessage.RCodeServerFailure, CanonicalDomain: canonical}, err
	}
	upWire, err := BuildUpstreamQuery(upID, canonical, q.Type)
	if err != nil {
		reply, _ := BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
		return Result{Reply: reply, RCode: dnsmessage.RCodeServerFailure, CanonicalDomain: canonical}, err
	}

	respWire, err := f.transport.Exchange(ctx, upWire)
	if err != nil {
		if ctx.Err() != nil {
			return Result{CanonicalDomain: canonical}, ctx.Err()
		}
		reply, _ := BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeServerFailure,
			CanonicalDomain: canonical,
		}, fmt.Errorf("%w: %v", ErrUpstreamFailed, err)
	}
	receivedAt := f.clock()

	ans, err := ParseUpstreamResponse(respWire, upID, canonical, q.Type)
	if err != nil {
		reply, _ := BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeServerFailure,
			CanonicalDomain: canonical,
		}, err
	}
	if ans.RCode == dnsmessage.RCodeNameError {
		reply, berr := BuildEmptyReply(q, dnsmessage.RCodeNameError, false)
		if berr != nil {
			return Result{}, berr
		}
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeNameError,
			CanonicalDomain: canonical,
		}, nil
	}
	if len(ans.Addresses) == 0 {
		reply, berr := BuildEmptyReply(q, dnsmessage.RCodeSuccess, false)
		if berr != nil {
			return Result{}, berr
		}
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeSuccess,
			CanonicalDomain: canonical,
		}, nil
	}

	cappedTTL := min(ans.MinTTL, f.maxTTL)
	requestedExpiry := receivedAt.Add(cappedTTL)
	if f.executionCutoff != nil {
		if cutoff := f.executionCutoff(); !cutoff.IsZero() && requestedExpiry.After(cutoff) {
			requestedExpiry = cutoff
		}
	}
	if !requestedExpiry.After(f.clock()) {
		reply, _ := BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeServerFailure,
			CanonicalDomain: canonical,
		}, ErrLeaseExpired
	}

	// Fail closed before calling LeaseInstaller if any resolved destination is
	// protected, invalid, caller-denied, or outside the captured policy.
	leases := make([]egress.DomainLease, 0, len(ans.Addresses))
	for _, addr := range ans.Addresses {
		rules, aerr := f.policy.AuthorizeAddress(canonical, addr)
		if aerr != nil {
			reply, _ := BuildEmptyReply(q, dnsmessage.RCodeRefused, false)
			return Result{
				Reply:           reply,
				RCode:           dnsmessage.RCodeRefused,
				CanonicalDomain: canonical,
			}, fmt.Errorf("%w: %w", ErrProtectedDestination, aerr)
		}
		leases = append(leases, egress.DomainLease{
			Domain:    canonical,
			Address:   addr,
			Rules:     rules,
			ExpiresAt: requestedExpiry,
		})
	}

	// Pre-pack and pre-validate the flattened address reply and its fixed-width
	// TTL offsets BEFORE calling LeaseInstaller.
	tmpl, truncated, err := buildReplyTemplate(q, ans.Addresses, q.MaxReplyBytes)
	if err != nil {
		reply, _ := BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeServerFailure,
			CanonicalDomain: canonical,
		}, err
	}
	if truncated {
		if tcp {
			reply, _ := BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
			return Result{
				Reply:           reply,
				RCode:           dnsmessage.RCodeServerFailure,
				CanonicalDomain: canonical,
			}, ErrResponseTooLarge
		}
		// Over UDP when flattened answers exceed the UDP reply bound, emit TC=1
		// without installing leases so the guest retries over TCP.
		reply, berr := BuildEmptyReply(q, dnsmessage.RCodeSuccess, true)
		if berr != nil {
			return Result{}, berr
		}
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeSuccess,
			CanonicalDomain: canonical,
		}, nil
	}

	if err := ctx.Err(); err != nil {
		return Result{CanonicalDomain: canonical}, err
	}

	// Install native leases ONCE before emitting any positive reply.
	receipt, err := f.installer.Install(ctx, InstallRequest{
		Domain:       canonical,
		Leases:       leases,
		RequestedTTL: requestedExpiry.Sub(receivedAt),
		ExpiresAt:    requestedExpiry,
	})
	if err != nil {
		if ctx.Err() != nil {
			return Result{CanonicalDomain: canonical}, ctx.Err()
		}
		reply, _ := BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeServerFailure,
			CanonicalDomain: canonical,
		}, fmt.Errorf("%w: %v", ErrInstallFailed, err)
	}
	if receipt.ConfirmedExpiresAt.IsZero() {
		reply, _ := BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeServerFailure,
			CanonicalDomain: canonical,
		}, fmt.Errorf("%w: missing confirmed native expiry", ErrInstallFailed)
	}

	effectiveExpiry := requestedExpiry
	if receipt.ConfirmedExpiresAt.Before(effectiveExpiry) {
		effectiveExpiry = receipt.ConfirmedExpiresAt
	}
	remaining := effectiveExpiry.Sub(f.clock())
	if remaining <= 0 {
		// The lease expired during installation: do not emit a positive reply,
		// do not roll back, and do not replay Install.
		reply, _ := BuildEmptyReply(q, dnsmessage.RCodeServerFailure, false)
		return Result{
			Reply:           reply,
			RCode:           dnsmessage.RCodeServerFailure,
			CanonicalDomain: canonical,
		}, ErrLeaseExpired
	}
	replyTTL := uint32(remaining / time.Second)
	wireReply := tmpl.stampTTL(replyTTL)
	return Result{
		Reply:              wireReply,
		RCode:              dnsmessage.RCodeSuccess,
		CanonicalDomain:    canonical,
		InstalledAddresses: slices.Clone(ans.Addresses),
		ReplyTTLSeconds:    replyTTL,
		ExpiresAt:          effectiveExpiry,
	}, nil
}
