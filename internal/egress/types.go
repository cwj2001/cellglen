// Package egress resolves immutable, node-bounded TCP/UDP permissions and
// compiles their namespace firewall projection. It performs no native effects.
package egress

import (
	"errors"
	"net/netip"
	"time"

	"github.com/cwj2001/cellglen/internal/configjson"
)

const (
	SchemaVersion                = 1
	ProtectionVersion            = 1
	CompilerVersion              = 1
	MaxRules                     = 256
	MaxPortRanges                = 32
	MaxResolvers                 = 16
	MaxExpansion                 = 8192
	MaxJSONBytes                 = 256 << 10
	MaxDomainLength              = 253
	MinDomainTTL                 = 1
	MaxDomainTTL                 = 3600
	MaxDomainSetElements         = 256 // Default capacity per domain timeout set.
	DomainSetElementLimit        = 1024
	LegacyDomainSetElements      = 32
	MaxCredentialRoutes          = 64
	MaxCredentialRouteNameLength = 64
	MaxCredentialBrokerPorts     = 16
)

var (
	ErrNotPermitted  = errors.New("egress_not_permitted")
	ErrIncompatible  = errors.New("egress_restore_incompatible")
	ErrExpansion     = errors.New("egress_expansion_limit")
	ErrDomainRuntime = errors.New("egress_domain_runtime_unavailable")
)

type Mode string

const (
	Deny      Mode = "deny"
	Allow     Mode = "allow"
	Allowlist Mode = "allowlist"
)

type Protocol string

const (
	TCP Protocol = "tcp"
	UDP Protocol = "udp"
)

// PortRange is inclusive. Permission for all ports is explicitly [1,65535].
type PortRange [2]uint16

type Rule struct {
	CIDR     netip.Prefix `json:"cidr"`
	Protocol Protocol     `json:"protocol"`
	Ports    []PortRange  `json:"ports"`
}

// DomainRule grants TCP/UDP ports to an exact domain or wildcard subdomain
// (*.example.com) resolved through the node DNS proxy. Wildcards match one or
// more subdomain labels beneath the suffix, never the apex itself.
type DomainRule struct {
	Domain   string      `json:"domain"`
	Protocol Protocol    `json:"protocol"`
	Ports    []PortRange `json:"ports"`
}

// DomainPortGrant is the canonical protocol and port set permitted for a
// matched domain name before destination IP filtering.
type DomainPortGrant struct {
	Protocol Protocol    `json:"protocol"`
	Ports    []PortRange `json:"ports"`
}

// DomainLease is one root-derived, time-bounded permission grant for a single
// resolved destination address attributed to a canonical queried domain name.
type DomainLease struct {
	Domain    string     `json:"domain"`
	Address   netip.Addr `json:"address"`
	Rules     []Rule     `json:"rules"`
	ExpiresAt time.Time  `json:"expiresAt"`
}

type IPv6 struct {
	Enabled bool `json:"enabled"`
}

// Ceiling is the root-owned declaration plus the current fenced protection
// inventory. Compile independently checks the concrete slot topology.
// Infrastructure is a separate ceiling, never a caller-selectable workload grant.
type Ceiling struct {
	Version               int            `json:"version"`
	Mode                  Mode           `json:"mode"`
	Rules                 []Rule         `json:"rules,omitempty"`
	Domains               []DomainRule   `json:"domains,omitempty"`
	CredentialRoutes      []string       `json:"credentialRoutes,omitempty"`
	AllowCredentialBroker *bool          `json:"allowCredentialBroker,omitempty"`
	ProtectedAllow        []Rule         `json:"protectedAllow,omitempty"`
	DNSServers            []netip.Addr   `json:"dnsServers,omitempty"`
	IPv6                  IPv6           `json:"ipv6"`
	Protected             []netip.Prefix `json:"protected,omitempty"`
	Infrastructure        []Rule         `json:"infrastructure,omitempty"`

	// Derived from the current topology, not part of the operator declaration
	// or its digest. A protected exception cannot override slot isolation.
	slotIsolation []netip.Prefix
}

// HasDomains reports whether the ceiling declares any domain rules.
func (c Ceiling) HasDomains() bool { return len(c.Domains) > 0 }

// HasCredentialRoutes reports whether the ceiling declares any credential routes.
func (c Ceiling) HasCredentialRoutes() bool { return len(c.CredentialRoutes) > 0 }

type Selection struct {
	Mode             Mode         `json:"mode"`
	Rules            []Rule       `json:"rules,omitempty"`
	Domains          []DomainRule `json:"domains,omitempty"`
	CredentialRoutes []string     `json:"credentialRoutes,omitempty"`
}

// HasDomains reports whether the native selection declares any domain rules.
func (s Selection) HasDomains() bool { return len(s.Domains) > 0 }

// HasCredentialRoutes reports whether the native selection requests credential routes.
func (s Selection) HasCredentialRoutes() bool { return len(s.CredentialRoutes) > 0 }

// Request is an internal declaration. Infrastructure must be supplied only by
// trusted storage selection, not a public create decoder. Internet preserves
// absent/false/true. Native is exclusive with every E2B selector, even empty ones.
type Request struct {
	Internet         *bool          `json:"allow_internet_access,omitempty"`
	AllowOut         []netip.Prefix `json:"allowOut,omitempty"`
	AllowDomains     []string       `json:"allowDomains,omitempty"`
	DenyOut          []netip.Prefix `json:"denyOut,omitempty"`
	DenyDomains      []string       `json:"denyDomains,omitempty"`
	NetworkPresent   bool           `json:"networkPresent,omitempty"`
	Native           *Selection     `json:"egress,omitempty"`
	CredentialRoutes []string       `json:"credentialRoutes,omitempty"`
	Infrastructure   []Rule         `json:"infrastructure,omitempty"`
}

// HasDomains reports whether the request includes any domain selector.
func (r Request) HasDomains() bool {
	return len(r.AllowDomains) > 0 || len(r.DenyDomains) > 0 || (r.Native != nil && r.Native.HasDomains())
}

// RequestedCredentialRoutes returns the explicit credential route names
// requested by this Request (either via Native.CredentialRoutes or internal
// restore CredentialRoutes).
func (r Request) RequestedCredentialRoutes() []string {
	if r.Native != nil {
		return r.Native.CredentialRoutes
	}
	return r.CredentialRoutes
}

// HasCredentialRoutes reports whether the request selects any credential route.
func (r Request) HasCredentialRoutes() bool {
	return len(r.RequestedCredentialRoutes()) > 0
}

// CredentialRouteGrant binds a named route to its immutable upstream and
// credential identity. SecretRef is a logical provider name, never a host path.
type CredentialRouteGrant struct {
	Name       string `json:"name"`
	Origin     string `json:"origin"`
	Secretless bool   `json:"secretless,omitempty"`
	SecretRef  string `json:"secretRef,omitempty"`
}

// Captured contains no mutable configuration paths. Digest covers all fields
// except Digest itself; CeilingDigest identifies the accepting node declaration.
// ValidateCaptured rejects noncanonical encodings as well as digest tampering.
type Captured struct {
	Version               int                    `json:"version"`
	ProtectionVersion     int                    `json:"protectionVersion"`
	CompilerVersion       int                    `json:"compilerVersion"`
	Request               Request                `json:"request"`
	Effective             []Rule                 `json:"effective"`
	Domains               []DomainRule           `json:"domains,omitempty"`
	DomainDeny            []string               `json:"domainDeny,omitempty"`
	DomainProtectedAllow  []Rule                 `json:"domainProtectedAllow,omitempty"`
	CredentialRoutes      []string               `json:"credentialRoutes,omitempty"`
	CredentialRouteGrants []CredentialRouteGrant `json:"credentialRouteGrants,omitempty"`
	BrokerHosts           []string               `json:"brokerHosts,omitempty"`
	DNS                   []Rule                 `json:"dns"`
	Infrastructure        []Rule                 `json:"infrastructure"`
	ProtectedAllow        []Rule                 `json:"protectedAllow"`
	IPv6                  bool                   `json:"ipv6"`
	CeilingDigest         string                 `json:"ceilingDigest"`
	Digest                string                 `json:"digest"`
}

// HasDomains reports whether the captured policy carries any domain intent.
func (c Captured) HasDomains() bool {
	return len(c.Domains) > 0 || len(c.DomainDeny) > 0 || len(c.DomainProtectedAllow) > 0 || c.Request.HasDomains()
}

// HasCredentialRoutes reports whether the captured policy carries any
// credential route grant.
func (c Captured) HasCredentialRoutes() bool {
	return len(c.CredentialRoutes) > 0 || c.Request.HasCredentialRoutes()
}

// HasBroker reports whether the captured policy requires the per-slot
// transparent credential broker (either static CredentialRoutes or dynamic
// E2B network.rules BrokerHosts).
func (c Captured) HasBroker() bool {
	return len(c.CredentialRoutes) > 0 || len(c.BrokerHosts) > 0
}

// ConnLimit bounds original-direction NEW packets and concurrent connections
// in one guest filter generation. It does not grant any network access.
type ConnLimit struct {
	MaxConcurrentConns uint32 `json:"maxConcurrentConns,omitempty"`
	NewConnsPerSecond  uint32 `json:"newConnsPerSecond,omitempty"`
	NewConnsBurst      uint32 `json:"newConnsBurst,omitempty"`
}

func (l *ConnLimit) UnmarshalJSON(data []byte) error {
	var v ConnLimit
	if err := configjson.DecodeFields(data, map[string]any{
		"maxConcurrentConns": &v.MaxConcurrentConns, "newConnsPerSecond": &v.NewConnsPerSecond, "newConnsBurst": &v.NewConnsBurst,
	}); err != nil {
		return err
	}
	*l = v
	return nil
}

// Validate checks an explicitly declared limit, before resolving its burst.
func (l ConnLimit) Validate() error {
	switch {
	case l.MaxConcurrentConns != 0 && (l.MaxConcurrentConns < 16 || l.MaxConcurrentConns > 65535):
		return errors.New("maxConcurrentConns must be 0 or 16..65535")
	case l.NewConnsPerSecond > 10_000:
		return errors.New("newConnsPerSecond must be 0..10000")
	case l.NewConnsBurst > 20_000 || l.NewConnsBurst != 0 && l.NewConnsPerSecond == 0:
		return errors.New("newConnsBurst requires newConnsPerSecond and must not exceed 20000")
	case l.MaxConcurrentConns == 0 && l.NewConnsPerSecond == 0:
		return errors.New("networkConnLimit requires a connection count or rate")
	}
	return nil
}

// Normalize resolves the burst once and always returns an owned copy without
// aliasing or mutating caller policy. A nil or zero limit in a programmatic
// topology denotes the legacy disabled case.
func (l *ConnLimit) Normalize() *ConnLimit {
	if l == nil || *l == (ConnLimit{}) {
		return nil
	}
	normalized := *l
	if normalized.NewConnsPerSecond != 0 && normalized.NewConnsBurst == 0 {
		normalized.NewConnsBurst = min(20_000, max(32, 2*normalized.NewConnsPerSecond))
	}
	return &normalized
}

// ClampConnLimit intersects validated limits. Resolve each declared rate's
// burst before intersecting: an inherited burst can be below the default 32.
func ClampConnLimit(ceiling, req *ConnLimit) *ConnLimit {
	c, r := ceiling.Normalize(), req.Normalize()
	if c == nil {
		return r
	}
	if r == nil {
		return c
	}
	if c.MaxConcurrentConns != 0 && (r.MaxConcurrentConns == 0 || c.MaxConcurrentConns < r.MaxConcurrentConns) {
		r.MaxConcurrentConns = c.MaxConcurrentConns
	}
	if r.NewConnsPerSecond == 0 {
		r.NewConnsPerSecond, r.NewConnsBurst = c.NewConnsPerSecond, c.NewConnsBurst
	} else if c.NewConnsPerSecond != 0 {
		r.NewConnsPerSecond = min(c.NewConnsPerSecond, r.NewConnsPerSecond)
		r.NewConnsBurst = min(c.NewConnsBurst, r.NewConnsBurst)
	}
	return r
}

// EqualConnLimit compares effective limits, not their declaration syntax.
func EqualConnLimit(a, b *ConnLimit) bool {
	a, b = a.Normalize(), b.Normalize()
	return a == b || a != nil && b != nil && *a == *b
}

// Reconstruction and both adapters require the burst that was installed,
// never a default derived from the currently running compiler.
func (l *ConnLimit) validateCaptured() error {
	if l == nil || *l == (ConnLimit{}) {
		return nil
	}
	if l.NewConnsPerSecond != 0 && l.NewConnsBurst == 0 {
		return errors.New("missing captured newConnsBurst")
	}
	return l.Validate()
}

// Topology is an authoritative snapshot, not a caller's claimed network layout.
// Empty host/slot inventories are refused. Guest6 requires routed provisioning;
// this compiler does not create routes, advertise routers, or implement NAT66.
type Topology struct {
	Guest4                netip.Addr
	Guest6                netip.Addr
	Gateway4              netip.Addr
	Gateway6              netip.Addr
	UplinkHost6           netip.Addr
	UplinkPeer6           netip.Addr
	HostAddresses         []netip.Addr
	SlotNetworks          []netip.Prefix
	ControlAddresses      []netip.Addr
	ControlNetworks       []netip.Prefix
	PublishedTCP          []uint16
	PublishedTCPRanges    []PortRange
	CredentialBrokerPorts []uint16
	Generation            uint32
	PreservePublished     bool
	LogGroup              uint16
	DenyEventsPerSecond   uint32
	MaxDomainSetElements  uint32 // Zero selects the default capacity.
	ConnLimit             *ConnLimit
}

// DomainSetSpec describes one compiler-generated nftables timeout set backing
// a captured domain rule (or protected-exception port intersection) for one
// address family.
type DomainSetSpec struct {
	Name      string      `json:"name"`
	Family    string      `json:"family"` // "ipv4" or "ipv6"
	Domain    string      `json:"domain"`
	Protocol  Protocol    `json:"protocol"`
	Ports     []PortRange `json:"ports"`
	MaxSize   uint32      `json:"maxSize"`
	Protected bool        `json:"protected,omitempty"`
	RuleID    string      `json:"ruleID"`
}

// DomainSetGrant maps an authorized resolved IP lease to one concrete generated
// nftables timeout set element.
type DomainSetGrant struct {
	SetName   string     `json:"setName"`
	Family    string     `json:"family"`
	Address   netip.Addr `json:"address"`
	ExpiresAt time.Time  `json:"expiresAt"`
}

// RulesetPlan is installed in the exact owned namespace in one nft transaction
// while the guest is stopped. NamespaceNFT replaces only the owned
// cellglen_egress inet/arp tables; it neither changes host rules nor supplies
// routes/NAT. Infrastructure translation belongs to the helper after this
// pre-DNAT classification has succeeded.
type RulesetPlan struct {
	CompilerVersion   int
	PolicyDigest      string
	Digest            string
	NamespaceNFT      string
	PublishedTCPMatch string `json:",omitempty"`
	Rules             []RuleIdentity
	DomainSets        []DomainSetSpec `json:",omitempty"`
	ConnLimit         *ConnLimit      `json:",omitempty"`
	IR                *NamespaceIR    `json:"-"` // In-process only; not part of the receipt digest.
}

type RuleIdentity struct {
	Number int
	ID     string
	Class  string
}
