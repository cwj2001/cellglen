package firecracker

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/sys/unix"
)

// JailConfigPath is the operator-owned VMM identity range. It is the single
// authority for jailed VMM UIDs: the privileged helper derives each run's UID
// from it and the node resource ledger accepts exactly that range.
var JailConfigPath = "/etc/cellglen/vmm-helper.json"

// RestoreInputMode is the mode of snapshot files a jailed VMM restores from.
// The VMM UID reads them through its read-only bind; host-wide privacy comes
// from the node's 0700 Home, which no other UID can traverse.
const RestoreInputMode = 0o644

// JailConfig is operator-owned. UIDs are derived from it, never from argv,
// because the caller is the unprivileged node agent.
type JailConfig struct {
	UIDBase               int                     `json:"uidBase"`
	Slots                 int                     `json:"slots"`
	NodeUID               int                     `json:"nodeUID"`
	Home                  string                  `json:"home"`
	Firecracker           string                  `json:"firecracker"`
	Kernel                string                  `json:"kernel"`
	CgroupRoot            string                  `json:"cgroupRoot"`
	StateDir              string                  `json:"stateDir"`
	MaxCaptureMiB         int64                   `json:"maxCaptureMiB"`
	ControlAddresses      []netip.Addr            `json:"controlAddresses,omitempty"`
	ControlCIDRs          []netip.Prefix          `json:"controlCIDRs,omitempty"`
	Egress                egress.Ceiling          `json:"egress,omitzero"`
	NetworkIPv6           *RoutedIPv6             `json:"networkIPv6,omitempty"`
	NetworkRateLimit      *NetworkRateLimitConfig `json:"networkRateLimit,omitempty"`
	NetworkConnLimit      *egress.ConnLimit       `json:"networkConnLimit,omitempty"`
	DriveRateLimit        *TokenBucketLimit       `json:"driveRateLimit,omitempty"`
	EgressAudit           *EgressAuditConfig      `json:"egressAudit,omitempty"`
	MaxDomainSetElements  uint32                  `json:"maxDomainSetElements,omitempty"`
	AllowCredentialBroker *bool                   `json:"allowCredentialBroker,omitempty"`
	CredentialBrokerPorts []uint16                `json:"credentialBrokerPorts,omitempty"`
	NetBackend            string                  `json:"netBackend,omitempty"`
	NFTBackend            string                  `json:"nftBackend,omitempty"`
	WarmPool              *int                    `json:"warmPool,omitempty"`
	JailerPath            string                  `json:"jailerPath,omitempty"`
	JailerMemoryMerge     bool                    `json:"jailerMemoryMerge,omitempty"`
	VMMOOMScoreAdj        *int                    `json:"vmmOOMScoreAdj,omitempty"` // defaults to 500; valid range [0, 1000]
}

// EffectiveVMMOOMScoreAdj returns the score adjustment for newly jailed VMMs.
func (c JailConfig) EffectiveVMMOOMScoreAdj() int {
	if c.VMMOOMScoreAdj == nil {
		return 500
	}
	return *c.VMMOOMScoreAdj
}

func LoadJailConfig(path string) (JailConfig, error) {
	var c JailConfig
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return c, errors.New("vmm-helper config unavailable: " + path)
	}
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Uid != 0 || st.Mode&0o022 != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return c, errors.New("vmm-helper config must be a root-owned regular file not writable by others")
	}
	data, readErr := io.ReadAll(io.LimitReader(f, NetworkInputLimit+1))
	if readErr != nil {
		return c, errors.New("vmm-helper config unreadable")
	}
	c, err = DecodeJailConfig(data)
	if err != nil {
		return c, errors.New("vmm-helper config invalid")
	}
	return c, nil
}

// RoutedIPv6 assigns one /64 guest subnet and one /127 uplink per slot. The
// operator supplies upstream return routing; no NAT66 or guest RA is invented.
type RoutedIPv6 struct {
	GuestPrefix  netip.Prefix `json:"guestPrefix"`
	UplinkPrefix netip.Prefix `json:"uplinkPrefix"`
}

type EgressAuditConfig struct {
	Group                 uint16 `json:"group"`
	DeniedEventsPerSecond uint32 `json:"deniedEventsPerSecond"`
}

func (c JailConfig) AuditSettings() EgressAuditConfig {
	if c.EgressAudit == nil {
		return EgressAuditConfig{Group: 42, DeniedEventsPerSecond: 100}
	}
	return *c.EgressAudit
}

func DecodeJailConfig(data []byte) (JailConfig, error) {
	fields, err := objectFields(data, "uidBase", "slots", "nodeUID", "home", "firecracker", "kernel", "cgroupRoot", "stateDir", "maxCaptureMiB",
		"egress", "networkIPv6", "egressAudit", "controlAddresses", "controlCIDRs", "allowCredentialBroker", "credentialBrokerPorts",
		"maxDomainSetElements", "netBackend", "nftBackend", "warmPool", "jailerPath", "jailerMemoryMerge",
		"vmmOOMScoreAdj", "networkRateLimit", "networkConnLimit", "driveRateLimit")
	if err != nil {
		return JailConfig{}, err
	}
	var c JailConfig
	if json.Unmarshal(data, &c) != nil {
		return JailConfig{}, errors.New("invalid helper configuration")
	}
	c.ControlAddresses, err = c.ControlInventory()
	if err != nil {
		return JailConfig{}, err
	}
	slices.SortFunc(c.ControlCIDRs, netip.Prefix.Compare)
	c.ControlCIDRs = slices.Compact(c.ControlCIDRs)
	for _, port := range c.CredentialBrokerPorts {
		if port == 0 || port == 53 {
			return JailConfig{}, errors.New("invalid credentialBrokerPorts entry or port conflicts with slot DNS proxy")
		}
	}
	slices.Sort(c.CredentialBrokerPorts)
	c.CredentialBrokerPorts = slices.Compact(c.CredentialBrokerPorts)
	for _, backend := range []string{c.NetBackend, c.NFTBackend} {
		switch strings.ToLower(strings.TrimSpace(backend)) {
		case "", "netlink", "cli":
		default:
			return JailConfig{}, errors.New("netBackend and nftBackend must be netlink, cli or empty")
		}
	}
	if path := c.JailerPath; path != "" && (!filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsRune(path, 0)) {
		return JailConfig{}, errors.New("jailerPath must be a canonical absolute file path")
	}
	if c.WarmPool != nil && *c.WarmPool < 0 {
		return JailConfig{}, errors.New("warmPool must not be negative")
	}
	if score := c.EffectiveVMMOOMScoreAdj(); score < 0 || score > 1000 {
		return JailConfig{}, errors.New("vmmOOMScoreAdj must be between 0 and 1000")
	}
	if _, ok := fields["maxDomainSetElements"]; ok && c.MaxDomainSetElements == 0 {
		return JailConfig{}, errors.New("maxDomainSetElements must be positive")
	}
	c.Egress = egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}
	if raw, ok := fields["egress"]; ok {
		c.Egress, err = egress.DecodeCeiling(raw)
		if err != nil {
			return JailConfig{}, err
		}
		if c.Egress.AllowCredentialBroker != nil {
			return JailConfig{}, errors.New("allowCredentialBroker must be declared at the top level")
		}
	}
	if raw, ok := fields["networkIPv6"]; ok {
		if _, err = objectFields(raw, "guestPrefix", "uplinkPrefix"); err != nil {
			return JailConfig{}, err
		}
	}
	if raw, ok := fields["networkRateLimit"]; ok {
		if err := c.NetworkRateLimit.validateJSON(raw); err != nil {
			return JailConfig{}, err
		}
	}
	if raw, ok := fields["networkConnLimit"]; ok {
		if _, err := objectFields(raw, "maxConcurrentConns", "newConnsPerSecond", "newConnsBurst"); err != nil {
			return JailConfig{}, err
		}
		if err := c.NetworkConnLimit.Validate(); err != nil {
			return JailConfig{}, err
		}
		c.NetworkConnLimit = c.NetworkConnLimit.Normalize()
	}
	if raw, ok := fields["driveRateLimit"]; ok {
		if err := c.DriveRateLimit.validateJSON(raw); err != nil {
			return JailConfig{}, err
		}
	}
	if raw, ok := fields["egressAudit"]; ok {
		if _, err = objectFields(raw, "group", "deniedEventsPerSecond"); err != nil {
			return JailConfig{}, err
		}
		a := c.AuditSettings()
		if a.Group == 0 || a.DeniedEventsPerSecond == 0 || a.DeniedEventsPerSecond > 10000 {
			return JailConfig{}, errors.New("invalid NFLOG audit budget")
		}
	}
	if c.Egress.IPv6.Enabled != (c.NetworkIPv6 != nil) {
		return JailConfig{}, errors.New("IPv6 requires explicit routed prefixes")
	}
	if c.NetworkIPv6 != nil {
		g, u := c.NetworkIPv6.GuestPrefix, c.NetworkIPv6.UplinkPrefix
		if !g.IsValid() || !u.IsValid() || !g.Addr().Is6() || !u.Addr().Is6() || g.Addr().Is4In6() || u.Addr().Is4In6() || g != g.Masked() || u != u.Masked() || g.Bits() < 16 || g.Bits() > 48 || u.Bits() < 64 || u.Bits() > 112 || g.Overlaps(u) || !g.Addr().IsGlobalUnicast() || !u.Addr().IsGlobalUnicast() {
			return JailConfig{}, errors.New("invalid routed IPv6 prefixes")
		}
	}
	if !c.validRange() || !c.validPaths() {
		return JailConfig{}, errors.New("invalid helper authority")
	}
	if _, err := c.CaptureLimitBytes(); err != nil {
		return JailConfig{}, err
	}
	// All slots are covered by the same network prefixes. Preflight their
	// full derived inventory here; publication also includes live host IPs.
	topology, err := c.NetworkTopology(1, nil)
	if err != nil {
		return JailConfig{}, err
	}
	if err := egress.ValidateTopologyCeiling(c.Egress, topology); err != nil {
		return JailConfig{}, err
	}
	return c, nil
}

// ControlInventory validates both parts of the operator's numeric inventory
// and returns the canonical individual addresses. Callers must also protect
// ControlCIDRs, which may be the entire inventory.
func (c JailConfig) ControlInventory() ([]netip.Addr, error) {
	if len(c.ControlAddresses)+len(c.ControlCIDRs) == 0 || len(c.ControlAddresses) > 256 || len(c.ControlCIDRs) > 64 {
		return nil, errors.New("nonempty control inventory required (up to 256 addresses and 64 CIDRs)")
	}
	for _, p := range c.ControlCIDRs {
		a := p.Addr()
		if !p.IsValid() || p != p.Masked() || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() ||
			p.Bits() < 8 || a.Is6() && p.Bits() < 16 {
			return nil, errors.New("invalid control CIDR: canonical IPv4 /8 or IPv6 /16 or more specific required")
		}
	}
	addresses := slices.Clone(c.ControlAddresses)
	for i, address := range addresses {
		a := address.Unmap()
		if !a.IsValid() || address.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			return nil, errors.New("invalid control endpoint address")
		}
		addresses[i] = a
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	return slices.Compact(addresses), nil
}

// CaptureLimitBytes is the combined logical-size limit for memory and state.
func (c JailConfig) CaptureLimitBytes() (int64, error) {
	if c.MaxCaptureMiB < 1 || c.MaxCaptureMiB > math.MaxInt64/(1<<20) {
		return 0, errors.New("vmm-helper maxCaptureMiB must be a positive, non-overflowing MiB limit")
	}
	return c.MaxCaptureMiB * (1 << 20), nil
}

func (c JailConfig) validPaths() bool {
	if c.NodeUID <= 0 || c.Owns(uint32(c.NodeUID)) {
		return false
	}
	for _, p := range []string{c.Home, c.Firecracker, c.Kernel, c.CgroupRoot, c.StateDir} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return false
		}
	}
	return true
}

// validRange keeps VMM UIDs clear of system and login accounts and inside the
// kernel's UID space.
func (c JailConfig) validRange() bool {
	return c.UIDBase >= 100000 && c.Slots >= 1 && c.Slots <= 32767 && c.UIDBase <= (1<<31-2)-c.Slots
}

// vmmUID maps a live network slot to its dedicated VMM identity. A slot has
// one live VM at a time, so a UID never spans two tenants.
func (c JailConfig) VMMUID(index int) (int, error) {
	if index < 1 || index > c.Slots {
		return 0, errors.New("network slot outside configured VMM UID range")
	}
	uid := c.UIDBase + index
	if _, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		return 0, errors.New("VMM UID is assigned to an existing account")
	}
	return uid, nil
}

// Owns reports whether uid is a jailed VMM identity in the configured range.
func (c JailConfig) Owns(uid uint32) bool {
	return int64(uid) > int64(c.UIDBase) && int64(uid) <= int64(c.UIDBase)+int64(c.Slots)
}
