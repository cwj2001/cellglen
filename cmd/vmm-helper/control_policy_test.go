package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/helperpolicy"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestControlCIDRsProtectNamespaceAndRestore(t *testing.T) {
	c := networkConfig()
	c.Egress.Mode = egress.Allowlist
	c.Egress.IPv6.Enabled = true
	c.NetworkIPv6 = &firecracker.RoutedIPv6{GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112")}
	for _, cidr := range []string{"198.51.100.0/23", "2001:db8:3::/47", "192.0.2.254/32"} {
		c.Egress.Rules = append(c.Egress.Rules, egress.Rule{CIDR: netip.MustParsePrefix(cidr).Masked(), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}})
	}
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	request := firecracker.NetworkRequest{Request: egress.Request{Internet: new(true)}}
	old, err := prepareNetwork(c, 1, request, inventory)
	nftRequire(t, err)
	c.ControlCIDRs = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:3::/48")}
	plan, err := prepareNetwork(c, 1, request, inventory)
	nftRequire(t, err)
	for _, address := range []string{"192.0.2.254", "198.51.100.0", "198.51.100.255", "2001:db8:3::1", "2001:db8:3:ffff::ff"} {
		if egress.EffectiveAllowsIP(plan.Policy.Effective, netip.MustParseAddr(address), egress.TCP, 443) {
			t.Fatalf("control endpoint %s was reachable", address)
		}
	}
	compiled, err := compileNetwork(c, 1, plan, inventory, nil)
	nftRequire(t, err)
	for _, cidr := range []string{"198.51.101.0/24", "2001:db8:2::/48"} {
		if !strings.Contains(compiled.NamespaceNFT, "daddr "+cidr+" ") {
			t.Fatalf("lost allowed neighbor %s", cidr)
		}
	}
	for _, restore := range []bool{false, true} {
		old.Restore = restore
		if _, err := compileNetwork(c, 1, old, inventory, nil); err == nil {
			t.Fatalf("pre-change policy exposed control networks (restore=%t)", restore)
		}
	}
}

func TestLargeControlInventoryKeepsExactNetworkBoundaries(t *testing.T) {
	c := networkConfig()
	c.ControlAddresses = nil
	for i := range 256 {
		c.ControlAddresses = append(c.ControlAddresses, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}))
	}
	for i := range 64 {
		c.ControlCIDRs = append(c.ControlCIDRs, netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(2 * i)}), 31))
	}
	c.Egress.Mode = egress.Allowlist
	for _, dest := range []string{"198.51.100.255", "198.51.101.0", "203.0.113.127", "203.0.113.128"} {
		c.Egress.Rules = append(c.Egress.Rules, endpointRule(dest, 443))
	}
	inv := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	plan, err := prepareNetwork(c, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: new(true)}}, inv)
	nftRequire(t, err)
	for _, rule := range c.Egress.Rules {
		a := rule.CIDR.Addr()
		want := a.String() == "198.51.101.0" || a.String() == "203.0.113.128"
		if egress.EffectiveAllowsIP(plan.Policy.Effective, a, egress.TCP, 443) != want {
			t.Fatalf("unexpected protection at %s", a)
		}
	}
}

func TestFullDisjointControlInventoryCompiles(t *testing.T) {
	c := networkConfig()
	c.ControlAddresses = nil
	c.Egress.Mode = egress.Allowlist
	c.Egress.IPv6.Enabled = true
	c.NetworkIPv6 = &firecracker.RoutedIPv6{GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112")}
	var hosts []netip.Addr
	for i := range 256 {
		c.ControlAddresses = append(c.ControlAddresses, netip.AddrFrom4([4]byte{198, 51, byte(i), 1}))
		c.Egress.Protected = append(c.Egress.Protected, netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 52, byte(i), 1}), 32))
		hosts = append(hosts, netip.AddrFrom4([4]byte{192, 0, byte(i), 1}))
	}
	for i := range 64 {
		c.ControlCIDRs = append(c.ControlCIDRs, netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, byte(i), 0}), 28))
	}
	for _, dest := range []string{"198.51.255.1", "198.51.255.2", "198.52.255.1", "192.0.255.1", "203.0.63.15", "203.0.63.16"} {
		c.Egress.Rules = append(c.Egress.Rules, endpointRule(dest, 443))
	}
	data, err := json.Marshal(c)
	nftRequire(t, err)
	c, err = firecracker.DecodeJailConfig(data)
	nftRequire(t, err)
	request := firecracker.NetworkRequest{Request: egress.Request{Internet: new(true)}}
	plan, err := prepareNetwork(c, 1, request, hosts)
	nftRequire(t, err)
	compiled, err := compileNetwork(c, c.Slots, plan, hosts, nil)
	nftRequire(t, err)
	for _, a := range []string{"198.51.255.1", "198.52.255.1", "192.0.255.1", "203.0.63.15"} {
		if egress.EffectiveAllowsIP(plan.Policy.Effective, netip.MustParseAddr(a), egress.TCP, 443) {
			t.Fatalf("lost protection for %s", a)
		}
	}
	for _, a := range []string{"198.51.255.2", "203.0.63.16"} {
		if !strings.Contains(compiled.NamespaceNFT, "daddr "+a+"/32 ") {
			t.Fatalf("overprotected neighbor %s", a)
		}
	}
	top, err := networkTopology(c, c.Slots, hosts)
	nftRequire(t, err)
	_, err = egress.NewDomainDestinationPolicyForTopology(c.Egress, plan.Policy, top)
	nftRequire(t, err)
}

func TestDaemonReloadProtectsNewPlansAndKeepsInstalledAudit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	c := networkConfig()
	c.Egress.Mode = egress.Allowlist
	c.Egress.Rules = []egress.Rule{endpointRule("198.51.100.42", 443), endpointRule("203.0.113.80", 443)}
	c.EgressAudit = &firecracker.EgressAuditConfig{Group: 61, DeniedEventsPerSecond: 85}
	writePolicy := func() {
		raw, err := json.Marshal(c)
		nftRequire(t, err)
		atomicWriteFile(t, path, raw)
	}
	writePolicy()
	srv := newDaemonServer("", path, nil)
	srv.lockPolicy = func(path string) (io.Closer, error) { return unprivLockPolicy(path, false) }
	f := newFakeSlotNetwork()
	slots := t.TempDir()
	srv.openAuth = func(*pidfdReaper) (*authority, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		cfg, err := firecracker.DecodeJailConfig(raw)
		if err != nil {
			return nil, err
		}
		h, err := f.open(slots)
		if err != nil {
			return nil, err
		}
		h.config = cfg
		return h, nil
	}
	defer srv.evictIdleAuthority()
	first, err := srv.acquireAuthority()
	nftRequire(t, err)
	inv, err := first.auth.listHostAddresses()
	nftRequire(t, err)
	req := firecracker.NetworkRequest{Request: egress.Request{Internet: new(true)}}
	plan, err := prepareNetwork(first.auth.config, 1, req, inv)
	nftRequire(t, err)
	nftRequire(t, upSlot(first.auth, "existing", plan, io.Discard))
	initial, err := first.auth.load(1)
	nftRequire(t, err)
	srv.releaseAuthority(first)
	c.ControlAddresses = nil
	c.ControlCIDRs = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	c.EgressAudit = &firecracker.EgressAuditConfig{Group: 77, DeniedEventsPerSecond: 175}
	writePolicy()
	second, err := srv.acquireAuthority()
	nftRequire(t, err)
	defer srv.releaseAuthority(second)
	existing, err := second.auth.load(1)
	nftRequire(t, err)
	_, projection, err := second.auth.inspectNetworkWithInventory(existing)
	nftRequire(t, err)
	if initial.Receipt != existing.Receipt || !strings.Contains(projection.NamespaceNFT, "group 61 ") || !strings.Contains(projection.NamespaceNFT, "rate 85/second") {
		t.Fatal("reinterpreted an installed audit filter on policy reload")
	}
	fresh, err := prepareNetwork(second.auth.config, 2, req, inv)
	nftRequire(t, err)
	projection, err = compileNetwork(second.auth.config, 2, fresh, inv, nil)
	nftRequire(t, err)
	if !strings.Contains(projection.NamespaceNFT, "group 77 ") || strings.Contains(projection.NamespaceNFT, "198.51.100.42") || !strings.Contains(projection.NamespaceNFT, "203.0.113.80") {
		t.Fatal("new slot did not adopt the current control or audit policy")
	}
}

func TestControlFilterLivePublicationKernel(t *testing.T) {
	if !privateTestNetNS(t) {
		return
	}
	// Run only inside a private network + user namespace, never on the host.
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	firecracker.JailConfigPath = path
	c := networkConfig()
	c.StateDir = filepath.Join(dir, "state")
	apply := func(initial bool) {
		raw, err := json.Marshal(c)
		nftRequire(t, err)
		nftRequire(t, helperpolicy.Replace(path, bytes.NewReader(raw), initial))
	}
	apply(true)
	nftRequire(t, os.MkdirAll(filepath.Join(c.StateDir, "slots"), 0700))
	nftRequire(t, os.WriteFile(filepath.Join(c.StateDir, "slots", "1.json"), []byte(`{"id":"occupied"}`), 0600))
	h := &authority{config: c}
	nftRequire(t, h.refreshControlFilter())
	check := func(present, absent string) {
		raw, err := observeRawNFT("table", "inet", "cellglen_control")
		nftRequire(t, err)
		for _, item := range []string{present, "prerouting", "cgv*", "drop"} {
			if !bytes.Contains(raw, []byte(item)) {
				t.Fatalf("missing %s in %s", item, raw)
			}
		}
		if bytes.Contains(raw, []byte(absent)) {
			t.Fatalf("retained obsolete guard %s", absent)
		}
	}
	check("192.0.2.254", "198.51.100.0")
	c.ControlAddresses = nil
	c.ControlCIDRs = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:4::/48")}
	c.EgressAudit = &firecracker.EgressAuditConfig{Group: 63, DeniedEventsPerSecond: 42}
	apply(false)
	c.EgressAudit.Group++
	apply(false)
	legacy, err := helperpolicy.LegacyAudit(c.StateDir)
	nftRequire(t, err)
	if legacy == nil || *legacy != h.config.AuditSettings() {
		t.Fatal("rotating .previous lost the audit profile of pre-upgrade slots")
	}
	check("198.51.100.0", "192.0.2.254")
	check("2001:db8:4::", "192.0.2.254")
}
