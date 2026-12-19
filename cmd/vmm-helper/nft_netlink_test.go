package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egress/nflog"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/google/nftables"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

func TestNFTBackend(t *testing.T) {
	for _, value := range []string{"", "netlink", "NETLINK", " netLink\t", "cli", "CLI", " clI ", "unknown"} {
		t.Setenv(nftBackendEnv, value)
		native, err := useNFTNetlink()
		if value == "unknown" {
			if err == nil || !strings.Contains(err.Error(), nftBackendEnv) {
				t.Fatalf("invalid backend accepted: %v", err)
			}
		} else if err != nil || native == strings.EqualFold(strings.TrimSpace(value), "cli") {
			t.Fatalf("%q: native=%t err=%v", value, native, err)
		}
	}
}

func requireNFTInspection(t *testing.T, h *authority, s state) {
	t.Helper()
	var out bytes.Buffer
	nftRequire(t, h.dispatchVerb(t.Context(), h.gid, "net-inspect", []string{"--id", s.ID, "--slot", "1"}, nil, &out))
	var receipt firecracker.NetworkReceipt
	nftRequire(t, json.Unmarshal(out.Bytes(), &receipt))
	if receipt != s.Receipt {
		t.Fatal("inspection replaced the original receipt")
	}
}

func TestNetworkReceiptBackendSwitch(t *testing.T) {
	cli, netlink := strings.Repeat("c", 64), strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, initial, next string
		before, after       string
	}{
		{"cli-to-netlink", "cli", "netlink", cli, netlink},
		{"legacy-to-netlink", "", "netlink", cli, netlink},
		{"netlink-to-cli", "netlink", "cli", netlink, cli},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := slotNetworkFixture(t)
			installed := uint32(1)
			h.netOps.computeDigest = func(s state, native bool) (string, error) {
				if s.Receipt.Generation != installed {
					t.Fatalf("observing generation %d with generation %d installed", s.Receipt.Generation, installed)
				}
				if native {
					return netlink, nil
				}
				return cli, nil
			}
			h.netOps.updateSlotNS = func(int, string) error {
				installed++
				return nil
			}
			initial := tc.initial
			if initial == "" {
				initial = "cli"
			}
			t.Setenv(nftBackendEnv, initial)
			plan := slotPlan(t, h)
			nftRequire(t, upSlot(h, "tenant", plan, io.Discard))
			s, err := h.load(1)
			nftRequire(t, err)
			if s.EnforcementDigestFormat != initial || s.Receipt.EnforcementDigest != tc.before {
				t.Fatalf("net-up recorded %q digest %s", s.EnforcementDigestFormat, s.Receipt.EnforcementDigest)
			}
			if tc.initial == "" {
				s.EnforcementDigestFormat = "" // Legacy slot file omits the field.
				nftRequire(t, h.save(s))
			}

			t.Setenv(nftBackendEnv, tc.next)
			requireNFTInspection(t, h, s)

			// A digest matching only the newly configured backend must not
			// allow an update to overwrite the mismatched installation.
			s.Receipt.EnforcementDigest = tc.after
			nftRequire(t, h.save(s))
			if err := h.updateNet(s.ID, 1, plan, io.Discard); !errors.Is(err, errNFTMismatch) || installed != 1 {
				t.Fatalf("net-update on mismatched receipt: generation=%d err=%v", installed, err)
			}
			s.Receipt.EnforcementDigest = tc.before
			nftRequire(t, h.save(s))
			nftRequire(t, h.updateNet(s.ID, 1, plan, io.Discard))
			updated, err := h.load(1)
			nftRequire(t, err)
			if updated.Receipt.Generation != 2 || updated.EnforcementDigestFormat != tc.next || updated.Receipt.EnforcementDigest != tc.after {
				t.Fatalf("net-update recorded %q receipt %+v", updated.EnforcementDigestFormat, updated.Receipt)
			}
			t.Setenv(nftBackendEnv, initial)
			nftRequire(t, h.inspectNetwork(updated))
		})
	}
}

func TestRejectUnknownEnforcementDigestFormat(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	t.Setenv(nftBackendEnv, "netlink")
	nftRequire(t, upSlot(h, "tenant", slotPlan(t, h), io.Discard))
	s, err := h.load(1)
	nftRequire(t, err)
	for _, format := range []string{"unknown", "CLI", " netlink "} {
		s.EnforcementDigestFormat = format
		nftRequire(t, h.save(s))
		if _, err := h.load(1); err == nil {
			t.Errorf("loaded slot with digest format %q", format)
		}
		if err := h.inspectNetwork(s); err == nil {
			t.Errorf("inspected slot with digest format %q", format)
		}
	}
}

func nftRequire(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type nftScenario struct {
	script string
	slot   state
}

func compileNFTScenario(t *testing.T, cfg firecracker.JailConfig, req firecracker.NetworkRequest, broker []uint16, generation uint32) nftScenario {
	t.Helper()
	inv := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	published := []uint16{8080, 49983}
	plan, err := prepareNetwork(cfg, 1, req, inv)
	nftRequire(t, err)
	plan.CredentialBrokerPorts = broker
	rules, err := compileNetworkForGen(cfg, 1, plan, inv, published, generation)
	nftRequire(t, err)
	host, peer, err := addresses(1)
	nftRequire(t, err)
	script, err := namespaceNATScript(rules, host, peer, published, plan.HostStoragePorts, broker, plan.Policy)
	nftRequire(t, err)
	return nftScenario{script, state{Index: 1, Policy: &plan.Policy, HostStoragePorts: plan.HostStoragePorts, PublishedTCP: published}}
}

func domainNFTScenario(t *testing.T, generation uint32) (nftScenario, *egress.DomainDestinationPolicy) {
	t.Helper()
	s, dp := testDomainSlotState(t)
	top, err := networkTopology(networkConfig(), 1, []netip.Addr{netip.MustParseAddr("192.0.2.10")})
	nftRequire(t, err)
	top.Generation, top.PreservePublished, top.PublishedTCP = generation, generation > 1, []uint16{8080}
	plan, err := egress.Reconstruct(*s.Policy, top)
	nftRequire(t, err)
	host, peer, err := addresses(1)
	nftRequire(t, err)
	script, err := namespaceNATScript(plan, host, peer, top.PublishedTCP, nil, nil, *s.Policy)
	nftRequire(t, err)
	return nftScenario{script, s}, dp
}

func TestNamespaceNFTParserFailsClosed(t *testing.T) {
	fixture, _ := domainNFTScenario(t, 1)
	_, err := parseNamespaceNFTScript(fixture.script)
	nftRequire(t, err)
	for _, mutation := range [][2]string{
		{"add table inet cellglen_egress", "add table inet unknown"},
		{"flush table arp", "delete table arp"},
		{"table inet cellglen_vmm {", "table ip cellglen_vmm {"},
		{"counter denied_packets {}", "counter unexpected {}"},
		{"set cg_d4_0000 {", "set rogue {"},
		{"type ipv4_addr", "type ipv6_addr"},
		{"flags timeout", "flags timeout,dynamic"},
		{"size 32", "size 33"},
		{"chain guest {", "chain other {"},
		{"policy drop;", "policy accept;"},
		{"jump denied\n", "jump denied\n  accept\n"},
		{"th dport 0 jump denied", "th dport 0 accept"},
		{"  exthdr rt exists jump denied\n", ""},
		{"@cg_d4_0000", "@cg_d4_9999"},
		{"meta l4proto tcp tcp dport", "meta l4proto tcp udp dport"},
		{"443, 8443", "443, 65536"},
		{"queue-threshold 1 accept", "queue-threshold 1 accept; drop"},
		{"dnat ip to", "snat ip to"},
		{"masquerade;", "masquerade; accept;"},
	} {
		changed := strings.Replace(fixture.script, mutation[0], mutation[1], 1)
		if changed == fixture.script {
			t.Fatalf("missing fixture: %s", mutation[0])
		}
		if _, err := parseNamespaceNFTScript(changed); err == nil {
			t.Errorf("accepted mutation %q", mutation)
		}
	}
	for _, script := range []string{"", "flush ruleset\n" + fixture.script, fixture.script + "unexpected\n", fixture.script + fixture.script, strings.TrimSuffix(fixture.script, "}\n")} {
		if _, err := parseNamespaceNFTScript(script); err == nil {
			t.Error("accepted malformed transaction")
		}
	}
}

func TestDomainNFTParserFailsClosed(t *testing.T) {
	const good = "destroy element inet cellglen_egress cg_d4_0000 { 192.0.2.1 }\nadd element inet cellglen_egress cg_d4_0000 { 192.0.2.1 timeout 1ms }\n"
	for _, valid := range []string{good, strings.ReplaceAll(good, "1ms", "3600000ms"), strings.NewReplacer("cg_d4_", "cg_dp6_", "192.0.2.1", "2001:db8::1").Replace(good)} {
		got, err := parseDomainLeaseScript(valid)
		if err != nil || len(got) != 1 || got[0].Timeout <= 0 {
			t.Fatalf("invalid update %v: %v", got, err)
		}
	}
	for _, bad := range []string{
		"", good + good, good + "flush ruleset\n", strings.Split(good, "\n")[0],
		strings.ReplaceAll(good, "cellglen_egress", "cellglen_vmm"), strings.ReplaceAll(good, "cg_d4_0000", "other"),
		strings.Replace(good, "cg_d4_0000", "cg_d4_0001", 1), strings.Replace(good, "192.0.2.1", "192.0.2.2", 1),
		strings.ReplaceAll(good, "192.0.2.1", "::ffff:192.0.2.1"), strings.ReplaceAll(good, "192.0.2.1", "fe80::1%eth0"),
		strings.ReplaceAll(good, "192.0.2.1", "2001:db8::1"), strings.ReplaceAll(good, "192.0.2.1", "garbage"),
		strings.ReplaceAll(good, "1ms", "0ms"), strings.ReplaceAll(good, "1ms", "3600001ms"), strings.ReplaceAll(good, "1ms", "1s"),
		strings.ReplaceAll(good, "1ms", "1ms unexpected"), strings.ReplaceAll(good, "destroy", "delete"),
	} {
		if _, err := parseDomainLeaseScript(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestNetlinkCounterScope(t *testing.T) {
	tbl := nftables.Table{Family: nftables.TableFamilyINet, Name: egressdns.NFTTableName}
	denied := &nftables.CounterObj{Table: &tbl, Name: "denied_packets", Packets: 42}
	suppressed := &nftables.CounterObj{Table: &tbl, Name: "audit_suppressed", Packets: 7}
	for _, extra := range []nftables.Obj{denied, &nftables.QuotaObj{}, &nftables.CounterObj{Table: &nftables.Table{Name: tbl.Name, Family: nftables.TableFamilyARP}, Name: "allowed_flows"}, &nftables.CounterObj{Table: &nftables.Table{Name: vmmTableName, Family: tbl.Family}, Name: "allowed_flows"}} {
		if _, _, err := auditCounterValues([]nftables.Obj{denied, suppressed, extra}); err == nil {
			t.Errorf("accepted %+v", extra)
		}
	}
}

// Probe only the prerequisite. Failures in the actual namespace test must
// still surface even if they also report EPERM.
func requireUnprivilegedUserNS(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skipf("unshare not installed: %v", err)
	}
	probe := exec.Command("unshare", "-Urn", "true")
	probe.Env = append(os.Environ(), "LC_ALL=C")
	if out, err := probe.CombinedOutput(); err != nil {
		msg := string(out)
		if strings.Contains(msg, "Operation not permitted") || (strings.Contains(msg, "uid_map") && strings.Contains(msg, "EPERM")) {
			t.Skipf("unprivileged userns unavailable: %s", out)
		}
		t.Fatalf("userns prerequisite probe failed: %v\n%s", err, out)
	}
}

// Run in one disposable user, mount and network namespace. Do not skip
// silently if this host cannot exercise the actual nf_tables ABI.
func TestNFTNetlinkKernel(t *testing.T) {
	const marker = "VMM_HELPER_NFT_TEST_PARENT_NETNS"
	ns, err := os.Readlink("/proc/self/ns/net")
	nftRequire(t, err)
	if parent := os.Getenv(marker); parent == "" {
		requireUnprivilegedUserNS(t)
		cmd := exec.Command("unshare", "-Urn", "-m", os.Args[0], "-test.run=^TestNFTNetlinkKernel$", "-test.v")
		cmd.Env = append(os.Environ(), marker+"="+ns, "VMM_HELPER_TEST_MOUNT_NS=1")
		out, err := cmd.CombinedOutput()
		t.Logf("unshare -Urn: \n%s", out)
		nftRequire(t, err)
		return
	} else if parent == ns {
		t.Fatal("refusing to modify parent network namespace")
	}
	t.Setenv(nftBackendEnv, "netlink")
	t.Run("RulesetParity", testNFTRulesetParity)
	t.Run("HostNAT", testNFTHostNAT)
	t.Run("DomainLeases", testNFTDomainLeases)
	t.Run("Counters", testNFTCounters)
	t.Run("Enforcement", testNFTEnforcement)
	t.Run("NamespaceIsolation", testNFTNamespaceIsolation)
}

func nftTestReader(t *testing.T) *nftReader {
	t.Helper()
	c, err := newNFTReader()
	nftRequire(t, err)
	t.Cleanup(func() { c.CloseLasting() })
	return c
}

func nftNamespaceObservation(t *testing.T, conn *nftReader, s state) []byte {
	t.Helper()
	digest, err := observeNamespaceRulesetNetlink(conn, s, egressdns.ReadSetElementsNetlink, time.Now)
	nftRequire(t, err)
	return digest
}

func canonicalRuleset(t *testing.T, s state) []byte {
	t.Helper()
	raw, err := observeRawRuleset()
	nftRequire(t, err)
	eg, arp, vmm, err := partitionNamespaceRuleset(raw)
	nftRequire(t, err)
	a, err := canonicalEgressTableNFT(eg, s, egressdns.ReadSetElementsNetlink, time.Now)
	nftRequire(t, err)
	b, err := canonicalNFT(arp)
	nftRequire(t, err)
	c, err := canonicalNFT(vmm)
	nftRequire(t, err)
	whole, err := canonicalNFT(raw)
	nftRequire(t, err)
	return bytes.Join([][]byte{whole, a, b, c}, []byte{0})
}

func sameNFTBytes(t *testing.T, native, cli []byte) {
	t.Helper()
	if !bytes.Equal(native, cli) || sha256.Sum256(native) != sha256.Sum256(cli) {
		i := 0
		for i < min(len(native), len(cli)) && native[i] == cli[i] {
			i++
		}
		t.Fatalf("canonical JSON/SHA-256 mismatch at %d\nnative %s\n   cli %s", i, native[max(i-128, 0):min(i+320, len(native))], cli[max(i-128, 0):min(i+320, len(cli))])
	}
}

func testNFTRulesetParity(t *testing.T) {
	check := func(t *testing.T, scenario nftScenario) {
		t.Helper()
		conn := nftTestReader(t)
		t.Setenv(nftBackendEnv, "netlink")
		nftRequire(t, applyNamespaceScript(scenario.script))
		native := canonicalRuleset(t, scenario.slot)
		observed := nftNamespaceObservation(t, conn, scenario.slot)
		nftRequire(t, nft("flush ruleset\n"))
		t.Setenv(nftBackendEnv, "cli")
		nftRequire(t, applyNamespaceScript(scenario.script))
		sameNFTBytes(t, native, canonicalRuleset(t, scenario.slot))
		if cli := nftNamespaceObservation(t, conn, scenario.slot); !bytes.Equal(observed, cli) {
			t.Fatalf("native digest differs by installer: netlink=%x cli=%x", observed, cli)
		}
	}
	fresh := func(name string, scenario nftScenario) {
		t.Run(name, func(t *testing.T) {
			nftRequire(t, nft("flush ruleset\n"))
			check(t, scenario)
		})
	}
	cfg := networkConfig()
	cfg.Egress.Mode = egress.Allow
	cfg.Egress.Infrastructure = []egress.Rule{endpointRule("172.30.0.1", 8443), endpointRule("127.0.0.1", 8443)}
	fresh("Internet", compileNFTScenario(t, cfg, firecracker.NetworkRequest{Request: egress.Request{Internet: new(true)}, Storage: []firecracker.StorageEndpoint{{Address: "host", Port: 8443}}}, nil, 1))
	rules := []egress.Rule{
		endpointRule("198.51.100.11", 443),
		{CIDR: netip.MustParsePrefix("198.51.101.0/24"), Protocol: egress.UDP, Ports: []egress.PortRange{{5000, 5010}}},
		{CIDR: netip.MustParsePrefix("203.0.113.0/25"), Protocol: egress.TCP, Ports: []egress.PortRange{{80, 80}, {443, 443}, {8080, 8080}}},
		{CIDR: netip.MustParsePrefix("203.0.114.0/24"), Protocol: egress.TCP, Ports: []egress.PortRange{{22, 22}, {80, 90}, {65535, 65535}}},
		{CIDR: netip.MustParsePrefix("203.0.115.0/24"), Protocol: egress.UDP, Ports: []egress.PortRange{{2000, 2010}, {65530, 65535}}},
		{CIDR: netip.MustParsePrefix("203.0.116.0/24"), Protocol: egress.UDP, Ports: []egress.PortRange{{20, 21}, {100, 100}}},
	}
	allowlist := func(cfg firecracker.JailConfig, rules []egress.Rule) nftScenario {
		cfg.Egress.Mode, cfg.Egress.Rules = egress.Allowlist, rules
		return compileNFTScenario(t, cfg, firecracker.NetworkRequest{Request: egress.Request{Native: &egress.Selection{Mode: egress.Allowlist, Rules: rules}}}, nil, 1)
	}
	numeric := allowlist(networkConfig(), rules)
	fresh("Allowlist", numeric)
	// Real admission subtracts protected space from /0. Exercise the raw
	// /0 compiler construct in isolation as well, without broadening a plan.
	zero := numeric
	zero.script = strings.Replace(numeric.script, "203.0.113.0/25", "0.0.0.0/0", 1)
	if zero.script == numeric.script {
		t.Fatal("missing /25 fixture")
	}
	fresh("ZeroPrefix", zero)
	domain, _ := domainNFTScenario(t, 1)
	fresh("Domain", domain)
	broker := firecracker.NetworkRequest{Request: egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"openai", "github"}}}}
	fresh("Broker", compileNFTScenario(t, brokerTestJailConfig(), broker, []uint16{443, 19443}, 1))
	v6 := networkConfig()
	v6.Egress.IPv6.Enabled = true
	v6.NetworkIPv6 = &firecracker.RoutedIPv6{GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112")}
	fresh("RoutedIPv6", allowlist(v6, []egress.Rule{
		endpointRule("2001:db8:300::1", 443),
		{CIDR: netip.MustParsePrefix("2001:db8:400::/64"), Protocol: egress.TCP, Ports: []egress.PortRange{{80, 80}}},
		{CIDR: netip.MustParsePrefix("2001:db8:500::/65"), Protocol: egress.UDP, Ports: []egress.PortRange{{8123, 8123}}},
	}))
	v6.Egress.Mode = egress.Allowlist
	v6.Egress.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	v6.Egress.Domains = []egress.DomainRule{{Domain: "*.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}
	fresh("DualStackDomain", compileNFTScenario(t, v6, firecracker.NetworkRequest{Request: egress.Request{Internet: new(true), AllowDomains: []string{"api.example.com"}}}, nil, 1))
	t.Run("LiveGen1ToGen2", func(t *testing.T) {
		nftRequire(t, nft("flush ruleset\n"))
		nftRequire(t, applyNamespaceScriptNetlink(domain.script))
		nftRequire(t, applyDomainLeaseScriptNetlink(t.Context(), leaseScript(t, "cg_d4_0000", "198.51.100.10", time.Minute)))
		nftRequire(t, nft("add chain inet cellglen_egress stale\nadd counter inet cellglen_egress stale\nadd set inet cellglen_egress stale { type ipv4_addr; }\n"))
		if len(readNFTLeaseSet(t, "cg_d4_0000", "ipv4")) == 0 {
			t.Fatal("no active Gen 1 lease")
		}
		updated, _ := domainNFTScenario(t, 2)
		// Force the very last NAT rule to fail at commit. Earlier table
		// replacements must roll back, including all active Gen 1 leases.
		spec, err := parseNamespaceNFTScript(updated.script)
		nftRequire(t, err)
		spec.rules[len(spec.rules)-1].Chain = &nftables.Chain{Name: "missing"}
		writer, err := newNFTWriter()
		nftRequire(t, err)
		defer writer.CloseLasting()
		if err := applyNamespaceRulesetNetlink(writer, spec); !errors.Is(err, unix.ENOENT) {
			t.Fatalf("expected missing-chain failure, got %v", err)
		}
		if len(readNFTLeaseSet(t, "cg_d4_0000", "ipv4")) != 1 {
			t.Fatal("failed Gen 2 install lost Gen 1 lease")
		}
		if _, err := observeNFT("chain", "inet", egressdns.NFTTableName, "stale"); err != nil {
			t.Fatalf("failed Gen 2 install lost Gen 1 chain: %v", err)
		}
		check(t, updated)
	})
}

func testNFTHostNAT(t *testing.T) {
	conn := nftTestReader(t)
	const host = "10.200.0.2"
	const iface = "cgv1"
	observe := func(locals bool) []byte {
		t.Helper()
		d, err := observeHostNATNetlink(conn, 1, iface, locals)
		nftRequire(t, err)
		return d
	}
	cliObservation := func(locals bool) []byte {
		t.Helper()
		chain, err := observeNFT("chain", "inet", vmmTableName, hostNATChainName)
		nftRequire(t, err)
		elem, err := observeHostNATElement(iface)
		nftRequire(t, err)
		parts := [][]byte{chain, elem}
		if locals {
			dnat, err := observeNFT("chain", "inet", vmmTableName, "vm_1")
			nftRequire(t, err)
			parts = append(parts, dnat)
		}
		return bytes.Join(parts, []byte{0})
	}
	for _, ports := range [][]uint16{nil, {8443, 9443}} {
		enabled := len(ports) > 0
		nftRequire(t, nft("flush ruleset\n"))
		nftRequire(t, applyHostUpNetlink(1, iface, host, ports))
		nftRequire(t, applyHostUpNetlink(1, iface, host, ports))
		native := cliObservation(enabled)
		baseline := observe(enabled)
		nftRequire(t, applyHostUpNetlink(2, "cgv2", "10.200.0.4", []uint16{443}))
		if !bytes.Equal(observe(enabled), baseline) {
			t.Fatal("sibling up changed host identity")
		}
		nftRequire(t, applyHostDownNetlink(2, "cgv2"))
		if !bytes.Equal(observe(enabled), baseline) {
			t.Fatal("sibling down changed host identity")
		}
		nftRequire(t, nft("flush ruleset\n"+hostUpNFTScript(1, iface, host, ports)))
		sameNFTBytes(t, native, cliObservation(enabled))
		if !bytes.Equal(observe(enabled), baseline) {
			t.Fatal("host digest differs by installer")
		}
	}
	nftRequire(t, applyHostUpNetlink(1, iface, host, nil))
	if _, err := observeHostNATNetlink(conn, 1, iface, true); err == nil {
		t.Fatal("obsolete local chain survived")
	}
	nftRequire(t, applyHostUpNetlink(1, iface, host, []uint16{443}))
	nftRequire(t, nft("add chain inet cellglen_vmm vmnat_1\nadd rule inet cellglen_vmm vmnat_1 accept\n"))
	for range 2 {
		nftRequire(t, applyHostDownNetlink(1, iface))
	}
	if _, err := observeHostNATElement(iface); err == nil {
		t.Fatal("slot element survived down")
	}
	if _, err := observeHostNATNetlink(conn, 1, iface, false); err == nil {
		t.Fatal("missing slot element accepted")
	}
	chains, err := conn.ListChains()
	nftRequire(t, err)
	for _, c := range chains {
		if c.Name == "vm_1" || c.Name == "vmnat_1" {
			t.Errorf("stale chain %s", c.Name)
		}
	}
	nftRequire(t, nft("flush ruleset\n"))
	nftRequire(t, applyHostDownNetlink(1, iface))
	nftRequire(t, applyHostDownNetlink(1, iface))
	set, err := conn.GetSetByName(&nftables.Table{Name: vmmTableName, Family: nftables.TableFamilyINet}, hostNATSetName)
	nftRequire(t, err)
	if set.KeyType != nftables.TypeIFName {
		t.Fatalf("unexpected host set key: %+v", set)
	}
	// Exercise the pre-DESTROY fallback on a kernel with both APIs.
	nftRequire(t, applyHostUpNetlink(1, iface, host, []uint16{1234}))
	for range 2 {
		nftRequire(t, deleteExistingHostNFT([]string{"vm_1", "vmnat_1"}, iface, true))
	}
	if _, err := observeHostNATElement(iface); err == nil {
		t.Fatal("legacy deletion left slot membership")
	}
}

func leaseScript(t *testing.T, name, ip string, ttl time.Duration) string {
	t.Helper()
	script, err := egressdns.BuildAtomicElementReplaceScript(egressdns.NFTTableName, []egressdns.SetElementUpdate{
		{SetName: name, Family: domainSetFamily(name), Address: netip.MustParseAddr(ip), Timeout: ttl},
	})
	nftRequire(t, err)
	return script
}

func readNFTLeaseSet(t *testing.T, name, family string) map[string]egressdns.ObservedElement {
	t.Helper()
	elems, err := egressdns.ReadSetElementsNetlink(t.Context(), egressdns.NFTTableName, name, family)
	nftRequire(t, err)
	byAddr := make(map[string]egressdns.ObservedElement)
	for _, elem := range elems {
		byAddr[elem.Address.String()] = elem
	}
	return byAddr
}

// The transaction and tampering tests need exact millisecond bounds and
// multi-address batches. Test the helper's actual DNS installer separately.
func installTestLeases(t *testing.T, s *state, dp *egress.DomainDestinationPolicy, ttl time.Duration, ips ...string) {
	t.Helper()
	const domain = "api.example.com"
	req := egressdns.InstallRequest{Domain: domain}
	until := time.Now().Add(ttl)
	for _, ip := range ips {
		req.Leases = append(req.Leases, makeLease(t, dp, domain, ip, until))
	}
	var saved *domainLeaseJournal
	receipt, err := applySlotDomainLeases(t.Context(), s, dp, req, domainLeaseDeps{
		saveState: func(s state) error { saved = cloneDomainLeaseJournal(s.DomainLeases); return nil },
		runNFT:    applyDomainLeaseScriptNetlink, readSet: egressdns.ReadSetElementsNetlink,
	})
	nftRequire(t, err)
	if saved == nil || saved.Pending != nil || len(saved.Committed) < len(ips) || !receipt.ConfirmedExpiresAt.After(time.Now()) {
		t.Fatalf("invalid confirmed lease: %+v, %+v", saved, receipt)
	}
}

func testNFTDomainLeases(t *testing.T) {
	t.Run("Dispatch", testNFTDomainLeaseDispatch)
	t.Run("Transactions", testNFTDomainLeaseTransactions)
}

func testNFTDomainLeaseDispatch(t *testing.T) {
	h := nftKernelAuthority(t)
	warmNFTSlot(t, h, 1)
	plan := nftDomainPlan(t, h)
	// handleDomainDNS owns the production lease dependencies. Answer its
	// pinned resolver on this private loopback, never on the host network.
	dns, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
	nftRequire(t, err)
	defer dns.Close()
	t.Setenv("PATH", "")
	t.Setenv(nftBackendEnv, "")
	nftRequire(t, upSlot(h, "tenant", plan, io.Discard))
	s, err := h.load(1)
	nftRequire(t, err)
	s.VMM, _, err = firecracker.ProcessIdentity(os.Getpid())
	nftRequire(t, err)
	nftRequire(t, h.save(s))

	addr := netip.MustParseAddr("198.51.100.10")
	for _, backend := range []string{"", "netlink"} {
		t.Setenv(nftBackendEnv, backend)
		done := make(chan error, 1)
		go func() {
			var buf [egressdns.MaxQueryBytes]byte
			n, peer, err := dns.ReadFromUDPAddrPort(buf[:])
			if err == nil {
				_, err = dns.WriteToUDPAddrPort(makeUpstreamAReply(buf[:n], addr.As4(), 60), peer)
			}
			done <- err
		}()
		resp, err := h.handleDomainDNS(t.Context(), s.ID, s.Index, firecracker.DomainDNSRequest{
			Version: 1, Receipt: s.Receipt, ExecutionCutoff: time.Now().Add(time.Minute),
			Query: makeGuestQuery(t, 42, "api.example.com", dnsmessage.TypeA),
		})
		nftRequire(t, err)
		if resp.RCode != 0 || !resp.LeaseExpiresAt.After(time.Now()) {
			t.Fatalf("backend %q: unconfirmed DNS lease: %+v", backend, resp)
		}
		nftRequire(t, <-done)
		saved, err := h.load(s.Index)
		nftRequire(t, err)
		j := saved.DomainLeases
		if j == nil || j.Pending != nil || len(j.Committed) != 1 || j.Committed[0].Address != addr {
			t.Fatalf("backend %q: unexpected lease journal: %+v", backend, j)
		}
		var elems []egressdns.ObservedElement
		nftRequire(t, inNetworkNamespace(namespace(s.Index), func() error {
			var err error
			elems, err = egressdns.ReadSetElementsNetlink(t.Context(), egressdns.NFTTableName, "cg_d4_0000", "ipv4")
			return err
		}))
		if len(elems) != 1 || elems[0].Address != addr || elems[0].Expiration <= 0 {
			t.Fatalf("backend %q: unexpected installed lease: %+v", backend, elems)
		}
		requireNFTInspection(t, h, s)
	}
}

func testNFTDomainLeaseTransactions(t *testing.T) {
	const name, first, sibling = "cg_d4_0000", "198.51.100.10", "198.51.100.20"
	scenario, dp := domainNFTScenario(t, 1)
	nftRequire(t, nft("flush ruleset\n"))
	nftRequire(t, applyNamespaceScriptNetlink(scenario.script))
	installTestLeases(t, &scenario.slot, dp, 45*time.Second, first, sibling)
	before := readNFTLeaseSet(t, name, "ipv4")
	installTestLeases(t, &scenario.slot, dp, 13215*time.Millisecond, first)
	after := readNFTLeaseSet(t, name, "ipv4")
	if len(after) != 2 || after[first].Timeout < 13*time.Second || after[first].Timeout > 13215*time.Millisecond+egressdns.KernelJiffyMargin || after[sibling].Timeout != before[sibling].Timeout || after[sibling].Expiration > before[sibling].Expiration {
		t.Fatalf("replacement changed unrelated lease: before=%v after=%v", before, after)
	}
	// A valid first pair must not commit when the last set does not exist.
	partial := leaseScript(t, name, first, time.Minute) + leaseScript(t, "cg_d4_9999", sibling, time.Minute)
	if err := applyDomainLeaseScriptNetlink(t.Context(), partial); err == nil {
		t.Fatal("invalid batch succeeded")
	}
	if got := readNFTLeaseSet(t, name, "ipv4"); got[first].Timeout != after[first].Timeout || got[sibling].Timeout != after[sibling].Timeout {
		t.Fatalf("failed batch mutated leases: %v", got)
	}
	updates, err := parseDomainLeaseScript(leaseScript(t, name, first, time.Minute) + leaseScript(t, name, "198.51.100.30", time.Minute))
	nftRequire(t, err)
	nftRequire(t, replaceDomainElements(t.Context(), updates, true))
	if got := readNFTLeaseSet(t, name, "ipv4"); len(got) != 3 || got[first].Timeout != time.Minute || got[sibling].Timeout != after[sibling].Timeout {
		t.Fatalf("fallback replacement: %v", got)
	}
	nftRequire(t, nft("add set inet cellglen_egress cg_d6_0000 { type ipv6_addr; flags timeout; size 32; }\n"))
	const ip6 = "2001:db8::1"
	v6 := leaseScript(t, "cg_d6_0000", ip6, 2500*time.Millisecond)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if err := applyDomainLeaseScriptNetlink(ctx, v6); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired lease context: %v", err)
	}
	if got := readNFTLeaseSet(t, "cg_d6_0000", "ipv6"); len(got) != 0 {
		t.Fatal("expired request mutated kernel")
	}
	nftRequire(t, applyDomainLeaseScriptNetlink(t.Context(), v6))
	if got := readNFTLeaseSet(t, "cg_d6_0000", "ipv6"); got[ip6].Timeout != 2500*time.Millisecond {
		t.Fatalf("IPv6 update: %v", got)
	}
}

func testNFTCounters(t *testing.T) {
	h := nftKernelAuthority(t)
	warmNFTSlot(t, h, 1)
	nftRequire(t, upSlot(h, "tenant", slotPlan(t, h), io.Discard))
	s, err := h.load(1)
	nftRequire(t, err)
	var raw []byte
	nftRequire(t, inNetworkNamespace(namespace(1), func() error {
		if err := nft(`flush ruleset
add table inet cellglen_egress
add counter inet cellglen_egress denied_packets { packets 4294967300 bytes 9876543210; }
add counter inet cellglen_egress audit_suppressed { packets 17 bytes 12345; }
add counter inet cellglen_egress allowed_flows
`); err != nil {
			return err
		}
		var err error
		raw, err = observeRawNFT("counters", "table", "inet", egressdns.NFTTableName)
		return err
	}))
	wantD, wantS, err := nflog.ParseCounters(raw)
	nftRequire(t, err)
	path := os.Getenv("PATH")
	t.Setenv("PATH", "")
	for _, backend := range []string{"", "netlink"} {
		t.Setenv(nftBackendEnv, backend)
		got, err := h.readAuditCounters(s.ID, s.Index, s.Receipt)
		nftRequire(t, err)
		if got.Birth != s.Receipt.Birth || got.Generation != s.Receipt.Generation ||
			got.Denied != wantD || got.Suppressed != wantS || got.Denied != 4294967300 || got.Suppressed != 17 {
			t.Fatalf("backend %q: snapshot %+v, CLI %d/%d", backend, got, wantD, wantS)
		}
	}
	for _, change := range []string{
		"add counter inet cellglen_egress rogue\n",
		"delete counter inet cellglen_egress rogue\ndelete counter inet cellglen_egress audit_suppressed\n",
		"add counter inet cellglen_egress audit_suppressed\ndelete counter inet cellglen_egress denied_packets\n",
	} {
		t.Setenv("PATH", path)
		nftRequire(t, inNetworkNamespace(namespace(1), func() error { return nft(change) }))
		t.Setenv("PATH", "")
		if _, err := h.readAuditCounters(s.ID, s.Index, s.Receipt); err == nil {
			t.Fatalf("accepted bad counters after %s", change)
		}
	}
}

func testNFTEnforcement(t *testing.T) {
	nftRequire(t, nft("flush ruleset\n"))
	scenario, dp := domainNFTScenario(t, 1)
	nftRequire(t, applyNamespaceScriptNetlink(scenario.script))
	conn := nftTestReader(t)
	baseline := nftNamespaceObservation(t, conn, scenario.slot)
	reject := func(slot state, want string) {
		t.Helper()
		_, err := observeNamespaceRulesetNetlink(conn, slot, egressdns.ReadSetElementsNetlink, time.Now)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("wanted %q, got %v", want, err)
		}
	}
	installTestLeases(t, &scenario.slot, dp, 925*time.Millisecond, "198.51.100.10")
	if !bytes.Equal(baseline, nftNamespaceObservation(t, conn, scenario.slot)) {
		t.Fatal("legitimate lease changed static digest")
	}
	unknown := scenario.slot
	unknown.DomainLeases = nil
	reject(unknown, "unrecorded")
	nftRequire(t, applyDomainLeaseScriptNetlink(t.Context(), leaseScript(t, "cg_d4_0000", "198.51.100.10", 20*time.Second)))
	reject(scenario.slot, "timeout exceeds")
	overdue := scenario.slot
	overdue.DomainLeases = cloneDomainLeaseJournal(scenario.slot.DomainLeases)
	overdue.DomainLeases.Committed[0].Timeout = 20 * time.Second
	reject(overdue, "intent deadline")
	nftRequire(t, applyNamespaceScriptNetlink(scenario.script))
	nftRequire(t, nft("add table ip rogue\n"))
	reject(scenario.slot, "installed network policy mismatch")
	nftRequire(t, nft("delete table ip rogue\ndelete table arp cellglen_egress\n"))
	reject(scenario.slot, "nft projection inspection unavailable")
	nftRequire(t, applyNamespaceScriptNetlink(scenario.script))
	if !bytes.Equal(baseline, nftNamespaceObservation(t, conn, scenario.slot)) {
		t.Fatal("replacement changed identity")
	}
	nftRequire(t, nft("add rule inet cellglen_egress guest tcp dport 1111 accept\n"))
	if bytes.Equal(baseline, nftNamespaceObservation(t, conn, scenario.slot)) {
		t.Fatal("extra rule not detected")
	}
	nftRequire(t, applyNamespaceScriptNetlink(strings.Replace(scenario.script, "443, 8443", "443, 8444", 1)))
	if bytes.Equal(baseline, nftNamespaceObservation(t, conn, scenario.slot)) {
		t.Fatal("anonymous port set tampering not detected")
	}
	nftRequire(t, nft("add set inet cellglen_egress cg_d4_9999 { type ipv4_addr; flags timeout; size 32; }\n"))
	reject(scenario.slot, "unrecorded generated")
	nftRequire(t, nft("flush ruleset\n"+strings.Replace(scenario.script, "size 32", "size 31", 1)))
	reject(scenario.slot, "metadata mismatch")
	noDomains := compileNFTScenario(t, networkConfig(), firecracker.NetworkRequest{}, nil, 1)
	nftRequire(t, applyNamespaceScriptNetlink(noDomains.script))
	reject(scenario.slot, "missing expected generated")
	nftRequire(t, applyNamespaceScriptNetlink(scenario.script))
	nftRequire(t, nft("add set inet cellglen_egress extra { type ipv4_addr; }\n"))
	empty := nftNamespaceObservation(t, conn, scenario.slot)
	nftRequire(t, nft("add element inet cellglen_egress extra { 198.51.100.50 }\n"))
	if bytes.Equal(empty, baseline) || bytes.Equal(empty, nftNamespaceObservation(t, conn, scenario.slot)) {
		t.Fatal("non-generated set omitted from static identity")
	}
	nftRequire(t, nft("add rule inet cellglen_egress guest counter packets 23 bytes 1024 drop\n"))
	withCounter := nftNamespaceObservation(t, conn, scenario.slot)
	nftRequire(t, nft("flush chain inet cellglen_egress guest\nadd rule inet cellglen_egress guest counter packets 1 bytes 1 drop\n"))
	reduced := nftNamespaceObservation(t, conn, scenario.slot)
	nftRequire(t, nft("flush chain inet cellglen_egress guest\nadd rule inet cellglen_egress guest counter packets 73 bytes 300 drop\n"))
	if bytes.Equal(withCounter, reduced) || !bytes.Equal(reduced, nftNamespaceObservation(t, conn, scenario.slot)) {
		t.Fatal("rule identity confused with mutable counter statistics")
	}
}

func nftKernelAuthority(t *testing.T) *authority {
	t.Helper()
	nftRequire(t, nft("flush ruleset\n"))
	nftRequire(t, run("ip", "link", "set", "lo", "up"))
	// /run and the named network namespaces are private to the userns child.
	nftRequire(t, unix.Mount("tmpfs", "/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=1m"))
	t.Cleanup(func() { nftRequire(t, unix.Unmount("/run", unix.MNT_DETACH)) })
	nftRequire(t, os.Mkdir("/run/netns", 0700))
	boot, err := hostBootID()
	nftRequire(t, err)
	slots, err := os.Open("/run")
	nftRequire(t, err)
	h := &authority{slots: slots, bootID: boot, config: networkConfig()}
	h.netnsPool = newNetnsPool(h, nil, 0, 0)
	t.Cleanup(h.close)
	return h
}

func nftDomainPlan(t *testing.T, h *authority) firecracker.NetworkPlan {
	t.Helper()
	c := &h.config.Egress
	c.Mode = egress.Allowlist
	c.Domains = []egress.DomainRule{{Domain: "*.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}, {8443, 8443}}}}
	c.DNSServers = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	c.ProtectedAllow = []egress.Rule{
		endpointRule("127.0.0.1", 53),
		{CIDR: netip.MustParsePrefix("127.0.0.1/32"), Protocol: egress.UDP, Ports: []egress.PortRange{{53, 53}}},
	}
	inv, err := h.hostAddresses()
	nftRequire(t, err)
	plan, err := prepareNetwork(h.config, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: new(true)}}, inv)
	nftRequire(t, err)
	return plan
}

// Pre-create only the namespace and veth so up can take its warm path
// without ip or a TAP. All nft operations and observations run unmodified.
func warmNFTSlot(t *testing.T, h *authority, n int) {
	t.Helper()
	path := "/run/netns/" + namespace(n)
	nftRequire(t, os.WriteFile(path, nil, 0600))
	done := make(chan error, 1)
	go func() {
		// Exit pinned so the runtime discards this temporary setup thread.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			done <- err
			return
		}
		done <- unix.Mount("/proc/thread-self/ns/net", path, "", unix.MS_BIND, "")
	}()
	nftRequire(t, <-done)
	nftRequire(t, run("ip", "link", "add", veth(n), "type", "veth", "peer", "name", "uplink", "netns", namespace(n)))
	t.Cleanup(func() { nftRequire(t, h.destroySlotNet(n)) })
	dev, ino, err := namespaceIdentity(n)
	nftRequire(t, err)
	h.netnsPool.warm[n] = warmEntry{slot: n, nsDev: dev, nsIno: ino}
}

func requireMissingNFT(t *testing.T, err error) {
	t.Helper()
	var lookup *exec.Error
	if !errors.As(err, &lookup) || lookup.Name != "nft" || !errors.Is(lookup, exec.ErrNotFound) {
		t.Fatalf("expected missing nft executable, got %v", err)
	}
}

func testNFTNamespaceIsolation(t *testing.T) {
	h := nftKernelAuthority(t)
	warmNFTSlot(t, h, 1)
	nftRequire(t, nft("add table inet caller\n"))
	path := "/run/netns/" + namespace(1)
	ns, err := os.Open(path)
	nftRequire(t, err)
	defer ns.Close()
	conn, err := newNFTablesConnInNetNSFD(int(ns.Fd()))
	nftRequire(t, err)
	defer conn.CloseLasting()
	conn.AddTable(&nftables.Table{Name: "target", Family: nftables.TableFamilyINet})
	nftRequire(t, conn.Flush())
	check := func(want string) error {
		c, err := newNFTablesConn()
		if err != nil {
			return err
		}
		defer c.CloseLasting()
		tables, err := c.ListTables()
		if err != nil {
			return err
		}
		if len(tables) != 1 || tables[0].Name != want {
			return fmt.Errorf("wrong namespace; expected only %q, got %v", want, tables)
		}
		return nil
	}
	nftRequire(t, check("caller"))
	nftRequire(t, inNetworkNamespace(namespace(1), func() error { return check("target") }))
	nftRequire(t, check("caller"))
	sentinel := errors.New("setup failed")
	err = inNetworkNamespace(namespace(1), func() error {
		if err := applyHostUpNetlink(1, "cgv1", "10.200.0.2", nil); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("setup error: %v", err)
	}
	nftRequire(t, check("caller"))
	_, err = conn.ListTableOfFamily(vmmTableName, nftables.TableFamilyINet)
	nftRequire(t, err)

	conn.FlushRuleset()
	nftRequire(t, conn.Flush())
	warmNFTSlot(t, h, 2)
	warmNFTSlot(t, h, 3)
	ip, err := exec.LookPath("ip")
	nftRequire(t, err)
	h.config.Egress.Infrastructure = []egress.Rule{endpointRule(guestHostAlias, 443), endpointRule(hostStorageTarget, 443)}
	plan := nftDomainPlan(t, h)
	sibling := slotPlan(t, h, firecracker.StorageEndpoint{Address: "host", Port: 443})
	t.Setenv("PATH", "")
	t.Setenv(nftBackendEnv, "")
	nftRequire(t, upSlot(h, "tenant", plan, io.Discard))
	s, err := h.load(1)
	nftRequire(t, err)
	if s.EnforcementDigestFormat != digestFormatNetlink || len(s.Receipt.EnforcementDigest) != 2*sha256.Size {
		t.Fatalf("unexpected default receipt: %+v", s)
	}
	t.Setenv(nftBackendEnv, "netlink")
	nftRequire(t, h.up("sibling", 2, nil, sibling, io.Discard))
	t.Setenv(nftBackendEnv, "cli")
	requireNFTInspection(t, h, s)
	requireMissingNFT(t, h.updateNet(s.ID, s.Index, plan, io.Discard))
	requireNFTInspection(t, h, s)

	// Only ip needs an absolute path for teardown with PATH empty. Leave
	// runHostNFT, configureSlotNS, updateSlotNS and computeDigest untouched.
	h.netOps = &netOps{
		deleteNetns: func(n int) error { return run(ip, "netns", "del", namespace(n)) },
		deleteVeth:  func(n int) error { return run(ip, "link", "del", veth(n)) },
	}
	requireMissingNFT(t, h.up("new-slot", 3, nil, plan, io.Discard))
	requireMissingNFT(t, h.down("sibling", 2))
	t.Setenv(nftBackendEnv, "netlink")
	nftRequire(t, h.down("sibling", 2))
	nftRequire(t, h.updateNet(s.ID, s.Index, plan, io.Discard))
	updated, err := h.load(1)
	nftRequire(t, err)
	if updated.Receipt.Generation != 2 || updated.EnforcementDigestFormat != digestFormatNetlink {
		t.Fatalf("unexpected updated receipt: %+v", updated)
	}
	t.Setenv(nftBackendEnv, "cli")
	requireNFTInspection(t, h, updated)
	t.Setenv(nftBackendEnv, "")
	nftRequire(t, downSlot(h, s.ID))

	// Re-expose the unchanged slot rules through the pinned descriptor:
	// only the host membership should now be missing from the projection.
	nftRequire(t, os.WriteFile(path, nil, 0600))
	nftRequire(t, unix.Mount(fdPath(int(ns.Fd())), path, "", unix.MS_BIND, ""))
	if _, err := h.enforcementDigest(updated); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("expected missing host membership, got %v", err)
	}
}
