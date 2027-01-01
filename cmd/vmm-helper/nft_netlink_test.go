package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egress/nflog"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/testuserns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

func TestNFTBackend(t *testing.T) {
	for _, value := range []string{"", "netlink", "NETLINK", " netLink\t", "cli", "CLI", " clI ", "unknown"} {
		t.Setenv(nftBackendEnv, value)
		native, err := useNFTNetlink("")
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
			h.netOps.updateSlotNS = func(int, namespaceUpdate) error {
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
	plan egress.RulesetPlan
	nat  namespaceNATIR
	slot state
}

func (s nftScenario) script() string { return namespacePlanScript(s.plan, s.nat) }

func (s nftScenario) alterAllowRule(t *testing.T, alter func(*egress.AllowRuleIR) bool) nftScenario {
	t.Helper()
	ir := *s.plan.IR
	ir.Guest.AllowRules = slices.Clone(ir.Guest.AllowRules)
	for i := range ir.Guest.AllowRules {
		if alter(&ir.Guest.AllowRules[i]) {
			s.plan = ir.ToRulesetPlan()
			return s
		}
	}
	t.Fatal("missing allow rule to alter")
	return s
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
	nat, err := buildNamespaceNATIR(rules, host, peer, published, plan.HostStoragePorts, broker, plan.Policy)
	nftRequire(t, err)
	return nftScenario{rules, nat, state{
		Index: 1, Policy: &plan.Policy, HostStoragePorts: plan.HostStoragePorts, PublishedTCP: published,
		ConnLimit: rules.ConnLimit,
		Receipt:   firecracker.NetworkReceipt{Generation: generation, PolicyDigest: plan.Policy.Digest, PlanDigest: rules.Digest},
	}}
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
	nat, err := buildNamespaceNATIR(plan, host, peer, top.PublishedTCP, nil, nil, *s.Policy)
	nftRequire(t, err)
	return nftScenario{plan, nat, s}, dp
}

func publishedNFTScenario(t *testing.T, cfg firecracker.JailConfig, ranges []egress.PortRange) nftScenario {
	t.Helper()
	inv := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	plan, err := prepareNetwork(cfg, 1, firecracker.NetworkRequest{}, inv)
	nftRequire(t, err)
	plan.PublishedTCPRanges = ranges
	published := []uint16{49983}
	rules, err := compileNetworkForGen(cfg, 1, plan, inv, published, 2)
	nftRequire(t, err)
	host, peer, err := addresses(1)
	nftRequire(t, err)
	nat, err := buildNamespaceNATIR(rules, host, peer, published, nil, nil, plan.Policy)
	nftRequire(t, err)
	return nftScenario{rules, nat, state{Index: 1, Policy: &plan.Policy, PublishedTCP: published, PublishedTCPRanges: ranges,
		Receipt: firecracker.NetworkReceipt{Generation: 2, PolicyDigest: plan.Policy.Digest, PlanDigest: rules.Digest}}}
}

func TestNamespaceIRGoldenAndNetlinkEquivalence(t *testing.T) {
	v4 := networkConfig()
	v4.Egress.Mode = egress.Allow
	v4.Egress.DNSServers = []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	v4.Egress.Infrastructure = []egress.Rule{endpointRule(guestHostAlias, 8443), endpointRule(hostStorageTarget, 8443)}
	direct := firecracker.NetworkRequest{
		Request: egress.Request{Internet: new(true)},
		Storage: []firecracker.StorageEndpoint{{Address: "host", Port: 8443}},
	}
	v6 := networkConfig()
	v6.Egress.IPv6.Enabled = true
	v6.NetworkIPv6 = &firecracker.RoutedIPv6{
		GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112"),
	}
	v6.Egress.Mode = egress.Allowlist
	v6.Egress.DNSServers = v4.Egress.DNSServers
	v6.Egress.Rules = []egress.Rule{
		{CIDR: netip.MustParsePrefix("2001:db8:300::/65"), Protocol: egress.UDP, Ports: []egress.PortRange{{2000, 2010}, {65530, 65535}}},
	}
	v6.Egress.Domains = []egress.DomainRule{
		{Domain: "*.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}, {8443, 8443}}},
	}
	dual := firecracker.NetworkRequest{Request: egress.Request{
		Native: &egress.Selection{Mode: egress.Allowlist, Rules: v6.Egress.Rules, Domains: v6.Egress.Domains},
	}}
	brokerConfig := brokerTestJailConfig()
	broker := firecracker.NetworkRequest{Request: egress.Request{
		Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: brokerConfig.Egress.CredentialRoutes},
	}}

	for _, tc := range []struct {
		name string
		make func(*testing.T) nftScenario
	}{
		{"IPv4InfrastructureAndDirectDNS", func(t *testing.T) nftScenario { return compileNFTScenario(t, v4, direct, nil, 1) }},
		{"RouteIPv6AndBothDomainFamilies", func(t *testing.T) nftScenario {
			cfg := v6
			cfg.MaxDomainSetElements = 1024
			s := compileNFTScenario(t, cfg, dual, nil, 1)
			if strings.Count(s.script(), "  size 1024\n") != 2 {
				t.Fatal("configured capacity missing from dual-stack domain sets")
			}
			return s
		}},
		{"ProtectedDomainSetsAndPreservePublished", func(t *testing.T) nftScenario { s, _ := domainNFTScenario(t, 2); return s }},
		{"BrokerPortsAndDNSProxy", func(t *testing.T) nftScenario {
			return compileNFTScenario(t, brokerConfig, broker, []uint16{19443, 443}, 1)
		}},
		{"AllPorts", func(t *testing.T) nftScenario {
			return publishedNFTScenario(t, v4, []egress.PortRange{{1, 65535}})
		}},
		{"DualStackMixedPublications", func(t *testing.T) nftScenario {
			return publishedNFTScenario(t, v6, []egress.PortRange{{3000, 3010}, {3005, 3020}, {65534, 65535}})
		}},
		{"RangeWithOnePort", func(t *testing.T) nftScenario {
			return publishedNFTScenario(t, v4, []egress.PortRange{{49983, 49983}})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.make(t)
			want, err := parseNamespaceNFTScript(s.script())
			nftRequire(t, err)
			got, err := lowerNamespaceIRNetlink(s.plan.IR, s.nat)
			nftRequire(t, err)
			if !reflect.DeepEqual(got, want) {
				for i := range min(len(got.rules), len(want.rules)) {
					if !reflect.DeepEqual(got.rules[i], want.rules[i]) {
						t.Fatalf("netlink rule %d in %s differs from the version 1 script", i, want.rules[i].Chain.Name)
					}
				}
				t.Fatalf("netlink spec differs from the version 1 script (tables/chains/sets/counters or rule count)")
			}
		})
	}
}

const (
	connLimitTestAddress = "198.51.101.11"
	connLimitTestPort    = 5000
	connLimitRateRule    = "  ct direction original ct state new limit rate over 1/second burst 32 packets jump denied\n"
	connLimitCountRule   = "  ct direction original ct state new ct count over 16 jump denied\n"
	connLimitInsertAfter = "  ct direction reply ct mark & 0x0000ffff == 0x0000ffff accept\n" +
		"  ct direction original ct mark & 0xffff0000 == 0x00020000 ct mark & 0x0000ffff != 0xffff accept\n"
)

func connLimitNFTScenario(t *testing.T, limit *egress.ConnLimit, allow bool) nftScenario {
	t.Helper()
	cfg := networkConfig()
	cfg.NetworkConnLimit = limit
	var req firecracker.NetworkRequest
	if allow {
		rules := []egress.Rule{{CIDR: netip.MustParsePrefix(connLimitTestAddress + "/32"), Protocol: egress.UDP,
			Ports: []egress.PortRange{{connLimitTestPort, connLimitTestPort}}}}
		cfg.Egress.Mode, cfg.Egress.Rules = egress.Allowlist, rules
		req.Request.Native = &egress.Selection{Mode: egress.Allowlist, Rules: rules}
	}
	return compileNFTScenario(t, cfg, req, nil, 2)
}

func TestGuestConnLimitLowering(t *testing.T) {
	newRate := func(rate uint64, burst uint32) *expr.Limit {
		return &expr.Limit{Type: expr.LimitTypePkts, Unit: expr.LimitTimeSecond, Rate: rate, Burst: burst, Over: true}
	}
	newCount := func(count uint32) *expr.Connlimit {
		return &expr.Connlimit{Count: count, Flags: expr.NFT_CONNLIMIT_F_INV}
	}
	originalNEW := nftExprs{
		&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0}},
		&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: native32(expr.CtStateBitNEW), Xor: native32(0)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: native32(0)},
	}
	const explicitRateRule = "  ct direction original ct state new limit rate over 1/second burst 1 packets jump denied\n"
	for _, policy := range []struct {
		name  string
		allow bool
	}{{"Allowlist", true}, {"DefaultDeny", false}} {
		t.Run(policy.name, func(t *testing.T) {
			legacy := connLimitNFTScenario(t, nil, policy.allow)
			base, err := lowerNamespaceIRNetlink(legacy.plan.IR, legacy.nat)
			nftRequire(t, err)
			i := slices.IndexFunc(base.rules, func(r *nftables.Rule) bool {
				return r.Chain.Name == "guest" && reflect.DeepEqual(r.Exprs, []expr.Any(nftExprs{}.originalGeneration(2<<16).accept()))
			}) + 1
			pre, post, ok := strings.Cut(legacy.script(), connLimitInsertAfter)
			if !ok || i < 2 || !reflect.DeepEqual(base.rules[i-2].Exprs, []expr.Any(nftExprs{}.reply().published(2<<16, true).accept())) ||
				len(legacy.plan.IR.DomainSets) != 0 || (len(legacy.plan.IR.Guest.AllowRules) != 0) != policy.allow {
				t.Fatal("missing legacy guest-chain fixture")
			}
			digests := make(map[string]string)
			for _, tc := range []struct {
				name  string
				limit *egress.ConnLimit
				lines string
				exprs []expr.Any
			}{
				{"Disabled", nil, "", nil},
				{"RateOnly", &egress.ConnLimit{NewConnsPerSecond: 1}, connLimitRateRule, []expr.Any{newRate(1, 32)}},
				{"HigherRate", &egress.ConnLimit{NewConnsPerSecond: 2},
					"  ct direction original ct state new limit rate over 2/second burst 32 packets jump denied\n", []expr.Any{newRate(2, 32)}},
				{"ExplicitBurst", &egress.ConnLimit{NewConnsPerSecond: 1, NewConnsBurst: 1}, explicitRateRule, []expr.Any{newRate(1, 1)}},
				{"ConcurrentOnly", &egress.ConnLimit{MaxConcurrentConns: 16}, connLimitCountRule, []expr.Any{newCount(16)}},
				{"HigherCount", &egress.ConnLimit{MaxConcurrentConns: 17},
					"  ct direction original ct state new ct count over 17 jump denied\n", []expr.Any{newCount(17)}},
				{"Both", &egress.ConnLimit{MaxConcurrentConns: 16, NewConnsPerSecond: 1}, connLimitRateRule + connLimitCountRule, []expr.Any{newRate(1, 32), newCount(16)}},
				{"Maxima", &egress.ConnLimit{MaxConcurrentConns: 65535, NewConnsPerSecond: 10000, NewConnsBurst: 20000},
					"  ct direction original ct state new limit rate over 10000/second burst 20000 packets jump denied\n" +
						"  ct direction original ct state new ct count over 65535 jump denied\n",
					[]expr.Any{newRate(10000, 20000), newCount(65535)}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					s := connLimitNFTScenario(t, tc.limit, policy.allow)
					script := s.script()
					sameNFTBytes(t, []byte(script), []byte(pre+connLimitInsertAfter+tc.lines+post))
					again := connLimitNFTScenario(t, tc.limit, policy.allow)
					if s.plan.Digest != again.plan.Digest || tc.limit == nil && s.plan.Digest != legacy.plan.Digest {
						t.Fatal("unstable plan digest")
					}
					if prev, exists := digests[s.plan.Digest]; exists {
						t.Fatalf("connection-limit configuration has the same digest as %s", prev)
					}
					digests[s.plan.Digest] = tc.name
					sameNFTBytes(t, []byte(script), []byte(again.script()))

					cli, err := parseNamespaceNFTScript(script)
					nftRequire(t, err)
					native, err := lowerNamespaceIRNetlink(s.plan.IR, s.nat)
					nftRequire(t, err)
					if !reflect.DeepEqual(native, cli) {
						t.Fatal("netlink projection differs from parsed CLI rules")
					}
					end := i + len(tc.exprs)
					if len(native.rules) != len(base.rules)+len(tc.exprs) ||
						!reflect.DeepEqual(native.rules[:i], base.rules[:i]) || !reflect.DeepEqual(native.rules[end:], base.rules[i:]) {
						t.Fatal("connection limits must only add guest rules after the original-generation accept")
					}
					for j, stmt := range tc.exprs {
						want := slices.Concat(originalNEW, nftExprs{stmt, &expr.Verdict{Kind: expr.VerdictJump, Chain: "denied"}})
						r := native.rules[i+j]
						if r.Chain.Name != "guest" || !reflect.DeepEqual(r.Exprs, []expr.Any(want)) {
							t.Fatalf("guest connection-limit rule %d has incorrect match or verdict: %#v", j, r.Exprs)
						}
					}
				})
			}
		})
	}
}

func TestGuestConnLimitOnlyExemptsAuthorizedGatewayServices(t *testing.T) {
	cfg := brokerTestJailConfig()
	cfg.Egress.Mode = egress.Allowlist
	cfg.Egress.Rules = []egress.Rule{endpointRule("198.51.100.20", 443)}
	cfg.Egress.DNSServers = []netip.Addr{netip.MustParseAddr("198.51.100.53")}
	cfg.Egress.Infrastructure = append(cfg.Egress.Infrastructure,
		endpointRule("172.30.0.1", 8443), endpointRule("127.0.0.1", 8443), endpointRule("198.51.100.21", 8443))
	input := firecracker.NetworkRequest{
		Request: egress.Request{Native: &egress.Selection{
			Mode: egress.Allowlist, Rules: cfg.Egress.Rules, CredentialRoutes: []string{"github"},
		}},
		Storage: []firecracker.StorageEndpoint{{Address: "host", Port: 8443}, {Address: "198.51.100.21", Port: 8443}},
	}
	ports := []uint16{443, 19443}
	baseline := compileNFTScenario(t, cfg, input, ports, 2)
	cfg.NetworkConnLimit = &egress.ConnLimit{MaxConcurrentConns: 16, NewConnsPerSecond: 1}
	limited := compileNFTScenario(t, cfg, input, ports, 2)
	guest := func(s nftScenario) (guards, rules string) {
		t.Helper()
		_, chain, ok := strings.Cut(s.script(), " chain guest {\n")
		if !ok {
			t.Fatal("missing guest chain")
		}
		chain, _, _ = strings.Cut(chain, " chain prerouting {")
		guards, rules, ok = strings.Cut(chain, connLimitInsertAfter)
		if !ok {
			t.Fatal("missing original-direction/publication mark guards")
		}
		return guards, rules
	}
	baseGuards, baseRules := guest(baseline)
	guards, rules := guest(limited)
	if guards != baseGuards || !strings.HasSuffix(rules, "  jump denied\n }\n") {
		t.Fatal("connection exemptions bypassed guest validity checks or changed terminal deny")
	}
	local, external, ok := strings.Cut(rules, connLimitRateRule+connLimitCountRule)
	if !ok {
		t.Fatal("missing shared original-direction NEW packet/connection limits")
	}
	for _, dest := range []string{
		"ip daddr 172.30.0.1/32 meta l4proto tcp tcp dport { 8443 }",
		"ip daddr 172.30.0.1/32 meta l4proto tcp tcp dport { 53 }",
		"ip daddr 172.30.0.1/32 meta l4proto udp udp dport { 53 }",
		"ip daddr 172.30.0.1/32 meta l4proto tcp tcp dport { 443, 19443 }",
	} {
		if !strings.Contains(local, dest+" ct mark set ") {
			t.Fatalf("local service is subject to tenant connection exhaustion: %s", dest)
		}
	}
	for _, dest := range []string{
		"ip daddr 198.51.100.20/32 meta l4proto tcp tcp dport { 443 }",
		"ip daddr 198.51.100.21/32 meta l4proto tcp tcp dport { 8443 }",
	} {
		if !strings.Contains(external, dest+" ct mark set ") {
			t.Fatalf("external destination bypasses a shared connection limit: %s", dest)
		}
	}
	// The exemptions reorder existing exact grants. They must not add an
	// allow, change a conntrack mark or audit identity, or add a counter table.
	ruleLines := func(s string) []string {
		lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
		slices.Sort(lines)
		return lines
	}
	if !slices.Equal(ruleLines(baseRules), ruleLines(local+external)) ||
		!slices.Equal(baseline.plan.Rules, limited.plan.Rules) {
		t.Fatal("gateway exemption changed the allow rules or audit identities")
	}
	native, err := lowerNamespaceIRNetlink(limited.plan.IR, limited.nat)
	nftRequire(t, err)
	cli, err := parseNamespaceNFTScript(limited.script())
	nftRequire(t, err)
	if !reflect.DeepEqual(native, cli) || len(native.tables) != 3 || len(native.counters) != 3 {
		t.Fatal("gateway exemptions changed namespace custody or diverged between backends")
	}

	// A direct external DNS grant, unlike a slot-local DNS proxy, is limited.
	input.Request.Native.CredentialRoutes = nil
	direct := compileNFTScenario(t, cfg, input, nil, 2)
	_, rules = guest(direct)
	_, external, ok = strings.Cut(rules, connLimitCountRule)
	if !ok || !strings.Contains(external, "ip daddr 198.51.100.53/32 meta l4proto udp udp dport { 53 } ct mark set ") {
		t.Fatal("direct external DNS bypassed the tenant connection budget")
	}
}

func TestGuestConnLimitParserRejectsInvalidRules(t *testing.T) {
	valid := connLimitNFTScenario(t, &egress.ConnLimit{MaxConcurrentConns: 16, NewConnsPerSecond: 1}, true).script()
	_, err := parseNamespaceNFTScript(valid)
	nftRequire(t, err)
	both := connLimitRateRule + connLimitCountRule
	for _, tc := range []struct {
		name, old, replacement string
	}{
		{"WrongDirection", connLimitRateRule, strings.Replace(connLimitRateRule, "original", "reply", 1)},
		{"WrongState", connLimitCountRule, strings.Replace(connLimitCountRule, "state new", "state established", 1)},
		{"RateNotOver", "rate over 1/second", "rate 1/second"},
		{"RateUnit", "1/second burst 32", "1/minute burst 32"},
		{"RateZero", "over 1/second", "over 0/second"},
		{"RateAboveMax", "over 1/second", "over 10001/second"},
		{"RateLeadingZero", "over 1/second", "over 01/second"},
		{"MissingBurst", " burst 32 packets jump denied", " jump denied"},
		{"BurstZero", "burst 32 packets jump denied", "burst 0 packets jump denied"},
		{"BurstAboveMax", "burst 32 packets jump denied", "burst 20001 packets jump denied"},
		{"BurstUnit", "burst 32 packets jump denied", "burst 32 bytes jump denied"},
		{"CountNotOver", "count over 16", "count 16"},
		{"CountBelowMin", "count over 16", "count over 15"},
		{"CountAboveMax", "count over 16", "count over 65536"},
		{"CountOverflow", "count over 16", "count over 4294967312"},
		{"CountNegative", "count over 16", "count over -16"},
		{"WrongVerdict", "count over 16 jump denied", "count over 16 drop"},
		{"TrailingSemicolon", "count over 16 jump denied\n", "count over 16 jump denied;\n"},
		{"DuplicateRate", both, connLimitRateRule + both},
		{"DuplicateCount", both, both + connLimitCountRule},
		{"Swapped", both, connLimitCountRule + connLimitRateRule},
		{"BeforeGenerationAccept", connLimitInsertAfter + both, both + connLimitInsertAfter},
		{"AfterAllowRules", both, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			malformed := strings.Replace(valid, tc.old, tc.replacement, 1)
			if tc.name == "AfterAllowRules" {
				malformed = strings.Replace(malformed, "  jump denied\n }\n chain prerouting", both+"  jump denied\n }\n chain prerouting", 1)
			}
			if malformed == valid || tc.name == "AfterAllowRules" && !strings.Contains(malformed, both) {
				t.Fatal("missing malformed fixture")
			}
			if _, err := parseNamespaceNFTScript(malformed); err == nil {
				t.Fatal("parser accepted malformed guest connection limit")
			}
		})
	}
}

func TestPublishedTCPNamespaceRanges(t *testing.T) {
	for _, tc := range []struct {
		ranges []egress.PortRange
		match  string
	}{
		{[]egress.PortRange{{1, 65535}}, "1-65535"},
		{[]egress.PortRange{{9000, 9001}, {8080, 8080}, {9001, 9100}, {65535, 65535}}, "{ 8080, 9000-9100, 49983, 65535 }"},
	} {
		script := publishedNFTScenario(t, networkConfig(), tc.ranges).script()
		if strings.Count(script, "tcp dport "+tc.match) != 2 || !strings.Contains(script, "tcp dport "+tc.match+" dnat ip to 172.30.0.2;") {
			t.Fatalf("filter and DNAT do not share one port-preserving match: %s", script)
		}
		spec, err := parseNamespaceNFTScript(script)
		nftRequire(t, err)
		natCount := 0
		for _, rule := range spec.rules {
			for _, e := range rule.Exprs {
				if nat, ok := e.(*expr.NAT); ok {
					natCount++
					if nat.Type != expr.NATTypeDestNAT || nat.RegAddrMin == 0 || nat.RegProtoMin != 0 || nat.Specified {
						t.Fatalf("DNAT rewrote destination port: %+v", nat)
					}
				}
			}
		}
		if natCount != 1 {
			t.Fatalf("got %d DNAT rules", natCount)
		}
		for _, bad := range []string{
			strings.ReplaceAll(script, "dport "+tc.match, "dport 0-65535"),
			strings.ReplaceAll(script, "dport "+tc.match, "dport 90-80"),
			strings.Replace(script, tc.match+" dnat", "3000 dnat", 1),
			strings.Replace(script, "dnat ip to 172.30.0.2;", "dnat ip to 172.30.0.2:443;", 1),
		} {
			if _, err := parseNamespaceNFTScript(bad); err == nil {
				t.Fatal("accepted malformed or mismatched publication")
			}
		}
	}
}

func TestNamespaceNFTParserFailsClosed(t *testing.T) {
	fixture, _ := domainNFTScenario(t, 1)
	script := fixture.script()
	_, err := parseNamespaceNFTScript(script)
	nftRequire(t, err)
	for _, mutation := range [][2]string{
		{"add table inet cellglen_egress", "add table inet unknown"},
		{"flush table arp", "delete table arp"},
		{"table inet cellglen_vmm {", "table ip cellglen_vmm {"},
		{"counter denied_packets {}", "counter unexpected {}"},
		{"set cg_d4_0000 {", "set rogue {"},
		{"type ipv4_addr", "type ipv6_addr"},
		{"flags timeout", "flags timeout,dynamic"},
		{"size 256", "size 1025"},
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
		changed := strings.Replace(script, mutation[0], mutation[1], 1)
		if changed == script {
			t.Fatalf("missing fixture: %s", mutation[0])
		}
		if _, err := parseNamespaceNFTScript(changed); err == nil {
			t.Errorf("accepted mutation %q", mutation)
		}
	}
	for _, bad := range []string{"", "flush ruleset\n" + script, script + "unexpected\n", script + script, strings.TrimSuffix(script, "}\n")} {
		if _, err := parseNamespaceNFTScript(bad); err == nil {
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

func TestNamespaceInstallWireOperations(t *testing.T) {
	scenario, _ := domainNFTScenario(t, 1)
	tables := []struct {
		family byte
		name   string
	}{
		{unix.NFPROTO_INET, "cellglen_egress"},
		{unix.NFPROTO_ARP, "cellglen_egress"},
		{unix.NFPROTO_INET, "cellglen_vmm"},
	}
	type tableOp struct {
		op    netlink.HeaderType
		flags netlink.HeaderFlags
	}
	const request = netlink.Request | netlink.Acknowledge
	for _, tc := range []struct {
		name      string
		exclusive bool
		conflict  bool
		ops       []tableOp
	}{
		{"fresh", true, false, []tableOp{{unix.NFT_MSG_NEWTABLE, request | netlink.Excl}}},
		{"replace", false, false, []tableOp{
			{unix.NFT_MSG_NEWTABLE, request | netlink.Create},
			{unix.NFT_MSG_DELTABLE, request},
			{unix.NFT_MSG_NEWTABLE, request | netlink.Create},
		}},
		{"fresh-conflict", true, true, []tableOp{{unix.NFT_MSG_NEWTABLE, request | netlink.Excl}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := lowerNamespaceIRNetlink(scenario.plan.IR, scenario.nat)
			nftRequire(t, err)
			batches := 0
			conn, err := nftables.New(nftables.WithTestDial(func(msgs []netlink.Message) ([]netlink.Message, error) {
				if len(msgs) == 0 {
					return nil, io.EOF
				}
				batches++
				tableCount := len(tables) * len(tc.ops)
				if len(msgs) <= tableCount+2 || msgs[0].Header.Type != unix.NFNL_MSG_BATCH_BEGIN ||
					msgs[len(msgs)-1].Header.Type != unix.NFNL_MSG_BATCH_END {
					t.Fatalf("incomplete nft transaction with %d messages", len(msgs))
				}
				for i, msg := range msgs[1 : tableCount+1] {
					table, want := tables[i/len(tc.ops)], tc.ops[i%len(tc.ops)]
					if msg.Header.Type != unix.NFNL_SUBSYS_NFTABLES<<8|want.op ||
						msg.Header.Flags != want.flags || len(msg.Data) < 4 || msg.Data[0] != table.family {
						t.Fatalf("table operation %d: got %+v, want %+v %v", i, msg, table, want)
					}
					ad, err := netlink.NewAttributeDecoder(msg.Data[4:])
					nftRequire(t, err)
					var name string
					for ad.Next() {
						if ad.Type() == unix.NFTA_TABLE_NAME {
							name = ad.String()
						}
					}
					nftRequire(t, ad.Err())
					if name != table.name {
						t.Fatalf("table operation %d targets %q, want %q", i, name, table.name)
					}
				}
				ops := make(map[netlink.HeaderType]int)
				for _, msg := range msgs[tableCount+1 : len(msgs)-1] {
					if msg.Header.Type>>8 != unix.NFNL_SUBSYS_NFTABLES {
						t.Fatalf("unexpected message in transaction: %+v", msg)
					}
					ops[msg.Header.Type&0xff]++
				}
				if ops[unix.NFT_MSG_NEWTABLE]+ops[unix.NFT_MSG_DELTABLE] != 0 ||
					ops[unix.NFT_MSG_NEWOBJ] != 3 || ops[unix.NFT_MSG_NEWCHAIN] == 0 ||
					ops[unix.NFT_MSG_NEWSET] == 0 || ops[unix.NFT_MSG_NEWRULE] == 0 {
					t.Fatalf("incomplete namespace policy in transaction: %v", ops)
				}
				if tc.conflict {
					// The last managed table already exists.
					return nltest.Error(int(unix.EEXIST), msgs[tableCount:tableCount+1])
				}
				return nil, io.EOF
			}))
			nftRequire(t, err)
			err = applyNamespaceRulesetNetlink(conn, spec, tc.exclusive)
			if tc.conflict {
				if !errors.Is(err, unix.EEXIST) {
					t.Fatalf("fresh install swallowed the collision: %v", err)
				}
			} else {
				nftRequire(t, err)
			}
			if batches != 1 {
				t.Fatalf("installation sent %d transactions", batches)
			}
		})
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

func requireUnprivilegedUserNS(t *testing.T) {
	t.Helper()
	testuserns.Require(t, "-Urn")
}

// Probe only in the parent, before re-exec in disposable user, mount and
// network namespaces. A failure in the child is always a test failure.
func privateTestNetNS(t *testing.T) bool {
	t.Helper()
	const marker = "VMM_HELPER_TEST_PARENT_NETNS"
	ns, err := os.Readlink("/proc/self/ns/net")
	nftRequire(t, err)
	if parent := os.Getenv(marker); parent == "" {
		requireUnprivilegedUserNS(t)
		cmd := exec.Command("unshare", "-Urn", "-m", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), marker+"="+ns, "VMM_HELPER_TEST_MOUNT_NS=1")
		out, err := cmd.CombinedOutput()
		t.Logf("unshare -Urn: \n%s", out)
		nftRequire(t, err)
		return false
	} else if parent == ns {
		t.Fatal("refusing to modify parent network namespace")
	}
	return true
}

func TestNFTNetlinkKernel(t *testing.T) {
	if !privateTestNetNS(t) {
		return
	}
	t.Setenv(nftBackendEnv, "netlink")
	t.Run("RulesetParity", testNFTRulesetParity)
	t.Run("GuestConnLimits", testNFTGuestConnLimits)
	t.Run("FreshTableCollisions", testNFTFreshTableCollisions)
	t.Run("StandbyReplacement", testNFTStandbyReplacement)
	t.Run("HostNAT", testNFTHostNAT)
	t.Run("DomainLeases", testNFTDomainLeases)
	t.Run("UpdateRecovery", testNFTUpdateRecovery)
	t.Run("Counters", testNFTCounters)
	t.Run("Enforcement", testNFTEnforcement)
	t.Run("NamespaceIsolation", testNFTNamespaceIsolation)
	t.Run("DigestCache", testNFTDigestCache)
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
	digest, _, err := observeNamespaceRulesetNetlink(conn, s, egressdns.ReadSetElementsNetlink, time.Now)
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

func testNFTStandbyReplacement(t *testing.T) {
	original, _ := domainNFTScenario(t, 1)
	next := publishedNFTScenario(t, networkConfig(), []egress.PortRange{{8080, 8090}})
	nftRequire(t, nft("flush ruleset\n"))
	nftRequire(t, InstallFreshNamespacePlan(next.plan, next.nat, false))
	want := canonicalRuleset(t, next.slot)
	for _, native := range []bool{true, false} {
		nftRequire(t, nft("flush ruleset\n"))
		nftRequire(t, InstallFreshNamespacePlan(original.plan, original.nat, native))
		nftRequire(t, ReplaceNamespacePlan(next.plan, next.nat, native))
		sameNFTBytes(t, canonicalRuleset(t, next.slot), want)
	}
	nftRequire(t, nft("flush ruleset\n"))
}

func testNFTFreshTableCollisions(t *testing.T) {
	scenario, _ := domainNFTScenario(t, 1)
	defer func() { nftRequire(t, nft("flush ruleset\n")) }()
	for _, table := range []string{"inet cellglen_egress", "arp cellglen_egress", "inet cellglen_vmm"} {
		for _, native := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/native=%t", table, native), func(t *testing.T) {
				nftRequire(t, nft("flush ruleset\nadd table "+table+"\nadd chain "+table+" untouched\n"))
				before, err := observeNFT("ruleset")
				nftRequire(t, err)
				if err := InstallFreshNamespacePlan(scenario.plan, scenario.nat, native); err == nil || native && !errors.Is(err, unix.EEXIST) {
					t.Fatalf("fresh install did not reject preexisting %s: %v", table, err)
				}
				after, err := observeNFT("ruleset")
				nftRequire(t, err)
				if !bytes.Equal(before, after) {
					t.Fatalf("fresh install collision modified ruleset: before=%s after=%s", before, after)
				}
			})
		}
	}
}

// The parity fixture also installs into an empty namespace, unlike a
// live net-update which requires the three previously attested tables.
func replaceNamespacePlan(plan egress.RulesetPlan, nat namespaceNATIR, native bool) error {
	if native {
		return ApplyNamespacePlanNetlink(plan, nat, false)
	}
	return nft(namespacePlanScript(plan, nat))
}

func testNFTRulesetParity(t *testing.T) {
	check := func(t *testing.T, scenario nftScenario, fresh bool) {
		t.Helper()
		conn := nftTestReader(t)
		nativePlan := scenario.plan
		nativePlan.NamespaceNFT, nativePlan.PublishedTCPMatch = "", ""
		if fresh {
			nftRequire(t, InstallFreshNamespacePlan(nativePlan, scenario.nat, true))
		} else {
			nftRequire(t, replaceNamespacePlan(nativePlan, scenario.nat, true))
		}
		native := canonicalRuleset(t, scenario.slot)
		observed := nftNamespaceObservation(t, conn, scenario.slot)
		nftRequire(t, nft("flush ruleset\n"))
		if fresh {
			nftRequire(t, InstallFreshNamespacePlan(scenario.plan, scenario.nat, false))
		} else {
			nftRequire(t, replaceNamespacePlan(scenario.plan, scenario.nat, false))
		}
		sameNFTBytes(t, native, canonicalRuleset(t, scenario.slot))
		if cli := nftNamespaceObservation(t, conn, scenario.slot); !bytes.Equal(observed, cli) {
			t.Fatalf("native digest differs by installer: netlink=%x cli=%x", observed, cli)
		}
	}
	fresh := func(name string, scenario nftScenario) {
		t.Run(name, func(t *testing.T) {
			nftRequire(t, nft("flush ruleset\n"))
			check(t, scenario, true)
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
	zero := numeric.alterAllowRule(t, func(r *egress.AllowRuleIR) bool {
		if r.CIDR != netip.MustParsePrefix("203.0.113.0/25") {
			return false
		}
		r.CIDR = netip.MustParsePrefix("0.0.0.0/0")
		return true
	})
	fresh("ZeroPrefix", zero)
	domain, _ := domainNFTScenario(t, 1)
	fresh("Domain", domain)
	broker := firecracker.NetworkRequest{Request: egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"openai", "github"}}}}
	fresh("Broker", compileNFTScenario(t, brokerTestJailConfig(), broker, []uint16{443, 19443}, 1))
	v6 := networkConfig()
	v6.Egress.IPv6.Enabled = true
	v6.NetworkIPv6 = &firecracker.RoutedIPv6{GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112")}
	fresh("AnyApp", publishedNFTScenario(t, networkConfig(), []egress.PortRange{{1, 65535}}))
	fresh("DualStackPublishedRanges", publishedNFTScenario(t, v6, []egress.PortRange{{3000, 3010}, {65534, 65535}}))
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
		nftRequire(t, InstallFreshNamespacePlan(domain.plan, domain.nat, true))
		nftRequire(t, applyDomainLeaseScriptNetlink(t.Context(), leaseScript(t, "cg_d4_0000", "198.51.100.10", time.Minute)))
		nftRequire(t, nft("add chain inet cellglen_egress stale\nadd counter inet cellglen_egress stale\nadd set inet cellglen_egress stale { type ipv4_addr; }\n"))
		if len(readNFTLeaseSet(t, "cg_d4_0000", "ipv4")) == 0 {
			t.Fatal("no active Gen 1 lease")
		}
		updated, _ := domainNFTScenario(t, 2)
		// Force the very last NAT rule to fail at commit. Earlier table
		// replacements must roll back, including all active Gen 1 leases.
		spec, err := lowerNamespaceIRNetlink(updated.plan.IR, updated.nat)
		nftRequire(t, err)
		spec.rules[len(spec.rules)-1].Chain = &nftables.Chain{Name: "missing"}
		writer, err := newNFTWriter()
		nftRequire(t, err)
		defer writer.CloseLasting()
		if err := applyNamespaceRulesetNetlink(writer, spec, false); !errors.Is(err, unix.ENOENT) {
			t.Fatalf("expected missing-chain failure, got %v", err)
		}
		if len(readNFTLeaseSet(t, "cg_d4_0000", "ipv4")) != 1 {
			t.Fatal("failed Gen 2 install lost Gen 1 lease")
		}
		if _, err := observeNFT("chain", "inet", egressdns.NFTTableName, "stale"); err != nil {
			t.Fatalf("failed Gen 2 install lost Gen 1 chain: %v", err)
		}
		check(t, updated, false)
	})
}

// Send actual IPv4 UDP traffic into the guest prerouting hook without a VM.
// An already marked tuple carries the marker after each batch, so the test
// can observe completed traversal without sleeps or waiting for a drop.
func nftGuestDatagrams(t *testing.T, src netip.Addr) (send func(*testing.T, uint16, byte), drain func(*testing.T) int) {
	t.Helper()
	nftRequire(t, run("ip", "link", "add", "tap0", "type", "veth", "peer", "name", "limit_guest"))
	t.Cleanup(func() { nftRequire(t, run("ip", "link", "del", "tap0")) })
	// The IPv4-only guest chain also counts unsolicited IPv6 packets as
	// denials. Silence link-local autoconfiguration before raising the peer.
	nftRequire(t, os.WriteFile("/proc/sys/net/ipv6/conf/limit_guest/disable_ipv6", []byte("1\n"), 0))
	nftRequire(t, ipBatch(fmt.Sprintf(`addr add %s/30 dev tap0
addr add %s/32 dev tap0
link set tap0 up
link set limit_guest up
`, guestHostAlias, connLimitTestAddress)))
	tap, err := net.InterfaceByName("tap0")
	nftRequire(t, err)
	guest, err := net.InterfaceByName("limit_guest")
	nftRequire(t, err)
	addr := netip.AddrPortFrom(netip.MustParseAddr(connLimitTestAddress), connLimitTestPort)
	rx, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	nftRequire(t, err)
	t.Cleanup(func() { rx.Close() })
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	nftRequire(t, err)
	t.Cleanup(func() { unix.Close(fd) })
	link := unix.SockaddrLinklayer{
		Ifindex: guest.Index, Protocol: binary.NativeEndian.Uint16([]byte{0x08, 0x00}), // ETH_P_IP in network order
		Halen: uint8(len(tap.HardwareAddr)),
	}
	copy(link.Addr[:], tap.HardwareAddr)

	// 20-byte IPv4 header (no options), 8-byte UDP header, and 1-byte
	// payload. IPv4 allows the UDP checksum to be omitted.
	var packet [29]byte
	packet[0], packet[8], packet[9] = 0x45, 64, unix.IPPROTO_UDP
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[12:16], src.AsSlice())
	copy(packet[16:20], addr.Addr().AsSlice())
	var checksum uint32
	for i := 0; i < 20; i += 2 {
		checksum += uint32(binary.BigEndian.Uint16(packet[i : i+2]))
	}
	for checksum > 0xffff {
		checksum = checksum&0xffff + checksum>>16
	}
	binary.BigEndian.PutUint16(packet[10:12], ^uint16(checksum))
	binary.BigEndian.PutUint16(packet[22:24], addr.Port())
	binary.BigEndian.PutUint16(packet[24:26], 9)
	send = func(t *testing.T, sport uint16, payload byte) {
		t.Helper()
		binary.BigEndian.PutUint16(packet[20:22], sport)
		packet[28] = payload
		nftRequire(t, unix.Sendto(fd, packet[:], 0, &link))
	}
	drain = func(t *testing.T) int {
		t.Helper()
		nftRequire(t, rx.SetReadDeadline(time.Now().Add(time.Second)))
		var payload [1]byte
		n := 0
		for {
			_, err := rx.Read(payload[:])
			nftRequire(t, err)
			if payload[0] == 1 {
				return n
			}
			n++
		}
	}
	return send, drain
}

func testNFTGuestConnLimits(t *testing.T) {
	defer func() { nftRequire(t, nft("flush ruleset\n")) }()
	conn := nftTestReader(t)
	// Do not reuse conntrack tuples between installs: a ruleset replacement
	// resets the limiters, not the network namespace's conntrack table.
	next := uint16(30000)
	for _, tc := range []struct {
		name  string
		limit egress.ConnLimit
	}{
		{"RateOnly", egress.ConnLimit{NewConnsPerSecond: 1, NewConnsBurst: 1}},
		{"ConcurrentOnly", egress.ConnLimit{MaxConcurrentConns: 16}},
		{"Both", egress.ConnLimit{MaxConcurrentConns: 16, NewConnsPerSecond: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scenario := connLimitNFTScenario(t, &tc.limit, true)
			send, drain := nftGuestDatagrams(t, scenario.plan.IR.Guest.Guest4)
			var nativeRules, nativeDigest []byte
			for _, native := range []bool{true, false} {
				t.Run(fmt.Sprintf("native=%t", native), func(t *testing.T) {
					nftRequire(t, nft("flush ruleset\n"))
					plan := scenario.plan
					if native {
						plan.NamespaceNFT, plan.PublishedTCPMatch = "", ""
					}
					nftRequire(t, InstallFreshNamespacePlan(plan, scenario.nat, native))
					before := canonicalRuleset(t, scenario.slot)
					digest := nftNamespaceObservation(t, conn, scenario.slot)
					if native {
						nativeRules, nativeDigest = before, digest
					} else {
						sameNFTBytes(t, nativeRules, before)
						sameNFTBytes(t, nativeDigest, digest)
					}

					marked := next
					initial := max(1, int(tc.limit.MaxConcurrentConns))
					for range initial {
						send(t, next, 0)
						next++
					}
					send(t, marked, 1)
					if got := drain(t); got != initial {
						t.Fatalf("initial NEW tuples: got %d deliveries, want %d", got, initial)
					}
					trials := 0
					if tc.limit.MaxConcurrentConns != 0 {
						// The 17th NEW tuple fits even the combined case's
						// 32-packet burst, so only connlimit can deny it.
						send(t, next, 0)
						next++
						trials++
						send(t, marked, 1)
						if got := drain(t); got != 0 {
							t.Fatal("connlimit admitted a NEW tuple above the concurrent limit")
						}
					}
					const flood = 48
					for range flood {
						send(t, next, 0)
						next++
					}
					trials += flood
					send(t, marked, 1)
					admitted := drain(t)
					if admitted >= flood || tc.limit.MaxConcurrentConns != 0 && admitted != 0 {
						t.Fatalf("limit admitted %d of %d flood packets", admitted, flood)
					}
					raw, err := observeRawNFT("counters", "table", "inet", egressdns.NFTTableName)
					nftRequire(t, err)
					denied, _, err := nflog.ParseCounters(raw)
					nftRequire(t, err)
					if denied != uint64(trials-admitted) {
						t.Fatalf("denied counter = %d; want %d", denied, trials-admitted)
					}
					sameNFTBytes(t, before, canonicalRuleset(t, scenario.slot))
					sameNFTBytes(t, digest, nftNamespaceObservation(t, conn, scenario.slot))
				})
			}
		})
	}
}

func testNFTHostNAT(t *testing.T) {
	conn := nftTestReader(t)
	table := &nftables.Table{Name: vmmTableName, Family: nftables.TableFamilyINet}
	const host = "10.200.0.2"
	observe := func(locals bool) []byte {
		t.Helper()
		d, _, err := observeHostNATNetlink(conn, 1, locals)
		nftRequire(t, err)
		return d
	}
	wire := func() []byte {
		t.Helper()
		chain, err := conn.ListChain(table, hostNATChainName)
		nftRequire(t, err)
		raw, err := conn.hostNATRule(chain)
		nftRequire(t, err)
		return raw
	}
	generation := func() uint32 {
		t.Helper()
		gen, err := conn.generation()
		nftRequire(t, err)
		return gen
	}
	absent := func(name string) {
		t.Helper()
		chains, err := conn.ListChains()
		nftRequire(t, err)
		for _, c := range chains {
			if c.Table.Name == vmmTableName && c.Name == name {
				t.Fatalf("stale chain %s", name)
			}
		}
	}
	for _, ports := range [][]uint16{nil, {8443, 9443}} {
		enabled := len(ports) > 0
		nftRequire(t, nft("flush ruleset\n"))
		h := &authority{teardown: &asyncTeardown{}}
		nftRequire(t, h.ensureHostNATInitialized(true))
		before := generation()
		first := state{Index: 1, HostStoragePorts: ports}
		for range 2 {
			nftRequire(t, h.upHostNAT(true, first, host))
		}
		if !enabled && generation() != before {
			t.Fatal("ordinary net-up committed host rules")
		}
		raw := wire()
		native, err := observeNFT("table", "inet", vmmTableName)
		nftRequire(t, err)
		baseline := observe(enabled)
		second := state{Index: 2, HostStoragePorts: []uint16{443}}
		nftRequire(t, h.upHostNAT(true, second, "10.200.0.4"))
		if !bytes.Equal(observe(enabled), baseline) {
			t.Fatal("sibling up changed host identity")
		}
		nftRequire(t, h.downHostNAT(true, second))
		absent("vm_2")
		if !bytes.Equal(observe(enabled), baseline) {
			t.Fatal("sibling down changed host identity")
		}
		before = generation()
		h = &authority{teardown: &asyncTeardown{}}
		nftRequire(t, h.ensureHostNATInitialized(true))
		if generation() != before || h.hostLocalChains[1] != enabled {
			t.Fatal("restart rewrote correct NAT or lost local DNAT inventory")
		}
		nftRequire(t, h.upHostNAT(true, state{Index: 1}, host))
		absent("vm_1")
		before = generation()
		nftRequire(t, h.downHostNAT(true, state{Index: 1}))
		if generation() != before {
			t.Fatal("ordinary net-down committed host rules")
		}
		nftRequire(t, nft("flush ruleset\n"+hostInitNFTScript()+hostUpNFTScript(1, veth(1), host, ports)))
		cli, err := observeNFT("table", "inet", vmmTableName)
		nftRequire(t, err)
		sameNFTBytes(t, native, cli)
		if !bytes.Equal(wire(), raw) || !bytes.Equal(observe(enabled), baseline) {
			t.Fatal("host rule bytes or digest differ by installer")
		}
	}
	nftRequire(t, applyHostUpNetlink(1, veth(1), host, nil))
	if _, _, err := observeHostNATNetlink(conn, 1, true); err == nil {
		t.Fatal("obsolete local chain survived")
	}
	nftRequire(t, applyHostUpNetlink(1, veth(1), host, []uint16{443}))
	nftRequire(t, nft("add chain inet cellglen_vmm vmnat_1\nadd rule inet cellglen_vmm vmnat_1 accept\n"))
	for range 2 {
		nftRequire(t, destroyHostNFT(1, true))
	}
	absent("vm_1")
	absent("vmnat_1")
	observe(false)
	nftRequire(t, nft("flush ruleset\n"))
	for range 2 {
		nftRequire(t, destroyHostNFT(1, true))
	}
	// Exercise the pre-DESTROY fallback on a kernel with both APIs.
	nftRequire(t, initHostNATNetlink(make(map[int]bool)))
	nftRequire(t, applyHostUpNetlink(1, veth(1), host, []uint16{1234}))
	for range 2 {
		nftRequire(t, deleteExistingHostNFT([]string{"vm_1", "vmnat_1"}))
	}
	absent("vm_1")
	for _, native := range []bool{true, false} {
		nftRequire(t, nft(`flush ruleset
add table inet cellglen_vmm
add set inet cellglen_vmm vmnat_ifaces { type ifname; }
add element inet cellglen_vmm vmnat_ifaces { "cgv1" }
add chain inet cellglen_vmm vmnat_slots { type nat hook postrouting priority srcnat; policy accept; }
add rule inet cellglen_vmm vmnat_slots meta nfproto ipv4 iifname @vmnat_ifaces masquerade
`+hostUpNFTScript(1, veth(1), host, []uint16{8443})))
		h := &authority{teardown: &asyncTeardown{}}
		nftRequire(t, h.ensureHostNATInitialized(native))
		observe(true)
		sets, err := conn.GetSets(table)
		nftRequire(t, err)
		if len(sets) != 0 || !h.hostLocalChains[1] {
			t.Fatalf("upgrade left old set or lost local chain (native=%t)", native)
		}
		nftRequire(t, h.upHostNAT(native, state{Index: 1}, host))
		absent("vm_1")
		before := generation()
		h = &authority{teardown: &asyncTeardown{}}
		nftRequire(t, h.ensureHostNATInitialized(native))
		if generation() != before {
			t.Fatalf("valid rule reinstalled (native=%t)", native)
		}
		for _, change := range []string{
			"flush chain inet cellglen_vmm vmnat_slots",
			`flush chain inet cellglen_vmm vmnat_slots; add rule inet cellglen_vmm vmnat_slots meta nfproto ipv4 iifname "cgv" masquerade`,
			`flush chain inet cellglen_vmm vmnat_slots; add rule inet cellglen_vmm vmnat_slots meta nfproto ipv4 iifname "cg*" masquerade`,
			`flush chain inet cellglen_vmm vmnat_slots; add rule inet cellglen_vmm vmnat_slots iifname "cgv*" masquerade`,
			"add rule inet cellglen_vmm vmnat_slots accept",
			"delete chain inet cellglen_vmm vmnat_slots",
			"delete table inet cellglen_vmm",
		} {
			nftRequire(t, nft(change+"\n"))
			if _, err := h.observeHostNAT(sha256.New(), state{Index: 1}, native); err == nil || h.hostNATReady.Load() {
				t.Fatalf("accepted %q or retained readiness (native=%t)", change, native)
			}
			nftRequire(t, h.upHostNAT(native, state{Index: 1}, host))
			observe(false)
		}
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

func testNFTUpdateRecovery(t *testing.T) {
	for _, backend := range []string{"netlink", "cli"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv(nftBackendEnv, backend)
			h := nftKernelAuthority(t)
			warmNFTSlot(t, h, 1)
			h.config.MaxDomainSetElements = 1024
			plan := nftDomainPlan(t, h)
			nftRequire(t, upSlot(h, "tenant", plan, io.Discard))
			h.config.MaxDomainSetElements = 513
			s, err := h.load(1)
			nftRequire(t, err)
			inv, err := h.listHostAddresses()
			nftRequire(t, err)
			dp, err := buildSlotDomainPolicy(h.config, s, inv)
			nftRequire(t, err)
			nftRequire(t, inNetworkNamespace(namespace(1), func() error {
				installTestLeases(t, &s, dp, time.Minute, "198.51.100.10")
				return nil
			}))
			nftRequire(t, h.save(s))
			// Compare the two persisted journals; time.Time's monotonic
			// component does not cross the slot JSON boundary.
			s, err = h.load(1)
			nftRequire(t, err)
			lost := errors.New("lost nft acknowledgement")
			h.netOps = &netOps{updateSlotNS: func(n int, u namespaceUpdate) error {
				if err := inNetworkNamespace(namespace(n), func() error { return u.apply(backend == "netlink") }); err != nil {
					return err
				}
				return lost
			}}
			plan.PublishedTCPRanges = []egress.PortRange{{8000, 8010}}
			if err := h.updateNet(s.ID, 1, plan, io.Discard); !errors.Is(err, lost) {
				t.Fatalf("publishing: %v", err)
			}
			updated, err := h.load(1)
			nftRequire(t, err)
			requireNFTInspection(t, h, updated)
			if updated.Receipt.Generation != 2 || updated.MaxDomainSetElements != 1024 || !reflect.DeepEqual(updated.DomainLeases, s.DomainLeases) {
				t.Fatalf("recovered generation %d, leases %+v; want generation 2 and %+v", updated.Receipt.Generation, updated.DomainLeases, s.DomainLeases)
			}
			nftRequire(t, inNetworkNamespace(namespace(1), func() error {
				if len(readNFTLeaseSet(t, "cg_d4_0000", "ipv4")) != 1 {
					return errors.New("publication lost a live kernel element")
				}
				return nil
			}))
			deny, err := prepareNetwork(h.config, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: new(false)}}, inv)
			nftRequire(t, err)
			if err := h.updateNet(s.ID, 1, deny, io.Discard); !errors.Is(err, lost) {
				t.Fatalf("changing egress: %v", err)
			}
			revoked, err := h.load(1)
			nftRequire(t, err)
			requireNFTInspection(t, h, revoked)
			if revoked.Receipt.FilterGeneration() != 3 || revoked.DomainLeases != nil {
				t.Fatal("egress recovery failed to revoke domain grants")
			}
		})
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
	// Use the production lease dependencies. Answer the slot's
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
		resp, err := runDomainDNSQuery(t.Context(), s.ID, s.Index, firecracker.DomainDNSRequest{
			Version: 1, Receipt: s.Receipt, ExecutionCutoff: time.Now().Add(time.Minute),
			Query: makeGuestQuery(t, 42, "api.example.com", dnsmessage.TypeA),
		}, h.domainQueryDeps().fixedAuthority)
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
		plan.PublishedTCPRanges = []egress.PortRange{{8080, 8090}}
		nftRequire(t, h.updateNet(s.ID, s.Index, plan, io.Discard))
		s, err = h.load(s.Index)
		nftRequire(t, err)
		requireNFTInspection(t, h, s)
		if !reflect.DeepEqual(s.DomainLeases, j) || s.Receipt.Generation != saved.Receipt.Generation+1 || s.Receipt.FilterGeneration() != 1 {
			t.Fatal("publication lost domain lease custody")
		}
		nftRequire(t, inNetworkNamespace(namespace(s.Index), func() error {
			after, err := egressdns.ReadSetElementsNetlink(t.Context(), egressdns.NFTTableName, "cg_d4_0000", "ipv4")
			if err == nil && (len(after) != 1 || after[0].Address != addr || after[0].Timeout != elems[0].Timeout ||
				after[0].Expiration <= 0 || after[0].Expiration > elems[0].Expiration) {
				return errors.New("publication removed or extended a live kernel lease")
			}
			return err
		}))
	}
}

func testNFTDomainLeaseTransactions(t *testing.T) {
	const name, first, sibling = "cg_d4_0000", "198.51.100.10", "198.51.100.20"
	scenario, dp := domainNFTScenario(t, 1)
	nftRequire(t, nft("flush ruleset\n"))
	nftRequire(t, InstallFreshNamespacePlan(scenario.plan, scenario.nat, true))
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
	nftRequire(t, InstallFreshNamespacePlan(scenario.plan, scenario.nat, true))
	conn := nftTestReader(t)
	baseline := nftNamespaceObservation(t, conn, scenario.slot)
	legacy := *scenario.plan.IR
	legacy.DomainSets = slices.Clone(legacy.DomainSets)
	for i := range legacy.DomainSets {
		legacy.DomainSets[i].MaxSize = egress.LegacyDomainSetElements
	}
	nftRequire(t, replaceNamespacePlan(legacy.ToRulesetPlan(), scenario.nat, true))
	if bytes.Equal(baseline, nftNamespaceObservation(t, conn, scenario.slot)) {
		t.Fatal("legacy capacity must be accepted but remain bound to the observed digest")
	}
	resize := namespaceUpdate{plan: scenario.plan, nat: scenario.nat, marker: "update_resize"}
	nftRequire(t, resize.apply(false))
	// Compare with the pre-update projection, which had no intent marker.
	nftRequire(t, nft("delete chain inet cellglen_vmm "+resize.marker+"\n"))
	if !bytes.Equal(baseline, nftNamespaceObservation(t, conn, scenario.slot)) {
		t.Fatal("CLI replacement retained the legacy domain set capacity")
	}
	reject := func(slot state, want string) {
		t.Helper()
		_, _, err := observeNamespaceRulesetNetlink(conn, slot, egressdns.ReadSetElementsNetlink, time.Now)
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
	nftRequire(t, replaceNamespacePlan(scenario.plan, scenario.nat, true))
	nftRequire(t, nft("add table ip rogue\n"))
	reject(scenario.slot, "installed network policy mismatch")
	nftRequire(t, nft("delete table ip rogue\ndelete table arp cellglen_egress\n"))
	reject(scenario.slot, "nft projection inspection unavailable")
	nftRequire(t, replaceNamespacePlan(scenario.plan, scenario.nat, true))
	if !bytes.Equal(baseline, nftNamespaceObservation(t, conn, scenario.slot)) {
		t.Fatal("replacement changed identity")
	}
	nftRequire(t, nft("add rule inet cellglen_egress guest tcp dport 1111 accept\n"))
	if bytes.Equal(baseline, nftNamespaceObservation(t, conn, scenario.slot)) {
		t.Fatal("extra rule not detected")
	}
	tampered := scenario.alterAllowRule(t, func(r *egress.AllowRuleIR) bool {
		if !slices.Equal(r.Ports, []egress.PortRange{{443, 443}, {8443, 8443}}) {
			return false
		}
		r.Ports = []egress.PortRange{{443, 443}, {8444, 8444}}
		return true
	})
	nftRequire(t, replaceNamespacePlan(tampered.plan, tampered.nat, true))
	if bytes.Equal(baseline, nftNamespaceObservation(t, conn, scenario.slot)) {
		t.Fatal("anonymous port set tampering not detected")
	}
	nftRequire(t, nft("add set inet cellglen_egress cg_d4_9999 { type ipv4_addr; flags timeout; size 32; }\n"))
	reject(scenario.slot, "unrecorded generated")
	nftRequire(t, nft("flush ruleset\n"+strings.Replace(scenario.script(), "size 256", "size 31", 1)))
	reject(scenario.slot, "metadata mismatch")
	noDomains := compileNFTScenario(t, networkConfig(), firecracker.NetworkRequest{}, nil, 1)
	nftRequire(t, replaceNamespacePlan(noDomains.plan, noDomains.nat, true))
	reject(scenario.slot, "missing expected generated")
	nftRequire(t, replaceNamespacePlan(scenario.plan, scenario.nat, true))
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

func testNFTDigestCache(t *testing.T) {
	nftRequire(t, nft("flush ruleset\n"))
	nftRequire(t, unix.Mount("tmpfs", "/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=1m"))
	defer unix.Unmount("/run", unix.MNT_DETACH)
	slots, err := os.Open("/run")
	nftRequire(t, err)
	h := &authority{slots: slots}
	defer h.close()
	nftRequire(t, h.ensureHostNATInitialized(true))
	scenario := compileNFTScenario(t, networkConfig(), firecracker.NetworkRequest{}, nil, 1)
	s := scenario.slot
	s.EnforcementDigestFormat = digestFormatNetlink
	s.Receipt.Birth = "cache-birth"
	name := namespace(s.Index)
	install := func() {
		t.Helper()
		nftRequire(t, createNetNSNative(name))
		nftRequire(t, inNetworkNamespace(name, func() error {
			return InstallFreshNamespacePlan(scenario.plan, scenario.nat, true)
		}))
	}
	install()
	defer deleteNetNSNative(name)
	s.Receipt.NamespaceDevice, s.Receipt.NamespaceInode, err = namespaceIdentity(s.Index)
	nftRequire(t, err)

	entry := func() verifiedDigestEntry {
		t.Helper()
		h.digestMu.Lock()
		defer h.digestMu.Unlock()
		e, ok := h.digestCache[s.Index]
		if !ok {
			t.Fatal("verified digest not cached")
		}
		return e
	}
	observe := func(slot state, dumps uint64, wantErr bool) string {
		t.Helper()
		before := h.digestDumps.Load()
		d, err := h.enforcementDigest(slot)
		if (err != nil) != wantErr || h.digestDumps.Load()-before != dumps {
			t.Fatalf("digest=%q err=%v dumps=%d, want error=%t dumps=%d", d, err, h.digestDumps.Load()-before, wantErr, dumps)
		}
		return d
	}
	baseline := observe(s, 1, false)
	initial := entry()
	if len(baseline) != 2*sha256.Size || initial.enforcementDigest != baseline ||
		initial.nsDev != s.Receipt.NamespaceDevice || initial.nsIno != s.Receipt.NamespaceInode {
		t.Fatalf("incorrect initial verification: %+v", initial)
	}
	s.Receipt.EnforcementDigest = baseline
	unchanged := func(dumps uint64) {
		t.Helper()
		if got := observe(s, dumps, false); got != baseline {
			t.Fatalf("unchanged slot digest=%q, want %q", got, baseline)
		}
	}
	unchanged(0)
	unchanged(0)

	t.Run("ReceiptFormat", func(t *testing.T) {
		t.Setenv(nftBackendEnv, "cli")
		unchanged(0) // A netlink receipt still uses GETGEN after a backend switch.

		// Keep even the digest bytes identical to the cached receipt. Only
		// the stored format distinguishes these requests from a cache hit.
		t.Setenv(nftBackendEnv, "netlink")
		ns, err := absolute(netnsDir+"/"+name, unix.O_RDONLY)
		nftRequire(t, err)
		defer ns.Close()
		st, err := statFile(ns)
		nftRequire(t, err)
		var cliDigest string
		for _, format := range []string{digestFormatCLI, ""} {
			slot := s
			slot.EnforcementDigestFormat = format
			if _, ok := h.cachedEnforcementDigest(slot, ns, st); ok {
				t.Fatalf("netlink cache hit for receipt format %q", format)
			}
			got := observe(slot, 0, false)
			if len(got) != 2*sha256.Size || got == baseline {
				t.Fatalf("invalid CLI projection for format %q: %q", format, got)
			}
			if cliDigest != "" && got != cliDigest {
				t.Fatalf("legacy digest=%q, want CLI digest %q", got, cliDigest)
			}
			cliDigest = got
		}
		unchanged(0) // Neither CLI observation can replace the netlink entry.
	})

	t.Run("ReplacementNamespace", func(t *testing.T) {
		// Pin the old inode while replacing it with identical rules at the
		// same generation. GETGEN alone cannot distinguish these namespaces.
		old, err := absolute(netnsDir+"/"+name, unix.O_RDONLY)
		nftRequire(t, err)
		defer old.Close()
		nftRequire(t, deleteNetNSNative(name))
		install()
		observe(s, 1, true) // the old receipt must not authorize this inode
		s.Receipt.NamespaceDevice, s.Receipt.NamespaceInode, err = namespaceIdentity(s.Index)
		nftRequire(t, err)
		unchanged(1)
		replaced := entry()
		if replaced.nsIno == initial.nsIno || replaced.nsNFTGen != initial.nsNFTGen {
			t.Fatalf("expected new inode with same generation: old=%+v new=%+v", initial, replaced)
		}
		unchanged(0)
	})

	t.Run("SiblingNAT", func(t *testing.T) {
		sibling := state{Index: 2, HostStoragePorts: []uint16{443}}
		for _, change := range []func() error{
			func() error { return h.upHostNAT(true, sibling, "10.200.0.4") },
			func() error { return h.downHostNAT(true, sibling) },
		} {
			before := entry()
			nftRequire(t, change())
			unchanged(1)
			after := entry()
			if before.hostNFTGen == after.hostNFTGen || before.nsNFTGen != after.nsNFTGen {
				t.Fatalf("sibling change did not refresh only host generation: %+v -> %+v", before, after)
			}
			unchanged(0)
		}
	})

	t.Run("HostTampering", func(t *testing.T) {
		before := entry()
		nftRequire(t, nft("add rule inet cellglen_vmm vmnat_slots accept\n"))
		gen, err := currentNFTGeneration()
		nftRequire(t, err)
		if gen == before.hostNFTGen {
			t.Fatal("tampering did not change host generation")
		}
		observe(s, 1, true)
		if h.hostNATReady.Load() {
			t.Fatal("retained readiness for tampered NAT")
		}
		nftRequire(t, h.ensureHostNATInitialized(true))
		unchanged(1)
		unchanged(0)
	})

	t.Run("SlotTampering", func(t *testing.T) {
		before := entry()
		nftRequire(t, inNetworkNamespace(name, func() error {
			return nft("add rule inet cellglen_egress guest tcp dport 1111 accept\n")
		}))
		if got := observe(s, 1, false); got == baseline || entry().nsNFTGen == before.nsNFTGen {
			t.Fatal("slot rule mutation did not change generation and enforcement digest")
		}
		nftRequire(t, inNetworkNamespace(name, func() error {
			return replaceNamespacePlan(scenario.plan, scenario.nat, true)
		}))
		unchanged(1)
		unchanged(0)
	})

	t.Run("LeaseJournal", func(t *testing.T) {
		leased := s
		leased.DomainLeases = &domainLeaseJournal{}
		observe(leased, 1, false)
		h.invalidateDigestCache(s.Index)
		observe(leased, 1, false)
		unchanged(1) // the observation with a journal must not populate the cache
		unchanged(0)
	})

	t.Run("GenerationChangedDuringDump", func(t *testing.T) {
		reader := nftTestReader(t)
		_, _, err := reader.stableProjection(func() ([]byte, error) {
			digest, err := reader.hostNATProjection(s.Index, false)
			if err != nil {
				return nil, err
			}
			return digest, applyHostUpNetlink(2, veth(2), "10.200.0.4", []uint16{443})
		})
		if !errors.Is(err, errNFTUnavailable) {
			t.Fatalf("host generation changed during dump: %v", err)
		}
	})
}

func nftKernelAuthority(t *testing.T) *authority {
	t.Helper()
	t.Setenv(netBackendEnv, "")
	nftRequire(t, nft("flush ruleset\n"))
	nftRequire(t, run("ip", "link", "set", "lo", "up"))
	// /run and the named network namespaces are private to the userns child.
	nftRequire(t, unix.Mount("tmpfs", "/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=1m"))
	t.Cleanup(func() { nftRequire(t, unix.Unmount("/run", unix.MNT_DETACH)) })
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
// without a TAP. All nft operations and observations run unmodified.
func warmNFTSlot(t *testing.T, h *authority, n int) {
	t.Helper()
	host, _, err := addresses(n)
	nftRequire(t, err)
	nftRequire(t, h.createHostVeth(n, host))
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
	// Use the daemon's DNAT inventory, but run teardown inline so its
	// errors surface and the pinned namespace can be remounted immediately.
	h.teardown = newAsyncTeardown(0, 0)
	defer h.teardown.Close(0)
	warmNFTSlot(t, h, 1)
	nftRequire(t, nft("add table inet caller\n"))
	path := netnsDir + "/" + namespace(1)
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
		if err := initHostNATNetlink(make(map[int]bool)); err != nil {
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
	h.config.Egress.Infrastructure = []egress.Rule{endpointRule(guestHostAlias, 443), endpointRule(hostStorageTarget, 443)}
	plan := nftDomainPlan(t, h)
	storage := slotPlan(t, h, firecracker.StorageEndpoint{Address: "host", Port: 443})
	t.Setenv("PATH", "")
	t.Setenv(nftBackendEnv, "")
	nftRequire(t, h.ensureHostNATInitialized(true))
	nftRequire(t, upSlot(h, "tenant", plan, io.Discard))
	s, err := h.load(1)
	nftRequire(t, err)
	if s.EnforcementDigestFormat != digestFormatNetlink || len(s.Receipt.EnforcementDigest) != 2*sha256.Size {
		t.Fatalf("unexpected default receipt: %+v", s)
	}
	t.Setenv(nftBackendEnv, "netlink")
	nftRequire(t, h.up("storage", 2, nil, storage, io.Discard))
	t.Setenv(nftBackendEnv, "cli")
	requireNFTInspection(t, h, s)
	requireMissingNFT(t, h.updateNet(s.ID, s.Index, plan, io.Discard))
	requireNFTInspection(t, h, s)
	requireMissingNFT(t, h.up("new-slot", 3, nil, plan, io.Discard))
	if !h.slotStateAbsent(3) {
		t.Fatal("failed CLI net-up retained the ordinary slot")
	}

	// Only the storage sibling has per-slot DNAT to remove. A failed CLI
	// cleanup must retain custody so the native backend can retry it.
	requireMissingNFT(t, h.down("storage", 2))
	t.Setenv(nftBackendEnv, "netlink")
	nftRequire(t, h.down("storage", 2))
	nftRequire(t, h.updateNet(s.ID, s.Index, plan, io.Discard))
	updated, err := h.load(1)
	nftRequire(t, err)
	if updated.Receipt.Generation != 2 || updated.EnforcementDigestFormat != digestFormatNetlink {
		t.Fatalf("unexpected updated receipt: %+v", updated)
	}
	t.Setenv(nftBackendEnv, "cli")
	requireNFTInspection(t, h, updated)

	// Ordinary daemon teardown needs neither the nft executable nor a host
	// commit, even with the CLI backend selected and PATH empty.
	host := nftTestReader(t)
	before, err := host.generation()
	nftRequire(t, err)
	nftRequire(t, downSlot(h, s.ID))
	after, err := host.generation()
	nftRequire(t, err)
	if after != before {
		t.Fatalf("ordinary net-down changed host generation: %d -> %d", before, after)
	}

	// Re-expose the unchanged slot rules. The shared masquerade has no
	// per-slot membership, so teardown must preserve the combined digest.
	nftRequire(t, os.WriteFile(path, nil, 0600))
	nftRequire(t, unix.Mount(fdPath(int(ns.Fd())), path, "", unix.MS_BIND, ""))
	digest, err := h.enforcementDigest(updated)
	nftRequire(t, err)
	if digest != updated.Receipt.EnforcementDigest {
		t.Fatal("ordinary net-down changed enforcement identity")
	}
	host.DelChain(&nftables.Chain{Name: hostNATChainName, Table: &nftables.Table{Name: vmmTableName, Family: nftables.TableFamilyINet}})
	nftRequire(t, host.Flush())
	if _, err := h.enforcementDigest(updated); err == nil || h.hostNATReady.Load() {
		t.Fatal("accepted missing host masquerade or retained readiness")
	}
	nftRequire(t, h.ensureHostNATInitialized(true))
	repaired, err := h.enforcementDigest(updated)
	nftRequire(t, err)
	if repaired != digest {
		t.Fatal("repaired host NAT changed enforcement identity")
	}
}
