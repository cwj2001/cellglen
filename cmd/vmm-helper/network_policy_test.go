package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func networkConfig() firecracker.JailConfig {
	return firecracker.JailConfig{UIDBase: 2000000, Slots: 32767, NodeUID: 1004, Home: "/var/lib/node", StateDir: "/run/cellglen-vmm", Firecracker: "/opt/cellglen/firecracker", Kernel: "/opt/cellglen/kernel", CgroupRoot: "/sys/fs/cgroup/cellglen", MaxCaptureMiB: 1024, ControlAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.254")}, Egress: egress.Ceiling{Version: 1, Mode: egress.Deny}}
}
func endpointRule(address string, port uint16) egress.Rule {
	a := netip.MustParseAddr(address)
	return egress.Rule{CIDR: netip.PrefixFrom(a, a.BitLen()), Protocol: egress.TCP, Ports: []egress.PortRange{{port, port}}}
}

func TestStorageGrantsUseRootCeilingAndExactTranslation(t *testing.T) {
	c := networkConfig()
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	request := firecracker.NetworkRequest{Storage: []firecracker.StorageEndpoint{{Address: "host", Port: 8443}}}
	if _, err := prepareNetwork(c, 1, request, inventory); err == nil {
		t.Fatal("storage bypassed empty root infrastructure ceiling")
	}
	c.Egress.Infrastructure = []egress.Rule{endpointRule("172.30.0.1", 8443), endpointRule("127.0.0.1", 8443)}
	plan, err := prepareNetwork(c, 1, request, inventory)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Policy.Effective) != 0 || len(plan.Policy.DNS) != 0 || len(plan.Policy.Infrastructure) != 2 || !slices.Equal(plan.HostStoragePorts, []uint16{8443}) {
		t.Fatalf("not storage-only deny: %+v", plan)
	}
	compiled, err := compileNetwork(c, 1, plan, inventory, []uint16{49983})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(compiled.NamespaceNFT, "ip daddr 172.30.0.1/32 meta l4proto tcp tcp dport { 8443 }") || strings.Contains(compiled.NamespaceNFT, "ip daddr 172.30.0.1/32 meta l4proto udp") {
		t.Fatal("storage granted unrelated transport")
	}
	forged := plan
	forged.HostStoragePorts = []uint16{8444}
	if _, err = compileNetwork(c, 1, forged, inventory, nil); err == nil {
		t.Fatal("uncaptured translation port allowed")
	}
	if _, err = compileNetwork(c, 2, plan, inventory, nil); err != nil {
		t.Fatalf("captured host-storage semantics depend on a reusable slot: %v", err)
	}
	next, err := prepareNetwork(c, 2, request, inventory)
	if err != nil || next.Policy.Digest != plan.Policy.Digest {
		t.Fatal("host storage policy changed with native slot allocation")
	}
	c.Egress.Infrastructure = c.Egress.Infrastructure[:1]
	if _, err = prepareNetwork(c, 1, request, inventory); err == nil {
		t.Fatal("alias-only ceiling permitted unbounded translated endpoint")
	}
}

func TestConnLimitReceiptAcrossReloadWithoutDomainSets(t *testing.T) {
	for _, tc := range []struct {
		name                string
		declared, installed *egress.ConnLimit
	}{
		{"legacy", nil, nil},
		{"zero", &egress.ConnLimit{}, nil},
		{"default-burst", &egress.ConnLimit{NewConnsPerSecond: 7}, &egress.ConnLimit{NewConnsPerSecond: 7, NewConnsBurst: 32}},
		{"explicit-burst", &egress.ConnLimit{MaxConcurrentConns: 50, NewConnsPerSecond: 80, NewConnsBurst: 9},
			&egress.ConnLimit{MaxConcurrentConns: 50, NewConnsPerSecond: 80, NewConnsBurst: 9}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, network := slotNetworkFixture(t)
			input := slotPlan(t, h)
			inventory, err := h.listHostAddresses()
			nftRequire(t, err)
			legacy, err := compileNetwork(h.config, 1, input, inventory, nil)
			nftRequire(t, err)
			h.config.NetworkConnLimit = tc.declared
			nftRequire(t, upSlot(h, "tenant", input, io.Discard))

			reloaded, err := network.open(h.slots.Name())
			nftRequire(t, err)
			defer reloaded.close()
			reloaded.config.NetworkConnLimit = &egress.ConnLimit{MaxConcurrentConns: 1024}
			s, err := reloaded.load(1)
			nftRequire(t, err)
			_, installed, err := reloaded.inspectNetworkWithInventory(s)
			nftRequire(t, err)
			if len(installed.DomainSets) != 0 || len(installed.IR.Guest.AllowRules) != 0 ||
				!reflect.DeepEqual(s.ConnLimit, tc.installed) || !reflect.DeepEqual(installed.ConnLimit, tc.installed) {
				t.Fatalf("default-deny receipt lost its guest budget: slot=%+v plan=%+v", s.ConnLimit, installed.ConnLimit)
			}
			if (installed.Digest == legacy.Digest) != (tc.installed == nil) ||
				(installed.NamespaceNFT == legacy.NamespaceNFT) != (tc.installed == nil) {
				t.Fatal("disabled limits must reproduce the legacy plan; enabled limits must change it")
			}
			fresh, err := compileNetwork(reloaded.config, 1, input, inventory, nil)
			nftRequire(t, err)
			if fresh.Digest == installed.Digest || !strings.Contains(fresh.NamespaceNFT, "ct count over 1024 jump denied") {
				t.Fatal("new installs failed to adopt the reloaded connection limit")
			}
			for _, bad := range []*egress.ConnLimit{fresh.ConnLimit, {NewConnsPerSecond: 7}} {
				s.ConnLimit = bad
				if _, err := recordedNetworkPlan(reloaded.config, s, inventory); err == nil {
					t.Fatalf("accepted changed or incomplete installed budget: %+v", bad)
				}
			}
		})
	}
}

func TestDomainSetCapacityAcrossReloadAndReplacement(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	h.config.Egress = egress.Ceiling{
		Version: 1, Mode: egress.Allowlist, DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		Domains: []egress.DomainRule{{Domain: "api.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}},
	}
	h.config.MaxDomainSetElements = 1024
	inventory, err := h.listHostAddresses()
	nftRequire(t, err)
	input, err := prepareNetwork(h.config, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: new(true)}}, inventory)
	nftRequire(t, err)
	nftRequire(t, upSlot(h, "tenant", input, io.Discard))
	check := func(want uint32) {
		t.Helper()
		s, err := h.load(1)
		nftRequire(t, err)
		_, plan, err := h.inspectNetworkWithInventory(s)
		nftRequire(t, err)
		if s.MaxDomainSetElements != want || len(plan.DomainSets) != 1 || plan.DomainSets[0].MaxSize != want || plan.IR.DomainSets[0].MaxSize != want {
			t.Fatalf("expected capacity %d, got %+v", want, plan.DomainSets)
		}
	}
	h.config.MaxDomainSetElements = 513
	check(1024)
	h.netOps.updateSlotNS = func(_ int, update namespaceUpdate) error {
		script := update.script()
		if !strings.Contains(script, "delete table inet cellglen_egress\n") || !strings.Contains(script, "  size 513\n") ||
			!strings.Contains(script, "add chain inet cellglen_vmm "+update.marker+"\n") {
			t.Fatal("CLI replacement did not recreate the resized set and marker together")
		}
		spec, err := update.lower()
		nftRequire(t, err)
		if !slices.ContainsFunc(spec.sets, func(ds namespaceSet) bool {
			return ds.set.Name == "cg_d4_0000" && ds.set.HasTimeout && ds.set.Size == 513
		}) {
			t.Fatal("live replacement did not apply the new capacity to the native timeout set")
		}
		return nil
	}
	nftRequire(t, h.updateNet("tenant", 1, input, io.Discard))
	h.config.MaxDomainSetElements = 0
	check(513)
}

func TestLivePublishedPortsReplaceAndPreserve(t *testing.T) {
	h, _ := slotNetworkFixture(t)
	plan := slotPlan(t, h)
	plan.PublishedTCP = []uint16{49983}
	plan.PublishedTCPRanges = []egress.PortRange{{1, 65535}}
	nftRequire(t, upSlot(h, "tenant", plan, io.Discard))
	initial, err := h.load(1)
	nftRequire(t, err)
	requireNFTInspection(t, h, initial)
	if !slices.Equal(initial.PublishedTCPRanges, plan.PublishedTCPRanges) {
		t.Fatal("net-up dropped application ranges")
	}
	var script string
	h.netOps.updateSlotNS = func(_ int, update namespaceUpdate) error {
		script = update.script()
		_, err := update.lower()
		return err
	}
	plan.PublishedTCP = []uint16{8080, 49983}
	plan.PublishedTCPRanges = []egress.PortRange{{9000, 9009}}
	nftRequire(t, h.updateNet("tenant", 1, plan, io.Discard))
	updated, err := h.load(1)
	nftRequire(t, err)
	requireNFTInspection(t, h, updated)
	if updated.Receipt.Generation != 2 || updated.Receipt.Birth != initial.Receipt.Birth || updated.Receipt.PlanDigest == initial.Receipt.PlanDigest ||
		!slices.Equal(updated.PublishedTCP, plan.PublishedTCP) || !slices.Equal(updated.PublishedTCPRanges, plan.PublishedTCPRanges) ||
		updated.Receipt.FilterGeneration() != initial.Receipt.Generation ||
		!strings.Contains(script, "ct direction reply ct mark 0x0001ffff ct state established accept") ||
		!strings.Contains(script, "tcp dport { 8080, 9000-9009, 49983 } ct mark set 0x0001ffff accept") ||
		!strings.Contains(script, "tcp dport { 8080, 9000-9009, 49983 } dnat ip to 172.30.0.2;") {
		t.Fatalf("incorrect live projection: %s", script)
	}
	plan.PublishedTCP, plan.PublishedTCPRanges = nil, nil
	nftRequire(t, h.updateNet("tenant", 1, plan, io.Discard))
	if !strings.Contains(script, "tcp dport { 8080, 9000-9009, 49983 } ct mark set 0x0001ffff accept") {
		t.Fatal("egress-only update lost publication")
	}
	plan.PublishedTCP = []uint16{49983}
	nftRequire(t, h.updateNet("tenant", 1, plan, io.Discard))
	if strings.Contains(script, "9000") || strings.Contains(script, "8080") || !strings.Contains(script, "tcp dport 49983 ct mark set 0x0001ffff accept") {
		t.Fatal("removed port still accepts new connections")
	}
	plan.PublishedTCPRanges = []egress.PortRange{{0, 100}}
	if err := h.updateNet("tenant", 1, plan, io.Discard); err == nil {
		t.Fatal("invalid update accepted")
	}
	last, err := h.load(1)
	nftRequire(t, err)
	if last.Receipt.Generation != 4 || len(last.PublishedTCPRanges) != 0 {
		t.Fatal("failed update changed recorded state")
	}
	requireNFTInspection(t, h, last)
}

func TestNumericStorageAndDefaultDeny(t *testing.T) {
	c := networkConfig()
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	c.Egress.Infrastructure = []egress.Rule{endpointRule("203.0.113.9", 443)}
	p, err := prepareNetwork(c, 1, firecracker.NetworkRequest{Storage: []firecracker.StorageEndpoint{{Address: "::ffff:203.0.113.9", Port: 443}}}, inventory)
	if err != nil || len(p.Policy.Infrastructure) != 1 || len(p.HostStoragePorts) != 0 {
		t.Fatalf("numeric storage: %+v %v", p, err)
	}
	none, err := prepareNetwork(c, 1, firecracker.NetworkRequest{}, inventory)
	if err != nil || len(none.Policy.Infrastructure) != 0 || len(none.Policy.Effective) != 0 {
		t.Fatal("unselected storage gained permissions")
	}
	for _, e := range []firecracker.StorageEndpoint{{Address: "example.com", Port: 443}, {Address: "203.0.113.9/32", Port: 443}, {Address: "fe80::1%eth0", Port: 443}, {Address: "203.0.113.9", Port: 0}, {Address: "203.0.113.10", Port: 443}, {Address: "2001:db8::9", Port: 443}} {
		if _, err = prepareNetwork(c, 1, firecracker.NetworkRequest{Storage: []firecracker.StorageEndpoint{e}}, inventory); err == nil {
			t.Fatalf("invalid storage selection allowed: %+v", e)
		}
	}
}

func TestAllHostAndSlotNetworksAreProtection(t *testing.T) {
	c := networkConfig()
	c.Egress.Mode = egress.Allow
	inventory := []netip.Addr{netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("127.0.0.1")}
	p, err := prepareNetwork(c, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: new(true)}}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.Policy.Effective {
		if r.CIDR.Contains(inventory[0]) || r.CIDR.Contains(netip.MustParseAddr("10.200.123.45")) || r.CIDR.Contains(netip.MustParseAddr("172.30.0.1")) {
			t.Fatal("host or lateral network unprotected")
		}
	}
	more := append(slices.Clone(inventory), netip.MustParseAddr("10.200.1.1"))
	q, err := prepareNetwork(c, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: new(true)}}, more)
	if err != nil || q.Policy.Digest != p.Policy.Digest {
		t.Fatal("redundant private veth changed ceiling identity")
	}
	if _, err = compileNetwork(c, 1, p, append(more, netip.MustParseAddr("203.0.113.10")), nil); err == nil {
		t.Fatal("new host topology silently narrowed capture")
	}
}

func TestRoutedIPv6SlotPairsAndTopology(t *testing.T) {
	c := networkConfig()
	c.Egress.IPv6.Enabled = true
	c.NetworkIPv6 = &firecracker.RoutedIPv6{GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112")}
	guest, gateway, host, peer := c.SlotIPv6(32767)
	if guest.String() != "2001:db8:100:7fff::2" || gateway.String() != "2001:db8:100:7fff::1" || host.String() != "2001:db8:200::fffe" || peer.String() != "2001:db8:200::ffff" {
		t.Fatalf("slot addresses %s %s %s %s", guest, gateway, host, peer)
	}
	first, firstGateway, _, _ := c.SlotIPv6(1)
	second, secondGateway, _, _ := c.SlotIPv6(2)
	if first.String() != "2001:db8:100:1::2" || firstGateway.String() != "2001:db8:100:1::1" ||
		second.String() != "2001:db8:100:2::2" || secondGateway.String() != "2001:db8:100:2::1" {
		t.Fatal("distinct allocated slots did not receive their exact routed guest pairs")
	}
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	plan, err := prepareNetwork(c, 1, firecracker.NetworkRequest{}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := compileNetwork(c, 1, plan, inventory, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(projection.NamespaceNFT, "chain uplink_neighbor") || !strings.Contains(projection.NamespaceNFT, "iifname \"uplink\" jump uplink_neighbor") {
		t.Fatal("routed uplink neighbor control missing")
	}
	if strings.Contains(projection.NamespaceNFT, "masquerade") {
		t.Fatal("compiler invented IPv6 NAT")
	}
}

func TestNFTReceiptIdentityIgnoresCountersNotPolicy(t *testing.T) {
	base := `{"nftables":[{"metainfo":{"version":"1.0"}},{"table":{"family":"inet","name":"cellglen_egress","handle":1}},{"counter":{"family":"inet","table":"cellglen_egress","name":"denied_packets","handle":2,"packets":1,"bytes":60}},{"rule":{"family":"inet","table":"cellglen_egress","chain":"guest","handle":3,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},{"accept":null}]}}]}`
	a, err := canonicalNFT([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.ReplaceAll(strings.ReplaceAll(base, `"packets":1`, `"packets":999`), `"bytes":60`, `"bytes":9007199254740993`)
	changed = strings.ReplaceAll(changed, `"handle":3`, `"handle":999`)
	b, err := canonicalNFT([]byte(changed))
	if err != nil || string(a) != string(b) {
		t.Fatal("mutable counters changed enforcement identity")
	}
	changed = strings.ReplaceAll(base, `"right":443`, `"right":444`)
	b, err = canonicalNFT([]byte(changed))
	if err != nil || string(a) == string(b) {
		t.Fatal("policy mutation escaped receipt identity")
	}
	if _, err = canonicalNFT([]byte(`{"nftables":[{"metainfo":{}}]}`)); err == nil {
		t.Fatal("empty policy projection accepted")
	}
	if _, err = canonicalNFT([]byte(strings.Repeat(" ", 2<<20) + base)); err == nil {
		t.Fatal("unbounded native observation")
	}
	var roundtrip any
	if json.Unmarshal(a, &roundtrip) != nil {
		t.Fatal("invalid canonical native JSON")
	}
}

func TestReceiptMissingPolicyFailsBeforeNativeInspection(t *testing.T) {
	if err := inspectNetwork(state{ID: "vm", Index: 1}); err == nil {
		t.Fatal("missing policy receipt accepted")
	}
}

func TestHelperFlagsCannotBecomeAlternateGrantPaths(t *testing.T) {
	for _, tc := range []struct {
		verb, name string
		allowed    bool
	}{
		{"net-up", "guest-port", true}, {"net-up", "host-port", true}, {"net-up", "egress", false}, {"net-up", "snapshot", false},
		{"net-update", "guest-port", false},
		{"net-claim", "id", true}, {"net-claim", "slot", true}, {"net-claim", "pid", true}, {"net-claim", "start-ticks", true},
		{"net-claim", "guest-port", false}, {"net-claim", "host-port", false}, {"net-claim", "mode", false},
		{"net-plan", "id", true}, {"net-plan", "slot", true}, {"net-audit", "group", false},
		{"spawn", "group", true}, {"adopt", "snapshot", true}, {"list", "id", false},
		{"spawn", "uffd", true}, {"spawn", "uffd-sock", false}, {"boot", "uffd", false}, {"adopt", "uffd", false},
		{"adopt", "ephemeral", true}, {"adopt", "--ephemeral", false},
		{"spawn", "ephemeral", false}, {"net-up", "ephemeral", false}, {"list", "ephemeral", false},
		{"unknown", "id", false},
	} {
		if helperFlagAllowed(tc.verb, tc.name) != tc.allowed {
			t.Fatalf("unexpected flag permission: %+v", tc)
		}
	}
}

func TestEphemeralFlagIsScopedToAdopt(t *testing.T) {
	h := new(authority)
	for _, tc := range []struct {
		verb, flag, want string
	}{
		{"adopt", "--ephemeral", "invalid id"},
		{"adopt", "--ephemeral=false", "invalid id"},
		{"spawn", "--ephemeral", "flag not supported by helper verb"},
		{"net-up", "--ephemeral=false", "flag not supported by helper verb"},
	} {
		err := h.dispatchVerb(context.Background(), 0, tc.verb, []string{tc.flag}, nil, io.Discard)
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s %s: got %v, want %q", tc.verb, tc.flag, err, tc.want)
		}
	}
}

func TestHelperInputHasFiniteEOFAllowance(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	if _, err = write.Write([]byte("{}")); err != nil {
		t.Fatal(err)
	}
	reader := deadlineInput{fds: [1]unix.PollFd{{Fd: int32(read.Fd()), Events: unix.POLLIN}}, expires: time.Now().Add(30 * time.Millisecond)}
	if _, err = io.ReadAll(&reader); err == nil {
		t.Fatal("withheld EOF was accepted")
	}
	read2, write2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read2.Close()
	if _, err = write2.Write([]byte("{}")); err != nil {
		t.Fatal(err)
	}
	write2.Close()
	reader = deadlineInput{fds: [1]unix.PollFd{{Fd: int32(read2.Fd()), Events: unix.POLLIN}}, expires: time.Now().Add(time.Second)}
	got, err := io.ReadAll(&reader)
	if err != nil || string(got) != "{}" {
		t.Fatalf("bounded EOF read: %q %v", got, err)
	}
}

func TestReceiptCannotAuthorizePIDsAcrossHostBoot(t *testing.T) {
	s := state{Receipt: firecracker.NetworkReceipt{Version: 1, BootID: "old-boot"}}
	if receiptBootMatches(s, "new-boot") == nil || receiptBootMatches(s, "") == nil {
		t.Fatal("prior-boot receipt authorized current native identities")
	}
	if err := receiptBootMatches(s, "old-boot"); err != nil {
		t.Fatal(err)
	}
}

func TestNFLOGConfigurationEncodingIsBoundedAndNumeric(t *testing.T) {
	message := nflogConfigPacket(7, 42, unix.AF_UNSPEC, netlinkAttribute(1, []byte{1}))
	if len(message) != 28 || binary.NativeEndian.Uint32(message) != 28 || binary.NativeEndian.Uint16(message[4:]) != 4<<8|1 || binary.NativeEndian.Uint16(message[6:]) != unix.NLM_F_REQUEST|unix.NLM_F_ACK || binary.NativeEndian.Uint32(message[8:]) != 7 || message[16] != unix.AF_UNSPEC || message[17] != 0 || binary.BigEndian.Uint16(message[18:]) != 42 {
		t.Fatalf("invalid NFLOG config header: %x", message)
	}
	if binary.NativeEndian.Uint16(message[20:]) != 5 || binary.NativeEndian.Uint16(message[22:]) != 1 || message[24] != 1 || message[25] != 0 || message[26] != 0 || message[27] != 0 {
		t.Fatalf("invalid NFLOG bind attribute: %x", message)
	}
	mode := make([]byte, 6)
	binary.BigEndian.PutUint32(mode, 128)
	mode[4] = 2
	message = nflogConfigPacket(8, 42, unix.AF_UNSPEC, netlinkAttribute(2, mode))
	if len(message) != 32 || binary.BigEndian.Uint32(message[24:]) != 128 || message[28] != 2 || message[29] != 0 {
		t.Fatalf("invalid bounded header-copy mode: %x", message)
	}
}

func TestBroaderIPv6CeilingCannotBroadenCapturedIPv4Shape(t *testing.T) {
	source := networkConfig()
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	plan, err := prepareNetwork(source, 1, firecracker.NetworkRequest{}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	target := source
	target.Egress.IPv6.Enabled = true
	target.NetworkIPv6 = &firecracker.RoutedIPv6{GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112")}
	plan.Restore = true
	compiled, err := compileNetwork(target, 2, plan, inventory, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(compiled.NamespaceNFT, "meta nfproto ipv6 jump denied") || strings.Contains(compiled.NamespaceNFT, "chain neighbor") {
		t.Fatal("broader destination added IPv6 to the captured network shape")
	}
}

func TestFreshPlansFenceCeilingChangesAndRestoreKeepsCapture(t *testing.T) {
	source := networkConfig()
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	plan, err := prepareNetwork(source, 1, firecracker.NetworkRequest{}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	target := source
	target.Egress.Mode = egress.Allow
	if _, err := compileNetwork(target, 1, plan, inventory, nil); err == nil {
		t.Fatal("fresh plan survived a root ceiling change")
	}
	plan.Restore = true
	if _, err := compileNetwork(target, 1, plan, inventory, nil); err != nil {
		t.Fatalf("compatible restore capture refused: %v", err)
	}
	forged := plan
	forged.Policy = egress.Captured{}
	if _, err := compileNetwork(target, 1, forged, inventory, nil); err == nil {
		t.Fatal("restore flag authorized a non-captured policy shape")
	}
	source.Egress.Mode = egress.Allowlist
	source.Egress.Rules = []egress.Rule{endpointRule("203.0.113.8", 443)}
	enabled := true
	plan, err = prepareNetwork(source, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: &enabled}}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	plan.Restore = true
	if _, err := compileNetwork(networkConfig(), 1, plan, inventory, nil); err == nil {
		t.Fatal("narrower receiver silently trimmed a captured grant")
	}
}

func TestInstalledRestoreIntentSurvivesReceiptRoundTrip(t *testing.T) {
	source := networkConfig()
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	plan, err := prepareNetwork(source, 1, firecracker.NetworkRequest{}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"id": "restored", "slot": 1, "policy": plan.Policy, "restore": true})
	if err != nil {
		t.Fatal(err)
	}
	var receipt state
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}
	target := source
	target.Egress.Mode = egress.Allow
	installed := firecracker.NetworkPlan{Policy: *receipt.Policy, Restore: receipt.Restore, HostStoragePorts: receipt.HostStoragePorts}
	if _, err := compileNetwork(target, 1, installed, inventory, nil); err != nil {
		t.Fatalf("retained restore intent could not authorize a compatible new application: %v", err)
	}
	if !installed.Restore {
		t.Fatal("installed receipt lost immutable restore intent")
	}
}

func TestControlInventoryIsMandatoryAndProtectsPublicEndpoints(t *testing.T) {
	c := networkConfig()
	c.Egress.Mode = egress.Allow
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "controlAddresses")
	missing, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	var withoutControls firecracker.JailConfig
	if err := json.Unmarshal(missing, &withoutControls); err != nil {
		t.Fatal(err)
	}
	enabled := true
	if _, err := prepareNetwork(withoutControls, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: &enabled}}, inventory); err == nil {
		t.Fatal("unavailable control endpoint inventory admitted Internet egress")
	}
	fields["controlAddresses"] = json.RawMessage(`["198.51.100.80","198.51.100.81"]`)
	raw, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	c, err = firecracker.DecodeJailConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := prepareNetwork(c, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: &enabled}}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"198.51.100.80", "198.51.100.81"} {
		for _, rule := range plan.Policy.Effective {
			if rule.CIDR.Contains(netip.MustParseAddr(address)) {
				t.Fatalf("broad Internet grant exposed root-configured control endpoint %s", address)
			}
		}
	}
}

func TestExistingSlotInspectionKeepsAcceptedCeilingWhileFreshPlansUseCurrentCeiling(t *testing.T) {
	source := networkConfig()
	source.Egress.Mode = egress.Allowlist
	source.Egress.Rules = []egress.Rule{endpointRule("203.0.113.8", 443)}
	inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	enabled := true
	input, err := prepareNetwork(source, 1, firecracker.NetworkRequest{Request: egress.Request{Internet: &enabled}}, inventory)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := compileNetwork(source, 1, input, inventory, []uint16{49983})
	if err != nil {
		t.Fatal(err)
	}
	slot := state{ID: "existing", Index: 1, Policy: &input.Policy, PublishedTCP: []uint16{49983},
		Receipt: firecracker.NetworkReceipt{Version: 1, Birth: "original-birth",
			BootID: "00000000-0000-0000-0000-000000000001", NamespaceInode: 1,
			PolicyDigest: input.Policy.Digest, CompilerVersion: egress.CompilerVersion,
			PlanDigest: applied.Digest, EnforcementDigest: strings.Repeat("b", 64), Generation: 1}}
	target := source
	target.Egress = egress.Ceiling{Version: 1, Mode: egress.Deny}
	observed, err := recordedNetworkPlan(target, slot, inventory)
	if err != nil {
		t.Fatalf("existing applied receipt could not be inspected/audited after ceiling change: %v", err)
	}
	if observed.Digest != applied.Digest || !slices.Equal(observed.Rules, applied.Rules) || slot.Policy.CeilingDigest != input.Policy.CeilingDigest {
		t.Fatal("installed policy, accepted ceiling identity or NFLOG mapping was replaced")
	}
	if _, err := compileNetwork(target, 1, input, inventory, slot.PublishedTCP); err == nil {
		t.Fatal("fresh net-up bypassed the new root deny ceiling")
	}
	input.Restore = true
	if _, err := compileNetwork(target, 1, input, inventory, slot.PublishedTCP); err == nil {
		t.Fatal("new restore bypassed current-ceiling compatibility")
	}
	for _, change := range []func(*state){
		func(s *state) { s.Receipt.Birth = "" },
		func(s *state) { s.Receipt.PolicyDigest = strings.Repeat("c", 64) },
		func(s *state) { s.Receipt.PlanDigest = strings.Repeat("d", 64) },
		func(s *state) {
			policy := *s.Policy
			policy.CeilingDigest = strings.Repeat("e", 64)
			s.Policy = &policy
		},
	} {
		bad := slot
		change(&bad)
		if _, err := recordedNetworkPlan(target, bad, inventory); err == nil {
			t.Fatal("changed existing-slot receipt or accepted ceiling identity was trusted")
		}
	}
}

func TestHostAddressesMatchesNetInterfacesExactParity(t *testing.T) {
	got, err := hostAddresses()
	if err != nil {
		t.Fatalf("hostAddresses failed: %v", err)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("net.Interfaces failed: %v", err)
	}
	protected := egress.ProtectedPrefixes()
	var want []netip.Addr
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			t.Fatalf("iface.Addrs(%s) failed: %v", iface.Name, err)
		}
		slotVeth := isSlotVethName(iface.Name)
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				t.Fatalf("ParsePrefix(%q): %v", a.String(), err)
			}
			addr := p.Addr().Unmap()
			if slotVeth && addrContainedIn(addr, protected) {
				continue
			}
			want = append(want, addr)
		}
	}
	slices.SortFunc(got, func(a, b netip.Addr) int { return a.Compare(b) })
	slices.SortFunc(want, func(a, b netip.Addr) int { return a.Compare(b) })
	if !slices.Equal(got, want) {
		t.Fatalf("O(N) hostAddresses mismatch with net.Interfaces:\n got: %v\nwant: %v", got, want)
	}
}

func TestFilterHostAddressesOmitsProtectedSlotVethsAndKeepsPublic(t *testing.T) {
	protected := egress.ProtectedPrefixes()
	entries := []hostInterfaceAddr{
		{ifaceName: "lo", addr: netip.MustParseAddr("127.0.0.1")},
		{ifaceName: "eth0", addr: netip.MustParseAddr("10.178.128.14")},
		{ifaceName: "cgv99", addr: netip.MustParseAddr("203.0.113.99")}, // unexpected non-protected on slot veth -> MUST retain!
	}
	// Simulate 1,000 active slot veths carrying protected 10.200.x.y + link-local IPv6.
	for slot := 1; slot <= 1000; slot++ {
		n := slot * 2
		entries = append(entries,
			hostInterfaceAddr{ifaceName: fmt.Sprintf("cgv%d", slot), addr: netip.AddrFrom4([4]byte{10, 200, byte(n / 256), byte(n % 256)})},
			hostInterfaceAddr{ifaceName: fmt.Sprintf("cgv%d", slot), addr: netip.MustParseAddr("fe80::1")},
		)
	}
	got, err := filterHostAddresses(entries, protected)
	if err != nil {
		t.Fatalf("filterHostAddresses failed: %v", err)
	}
	want := []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("10.178.128.14"),
		netip.MustParseAddr("203.0.113.99"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected filtered host addresses:\n got: %v\nwant: %v", got, want)
	}
}
