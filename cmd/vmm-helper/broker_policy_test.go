package main

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func brokerTestJailConfig() firecracker.JailConfig {
	return firecracker.JailConfig{
		UIDBase:          200000,
		Slots:            16,
		NodeUID:          1000,
		Home:             "/srv/cellglen/home",
		Firecracker:      "/usr/local/bin/firecracker",
		Kernel:           "/srv/cellglen/vmlinux",
		CgroupRoot:       "/sys/fs/cgroup/cellglen",
		StateDir:         "/run/cellglen",
		MaxCaptureMiB:    512,
		ControlAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		Egress: egress.Ceiling{
			Version:          egress.SchemaVersion,
			Mode:             egress.Deny,
			CredentialRoutes: []string{"github", "openai"},
			Infrastructure: []egress.Rule{
				{CIDR: netip.MustParsePrefix("172.30.0.1/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{53, 53}, {443, 443}, {19443, 19443}}},
				{CIDR: netip.MustParsePrefix("127.0.0.1/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{53, 53}, {443, 443}, {19443, 19443}}},
			},
		},
	}
}

func TestBoundBrokerPlanRoundTripKeepsReceiptAndPorts(t *testing.T) {
	cfg := brokerTestJailConfig()
	inv := []netip.Addr{netip.MustParseAddr("198.51.100.2")}
	input, err := prepareNetwork(cfg, 1, firecracker.NetworkRequest{
		Request: egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: []string{"github"}}},
	}, inv)
	if err != nil {
		t.Fatal(err)
	}
	input.Policy, err = egress.WithCredentialRouteGrants(input.Policy, []egress.CredentialRouteGrant{
		{Name: "github", Origin: "https://api.github.test:19443", SecretRef: "repo-token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := firecracker.DecodeNetworkPlan(encoded)
	if err != nil {
		t.Fatal(err)
	}
	nft, err := compileNetwork(cfg, 1, decoded, inv, nil)
	if err != nil {
		t.Fatal(err)
	}
	ports, err := effectiveBrokerPorts(decoded.Policy, decoded.CredentialBrokerPorts)
	if err != nil || !slices.Equal(ports, []uint16{19443}) {
		t.Fatalf("immutable origin's port was not restored: %v (%v)", ports, err)
	}
	s := state{
		ID: "sbx-broker-1", Index: 1, Policy: &decoded.Policy, CredentialBrokerPorts: ports,
		Receipt: firecracker.NetworkReceipt{
			Version: 1, Birth: "birth-broker-1", BootID: "01234567-89ab-cdef-0123-456789abcdef",
			NamespaceDevice: 1, NamespaceInode: 1001, PolicyDigest: input.Policy.Digest,
			CompilerVersion: nft.CompilerVersion, PlanDigest: nft.Digest, EnforcementDigest: strings.Repeat("a", 64), Generation: 1,
		},
	}
	recompiled, err := recordedNetworkPlan(cfg, s, inv)
	if err != nil || recompiled.Digest != nft.Digest {
		t.Fatalf("receipt cannot reconstruct the bound policy: %v", err)
	}
	for _, wrong := range [][]uint16{{443}, {443, 19443}} {
		decoded.CredentialBrokerPorts = wrong
		if _, err := compileNetwork(cfg, 1, decoded, inv, nil); err == nil {
			t.Errorf("helper accepted port override %v against bound origin", wrong)
		}
	}
}

func TestTransparentBrokerPlanCompileAndMultiPortNATDNAT(t *testing.T) {
	cfg := brokerTestJailConfig()
	inv := []netip.Addr{netip.MustParseAddr("198.51.100.2")}
	host, peer, err := addresses(1)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Non-broker sandbox: zero broker nft rule, zero 18080 DNAT, zero slot DNS DNAT.
	nonBrokerPlan, err := prepareNetwork(cfg, 1, firecracker.NetworkRequest{}, inv)
	if err != nil {
		t.Fatalf("prepareNetwork non-broker: %v", err)
	}
	nonBrokerNFT, err := compileNetwork(cfg, 1, nonBrokerPlan, inv, []uint16{49983})
	if err != nil {
		t.Fatalf("compileNetwork non-broker: %v", err)
	}
	nonBrokerNAT, err := buildNamespaceNATIR(nonBrokerNFT, host, peer, []uint16{49983}, nonBrokerPlan.HostStoragePorts, nil, nonBrokerPlan.Policy)
	if err != nil {
		t.Fatal(err)
	}
	nonBrokerScript := namespacePlanScript(nonBrokerNFT, nonBrokerNAT)
	if strings.Contains(nonBrokerScript, "18080") || strings.Contains(nonBrokerScript, "dport 53") {
		t.Fatalf("non-broker netns script unexpectedly referenced broker/DNS DNAT:\n%s", nonBrokerScript)
	}

	// 2. Transparent broker sandbox with multi-port origins (443 + custom 19443):
	//    - Enables per-slot DNS proxy DNAT (UDP+TCP 53 -> <host>:53) even with zero egress.Domains
	//    - Pre-DNAT allows 172.30.0.1 tcp dport { 443, 19443 } (and UDP/TCP 53)
	//    - Emits ONE clean DNAT rule per granted broker port -> <host>:18080!
	brokerReq := firecracker.NetworkRequest{
		Request: egress.Request{
			Native: &egress.Selection{
				Mode:             egress.Deny,
				CredentialRoutes: []string{"openai", "github"},
			},
		},
	}
	brokerPlan, err := prepareNetwork(cfg, 1, brokerReq, inv)
	if err != nil {
		t.Fatalf("prepareNetwork broker: %v", err)
	}
	brokerPlan.CredentialBrokerPorts = []uint16{19443, 443}
	brokerNFT, err := compileNetwork(cfg, 1, brokerPlan, inv, []uint16{49983})
	if err != nil {
		t.Fatalf("compileNetwork broker: %v", err)
	}
	brokerPorts, err := effectiveBrokerPorts(brokerPlan.Policy, brokerPlan.CredentialBrokerPorts)
	if err != nil {
		t.Fatal(err)
	}
	brokerNAT, err := buildNamespaceNATIR(brokerNFT, host, peer, []uint16{49983}, brokerPlan.HostStoragePorts, brokerPorts, brokerPlan.Policy)
	if err != nil {
		t.Fatal(err)
	}
	brokerScript := namespacePlanScript(brokerNFT, brokerNAT)
	for _, want := range []string{
		`iifname "tap0" ip daddr 172.30.0.1 udp dport 53 dnat ip to ` + host + `:15353;`,
		`iifname "tap0" ip daddr 172.30.0.1 tcp dport 53 dnat ip to ` + host + `:15353;`,
		`iifname "tap0" ip daddr 172.30.0.1 tcp dport 443 dnat ip to ` + host + `:18080;`,
		`iifname "tap0" ip daddr 172.30.0.1 tcp dport 19443 dnat ip to ` + host + `:18080;`,
		`ip daddr 172.30.0.1/32 meta l4proto tcp tcp dport { 443, 19443 }`,
		`ip daddr 172.30.0.1/32 meta l4proto udp udp dport { 53 }`,
	} {
		if !strings.Contains(brokerScript, want) {
			t.Fatalf("missing expected rule %q in script:\n%s", want, brokerScript)
		}
	}

	// 3. Default broker port falls back cleanly to [443] when omitted.
	defaultPorts, err := effectiveBrokerPorts(brokerPlan.Policy, nil)
	if err != nil || len(defaultPorts) != 1 || defaultPorts[0] != 443 {
		t.Fatalf("expected default broker port [443], got %v err=%v", defaultPorts, err)
	}

	// 4. Host storage port colliding with slot DNS (53) or broker origin port (443, 19443) is rejected.
	dnsConflictReq := brokerReq
	dnsConflictReq.Storage = []firecracker.StorageEndpoint{{Address: "host", Port: 53}}
	if _, err := prepareNetwork(cfg, 1, dnsConflictReq, inv); err == nil {
		t.Fatal("prepareNetwork accepted host storage port 53 conflicting with broker DNS proxy")
	}

	portConflictReq := brokerReq
	portConflictReq.Storage = []firecracker.StorageEndpoint{{Address: "host", Port: 19443}}
	conflictPlan, err := prepareNetwork(cfg, 1, portConflictReq, inv)
	if err != nil {
		t.Fatalf("prepareNetwork with host storage 19443 before broker ports: %v", err)
	}
	conflictPlan.CredentialBrokerPorts = []uint16{443, 19443}
	if _, err := compileNetwork(cfg, 1, conflictPlan, inv, []uint16{49983}); err == nil {
		t.Fatal("compileNetwork accepted host storage port 19443 colliding with credentialBrokerPorts")
	}
	if _, err := buildNamespaceNATIR(brokerNFT, host, peer, []uint16{49983}, []uint16{19443}, []uint16{443, 19443}, brokerPlan.Policy); err == nil {
		t.Fatal("NAT IR accepted host storage port colliding with broker port")
	}
	if _, err := buildNamespaceNATIR(brokerNFT, host, peer, []uint16{49983}, nil, []uint16{53}, brokerPlan.Policy); err == nil {
		t.Fatal("NAT IR accepted broker port 53 colliding with slot DNS proxy")
	}

	// 5. Dynamic names are accepted by default, but explicit opt-out restores
	// the static slug allowlist for both admission and restore.
	unlistedReq := firecracker.NetworkRequest{
		Request: egress.Request{
			Native: &egress.Selection{
				Mode:             egress.Deny,
				CredentialRoutes: []string{"anthropic"},
			},
		},
	}
	unlistedPlan, err := prepareNetwork(cfg, 1, unlistedReq, inv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compileNetwork(cfg, 1, unlistedPlan, inv, nil); err != nil {
		t.Fatalf("default rejected dynamic broker route: %v", err)
	}

	shrunk := cfg
	off := false
	shrunk.AllowCredentialBroker = &off
	shrunk.Egress.CredentialRoutes = []string{"github"}
	if _, err := prepareNetwork(shrunk, 1, unlistedReq, inv); err == nil {
		t.Fatal("explicit opt-out accepted unlisted credential route")
	}
	restorePlan := brokerPlan
	restorePlan.Restore = true
	if _, err := compileNetwork(shrunk, 1, restorePlan, inv, []uint16{49983}); err == nil {
		t.Fatal("compileNetwork allowed restore with credential route removed from ceiling")
	}

	// 6. Helper bounds cover explicit and default ports. No route target or
	// policy slug can bypass a host-only port restriction.
	bounded := cfg
	bounded.CredentialBrokerPorts = []uint16{19443}
	for _, ports := range [][]uint16{nil, {443, 19443}, {53}} {
		unlistedPlan.CredentialBrokerPorts = ports
		if _, err := compileNetwork(bounded, 1, unlistedPlan, inv, nil); err == nil {
			t.Errorf("accepted excluded broker port(s) %v", ports)
		}
	}
	unlistedPlan.CredentialBrokerPorts = []uint16{19443}
	if _, err := compileNetwork(bounded, 1, unlistedPlan, inv, nil); err != nil {
		t.Fatalf("allowed broker port refused: %v", err)
	}

	// 7. recordedNetworkPlan preserves CredentialBrokerPorts so audit verification reconstructs identical digest.
	s := state{
		ID:                    "sbx-broker-1",
		Index:                 1,
		Policy:                &brokerPlan.Policy,
		CredentialBrokerPorts: brokerPorts,
		PublishedTCP:          []uint16{49983},
		Receipt: firecracker.NetworkReceipt{
			Version:           1,
			Birth:             "birth-broker-1",
			BootID:            "01234567-89ab-cdef-0123-456789abcdef",
			NamespaceDevice:   1,
			NamespaceInode:    1001,
			PolicyDigest:      brokerPlan.Policy.Digest,
			CompilerVersion:   brokerNFT.CompilerVersion,
			PlanDigest:        brokerNFT.Digest,
			EnforcementDigest: strings.Repeat("a", 64),
			Generation:        1,
		},
	}
	recompiled, err := recordedNetworkPlan(cfg, s, inv)
	if err != nil {
		t.Fatalf("recordedNetworkPlan failed: %v", err)
	}
	if recompiled.Digest != brokerNFT.Digest {
		t.Fatalf("recompiled digest mismatch: got %s want %s", recompiled.Digest, brokerNFT.Digest)
	}
}
