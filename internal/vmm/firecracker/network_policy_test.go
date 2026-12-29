package firecracker

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egress/nflog"
)

func policyConfig() JailConfig {
	return JailConfig{UIDBase: 2000000, Slots: 32767, NodeUID: 1004, Home: "/var/lib/node", StateDir: "/run/cellglen-vmm", Firecracker: "/opt/firecracker", Kernel: "/opt/kernel", CgroupRoot: "/sys/fs/cgroup/cellglen", MaxCaptureMiB: 1024, ControlAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.254")}}
}
func policyCapture(t *testing.T) egress.Captured {
	t.Helper()
	c, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func policyReceipt(t *testing.T) NetworkReceipt {
	t.Helper()
	return NetworkReceipt{Version: 1, Birth: "fixture-birth", BootID: "00000000-0000-0000-0000-000000000001", NamespaceDevice: 4, NamespaceInode: 1, PolicyDigest: policyCapture(t).Digest, CompilerVersion: 1, PlanDigest: strings.Repeat("0", 64), EnforcementDigest: strings.Repeat("1", 64), Generation: 1}
}

func TestRootEgressDeclarationDefaultAndStrictness(t *testing.T) {
	base := policyConfig()
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := DecodeJailConfig(raw)
	if err != nil || parsed.Egress.Mode != egress.Deny || parsed.Egress.Version != 1 || parsed.NetworkIPv6 != nil {
		t.Fatalf("default deny: %+v %v", parsed, err)
	}
	if parsed.AuditSettings() != (EgressAuditConfig{Group: 42, DeniedEventsPerSecond: 100}) {
		t.Fatal("audit defaults changed")
	}
	for _, bad := range []string{
		strings.Replace(string(raw), `"uidBase":2000000`, `"uidBase":2000000,"uidBase":2000000`, 1),
		strings.Replace(string(raw), `"uidBase":2000000`, `"UIDBase":2000000`, 1),
		strings.TrimSuffix(string(raw), "}") + `,"egress":{"version":1,"mode":"allow","Mode":"deny"}}`,
		strings.TrimSuffix(string(raw), "}") + `,"egress":null}`,
		strings.TrimSuffix(string(raw), "}") + `,"egressAudit":{"group":42,"deniedEventsPerSecond":0}}`,
		strings.TrimSuffix(string(raw), "}") + `,"egressAudit":{"group":0,"deniedEventsPerSecond":100}}`,
		strings.TrimSuffix(string(raw), "}") + `,"egressAudit":{"group":42,"deniedEventsPerSecond":10001}}`,
		strings.TrimSuffix(string(raw), "}") + `,"egressAudit":{"group":42,"group":43,"deniedEventsPerSecond":100}}`,
		strings.TrimSuffix(string(raw), "}") + `,"egressAudit":{"group":42,"DeniedEventsPerSecond":100}}`,
		strings.TrimSuffix(string(raw), "}") + `,"egress":{"version":1,"mode":"deny","ipv6":{"enabled":true}}}`,
		`null`, `{}`, string(raw) + ` {}`, strings.Repeat(" ", NetworkInputLimit) + string(raw),
	} {
		if _, err := DecodeJailConfig([]byte(bad)); err == nil {
			t.Fatalf("invalid helper declaration accepted: %s", bad[:min(len(bad), 200)])
		}
	}
	overflow := base
	overflow.UIDBase = math.MaxInt
	bad, _ := json.Marshal(overflow)
	if _, err := DecodeJailConfig(bad); err == nil {
		t.Fatal("overflowing VMM identity range accepted")
	}
}

func TestRoutedIPv6ConfigRequiresExplicitNonoverlappingSpace(t *testing.T) {
	c := policyConfig()
	c.Egress = egress.Ceiling{Version: 1, Mode: egress.Deny, IPv6: egress.IPv6{Enabled: true}}
	c.NetworkIPv6 = &RoutedIPv6{GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112")}
	good, _ := json.Marshal(c)
	if _, err := DecodeJailConfig(good); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*JailConfig){
		func(c *JailConfig) { c.Egress.IPv6.Enabled = false }, func(c *JailConfig) { c.NetworkIPv6 = nil },
		func(c *JailConfig) {
			v := *c.NetworkIPv6
			v.GuestPrefix = netip.MustParsePrefix("2001:db8:100::/64")
			c.NetworkIPv6 = &v
		},
		func(c *JailConfig) {
			v := *c.NetworkIPv6
			v.UplinkPrefix = netip.MustParsePrefix("2001:db8:200::/120")
			c.NetworkIPv6 = &v
		},
		func(c *JailConfig) {
			v := *c.NetworkIPv6
			v.GuestPrefix = netip.MustParsePrefix("2001:db8:100::1/48")
			c.NetworkIPv6 = &v
		},
		func(c *JailConfig) {
			v := *c.NetworkIPv6
			v.UplinkPrefix = netip.MustParsePrefix("2001:db8:100::/112")
			c.NetworkIPv6 = &v
		},
	} {
		next := c
		change(&next)
		data, _ := json.Marshal(next)
		if _, err := DecodeJailConfig(data); err == nil {
			t.Fatal("invalid routed IPv6 configuration")
		}
	}
}

func TestTypedNetworkRequestAndPlanCodecs(t *testing.T) {
	request := NetworkRequest{Request: egress.Request{Internet: new(false), AllowOut: []netip.Prefix{netip.MustParsePrefix("203.0.113.9/32")}, NetworkPresent: true}, Storage: []StorageEndpoint{{Address: "host", Port: 8443}}}
	raw, _ := json.Marshal(request)
	decoded, err := DecodeNetworkRequest(raw)
	if err != nil || decoded.Request.Internet == nil || *decoded.Request.Internet || len(decoded.Request.AllowOut) != 1 || len(decoded.Storage) != 1 {
		t.Fatalf("request roundtrip: %+v %v", decoded, err)
	}
	for _, bad := range []string{
		`{}`, `{"request":{},"storage":[{"address":"host","port":0}]}`,
		`{"request":{},"storage":[{"address":"host","port":null}]}`,
		`{"request":{},"storage":[{"address":"host","port":443,"Port":8443}]}`,
		`{"request":{},"request":{}}`, `{"request":{},"egress":["0.0.0.0/0"]}`,
		`{"request":{"infrastructure":[{"cidr":"203.0.113.9/32","protocol":"tcp","ports":[[443,443]]}]}}`,
	} {
		if _, err := DecodeNetworkRequest([]byte(bad)); err == nil {
			t.Fatalf("unsafe helper request: %s", bad)
		}
	}
	p := NetworkPlan{Policy: policyCapture(t), Restore: true, HostStoragePorts: []uint16{8443, 8443, 443}}
	raw, _ = json.Marshal(p)
	decodedPlan, err := DecodeNetworkPlan(raw)
	if err != nil || !decodedPlan.Restore || len(decodedPlan.HostStoragePorts) != 2 || decodedPlan.HostStoragePorts[0] != 443 {
		t.Fatal("plan canonicalization failed", err)
	}
	if _, err := DecodeNetworkPlan([]byte(`{"policy":{}}`)); err == nil {
		t.Fatal("missing captured policy accepted")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{`null`, `"true"`, `1`, `{}`} {
		fields["restore"] = json.RawMessage(invalid)
		data, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeNetworkPlan(data); err == nil {
			t.Fatal("invalid restore declaration accepted")
		}
	}
}

func TestNetworkPlanRequestedConnLimitStrictAndUnresolved(t *testing.T) {
	policy := policyCapture(t)
	base, err := json.Marshal(NetworkPlan{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	wire := func(field string) []byte {
		return []byte(strings.TrimSuffix(string(base), "}") + "," + field + "}")
	}
	request := egress.ConnLimit{MaxConcurrentConns: 128, NewConnsPerSecond: 7}
	got, err := DecodeNetworkPlan(wire(`"requestedConnLimit":{"maxConcurrentConns":128,"newConnsPerSecond":7}`))
	if err != nil || got.RequestedConnLimit == nil || *got.RequestedConnLimit != request {
		t.Fatalf("requested limit was not preserved before clamping: %+v (%v)", got.RequestedConnLimit, err)
	}
	for _, bad := range []string{
		`"requestedConnLimit":null`,
		`"requestedConnLimit":{}`,
		`"requestedConnLimit":[]`,
		`"requestedConnLimit":{"newConnsPerSecond":7,"newConnsBurst":null}`,
		`"requestedConnLimit":{"newConnsPerSecond":7,"newConnsPerSecond":8}`,
		`"requestedConnLimit":{"newConnsPerSecond":7,"NewConnsBurst":1}`,
		`"requestedConnLimit":{"newConnsPerSecond":7,"unknown":1}`,
		`"requestedConnLimit":{"newConnsPerSecond":-1}`,
		`"requestedConnLimit":{"newConnsPerSecond":10001}`,
		`"requestedConnLimit":{"newConnsBurst":1}`,
		`"requestedConnLimit":{"maxConcurrentConns":15}`,
		`"requestedConnLimit":{"maxConcurrentConns":16},"requestedConnLimit":{"maxConcurrentConns":32}`,
	} {
		if _, err := DecodeNetworkPlan(wire(bad)); err == nil {
			t.Errorf("accepted malformed requested connection limit: %s", bad)
		}
	}
}

func TestNetworkPlanPublicationReplacement(t *testing.T) {
	p := NetworkPlan{Policy: policyCapture(t), PublishedTCP: []uint16{49983, 80, 80},
		PublishedTCPRanges: []egress.PortRange{{65535, 65535}, {1, 3000}, {3000, 65534}}}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeNetworkPlan(raw)
	if err != nil || !slices.Equal(got.PublishedTCP, []uint16{80, 49983}) || !slices.Equal(got.PublishedTCPRanges, []egress.PortRange{{1, 65535}}) {
		t.Fatalf("noncanonical publication %v %v: %v", got.PublishedTCP, got.PublishedTCPRanges, err)
	}
	for _, ports := range [][]uint16{nil, {}} {
		raw, _ := json.Marshal(NetworkPlan{Policy: p.Policy, PublishedTCP: ports})
		got, err := DecodeNetworkPlan(raw)
		if err != nil || (got.PublishedTCP == nil) != (ports == nil) {
			t.Fatalf("lost distinction between preserve and clear: %s: %v", raw, err)
		}
	}
	base, _ := json.Marshal(NetworkPlan{Policy: p.Policy})
	for _, invalid := range []string{`"publishedTCP":[0]`, `"publishedTCP":[65536]`, `"publishedTCPRanges":null`, `"publishedTCPRanges":[[2,1]]`, `"publishedTCPRanges":[[0,80]]`, `"publishedTCPRanges":[[80]]`, `"publishedTCPRanges":[[1,2,3]]`, `"publishedTCPRanges":[[1,65536]]`, `"publishedTCP":[],"publishedTCP":[]`} {
		if _, err := DecodeNetworkPlan([]byte(strings.TrimSuffix(string(base), "}") + "," + invalid + "}")); err == nil {
			t.Fatalf("accepted malformed publication: %s", invalid)
		}
	}
}

func TestNetworkReceiptValidation(t *testing.T) {
	receipt := policyReceipt(t)
	if err := receipt.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*NetworkReceipt){func(r *NetworkReceipt) { r.Version = 0 }, func(r *NetworkReceipt) { r.Birth = "../other" }, func(r *NetworkReceipt) { r.BootID = "bad" }, func(r *NetworkReceipt) { r.CompilerVersion++ }, func(r *NetworkReceipt) { r.NamespaceInode = 0 }, func(r *NetworkReceipt) { r.Generation = 0 }, func(r *NetworkReceipt) { r.Generation = 65536 }, func(r *NetworkReceipt) { r.PlanDigest = "BAD" }} {
		next := receipt
		change(&next)
		if next.Validate() == nil {
			t.Fatal("invalid receipt accepted")
		}
	}
}

func TestAuditObservationScopeAndLossVocabulary(t *testing.T) {
	receipt := policyReceipt(t)
	base := AuditMessage{Version: 1, Kind: "loss", SandboxID: "vm", Birth: receipt.Birth, BootID: receipt.BootID, PolicyDigest: receipt.PolicyDigest, Generation: receipt.Generation, ReceivedAt: time.Now().UTC(), Reason: "decode", Count: 1, LostCountKnown: true}
	read := func(m AuditMessage) error {
		raw, _ := json.Marshal(m)
		stream := AuditStream{scanner: bufio.NewScanner(strings.NewReader(string(raw))), id: "vm", receipt: receipt}
		_, err := stream.Next()
		return err
	}
	if err := read(base); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*AuditMessage){func(m *AuditMessage) { m.Birth = "slot-successor" }, func(m *AuditMessage) { m.PolicyDigest = strings.Repeat("f", 64) }, func(m *AuditMessage) { m.Generation++ }, func(m *AuditMessage) { m.Reason = "unbounded-kernel-text" }, func(m *AuditMessage) { m.Count = 0 }, func(m *AuditMessage) { m.Kind = "unknown-type" }} {
		next := base
		change(&next)
		if read(next) == nil {
			t.Fatal("invalid audit observation accepted")
		}
	}
	unknown := base
	unknown.Reason = "netlink_overrun"
	unknown.LostCountKnown = false
	unknown.Count = 0
	if err := read(unknown); err != nil {
		t.Fatal(err)
	}
	packet := base
	packet.Kind = "packet"
	packet.Reason = ""
	packet.Count = 0
	packet.LostCountKnown = false
	packet.Verdict = "allow"
	packet.Class = "workload"
	packet.RuleID = strings.Repeat("a", 64)
	packet.Packet = &nflog.Packet{Family: 4, Protocol: "tcp", ProtocolNumber: 6, Generation: 1, Rule: 1, SourceIP: netip.MustParseAddr("172.30.0.2"), DestinationIP: netip.MustParseAddr("203.0.113.9"), Ports: &nflog.Ports{Source: 32100, Destination: 443}}
	if err := read(packet); err != nil {
		t.Fatal(err)
	}
	packet.Packet.Generation = 2
	if read(packet) == nil {
		t.Fatal("wrong audit generation")
	}
}

func TestApplyNetworkRejectsInvalidGuestPortsBeforeDispatch(t *testing.T) {
	for message, ports := range map[string][]uint16{
		"invalid published port":   {49983, 0},
		"too many published ports": make([]uint16, egress.MaxRules+1),
	} {
		if _, err := ApplyNetwork(t.Context(), "", "guest", 1, NetworkPlan{}, ports); err == nil || err.Error() != message {
			t.Errorf("ApplyNetwork error = %v, want %q", err, message)
		}
	}
}

func TestAppliedNetworkRequiresSlotBoundGuestConfiguration(t *testing.T) {
	policy := policyCapture(t)
	plan := NetworkPlan{Policy: policy}
	bin := t.TempDir()
	for name, script := range map[string]string{
		"sudo":   "#!/bin/sh\nshift\nexec \"$@\"\n",
		"helper": "#!/bin/sh\ncat >/dev/null\nprintf '%s' \"$GUEST_NETWORK_RESULT\"\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	apply := func(result NetworkResult) error {
		t.Helper()
		data, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("GUEST_NETWORK_RESULT", string(data))
		_, err = ApplyNetwork(context.Background(), filepath.Join(bin, "helper"), "guest", 2, plan, nil)
		return err
	}
	result := NetworkResult{Namespace: "cgvm-2", Tap: "tap0", GuestMAC: "06:00:ac:1e:00:02", Receipt: policyReceipt(t), Guest: GuestNetwork{Slot: 2, PolicyDigest: policy.Digest}}
	if err := apply(result); err != nil {
		t.Fatal(err)
	}
	for index, change := range []func(*GuestNetwork){
		func(g *GuestNetwork) { g.Slot = 1 },
		func(g *GuestNetwork) { g.PolicyDigest = strings.Repeat("a", 64) },
		func(g *GuestNetwork) {
			g.IPv6 = &GuestIPv6{Address: netip.MustParsePrefix("2001:db8:1:2::2/64"), Gateway: netip.MustParseAddr("2001:db8:1:2::1")}
		},
	} {
		t.Run(fmt.Sprint(index), func(t *testing.T) {
			bad := result
			change(&bad.Guest)
			if err := apply(bad); err == nil {
				t.Fatal("unbound guest configuration accepted")
			}
		})
	}
	yes := true
	var err error
	policy, err = egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Allow, IPv6: egress.IPv6{Enabled: true}}, egress.Request{Internet: &yes})
	if err != nil {
		t.Fatal(err)
	}
	plan.Policy = policy
	result.Receipt.PolicyDigest = policy.Digest
	result.Guest = GuestNetwork{Slot: 2, PolicyDigest: policy.Digest, IPv6: &GuestIPv6{Address: netip.MustParsePrefix("2001:db8:1:2::2/64"), Gateway: netip.MustParseAddr("2001:db8:1:2::1")}}
	if err := apply(result); err != nil {
		t.Fatal(err)
	}
	result.Guest.IPv6.Gateway = netip.MustParseAddr("2001:db8:1:3::1")
	if err := apply(result); err == nil {
		t.Fatal("guest default route outside allocated subnet accepted")
	}
}

func TestDecodeNetworkPlanAcceptsDynamicBrokerHosts(t *testing.T) {
	base, err := egress.Resolve(egress.Ceiling{
		Version:    1,
		Mode:       egress.Allow,
		DNSServers: []netip.Addr{netip.MustParseAddr("8.8.8.8")},
	}, egress.Request{
		AllowDomains:   []string{"httpbin.org"},
		NetworkPresent: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	withHosts, err := egress.WithBrokerHosts(base, []string{"httpbin.org"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(NetworkPlan{
		Policy:                withHosts,
		CredentialBrokerPorts: []uint16{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeNetworkPlan(raw)
	if err != nil {
		t.Fatalf("DecodeNetworkPlan rejected dynamic BrokerHosts-only plan: %v", err)
	}
	if len(decoded.CredentialBrokerPorts) != 1 || decoded.CredentialBrokerPorts[0] != 443 {
		t.Fatalf("unexpected decoded broker ports: %v", decoded.CredentialBrokerPorts)
	}
	// Non-broker plan must still reject credentialBrokerPorts.
	badRaw, err := json.Marshal(NetworkPlan{
		Policy:                base,
		CredentialBrokerPorts: []uint16{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeNetworkPlan(badRaw); err == nil {
		t.Fatal("expected DecodeNetworkPlan to reject broker ports when HasBroker() is false")
	}
}
