package firecracker

import (
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/egress"
)

func TestJailCredentialBrokerBoundsAndLegacyDigest(t *testing.T) {
	base := policyConfig()
	base.Egress = egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny, CredentialRoutes: []string{"repo"}}
	legacy, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	old, err := DecodeJailConfig(legacy)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(c JailConfig) string {
		t.Helper()
		top, err := c.NetworkTopology(1, []netip.Addr{netip.MustParseAddr("198.51.100.8")})
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := egress.InspectCeiling(c.BoundCeiling(top))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	// SHA-256 of the canonical v0.7.1 bound ceiling, including its legacy
	// route list and two public host/control pins.
	const legacyDigest = "e730cd42cd9fdf90d3874ada27619a9d22935d6bf124afd9c640a61e4c632cf0"
	if got := digest(old); got != legacyDigest {
		t.Fatalf("omitted allowCredentialBroker changed legacy digest to %q", got)
	}

	raw := strings.TrimSuffix(string(legacy), "}") + `,"allowCredentialBroker":false,"credentialBrokerPorts":[8443,443,8443],` +
		`"netBackend":"netlink","nftBackend":"netlink","warmPool":4,"jailerPath":"/opt/jailer","jailerMemoryMerge":true}`
	next, err := DecodeJailConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if next.AllowCredentialBroker == nil || *next.AllowCredentialBroker ||
		!slices.Equal(next.CredentialBrokerPorts, []uint16{443, 8443}) ||
		next.NetBackend != "netlink" || next.NFTBackend != "netlink" ||
		next.WarmPool == nil || *next.WarmPool != 4 || next.JailerPath != "/opt/jailer" || !next.JailerMemoryMerge {
		t.Fatalf("unexpected helper declaration: %+v", next)
	}
	if got := digest(next); got == legacyDigest {
		t.Fatal("an explicit broker opt-out must participate in the digest")
	}
	zero, err := DecodeJailConfig([]byte(strings.TrimSuffix(string(legacy), "}") + `,"warmPool":0}`))
	if err != nil || old.WarmPool != nil || zero.WarmPool == nil || *zero.WarmPool != 0 {
		t.Fatalf("warmPool omission and explicit disable must remain distinct: %+v %v", zero.WarmPool, err)
	}
	for _, field := range []string{`"credentialBrokerPorts":[53]`, `"credentialBrokerPorts":[0]`, `"credentialBrokerPorts":[65536]`, `"credentialBrokerPorts":[null]`, `"nFTBackend":"netlink"`, `"warmPool":-1`} {
		if _, err := DecodeJailConfig([]byte(strings.TrimSuffix(string(legacy), "}") + "," + field + "}")); err == nil {
			t.Errorf("accepted invalid helper setting %s", field)
		}
	}
}

func TestDecodeJailConfigRuntimeSettings(t *testing.T) {
	base := policyConfig()
	base.Egress = egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny}
	decode := func(c JailConfig) error {
		t.Helper()
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		_, err = DecodeJailConfig(raw)
		return err
	}
	for _, size := range []uint32{1, 256, 1024} {
		c := base
		c.MaxDomainSetElements = size
		if err := decode(c); err != nil {
			t.Errorf("valid domain set capacity %d: %v", size, err)
		}
	}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []string{"0", "-1", "1025"} {
		if _, err := DecodeJailConfig([]byte(strings.TrimSuffix(string(raw), "}") + `,"maxDomainSetElements":` + size + "}")); err == nil {
			t.Errorf("accepted invalid domain set capacity %s", size)
		}
	}
	for _, backend := range []string{"", " ", "cli", " NETLink ", "\tCLI\n"} {
		c := base
		c.NetBackend, c.NFTBackend, c.JailerPath = backend, backend, "/usr/local/bin/jailer"
		if err := decode(c); err != nil {
			t.Errorf("valid backend %q: %v", backend, err)
		}
	}
	for _, backend := range []string{"auto", "ip", " nft ", "cli\x00", "Net Link"} {
		c := base
		c.NetBackend = backend
		if decode(c) == nil {
			t.Errorf("accepted netBackend %q", backend)
		}
		c.NetBackend, c.NFTBackend = "", backend
		if decode(c) == nil {
			t.Errorf("accepted nftBackend %q", backend)
		}
	}
	for _, path := range []string{"jailer", "./jailer", "/", "/bin/../jailer", "/opt//jailer", "/bin/jailer/", "/bin/\x00jailer"} {
		c := base
		c.JailerPath = path
		if decode(c) == nil {
			t.Errorf("accepted unsafe jailerPath %q", path)
		}
	}
}

func TestJailConfigVMMOOMScoreAdj(t *testing.T) {
	legacy, err := json.Marshal(policyConfig())
	if err != nil {
		t.Fatal(err)
	}
	decode := func(fields string) (JailConfig, error) {
		return DecodeJailConfig(append(append(slices.Clone(legacy[:len(legacy)-1]), fields...), '}'))
	}
	for _, tc := range []struct {
		name, fields string
		want         int
	}{
		{"omitted", "", 500},
		{"zero", `,"vmmOOMScoreAdj":0`, 0},
		{"explicit default", `,"vmmOOMScoreAdj":500`, 500},
		{"maximum", `,"vmmOOMScoreAdj":1000`, 1000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := decode(tc.fields)
			if err != nil || cfg.EffectiveVMMOOMScoreAdj() != tc.want || (cfg.VMMOOMScoreAdj == nil) != (tc.fields == "") {
				t.Fatalf("decoded score: got %v, effective %d, err %v; want %d", cfg.VMMOOMScoreAdj, cfg.EffectiveVMMOOMScoreAdj(), err, tc.want)
			}
		})
	}
	for _, fields := range []string{
		`,"vmmOOMScoreAdj":null`, `,"vmmOOMScoreAdj":-1`, `,"vmmOOMScoreAdj":1001`,
		`,"vmmOOMScoreAdj":"500"`, `,"vmmOOMScoreAdj":500.5`, `,"vmmOOmScoreAdj":500`,
		`,"vmmOOMScoreAdj":0,"vmmOOMScoreAdj":500`,
	} {
		if _, err := decode(fields); err == nil {
			t.Errorf("accepted invalid OOM score configuration: %s", fields)
		}
	}
}

func jailLimiterJSONPrefix(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(policyConfig())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(raw), "}")
}

func TestDecodeJailConfigRateLimiters(t *testing.T) {
	base := jailLimiterJSONPrefix(t)
	legacy, err := DecodeJailConfig([]byte(base + "}"))
	if err != nil {
		t.Fatal(err)
	}
	if legacy.NetworkRateLimit != nil || legacy.NetworkConnLimit != nil || legacy.DriveRateLimit != nil {
		t.Fatal("legacy config must leave all limiters disabled")
	}

	cfg, err := DecodeJailConfig([]byte(base + `,
		"networkRateLimit":{"rx":{"bytesPerSec":1048576,"burstBytes":1},"tx":{"opsPerSec":100,"opsBurst":4}},
		"networkConnLimit":{"maxConcurrentConns":16,"newConnsPerSecond":25},
		"driveRateLimit":{"bytesPerSec":10485760,"opsPerSec":10}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if n := cfg.NetworkRateLimit; n == nil ||
		n.RX == nil || *n.RX != (TokenBucketLimit{BytesPerSec: 1 << 20, BurstBytes: 1}) ||
		n.TX == nil || *n.TX != (TokenBucketLimit{OpsPerSec: 100, OpsBurst: 4}) {
		t.Fatalf("unexpected network rate limit: %+v", n)
	}
	if b := cfg.DriveRateLimit; b == nil || *b != (TokenBucketLimit{BytesPerSec: 10 << 20, OpsPerSec: 10}) {
		t.Fatalf("unexpected drive rate limit: %+v", b)
	}
	if l := cfg.NetworkConnLimit; l == nil || *l != (egress.ConnLimit{MaxConcurrentConns: 16, NewConnsPerSecond: 25, NewConnsBurst: 50}) {
		t.Fatalf("unexpected normalized connection limit: %+v", l)
	}
}

func TestDecodeJailConfigLimiterObjectsAreStrict(t *testing.T) {
	base := jailLimiterJSONPrefix(t)
	for _, field := range []string{
		`"driveRateLimit":null`,
		`"driveRateLimit":{"opsPerSec":10,"opsPerSec":10}`,
		`"driveRateLimit":{"opsPerSec":10,"burstBytes":null}`,
		`"driveRateLimit":{"opsPerSec":10,"unknown":0}`,
		`"driveRateLimit":{"opsPerSec":10,"fastRefillOps":true}`,
		`"networkRateLimit":{"tx":{"bytesPerSec":1048576,"fastRefillBytes":false}}`,
		`"driveRateLimit":{"opsPerSec":10},"driveRateLimit":{"opsPerSec":10}`,
		`"networkRateLimit":null`,
		`"networkRateLimit":[]`,
		`"networkRateLimit":{}`,
		`"networkRateLimit":{"RX":{"opsPerSec":10}}`,
		`"networkRateLimit":{"rx":{"opsPerSec":10},"rx":{"opsPerSec":10}}`,
		`"networkRateLimit":{"rx":{"opsPerSec":10},"tx":null}`,
		`"networkRateLimit":{"rx":null,"tx":{"opsPerSec":10}}`,
		`"networkRateLimit":{"rx":{"opsPerSec":10,"OpsPerSec":10}}`,
		`"networkRateLimit":{"rx":{"opsPerSec":10,"bytesPerSec":null}}`,
		`"networkRateLimit":{"tx":{"opsPerSec":10,"opsPerSec":10}}`,
		`"networkRateLimit":{"tx":{"opsPerSec":10,"opsBurst":null}}`,
		`"networkConnLimit":null`,
		`"networkConnLimit":{"newConnsPerSecond":1,"newConnsPerSecond":1}`,
		`"networkConnLimit":{"maxConcurrentConns":16,"unknown":0}`,
		`"networkConnLimit":{"newConnsPerSecond":1,"newConnsBurst":null}`,
	} {
		if _, err := DecodeJailConfig([]byte(base + "," + field + "}")); err == nil {
			t.Errorf("accepted invalid limiter declaration %s", field)
		}
	}
}

func TestDecodeJailConfigTokenBucketBounds(t *testing.T) {
	base := jailLimiterJSONPrefix(t)
	for _, tt := range []struct {
		bucket string
		valid  bool
	}{
		{`{"bytesPerSec":1048576,"burstBytes":1,"opsPerSec":10,"opsBurst":1}`, true},
		{`{"bytesPerSec":107374182400,"burstBytes":1073741824,"opsPerSec":10000000,"opsBurst":1000000}`, true},
		{`{"bytesPerSec":1048576,"burstBytes":0,"opsPerSec":0}`, true},
		{`{"bytesPerSec":0,"opsPerSec":10,"opsBurst":0}`, true},
		{`{}`, false},
		{`{"bytesPerSec":0,"burstBytes":0,"opsPerSec":0,"opsBurst":0}`, false},
		{`{"bytesPerSec":1048575}`, false},
		{`{"bytesPerSec":107374182401}`, false},
		{`{"bytesPerSec":1048576,"burstBytes":1073741825}`, false},
		{`{"opsPerSec":10,"burstBytes":1}`, false},
		{`{"opsPerSec":9}`, false},
		{`{"opsPerSec":10000001}`, false},
		{`{"opsPerSec":10,"opsBurst":1000001}`, false},
		{`{"bytesPerSec":1048576,"opsBurst":1}`, false},
		{`{"opsPerSec":-10}`, false},
		{`{"opsPerSec":10.5}`, false},
		{`{"opsPerSec":"10"}`, false},
		{`{"bytesPerSec":18446744073709551616}`, false},
	} {
		for _, field := range []string{
			`"driveRateLimit":` + tt.bucket,
			`"networkRateLimit":{"rx":` + tt.bucket + `}`,
			`"networkRateLimit":{"tx":` + tt.bucket + `}`,
		} {
			if _, err := DecodeJailConfig([]byte(base + "," + field + "}")); (err == nil) != tt.valid {
				t.Errorf("valid=%t for %s: %v", tt.valid, field, err)
			}
		}
	}
}

func TestDecodeJailConfigConnLimitBounds(t *testing.T) {
	base := jailLimiterJSONPrefix(t)
	for _, tt := range []struct {
		value string
		want  *egress.ConnLimit
	}{
		{`{"maxConcurrentConns":16}`, &egress.ConnLimit{MaxConcurrentConns: 16}},
		{`{"maxConcurrentConns":65535,"newConnsPerSecond":0}`, &egress.ConnLimit{MaxConcurrentConns: 65535}},
		{`{"newConnsPerSecond":1}`, &egress.ConnLimit{NewConnsPerSecond: 1, NewConnsBurst: 32}},
		{`{"newConnsPerSecond":20,"newConnsBurst":0}`, &egress.ConnLimit{NewConnsPerSecond: 20, NewConnsBurst: 40}},
		{`{"newConnsPerSecond":10000}`, &egress.ConnLimit{NewConnsPerSecond: 10000, NewConnsBurst: 20000}},
		{`{"newConnsPerSecond":20,"newConnsBurst":1}`, &egress.ConnLimit{NewConnsPerSecond: 20, NewConnsBurst: 1}},
		{`{"newConnsPerSecond":20,"newConnsBurst":20000}`, &egress.ConnLimit{NewConnsPerSecond: 20, NewConnsBurst: 20000}},
		{`{}`, nil},
		{`{"maxConcurrentConns":0,"newConnsPerSecond":0,"newConnsBurst":0}`, nil},
		{`{"maxConcurrentConns":15}`, nil},
		{`{"maxConcurrentConns":65536}`, nil},
		{`{"newConnsPerSecond":-1}`, nil},
		{`{"newConnsPerSecond":10001}`, nil},
		{`{"newConnsPerSecond":1,"newConnsBurst":20001}`, nil},
		{`{"maxConcurrentConns":16,"newConnsBurst":1}`, nil},
	} {
		cfg, err := DecodeJailConfig([]byte(base + `,"networkConnLimit":` + tt.value + "}"))
		if tt.want == nil {
			if err == nil {
				t.Errorf("accepted invalid networkConnLimit %s", tt.value)
			}
			continue
		}
		if err != nil || cfg.NetworkConnLimit == nil || *cfg.NetworkConnLimit != *tt.want {
			t.Errorf("networkConnLimit %s: got %+v (%v), want %+v", tt.value, cfg.NetworkConnLimit, err, tt.want)
		}
	}
}

func TestJailControlInventory(t *testing.T) {
	c := policyConfig()
	c.ControlAddresses = nil
	p4 := netip.MustParsePrefix("198.51.100.0/24")
	p6 := netip.MustParsePrefix("2001:db8:1234::/48")
	c.ControlCIDRs = []netip.Prefix{p6, p4, p4}
	decode := func(c JailConfig) (JailConfig, error) {
		t.Helper()
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return DecodeJailConfig(raw)
	}
	got, err := decode(c)
	if err != nil || !slices.Equal(got.ControlCIDRs, []netip.Prefix{p4, p6}) || len(got.ControlAddresses) != 0 {
		t.Fatalf("CIDRs alone: %+v %v", got, err)
	}
	c.ControlAddresses = []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.8"), netip.MustParseAddr("192.0.2.8")}
	got, err = decode(c)
	if err != nil || !slices.Equal(got.ControlAddresses, []netip.Addr{netip.MustParseAddr("192.0.2.8")}) || len(got.ControlCIDRs) != 2 {
		t.Fatalf("mixed inventory: %+v %v", got, err)
	}
	c.ControlAddresses = nil
	c.ControlCIDRs = nil
	if _, err := decode(c); err == nil {
		t.Fatal("empty inventory admitted")
	}
	for i := range 256 {
		c.ControlAddresses = append(c.ControlAddresses, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
	}
	for i := range 64 {
		c.ControlCIDRs = append(c.ControlCIDRs, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16))
	}
	if _, err := decode(c); err != nil {
		t.Fatalf("maximum inventory: %v", err)
	}
	tooMany := c
	tooMany.ControlAddresses = append(tooMany.ControlAddresses, c.ControlAddresses[0])
	if _, err := decode(tooMany); err == nil {
		t.Fatal("more than 256 addresses accepted before deduplication")
	}
	c.ControlCIDRs = append(c.ControlCIDRs, c.ControlCIDRs[0])
	if _, err := decode(c); err == nil {
		t.Fatal("more than 64 prefixes accepted before deduplication")
	}
}

func TestBoundCeilingKeepsSlotIsolationWithCompactedControlInventory(t *testing.T) {
	c := policyConfig()
	c.ControlAddresses = nil
	for i := range 256 {
		c.ControlAddresses = append(c.ControlAddresses, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
	}
	// This adjacent control network can merge with the veth reservation for
	// ceiling identity, but cannot become part of the slot exclusion.
	c.ControlCIDRs = []netip.Prefix{netip.MustParsePrefix("10.201.0.0/16")}
	c.Egress = egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Allowlist}
	c.Egress.ProtectedAllow = []egress.Rule{{CIDR: netip.MustParsePrefix("10.0.0.0/8"), Protocol: egress.TCP, Ports: []egress.PortRange{{8080, 8080}}}}
	hosts := []netip.Addr{netip.MustParseAddr("198.51.100.1")}
	historical := c.Egress
	historical.Protected = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.1/32")}
	previous, _, err := egress.InspectCeiling(historical)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{1, c.Slots} {
		top, err := c.NetworkTopology(index, hosts)
		if err != nil {
			t.Fatal(err)
		}
		bound := c.BoundCeiling(top)
		captured, err := egress.Resolve(bound, egress.Request{Internet: new(true)})
		if err != nil {
			t.Fatal(err)
		}
		if captured.CeilingDigest != previous {
			t.Fatal("same node ceiling changed identity")
		}
		for _, addr := range []string{"10.20.30.40", "10.201.0.1"} {
			if !egress.EffectiveAllowsIP(captured.Effective, netip.MustParseAddr(addr), egress.TCP, 8080) {
				t.Fatalf("slot exclusion broadened to cover %s", addr)
			}
		}
		if egress.EffectiveAllowsIP(captured.Effective, netip.MustParseAddr("10.200.1.2"), egress.TCP, 8080) {
			t.Fatal("slot protection was lost when compacting the ceiling identity")
		}
		if _, err := egress.Compile(c.Egress, captured, top); err != nil {
			t.Fatalf("independent compiler disagreed with bound ceiling: %v", err)
		}
	}
}

func TestJailRejectsDerivedGrantExpansionBeforePublication(t *testing.T) {
	c := policyConfig()
	c.NetworkIPv6 = &RoutedIPv6{GuestPrefix: netip.MustParsePrefix("2001:db8:100::/48"), UplinkPrefix: netip.MustParsePrefix("2001:db8:200::/112")}
	c.Egress = egress.Ceiling{Version: 1, Mode: egress.Allow, IPv6: egress.IPv6{Enabled: true}}
	// Widely separated singletons split a broad IPv6 grant into more rules
	// than can be represented, despite fitting every raw inventory limit.
	for i := range 24 {
		c.ControlAddresses = append(c.ControlAddresses, netip.AddrFrom16([16]byte{0x26, byte(i), 15: 1}))
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeJailConfig(data); !errors.Is(err, egress.ErrExpansion) {
		t.Fatalf("uncompilable control inventory accepted: %v", err)
	}
}

func TestJailControlInventoryRequiresNumericCanonicalDestinations(t *testing.T) {
	c := policyConfig()
	c.ControlCIDRs = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	reject := func(from, to string) {
		t.Helper()
		if _, err := DecodeJailConfig([]byte(strings.Replace(string(data), from, to, 1))); err == nil {
			t.Fatalf("accepted %q", to)
		}
	}
	for _, bad := range []string{"controller.example", "127.0.0.1:123", "224.0.0.1", "::ffff:224.0.0.1", "0.0.0.0", "::", "fe80::1%eth0", ""} {
		reject("192.0.2.254", bad)
	}
	for _, bad := range []string{"controller.example/24", "198.51.100.1/24", "2001:db8::1/64", "198.51.100.0", "0.0.0.0/0", "::/0", "0.0.0.0/8", "::/16", "10.0.0.0/7", "2000::/15", "::ffff:10.0.0.0/104", "ff00::/16", "224.1.0.0/16", "2001:db8::%eth0/64", ""} {
		reject("198.51.100.0/24", bad)
	}
	reject(`"controlCIDRs":`, `"controlCIDRs":[],"controlCIDRs":`)
	reject(`"controlCIDRs":`, `"controlCidrs":`)
}

// A UID is a VMM identity only inside (base, base+slots]; slot 0 and the base
// itself are never issued, so the boundary cannot alias another account.
func TestJailConfigUIDRangeBoundaries(t *testing.T) {
	c := JailConfig{UIDBase: 2000000, Slots: 4}
	for _, slot := range []int{0, 5, -1} {
		if _, err := c.VMMUID(slot); err == nil {
			t.Fatalf("slot %d issued a VMM UID", slot)
		}
	}
	for slot := 1; slot <= 4; slot++ {
		uid, err := c.VMMUID(slot)
		if err != nil || uid != 2000000+slot || !c.Owns(uint32(uid)) {
			t.Fatalf("slot %d: uid %d err %v", slot, uid, err)
		}
	}
	for _, uid := range []uint32{2000000, 2000005, 0, uint32(os.Getuid())} {
		if c.Owns(uid) {
			t.Fatalf("uid %d accepted outside the jail range", uid)
		}
	}
}

// The node agent can write files it owns; a config it could edit would let it
// pick any UID (including root-adjacent ranges) for the helper to drop into.
func TestJailConfigRefusesNonRootOrWritableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vmm-helper.json")
	if err := os.WriteFile(path, []byte(`{"uidBase":2000000,"slots":4,"nodeUID":1004,"home":"/var/lib/node","firecracker":"/opt/firecracker","kernel":"/opt/kernel","cgroupRoot":"/sys/fs/cgroup/node","stateDir":"/var/lib/vmm","maxCaptureMiB":1024,"controlAddresses":["192.0.2.254"]}`), 0644); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 {
		if _, err := LoadJailConfig(path); err == nil {
			t.Fatal("accepted a config owned by the unprivileged caller")
		}
		return
	}
	if _, err := LoadJailConfig(path); err != nil {
		t.Fatalf("root-owned 0644 config refused: %v", err)
	}
	complete, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(complete, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "maxCaptureMiB")
	missing, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, missing, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadJailConfig(path); err == nil {
		t.Fatal("accepted missing maxCaptureMiB")
	}
	if err = os.WriteFile(path, complete, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadJailConfig(path); err == nil {
		t.Fatal("accepted a world-writable config")
	}
}

func TestJailConfigRefusesLowOrOverflowingRange(t *testing.T) {
	for _, c := range []JailConfig{{UIDBase: 1000, Slots: 4}, {UIDBase: 2147483000, Slots: 32767}, {UIDBase: 2000000, Slots: 0}, {UIDBase: 2000000, Slots: 32768}} {
		if c.validRange() {
			t.Fatalf("accepted %+v", c)
		}
	}
	if !(JailConfig{UIDBase: 2000000, Slots: 256}).validRange() {
		t.Fatal("refused the documented range")
	}
}

func TestJailConfigRequiresCompleteAuthority(t *testing.T) {
	good := policyConfig()
	if !good.validPaths() {
		t.Fatal("valid authority rejected")
	}
	for _, mutate := range []func(*JailConfig){
		func(c *JailConfig) { c.NodeUID = 0 },
		func(c *JailConfig) { c.NodeUID = 2000001 },
		func(c *JailConfig) { c.Home = "/" },
		func(c *JailConfig) { c.Firecracker = "firecracker" },
		func(c *JailConfig) { c.Kernel = "/opt/../kernel" },
		func(c *JailConfig) { c.CgroupRoot = "" },
		func(c *JailConfig) { c.StateDir = "state" },
	} {
		c := good
		mutate(&c)
		if c.validPaths() {
			t.Fatalf("accepted incomplete authority %+v", c)
		}
	}
}

func TestJailConfigRequiresBoundedCaptureLimit(t *testing.T) {
	for _, value := range []int64{0, -1, math.MaxInt64/(1<<20) + 1} {
		if _, err := (JailConfig{MaxCaptureMiB: value}).CaptureLimitBytes(); err == nil {
			t.Fatalf("invalid maxCaptureMiB=%d accepted", value)
		}
	}
	if n, err := (JailConfig{MaxCaptureMiB: 1024}).CaptureLimitBytes(); err != nil || n != 1<<30 {
		t.Fatalf("capture limit: %d %v", n, err)
	}
}
