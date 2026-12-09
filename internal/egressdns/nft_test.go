package egressdns

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"golang.org/x/net/dns/dnsmessage"
)

func TestBuildAtomicElementReplaceScript(t *testing.T) {
	script, err := BuildAtomicElementReplaceScript(NFTTableName, []SetElementUpdate{
		{SetName: "cg_d4_0001", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.20"), Timeout: 750*time.Millisecond + 900*time.Microsecond},
		{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 15 * time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"destroy element inet cellglen_egress cg_d4_0000 { 198.51.100.10 }",
		"add element inet cellglen_egress cg_d4_0000 { 198.51.100.10 timeout 15000ms }",
		"destroy element inet cellglen_egress cg_d4_0001 { 198.51.100.20 }",
		"add element inet cellglen_egress cg_d4_0001 { 198.51.100.20 timeout 750ms }",
		"",
	}, "\n")
	if script != want {
		t.Fatalf("script mismatch:\ngot:\n%s\nwant:\n%s", script, want)
	}
	// Never flushes the whole set.
	if strings.Contains(script, "flush") {
		t.Fatal("selected replacement must never flush untouched elements")
	}

	for _, bad := range [][]SetElementUpdate{
		nil,
		{{SetName: "not_generated", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: time.Second}},
		{{SetName: "cg_d4_0000", Family: "ipv6", Address: netip.MustParseAddr("198.51.100.10"), Timeout: time.Second}},
		{{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 500 * time.Microsecond}},
		{{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: MaxAllowedTTL + time.Second}},
		{
			{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: time.Second},
			{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 2 * time.Second},
		},
	} {
		if _, err := BuildAtomicElementReplaceScript(NFTTableName, bad); err == nil {
			t.Fatalf("accepted invalid update batch: %+v", bad)
		}
	}
	if _, err := BuildAtomicElementReplaceScript("other_table", []SetElementUpdate{
		{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: time.Second},
	}); err == nil {
		t.Fatal("accepted unexpected nft table")
	}
}

func TestVerifyInstalledElementsStrictReadback(t *testing.T) {
	readAt := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	specs := map[string]egress.DomainSetSpec{
		"cg_d4_0000": {Name: "cg_d4_0000", Family: "ipv4", MaxSize: egress.MaxDomainSetElements},
	}
	a1 := netip.MustParseAddr("198.51.100.10")
	a2 := netip.MustParseAddr("198.51.100.11")
	existing := netip.MustParseAddr("198.51.100.99")
	updates := []SetElementUpdate{
		{SetName: "cg_d4_0000", Family: "ipv4", Address: a1, Timeout: 750 * time.Millisecond},
		{SetName: "cg_d4_0000", Family: "ipv4", Address: a2, Timeout: 5 * time.Second},
	}
	allowedExisting := map[string]map[netip.Addr]time.Time{
		"cg_d4_0000": {existing: readAt.Add(20 * time.Second)},
	}

	// Happy path: both new elements + 1 recorded untouched element, subsecond 749ms earliest deadline.
	observed := map[string][]ObservedElement{
		"cg_d4_0000": {
			{SetName: "cg_d4_0000", Family: "ipv4", Address: a1, Timeout: 750 * time.Millisecond, Expiration: 749 * time.Millisecond},
			{SetName: "cg_d4_0000", Family: "ipv4", Address: a2, Timeout: 5 * time.Second, Expiration: 4990 * time.Millisecond},
			{SetName: "cg_d4_0000", Family: "ipv4", Address: existing, Timeout: 30 * time.Second, Expiration: 19 * time.Second},
		},
	}
	earliest, perElem, err := VerifyInstalledElements(readAt, updates, specs, observed, allowedExisting)
	if err != nil {
		t.Fatal(err)
	}
	if !earliest.Equal(readAt.Add(749 * time.Millisecond)) {
		t.Fatalf("earliest=%s, want %s", earliest, readAt.Add(749*time.Millisecond))
	}
	if len(perElem) != 2 {
		t.Fatalf("perElem=%+v", perElem)
	}

	// Missing installed element fails closed.
	missing := map[string][]ObservedElement{
		"cg_d4_0000": {observed["cg_d4_0000"][0]},
	}
	if _, _, err := VerifyInstalledElements(readAt, updates, specs, missing, allowedExisting); !errors.Is(err, ErrMissingKernelElement) {
		t.Fatalf("missing element err=%v, want ErrMissingKernelElement", err)
	}

	// Unrecorded stray element fails closed.
	stray := map[string][]ObservedElement{
		"cg_d4_0000": append(append([]ObservedElement(nil), observed["cg_d4_0000"]...),
			ObservedElement{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.77"), Timeout: time.Second, Expiration: time.Second},
		),
	}
	if _, _, err := VerifyInstalledElements(readAt, updates, specs, stray, allowedExisting); !errors.Is(err, ErrUnrecordedKernelElement) {
		t.Fatalf("stray element err=%v, want ErrUnrecordedKernelElement", err)
	}

	// Overlong installed timeout/expiration fails closed.
	overlong := map[string][]ObservedElement{
		"cg_d4_0000": {
			{SetName: "cg_d4_0000", Family: "ipv4", Address: a1, Timeout: 2 * time.Second, Expiration: 1500 * time.Millisecond},
			observed["cg_d4_0000"][1],
		},
	}
	if _, _, err := VerifyInstalledElements(readAt, updates, specs, overlong, allowedExisting); !errors.Is(err, ErrOverlongKernelElement) {
		t.Fatalf("overlong element err=%v, want ErrOverlongKernelElement", err)
	}

	// Overlong untouched existing element fails closed.
	overlongExisting := map[string][]ObservedElement{
		"cg_d4_0000": {
			observed["cg_d4_0000"][0],
			observed["cg_d4_0000"][1],
			{SetName: "cg_d4_0000", Family: "ipv4", Address: existing, Timeout: 30 * time.Second, Expiration: 25 * time.Second},
		},
	}
	if _, _, err := VerifyInstalledElements(readAt, updates, specs, overlongExisting, allowedExisting); !errors.Is(err, ErrOverlongKernelElement) {
		t.Fatalf("overlong existing err=%v, want ErrOverlongKernelElement", err)
	}

	// Zero kernel expiration fails closed (expired element).
	expired := map[string][]ObservedElement{
		"cg_d4_0000": {
			{SetName: "cg_d4_0000", Family: "ipv4", Address: a1, Timeout: 750 * time.Millisecond, Expiration: 0},
			observed["cg_d4_0000"][1],
		},
	}
	if _, _, err := VerifyInstalledElements(readAt, updates, specs, expired, allowedExisting); !errors.Is(err, ErrMissingKernelElement) {
		t.Fatalf("zero expiration err=%v, want ErrMissingKernelElement", err)
	}

	// HZ=250 jiffy quantization (750ms -> 752ms) and existing tick-phase skew (+4ms)
	// succeed while ConfirmedExpiresAt stays conservatively clamped to requested 750ms!
	quantized := map[string][]ObservedElement{
		"cg_d4_0000": {
			{SetName: "cg_d4_0000", Family: "ipv4", Address: a1, Timeout: 752 * time.Millisecond, Expiration: 752 * time.Millisecond},
			{SetName: "cg_d4_0000", Family: "ipv4", Address: a2, Timeout: 5004 * time.Millisecond, Expiration: 5004 * time.Millisecond},
			{SetName: "cg_d4_0000", Family: "ipv4", Address: existing, Timeout: 30 * time.Second, Expiration: 20*time.Second + 4*time.Millisecond},
		},
	}
	qEarliest, _, err := VerifyInstalledElements(readAt, updates, specs, quantized, allowedExisting)
	if err != nil {
		t.Fatalf("HZ=250 jiffy quantization rejected: %v", err)
	}
	if !qEarliest.Equal(readAt.Add(750 * time.Millisecond)) {
		t.Fatalf("confirmed expiry overstated beyond requested 750ms: got %s", qEarliest.Sub(readAt))
	}
}

func TestForwarderWithNFTLeaseInstallerEndToEnd(t *testing.T) {
	c := egress.Ceiling{
		Version:    egress.SchemaVersion,
		Mode:       egress.Allowlist,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		ProtectedAllow: []egress.Rule{
			{CIDR: netip.MustParsePrefix("10.42.7.8/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{8443, 8443}}},
		},
		Domains: []egress.DomainRule{
			{Domain: "*.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}, {8443, 8443}}},
		},
	}
	captured, err := egress.Resolve(c, egress.Request{Internet: new(true)})
	if err != nil {
		t.Fatal(err)
	}
	dp, err := egress.NewDomainDestinationPolicy(c, captured, nil)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	// Simulated in-memory nft kernel table preserving untouched leases.
	untouchedAddr := netip.MustParseAddr("198.51.100.88")
	kernelSets := map[string][]ObservedElement{
		"cg_d4_0000": {
			{SetName: "cg_d4_0000", Family: "ipv4", Address: untouchedAddr, Timeout: 60 * time.Second, Expiration: 50 * time.Second},
		},
	}
	var lastScript string
	installer, err := NewNFTLeaseInstaller(NFTLeaseInstallerConfig{
		Policy: dp,
		Clock:  clock,
		Existing: func() map[string]map[netip.Addr]time.Time {
			return map[string]map[netip.Addr]time.Time{
				"cg_d4_0000": {untouchedAddr: now.Add(55 * time.Second)},
			}
		},
		RunNFT: func(ctx context.Context, script string) error {
			mu.Lock()
			defer mu.Unlock()
			lastScript = script
			// Apply new selected elements to simulated kernel sets while leaving untouchedAddr intact.
			kernelSets["cg_d4_0000"] = []ObservedElement{
				{SetName: "cg_d4_0000", Family: "ipv4", Address: untouchedAddr, Timeout: 60 * time.Second, Expiration: 50 * time.Second},
				{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 10 * time.Second, Expiration: 9500 * time.Millisecond},
			}
			kernelSets["cg_dp4_0000"] = []ObservedElement{
				{SetName: "cg_dp4_0000", Family: "ipv4", Address: netip.MustParseAddr("10.42.7.8"), Timeout: 10 * time.Second, Expiration: 4200 * time.Millisecond},
			}
			return nil
		},
		ReadSet: func(ctx context.Context, table, setName, family string) ([]ObservedElement, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]ObservedElement(nil), kernelSets[setName]...), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	const upID uint16 = 0x5566
	fwd, err := NewForwarder(Config{
		Policy:    dp,
		Clock:     clock,
		NextID:    func() (uint16, error) { return upID, nil },
		Installer: installer,
		Transport: TransportFunc(func(ctx context.Context, q []byte) ([]byte, error) {
			return makeResponse(t, upID, "api.example.com.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, false,
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 10, ip: "198.51.100.10"},
				rrSpec{name: "api.example.com.", rtype: dnsmessage.TypeA, ttl: 10, ip: "10.42.7.8"},
			), nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := fwd.HandleQuery(context.Background(), makeQuery(t, 0x9999, "api.example.com.", dnsmessage.TypeA, false), false)
	if err != nil {
		t.Fatal(err)
	}
	// Protected IP 10.42.7.8 went ONLY to cg_dp4_0000 (port 8443), public IP went to cg_d4_0000 (443, 8443),
	// and earliest kernel readback (4200ms) clamped the reply TTL to 4s!
	if !strings.Contains(lastScript, "add element inet cellglen_egress cg_dp4_0000 { 10.42.7.8 timeout 10000ms }") ||
		strings.Contains(lastScript, "cg_d4_0000 { 10.42.7.8") {
		t.Fatalf("protected IP routed to wrong set:\n%s", lastScript)
	}
	if res.RCode != dnsmessage.RCodeSuccess || res.ReplyTTLSeconds != 4 {
		t.Fatalf("expected reply TTL 4s from earliest confirmed kernel expiry 4200ms, got res=%+v", res)
	}
}

func TestNFTLeaseInstallerRejectsForgedDestinationsAndMergesDuplicatesDeterministically(t *testing.T) {
	dp := testDomainPolicy(t, false)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	var scripts []string
	installer, err := NewNFTLeaseInstaller(NFTLeaseInstallerConfig{
		Policy: dp,
		Clock:  func() time.Time { return now },
		RunNFT: func(ctx context.Context, script string) error {
			scripts = append(scripts, script)
			return nil
		},
		ReadSet: func(ctx context.Context, table, setName, family string) ([]ObservedElement, error) {
			return []ObservedElement{
				{SetName: setName, Family: family, Address: netip.MustParseAddr("198.51.100.10"), Timeout: 10 * time.Second, Expiration: 10 * time.Second},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Forged leases bypassing Forwarder (metadata, loopback, denyOut, protected IP claiming port 443)
	// MUST be refused inside NFTLeaseInstaller.Install with zero RunNFT calls.
	for _, forged := range []egress.DomainLease{
		{Domain: "api.example.com", Address: netip.MustParseAddr("169.254.169.254"), Rules: []egress.Rule{{CIDR: netip.MustParsePrefix("169.254.169.254/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}, ExpiresAt: now.Add(30 * time.Second)},
		{Domain: "api.example.com", Address: netip.MustParseAddr("127.0.0.1"), Rules: []egress.Rule{{CIDR: netip.MustParsePrefix("127.0.0.1/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}, ExpiresAt: now.Add(30 * time.Second)},
		{Domain: "api.example.com", Address: netip.MustParseAddr("203.0.113.8"), Rules: []egress.Rule{{CIDR: netip.MustParsePrefix("203.0.113.8/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}, ExpiresAt: now.Add(30 * time.Second)},
		{Domain: "api.example.com", Address: netip.MustParseAddr("10.42.7.8"), Rules: []egress.Rule{{CIDR: netip.MustParsePrefix("10.42.7.8/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}, ExpiresAt: now.Add(30 * time.Second)},
	} {
		if _, err := installer.Install(context.Background(), InstallRequest{Domain: forged.Domain, Leases: []egress.DomainLease{forged}}); !errors.Is(err, egress.ErrNotPermitted) {
			t.Fatalf("forged lease %+v bypassed NFTLeaseInstaller: %v", forged, err)
		}
	}
	if len(scripts) != 0 {
		t.Fatalf("forged leases invoked RunNFT %d times", len(scripts))
	}

	// Duplicate (SetName, Address) in different slice orders MUST deterministically pick min timeout (10s).
	addr := netip.MustParseAddr("198.51.100.10")
	rules, err := dp.AuthorizeAddress("api.example.com", addr)
	if err != nil {
		t.Fatal(err)
	}
	shortLease := egress.DomainLease{Domain: "api.example.com", Address: addr, Rules: rules, ExpiresAt: now.Add(10 * time.Second)}
	longLease := egress.DomainLease{Domain: "cdn.example.com", Address: addr, Rules: rules, ExpiresAt: now.Add(30 * time.Second)}
	if _, err := installer.Install(context.Background(), InstallRequest{Domain: "api.example.com", Leases: []egress.DomainLease{longLease, shortLease}}); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.Install(context.Background(), InstallRequest{Domain: "api.example.com", Leases: []egress.DomainLease{shortLease, longLease}}); err != nil {
		t.Fatal(err)
	}
	if len(scripts) != 2 || scripts[0] != scripts[1] || !strings.Contains(scripts[0], "timeout 10000ms") {
		t.Fatalf("duplicate lease merge was order-dependent:\n[0]:\n%s\n[1]:\n%s", scripts[0], scripts[1])
	}
}
