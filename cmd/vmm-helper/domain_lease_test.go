package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
)

func testDomainSlotState(t *testing.T) (state, *egress.DomainDestinationPolicy) {
	t.Helper()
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
	req := egress.Request{
		Internet: new(true),
		DenyOut:  []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	}
	cap, err := egress.Resolve(c, req)
	if err != nil {
		t.Fatal(err)
	}
	top := egress.Topology{
		Guest4:              netip.MustParseAddr("172.30.0.2"),
		Gateway4:            netip.MustParseAddr("172.30.0.1"),
		HostAddresses:       []netip.Addr{netip.MustParseAddr("10.200.0.2")},
		SlotNetworks:        []netip.Prefix{netip.MustParsePrefix("172.30.0.0/30"), netip.MustParsePrefix("10.200.0.0/16")},
		Generation:          1,
		LogGroup:            42,
		DenyEventsPerSecond: 100,
	}
	dp, err := egress.NewDomainDestinationPolicyForTopology(c, cap, top)
	if err != nil {
		t.Fatal(err)
	}
	return state{ID: "dom-vm", Index: 1, Policy: &cap}, dp
}

func makeLease(t *testing.T, dp *egress.DomainDestinationPolicy, name, ip string, exp time.Time) egress.DomainLease {
	t.Helper()
	addr := netip.MustParseAddr(ip)
	rules, err := dp.AuthorizeAddress(name, addr)
	if err != nil {
		t.Fatal(err)
	}
	return egress.DomainLease{Domain: name, Address: addr, Rules: rules, ExpiresAt: exp}
}

func TestDomainLeaseWALSelectedReplaceAndRecoveryFencing(t *testing.T) {
	slot, dp := testDomainSlotState(t)

	var mu sync.Mutex
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	var diskState state
	var savedHistory []state
	type kernelRec struct {
		timeout time.Duration
		expiry  time.Time
	}
	kernel := map[string]map[netip.Addr]kernelRec{
		"cg_d4_0000":  {},
		"cg_dp4_0000": {},
	}
	var nftCalls int
	var lastScript string
	var nftErr error
	var saveErr error

	deps := domainLeaseDeps{
		clock:         clock,
		opID:          func() string { return "op-fixed" },
		runNFTTimeout: 2 * time.Second,
		saveState: func(s state) error {
			mu.Lock()
			defer mu.Unlock()
			if saveErr != nil {
				return saveErr
			}
			raw, err := json.Marshal(s)
			if err != nil {
				return err
			}
			var cp state
			if err := json.Unmarshal(raw, &cp); err != nil {
				return err
			}
			diskState = cp
			savedHistory = append(savedHistory, cp)
			return nil
		},
		runNFT: func(ctx context.Context, script string) error {
			mu.Lock()
			defer mu.Unlock()
			nftCalls++
			lastScript = script
			if diskState.DomainLeases == nil || diskState.DomainLeases.Pending == nil {
				t.Error("runNFT invoked before Pending intent was persisted")
			}
			if nftErr != nil {
				return nftErr
			}
			for line := range strings.SplitSeq(strings.TrimSpace(script), "\n") {
				fields := strings.Fields(line)
				if len(fields) < 7 {
					continue
				}
				setName := fields[4]
				addr := netip.MustParseAddr(fields[6])
				if fields[0] == "destroy" {
					delete(kernel[setName], addr)
				} else if fields[0] == "add" {
					d, err := time.ParseDuration(fields[8])
					if err != nil {
						return err
					}
					kernel[setName][addr] = kernelRec{timeout: d, expiry: now.Add(d)}
				}
			}
			return nil
		},
		readSet: func(ctx context.Context, table, setName, family string) ([]egressdns.ObservedElement, error) {
			mu.Lock()
			defer mu.Unlock()
			var out []egressdns.ObservedElement
			for addr, rec := range kernel[setName] {
				rem := rec.expiry.Sub(now)
				if rem <= 0 {
					continue
				}
				out = append(out, egressdns.ObservedElement{
					SetName:    setName,
					Family:     family,
					Address:    addr,
					Timeout:    rec.timeout,
					Expiration: rem,
				})
			}
			return out, nil
		},
	}

	// 1. Pre-effect saveState failure does NOT run nft and leaves no Pending in memory.
	saveErr = errors.New("disk full")
	if _, err := applySlotDomainLeases(context.Background(), &slot, dp, egressdns.InstallRequest{
		Domain: "api.example.com",
		Leases: []egress.DomainLease{makeLease(t, dp, "api.example.com", "198.51.100.10", now.Add(30*time.Second))},
	}, deps); err == nil {
		t.Fatal("expected pre-effect save error")
	}
	if nftCalls != 0 || slot.DomainLeases != nil {
		t.Fatalf("pre-effect save failure leaked nftCalls=%d journal=%+v", nftCalls, slot.DomainLeases)
	}
	saveErr = nil

	// 2. First normal lease install: 198.51.100.10 for 30s.
	receipt1, err := applySlotDomainLeases(context.Background(), &slot, dp, egressdns.InstallRequest{
		Domain: "api.example.com",
		Leases: []egress.DomainLease{makeLease(t, dp, "api.example.com", "198.51.100.10", now.Add(30*time.Second))},
	}, deps)
	if err != nil {
		t.Fatal(err)
	}
	if !receipt1.ConfirmedExpiresAt.Equal(now.Add(30*time.Second)) || slot.DomainLeases.Pending != nil || len(slot.DomainLeases.Committed) != 1 {
		t.Fatalf("unexpected first commit: receipt=%+v journal=%+v", receipt1, slot.DomainLeases)
	}
	if len(savedHistory) != 2 || savedHistory[0].DomainLeases.Pending == nil || savedHistory[1].DomainLeases.Pending != nil {
		t.Fatalf("unexpected WAL save history: %d", len(savedHistory))
	}

	// 3. Second lease install for .20 (5s): selected replacement MUST NOT touch .10!
	advance(2 * time.Second)
	_, err = applySlotDomainLeases(context.Background(), &slot, dp, egressdns.InstallRequest{
		Domain: "cdn.example.com",
		Leases: []egress.DomainLease{makeLease(t, dp, "cdn.example.com", "198.51.100.20", now.Add(5*time.Second))},
	}, deps)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(lastScript, "198.51.100.10") || !strings.Contains(lastScript, "198.51.100.20") {
		t.Fatalf("selected replacement touched existing lease:\n%s", lastScript)
	}
	if len(slot.DomainLeases.Committed) != 2 {
		t.Fatalf("expected 2 committed leases, got %+v", slot.DomainLeases.Committed)
	}
	if rem10 := kernel["cg_d4_0000"][netip.MustParseAddr("198.51.100.10")].expiry.Sub(now); rem10 != 28*time.Second {
		t.Fatalf("untouched lease was shortened: remaining=%s", rem10)
	}

	// 4. Lost reply on third lease (.30, 10s with 2s runWindow -> Pending.MaxDeadline = now+12s):
	nftErr = errors.New("lost reply")
	callsBefore := nftCalls
	if _, err := applySlotDomainLeases(context.Background(), &slot, dp, egressdns.InstallRequest{
		Domain: "edge.example.com",
		Leases: []egress.DomainLease{makeLease(t, dp, "edge.example.com", "198.51.100.30", now.Add(10*time.Second))},
	}, deps); err == nil {
		t.Fatal("expected lost reply error")
	}
	if nftCalls != callsBefore+1 || slot.DomainLeases.Pending == nil || diskState.DomainLeases.Pending == nil {
		t.Fatal("lost reply did not retain Pending intent on disk")
	}
	// Simulate kernel actually applying .30 after 150ms latency, lingering until now+12.5s.
	kernel["cg_d4_0000"][netip.MustParseAddr("198.51.100.30")] = kernelRec{timeout: 10 * time.Second, expiry: now.Add(12500 * time.Millisecond)}
	nftErr = nil

	// 4a. Before Pending.MaxDeadline (+5s): fenced without calling nft.
	advance(5 * time.Second)
	callsBefore = nftCalls
	if _, err := applySlotDomainLeases(context.Background(), &slot, dp, egressdns.InstallRequest{
		Domain: "next.example.com",
		Leases: []egress.DomainLease{makeLease(t, dp, "next.example.com", "198.51.100.40", now.Add(10*time.Second))},
	}, deps); !errors.Is(err, errDomainLeasePendingFenced) {
		t.Fatalf("expected fence before deadline, got %v", err)
	}
	if nftCalls != callsBefore || slot.DomainLeases.Pending == nil {
		t.Fatal("fenced update ran nft or cleared Pending prematurely")
	}

	// 4b. Past Pending.MaxDeadline+jiffy (+7.1s -> total +12.1s > 12.02s), while .30 is STILL present:
	//     MUST stay fenced because exact native absence is not observed!
	advance(7100 * time.Millisecond)
	if _, err := applySlotDomainLeases(context.Background(), &slot, dp, egressdns.InstallRequest{
		Domain: "next.example.com",
		Leases: []egress.DomainLease{makeLease(t, dp, "next.example.com", "198.51.100.40", now.Add(10*time.Second))},
	}, deps); !errors.Is(err, errDomainLeasePendingFenced) {
		t.Fatalf("expected fence while pending entry still present, got %v", err)
	}
	if nftCalls != callsBefore || slot.DomainLeases.Pending == nil {
		t.Fatal("update bypassed exact-absence check")
	}

	// 4c. After .30 expires from kernel (+1s -> total +13.1s; untouched .10 still live with 14.9s left):
	advance(1 * time.Second)
	receipt4, err := applySlotDomainLeases(context.Background(), &slot, dp, egressdns.InstallRequest{
		Domain: "next.example.com",
		Leases: []egress.DomainLease{makeLease(t, dp, "next.example.com", "198.51.100.40", now.Add(10*time.Second))},
	}, deps)
	if err != nil {
		t.Fatalf("recovery after deadline + absence failed: %v", err)
	}
	if slot.DomainLeases.Pending != nil || receipt4.ConfirmedExpiresAt.IsZero() {
		t.Fatalf("recovered state still pending: %+v", slot.DomainLeases)
	}
	var gotAddrs []string
	for _, c := range slot.DomainLeases.Committed {
		gotAddrs = append(gotAddrs, c.Address.String())
	}
	if !slices.Equal(gotAddrs, []string{"198.51.100.10", "198.51.100.40"}) {
		t.Fatalf("unexpected committed leases after recovery: %v", gotAddrs)
	}

	// 5. Post-commit saveState failure MUST retain Pending in both disk and in-memory state.
	saveCalls := 0
	failSecondSave := deps
	failSecondSave.saveState = func(s state) error {
		saveCalls++
		if saveCalls == 2 {
			return errors.New("post-commit disk failure")
		}
		return deps.saveState(s)
	}
	if _, err := applySlotDomainLeases(context.Background(), &slot, dp, egressdns.InstallRequest{
		Domain: "postfail.example.com",
		Leases: []egress.DomainLease{makeLease(t, dp, "postfail.example.com", "198.51.100.50", now.Add(10*time.Second))},
	}, failSecondSave); err == nil {
		t.Fatal("expected post-commit save failure")
	}
	if slot.DomainLeases.Pending == nil || diskState.DomainLeases.Pending == nil {
		t.Fatal("post-commit save failure dropped Pending custody")
	}
}

func TestDomainLeaseRejectsForgedDestinationsAndDeterministicDuplicates(t *testing.T) {
	slot, dp := testDomainSlotState(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	var saves, nftCalls int
	var scripts []string
	deps := domainLeaseDeps{
		clock:     func() time.Time { return now },
		saveState: func(state) error { saves++; return nil },
		runNFT: func(ctx context.Context, script string) error {
			nftCalls++
			scripts = append(scripts, script)
			return nil
		},
		readSet: func(ctx context.Context, table, setName, family string) ([]egressdns.ObservedElement, error) {
			return []egressdns.ObservedElement{
				{SetName: setName, Family: family, Address: netip.MustParseAddr("198.51.100.10"), Timeout: 10 * time.Second, Expiration: 10 * time.Second},
			}, nil
		},
	}

	// Forged destinations (metadata, loopback, slot gateway 172.30.0.1, denyOut 203.0.113.8,
	// protected IP claiming ungranted port 443) and nil/mismatched policy MUST all fail closed
	// with zero WAL writes and zero nft calls.
	for _, forged := range []egress.DomainLease{
		{Domain: "api.example.com", Address: netip.MustParseAddr("169.254.169.254"), Rules: []egress.Rule{{CIDR: netip.MustParsePrefix("169.254.169.254/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}, ExpiresAt: now.Add(30 * time.Second)},
		{Domain: "api.example.com", Address: netip.MustParseAddr("127.0.0.1"), Rules: []egress.Rule{{CIDR: netip.MustParsePrefix("127.0.0.1/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}, ExpiresAt: now.Add(30 * time.Second)},
		{Domain: "api.example.com", Address: netip.MustParseAddr("172.30.0.1"), Rules: []egress.Rule{{CIDR: netip.MustParsePrefix("172.30.0.1/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}, ExpiresAt: now.Add(30 * time.Second)},
		{Domain: "api.example.com", Address: netip.MustParseAddr("203.0.113.8"), Rules: []egress.Rule{{CIDR: netip.MustParsePrefix("203.0.113.8/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}, ExpiresAt: now.Add(30 * time.Second)},
		{Domain: "api.example.com", Address: netip.MustParseAddr("10.42.7.8"), Rules: []egress.Rule{{CIDR: netip.MustParsePrefix("10.42.7.8/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}, ExpiresAt: now.Add(30 * time.Second)},
	} {
		if _, err := applySlotDomainLeases(context.Background(), &slot, dp, egressdns.InstallRequest{
			Domain: forged.Domain,
			Leases: []egress.DomainLease{forged},
		}, deps); !errors.Is(err, egress.ErrNotPermitted) {
			t.Fatalf("forged lease %+v bypassed helper authorization: %v", forged, err)
		}
	}
	if _, err := applySlotDomainLeases(context.Background(), &slot, nil, egressdns.InstallRequest{
		Domain: "api.example.com",
		Leases: []egress.DomainLease{makeLease(t, dp, "api.example.com", "198.51.100.10", now.Add(10*time.Second))},
	}, deps); err == nil {
		t.Fatal("nil DomainDestinationPolicy accepted")
	}
	if saves != 0 || nftCalls != 0 {
		t.Fatalf("rejected leases wrote WAL (%d) or ran nft (%d)", saves, nftCalls)
	}

	// Duplicate (SetName, Address) in different slice orders deterministically picks min timeout (10s).
	shortLease := makeLease(t, dp, "api.example.com", "198.51.100.10", now.Add(10*time.Second))
	longLease := makeLease(t, dp, "cdn.example.com", "198.51.100.10", now.Add(30*time.Second))

	slotA, _ := testDomainSlotState(t)
	if _, err := applySlotDomainLeases(context.Background(), &slotA, dp, egressdns.InstallRequest{
		Domain: "api.example.com",
		Leases: []egress.DomainLease{longLease, shortLease},
	}, deps); err != nil {
		t.Fatal(err)
	}
	slotB, _ := testDomainSlotState(t)
	if _, err := applySlotDomainLeases(context.Background(), &slotB, dp, egressdns.InstallRequest{
		Domain: "api.example.com",
		Leases: []egress.DomainLease{shortLease, longLease},
	}, deps); err != nil {
		t.Fatal(err)
	}
	if len(scripts) != 2 || scripts[0] != scripts[1] || !strings.Contains(scripts[0], "timeout 10000ms") {
		t.Fatalf("duplicate merge was order-dependent:\n[0]:\n%s\n[1]:\n%s", scripts[0], scripts[1])
	}
}

func TestDomainLeaseRealClockLatencyAndJiffyPhaseTolerance(t *testing.T) {
	slot, dp := testDomainSlotState(t)

	var mu sync.Mutex
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	// 1. Advancing clock during saveState (+15ms) and runNFT (+120ms) followed by lost reply:
	//    Kernel starts 10s countdown at t0+135ms -> kernel expiry is t0+10135ms!
	//    Pending WAL includes bounded runWindow (2s), so static digest validation at t0+1s PASSES
	//    while tampered 11s timeout FAILS closed.
	var kernelExpiry time.Time
	deps := domainLeaseDeps{
		clock:         clock,
		runNFTTimeout: 2 * time.Second,
		saveState: func(state) error {
			advance(15 * time.Millisecond)
			return nil
		},
		runNFT: func(ctx context.Context, script string) error {
			advance(120 * time.Millisecond)
			kernelExpiry = clock().Add(10 * time.Second) // t0 + 10135ms
			return errors.New("lost reply after kernel install")
		},
		readSet: func(context.Context, string, string, string) ([]egressdns.ObservedElement, error) {
			return nil, nil
		},
	}
	if _, err := applySlotDomainLeases(context.Background(), &slot, dp, egressdns.InstallRequest{
		Domain: "api.example.com",
		Leases: []egress.DomainLease{makeLease(t, dp, "api.example.com", "198.51.100.10", clock().Add(10*time.Second))},
	}, deps); err == nil {
		t.Fatal("expected lost reply error")
	}

	emptyTableJSON := `{"nftables":[{"metainfo":{"version":"1.0.9"}},{"table":{"family":"inet","name":"cellglen_egress","handle":1}},{"set":{"family":"inet","name":"cg_d4_0000","table":"cellglen_egress","type":"ipv4_addr","handle":3,"flags":["timeout"],"size":32}},{"set":{"family":"inet","name":"cg_dp4_0000","table":"cellglen_egress","type":"ipv4_addr","handle":4,"flags":["timeout"],"size":32}}]}`
	pendingTableJSON := `{"nftables":[{"metainfo":{"version":"1.0.9"}},{"table":{"family":"inet","name":"cellglen_egress","handle":1}},{"set":{"family":"inet","name":"cg_d4_0000","table":"cellglen_egress","type":"ipv4_addr","handle":3,"flags":["timeout"],"size":32,"elem":[{"elem":{"val":"198.51.100.10","timeout":10,"expires":9}}]}},{"set":{"family":"inet","name":"cg_dp4_0000","table":"cellglen_egress","type":"ipv4_addr","handle":4,"flags":["timeout"],"size":32}}]}`

	advance(1 * time.Second)
	legitPendingReader := func(ctx context.Context, table, setName, family string) ([]egressdns.ObservedElement, error) {
		if setName == "cg_d4_0000" {
			return []egressdns.ObservedElement{
				{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 10 * time.Second, Expiration: kernelExpiry.Sub(clock())},
			}, nil
		}
		return nil, nil
	}
	base, err := canonicalEgressTableNFT([]byte(emptyTableJSON), state{ID: "dom-vm", Index: 1, Policy: slot.Policy}, func(context.Context, string, string, string) ([]egressdns.ObservedElement, error) { return nil, nil }, clock)
	if err != nil {
		t.Fatal(err)
	}
	got, err := canonicalEgressTableNFT([]byte(pendingTableJSON), slot, legitPendingReader, clock)
	if err != nil || string(got) != string(base) {
		t.Fatalf("legitimate pending lease with 135ms runNFT latency failed digest check: err=%v", err)
	}
	// Tampering pending element timeout from 10s -> 11s MUST fail closed even within runWindow!
	tamperedPendingTimeout := func(ctx context.Context, table, setName, family string) ([]egressdns.ObservedElement, error) {
		if setName == "cg_d4_0000" {
			return []egressdns.ObservedElement{
				{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 11 * time.Second, Expiration: 9500 * time.Millisecond},
			}, nil
		}
		return nil, nil
	}
	if _, err := canonicalEgressTableNFT([]byte(pendingTableJSON), slot, tamperedPendingTimeout, clock); err == nil {
		t.Fatal("tampered pending element timeout (11s > 10s) escaped validation")
	}

	// 2. Kernel jiffy tick-phase skew (+4.85ms) on Committed entry passes; +100ms overlong fails.
	commitTime := time.Date(2026, 12, 5, 12, 5, 0, 100100000, time.UTC) // +100.10ms
	slotCommitted := state{
		ID:     "dom-vm",
		Index:  1,
		Policy: slot.Policy,
		DomainLeases: &domainLeaseJournal{
			Committed: []domainLeaseEntry{
				{SetName: "cg_d4_0000", Family: "ipv4", Domain: "api.example.com", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 10 * time.Second, ExpiresAt: commitTime.Add(10 * time.Second)},
			},
		},
	}
	laterRead := time.Date(2026, 12, 5, 12, 5, 0, 600950000, time.UTC) // +600.95ms
	jiffySkewReader := func(ctx context.Context, table, setName, family string) ([]egressdns.ObservedElement, error) {
		if setName == "cg_d4_0000" {
			// laterRead + 9504ms = +10104.95ms vs Committed +10100.10ms (+4.85ms HZ=250 jiffy phase)
			return []egressdns.ObservedElement{
				{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 10004 * time.Millisecond, Expiration: 9504 * time.Millisecond},
			}, nil
		}
		return nil, nil
	}
	if _, err := canonicalEgressTableNFT([]byte(pendingTableJSON), slotCommitted, jiffySkewReader, func() time.Time { return laterRead }); err != nil {
		t.Fatalf("bounded HZ=250 jiffy phase skew rejected: %v", err)
	}
	overlongReader := func(ctx context.Context, table, setName, family string) ([]egressdns.ObservedElement, error) {
		if setName == "cg_d4_0000" {
			return []egressdns.ObservedElement{
				{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 10 * time.Second, Expiration: 9600 * time.Millisecond},
			}, nil
		}
		return nil, nil
	}
	if _, err := canonicalEgressTableNFT([]byte(pendingTableJSON), slotCommitted, overlongReader, func() time.Time { return laterRead }); err == nil {
		t.Fatal("genuine +100ms overlong committed element escaped validation")
	}
}

func TestDomainLeaseSetCapacityRefusedBeforeWAL(t *testing.T) {
	slot, dp := testDomainSlotState(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	slot.DomainLeases = &domainLeaseJournal{}
	for i := range egress.MaxDomainSetElements {
		slot.DomainLeases.Committed = append(slot.DomainLeases.Committed, domainLeaseEntry{
			SetName:   "cg_d4_0000",
			Family:    "ipv4",
			Domain:    "api.example.com",
			Address:   netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}),
			Timeout:   30 * time.Second,
			ExpiresAt: now.Add(30 * time.Second),
		})
	}
	saved := 0
	ran := 0
	deps := domainLeaseDeps{
		clock:     func() time.Time { return now },
		saveState: func(state) error { saved++; return nil },
		runNFT:    func(context.Context, string) error { ran++; return nil },
		readSet:   func(context.Context, string, string, string) ([]egressdns.ObservedElement, error) { return nil, nil },
	}
	_, err := applySlotDomainLeases(context.Background(), &slot, dp, egressdns.InstallRequest{
		Domain: "api.example.com",
		Leases: []egress.DomainLease{makeLease(t, dp, "api.example.com", "192.0.2.12", now.Add(10*time.Second))},
	}, deps)
	if !errors.Is(err, errDomainLeaseSetFull) {
		t.Fatalf("expected errDomainLeaseSetFull, got %v", err)
	}
	if saved != 0 || ran != 0 || slot.DomainLeases.Pending != nil {
		t.Fatalf("full set wrote WAL or ran nft: saved=%d ran=%d", saved, ran)
	}
}

func TestStaticEnforcementDigestRejectsRecordedSlotDomainElements(t *testing.T) {
	slot, _ := testDomainSlotState(t)
	top, err := networkConfig().NetworkTopology(slot.Index, nil)
	nftRequire(t, err)
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	raw := []byte(`{"nftables":[{"table":{"family":"inet","name":"cellglen_egress"}},{"set":{"family":"inet","name":"cg_d4_0000","table":"cellglen_egress","type":"ipv4_addr","flags":["timeout"],"size":32}},{"set":{"family":"inet","name":"cg_dp4_0000","table":"cellglen_egress","type":"ipv4_addr","flags":["timeout"],"size":32}}]}`)
	for _, text := range []string{"10.200.0.7", "172.30.0.1", "10.20.30.40"} {
		addr := netip.MustParseAddr(text)
		slot.DomainLeases = &domainLeaseJournal{Committed: []domainLeaseEntry{
			{SetName: "cg_d4_0000", Family: "ipv4", Domain: "api.example.com", Address: addr, Timeout: time.Second, ExpiresAt: now.Add(time.Second)},
		}}
		readSet := func(_ context.Context, _, name, family string) ([]egressdns.ObservedElement, error) {
			if name != "cg_d4_0000" {
				return nil, nil
			}
			return []egressdns.ObservedElement{{SetName: name, Family: family, Address: addr, Timeout: time.Second, Expiration: time.Second}}, nil
		}
		_, err := canonicalEgressTableNFT(raw, slot, slotIsolatedDomainSetReader(readSet, top.SlotIsolation()), clock)
		if (err == nil) != (text == "10.20.30.40") {
			t.Errorf("wrong attestation result for %s: %v", addr, err)
		}
	}
}

func TestStaticEnforcementDigestValidatesDynamicSetsAndSubsecondDeadlines(t *testing.T) {
	slot, _ := testDomainSlotState(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	emptyTableJSON := `{
		"nftables": [
			{"metainfo": {"version": "1.0.9"}},
			{"table": {"family": "inet", "name": "cellglen_egress", "handle": 1}},
			{"counter": {"family": "inet", "table": "cellglen_egress", "name": "denied_packets", "handle": 2, "packets": 0, "bytes": 0}},
			{"set": {"family": "inet", "name": "cg_d4_0000", "table": "cellglen_egress", "type": "ipv4_addr", "handle": 3, "flags": ["timeout"], "size": 32}},
			{"set": {"family": "inet", "name": "cg_dp4_0000", "table": "cellglen_egress", "type": "ipv4_addr", "handle": 4, "flags": ["timeout"], "size": 32}},
			{"rule": {"family": "inet", "table": "cellglen_egress", "chain": "guest", "handle": 5, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 443}}, {"accept": null}]}}
		]
	}`

	noElemsReader := func(context.Context, string, string, string) ([]egressdns.ObservedElement, error) {
		return nil, nil
	}
	baselineCanon, err := canonicalEgressTableNFT([]byte(emptyTableJSON), slot, noElemsReader, clock)
	if err != nil {
		t.Fatal(err)
	}
	configured := slot
	configured.MaxDomainSetElements = 1024
	larger := strings.ReplaceAll(emptyTableJSON, `"size": 32`, `"size": 1024`)
	if _, err := canonicalEgressTableNFT([]byte(larger), configured, noElemsReader, clock); err != nil {
		t.Fatal(err)
	}
	if _, err := canonicalEgressTableNFT([]byte(emptyTableJSON), configured, noElemsReader, clock); err == nil {
		t.Fatal("accepted legacy size for a slot with a recorded capacity")
	}

	slot.DomainLeases = &domainLeaseJournal{
		Committed: []domainLeaseEntry{
			{SetName: "cg_d4_0000", Family: "ipv4", Domain: "api.example.com", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 750 * time.Millisecond, ExpiresAt: now.Add(750 * time.Millisecond)},
		},
		Pending: &domainLeasePending{
			OperationID: "pending-op",
			StartedAt:   now,
			MaxDeadline: now.Add(10 * time.Second),
			Entries: []domainLeaseEntry{
				{SetName: "cg_d4_0000", Family: "ipv4", Domain: "cdn.example.com", Address: netip.MustParseAddr("198.51.100.20"), Timeout: 10 * time.Second, ExpiresAt: now.Add(10 * time.Second)},
			},
		},
	}
	activeTableJSON := `{
		"nftables": [
			{"metainfo": {"version": "1.0.9"}},
			{"table": {"family": "inet", "name": "cellglen_egress", "handle": 11}},
			{"counter": {"family": "inet", "table": "cellglen_egress", "name": "denied_packets", "handle": 12, "packets": 42, "bytes": 4200}},
			{"set": {"family": "inet", "name": "cg_d4_0000", "table": "cellglen_egress", "type": "ipv4_addr", "handle": 13, "flags": ["timeout"], "size": 32, "elem": [
				{"elem": {"val": "198.51.100.10", "timeout": 0, "expires": 0}},
				{"elem": {"val": "198.51.100.20", "timeout": 10, "expires": 9}}
			]}},
			{"set": {"family": "inet", "name": "cg_dp4_0000", "table": "cellglen_egress", "type": "ipv4_addr", "handle": 14, "flags": ["timeout"], "size": 32}},
			{"rule": {"family": "inet", "table": "cellglen_egress", "chain": "guest", "handle": 15, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 443}}, {"accept": null}]}}
		]
	}`
	activeReader := func(ctx context.Context, table, setName, family string) ([]egressdns.ObservedElement, error) {
		if setName == "cg_d4_0000" {
			return []egressdns.ObservedElement{
				{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 750 * time.Millisecond, Expiration: 749 * time.Millisecond},
				{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.20"), Timeout: 10 * time.Second, Expiration: 9500 * time.Millisecond},
			}, nil
		}
		return nil, nil
	}

	activeCanon, err := canonicalEgressTableNFT([]byte(activeTableJSON), slot, activeReader, clock)
	if err != nil {
		t.Fatalf("active validated table failed: %v", err)
	}
	if string(activeCanon) != string(baselineCanon) {
		t.Fatalf("validated dynamic elements altered static digest:\ngot:  %s\nwant: %s", activeCanon, baselineCanon)
	}

	if _, err := canonicalEgressTableNFT([]byte(activeTableJSON), slot, nil, clock); err == nil {
		t.Fatal("accepted active domain elements without precise netlink reader")
	}

	tamperedRule := strings.ReplaceAll(activeTableJSON, `"right": 443`, `"right": 444`)
	tamperedCanon, err := canonicalEgressTableNFT([]byte(tamperedRule), slot, activeReader, clock)
	if err != nil || string(tamperedCanon) == string(baselineCanon) {
		t.Fatal("static rule tampering escaped digest")
	}

	overlongReader := func(ctx context.Context, table, setName, family string) ([]egressdns.ObservedElement, error) {
		if setName == "cg_d4_0000" {
			return []egressdns.ObservedElement{
				{SetName: "cg_d4_0000", Family: "ipv4", Address: netip.MustParseAddr("198.51.100.10"), Timeout: 5 * time.Second, Expiration: 4 * time.Second},
			}, nil
		}
		return nil, nil
	}
	if _, err := canonicalEgressTableNFT([]byte(activeTableJSON), slot, overlongReader, clock); err == nil {
		t.Fatal("overlong kernel deadline escaped static digest validation")
	}

	unrecordedJSON := strings.ReplaceAll(activeTableJSON, `198.51.100.20`, `198.51.100.99`)
	if _, err := canonicalEgressTableNFT([]byte(unrecordedJSON), slot, activeReader, clock); err == nil {
		t.Fatal("unrecorded JSON dynamic IP escaped validation")
	}
	unrecordedNL := func(ctx context.Context, table, setName, family string) ([]egressdns.ObservedElement, error) {
		if setName == "cg_dp4_0000" {
			return []egressdns.ObservedElement{
				{SetName: "cg_dp4_0000", Family: "ipv4", Address: netip.MustParseAddr("10.42.7.8"), Timeout: time.Second, Expiration: time.Second},
			}, nil
		}
		return nil, nil
	}
	if _, err := canonicalEgressTableNFT([]byte(emptyTableJSON), slot, unrecordedNL, clock); err == nil {
		t.Fatal("unrecorded kernel netlink IP in empty-JSON set escaped validation")
	}

	for _, badJSON := range []string{
		strings.Replace(emptyTableJSON, `"size": 32`, `"size": 64`, 1),
		strings.Replace(emptyTableJSON, `"flags": ["timeout"]`, `"flags": ["interval"]`, 1),
		strings.Replace(emptyTableJSON, `{"set": {"family": "inet", "name": "cg_dp4_0000", "table": "cellglen_egress", "type": "ipv4_addr", "handle": 4, "flags": ["timeout"], "size": 32}},`, "", 1),
		strings.Replace(emptyTableJSON, `"cg_dp4_0000"`, `"cg_d4_0099"`, 1),
	} {
		if _, err := canonicalEgressTableNFT([]byte(badJSON), slot, noElemsReader, clock); err == nil {
			t.Fatalf("tampered set metadata/inventory accepted: %s", badJSON)
		}
	}

	numSlot := state{ID: "num-vm", Index: 2}
	rawState, err := json.Marshal(numSlot)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawState), "domainLeases") {
		t.Fatalf("numeric slot state leaked domainLeases: %s", rawState)
	}
	numTable := `{"nftables":[{"metainfo":{"version":"1.0.9"}},{"table":{"family":"inet","name":"cellglen_egress","handle":1}}]}`
	a, err := canonicalEgressTableNFT([]byte(numTable), numSlot, func(context.Context, string, string, string) ([]egressdns.ObservedElement, error) {
		t.Fatal("numeric slot must not invoke domain netlink reader")
		return nil, nil
	}, clock)
	b, berr := canonicalNFT([]byte(numTable))
	if err != nil || berr != nil || string(a) != string(b) {
		t.Fatalf("numeric canonicalEgressTableNFT diverged from canonicalNFT: %v %v", err, berr)
	}
}
