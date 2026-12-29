package main

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/net/dns/dnsmessage"
)

type queryMockKernelRec struct {
	timeout time.Duration
	expiry  time.Time
}

type queryMockKernelSets struct {
	mu    sync.Mutex
	clock func() time.Time
	elems map[string]map[netip.Addr]queryMockKernelRec
}

func newQueryMockKernelSets(clock func() time.Time) *queryMockKernelSets {
	return &queryMockKernelSets{
		clock: clock,
		elems: map[string]map[netip.Addr]queryMockKernelRec{
			"cg_d4_0000": {},
		},
	}
}

func (k *queryMockKernelSets) runNFT(_ context.Context, script string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.clock()
	for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		op, setName := fields[0], fields[4]
		if k.elems[setName] == nil {
			k.elems[setName] = make(map[netip.Addr]queryMockKernelRec)
		}
		addr := netip.MustParseAddr(fields[6])
		switch op {
		case "destroy":
			delete(k.elems[setName], addr)
		case "add":
			dur, err := time.ParseDuration(fields[8])
			if err != nil {
				return err
			}
			k.elems[setName][addr] = queryMockKernelRec{timeout: dur, expiry: now.Add(dur)}
		}
	}
	return nil
}

func (k *queryMockKernelSets) readSet(_ context.Context, _ string, setName, family string) ([]egressdns.ObservedElement, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.clock()
	var out []egressdns.ObservedElement
	for addr, rec := range k.elems[setName] {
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
	slices.SortFunc(out, func(a, b egressdns.ObservedElement) int { return a.Address.Compare(b.Address) })
	return out, nil
}

type queryTestHarness struct {
	t           *testing.T
	cfg         firecracker.JailConfig
	slotState   state
	vmmLive     bool
	inspectErr  error
	now         time.Time
	kernel      *queryMockKernelSets
	locksTaken  atomic.Int32
	locksHeld   atomic.Int32
	saveCount   atomic.Int32
	upstreamHit atomic.Int32
	onUpstream  func(query []byte) ([]byte, error)
}

func newQueryTestHarness(t *testing.T) *queryTestHarness {
	t.Helper()
	now := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
	c := egress.Ceiling{
		Version:    egress.SchemaVersion,
		Mode:       egress.Allowlist,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		Domains: []egress.DomainRule{
			{Domain: "*.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
		},
		Protected: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")},
	}
	yes := true
	captured, err := egress.Resolve(c, egress.Request{Internet: &yes})
	if err != nil {
		t.Fatal(err)
	}
	cfg := firecracker.JailConfig{
		UIDBase:          100000,
		Slots:            100,
		ControlAddresses: []netip.Addr{netip.MustParseAddr("203.0.113.10")},
		Egress:           c,
	}
	receipt := firecracker.NetworkReceipt{
		Version:           1,
		Birth:             "birth-query-1",
		BootID:            "00000000-0000-0000-0000-000000000001",
		NamespaceDevice:   1,
		NamespaceInode:    100,
		PolicyDigest:      captured.Digest,
		CompilerVersion:   egress.CompilerVersion,
		PlanDigest:        strings.Repeat("a", 64),
		EnforcementDigest: strings.Repeat("b", 64),
		Generation:        1,
	}
	h := &queryTestHarness{
		t:   t,
		cfg: cfg,
		slotState: state{
			ID:      "sbx-1",
			Index:   1,
			VMM:     firecracker.RunIdentity{PID: 4242, StartTicks: 99999},
			Policy:  &captured,
			Receipt: receipt,
		},
		vmmLive: true,
		now:     now,
	}
	h.kernel = newQueryMockKernelSets(func() time.Time { return h.now })
	return h
}

func (d domainQueryDeps) fixedAuthority(_ context.Context, _ bool, use func(domainQueryDeps, policyFileStamp) error) error {
	return use(d, policyFileStamp{})
}

func (h *queryTestHarness) deps() domainQueryDeps {
	return domainQueryDeps{
		lockSlot: func(slot int) (func(), error) {
			if slot != h.slotState.Index {
				return nil, errors.New("wrong slot")
			}
			h.locksTaken.Add(1)
			h.locksHeld.Add(1)
			return func() { h.locksHeld.Add(-1) }, nil
		},
		loadRecord: func(id string, slot int) (state, error) {
			if id != h.slotState.ID || slot != h.slotState.Index {
				return state{}, errors.New("slot belongs to another id")
			}
			cp := h.slotState
			cp.DomainLeases = cloneDomainLeaseJournal(h.slotState.DomainLeases)
			return cp, nil
		},
		isVMMLive: func(r firecracker.RunIdentity) (bool, error) {
			return h.vmmLive && r == h.slotState.VMM, nil
		},
		inspectNet: func(s state) (uint32, error) {
			return egress.MaxDomainSetElements, h.inspectErr
		},
		hostAddrs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
		},
		jailConfig: func() firecracker.JailConfig { return h.cfg },
		newTransport: func(resolvers []netip.AddrPort) (egressdns.Transport, error) {
			if len(resolvers) != 1 || resolvers[0].String() != "192.0.2.53:53" {
				return nil, errors.New("unexpected upstream resolvers")
			}
			return egressdns.TransportFunc(func(_ context.Context, query []byte) ([]byte, error) {
				// CRITICAL: slotLock MUST NOT be held during upstream network exchange!
				if h.locksHeld.Load() != 0 {
					return nil, errors.New("slotLock held during upstream DNS network I/O")
				}
				h.upstreamHit.Add(1)
				if h.onUpstream != nil {
					return h.onUpstream(query)
				}
				return makeUpstreamAReply(query, [4]byte{198, 51, 100, 77}, 60), nil
			}), nil
		},
		inNetNS: func(ns string, fn func() error) error {
			if ns != "cgvm-1" {
				return errors.New("wrong netns")
			}
			return fn()
		},
		leaseDeps: domainLeaseDeps{
			saveState: func(next state) error {
				h.saveCount.Add(1)
				h.slotState = next
				h.slotState.DomainLeases = cloneDomainLeaseJournal(next.DomainLeases)
				return nil
			},
			runNFT:  h.kernel.runNFT,
			readSet: h.kernel.readSet,
			clock:   func() time.Time { return h.now },
			opID:    func() string { return "op-query-1" },
		},
		clock: func() time.Time { return h.now },
	}
}

func makeUpstreamAReply(query []byte, ip [4]byte, ttl uint32) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		panic(err)
	}
	q, err := p.Question()
	if err != nil {
		panic(err)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 h.ID,
		Response:           true,
		RecursionDesired:   true,
		RecursionAvailable: true,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{
		Name:  q.Name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
		TTL:   ttl,
	}, dnsmessage.AResource{A: ip})
	wire, err := b.Finish()
	if err != nil {
		panic(err)
	}
	return wire
}

func makeGuestQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	wire, err := egressdns.BuildUpstreamQuery(id, name, qtype)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestRunDomainDNSQueryInstallsLeaseAndReleasesLockDuringUpstream(t *testing.T) {
	h := newQueryTestHarness(t)
	req := firecracker.DomainDNSRequest{
		Version:         1,
		Receipt:         h.slotState.Receipt,
		ExecutionCutoff: h.now.Add(20 * time.Second),
		Query:           makeGuestQuery(t, 0x4242, "api.example.com", dnsmessage.TypeA),
	}
	resp, err := runDomainDNSQuery(context.Background(), "sbx-1", 1, req, h.deps().fixedAuthority)
	if err != nil {
		t.Fatalf("runDomainDNSQuery failed: %v", err)
	}
	if resp.RCode != 0 || len(resp.Reply) < 12 {
		t.Fatalf("unexpected DNS response: %+v", resp)
	}
	// Two lock phases: pre-verify and post-upstream install.
	if h.locksTaken.Load() != 2 || h.locksHeld.Load() != 0 {
		t.Fatalf("unexpected lock usage: taken=%d held=%d", h.locksTaken.Load(), h.locksHeld.Load())
	}
	// Lease installed in kernel and committed in slot journal, clamped to 20s cutoff.
	if h.slotState.DomainLeases == nil || h.slotState.DomainLeases.Pending != nil || len(h.slotState.DomainLeases.Committed) != 1 {
		t.Fatalf("unexpected slot lease state: %+v", h.slotState.DomainLeases)
	}
	if got := h.slotState.DomainLeases.Committed[0]; got.Address != netip.MustParseAddr("198.51.100.77") || got.Timeout != 20*time.Second {
		t.Fatalf("unexpected committed lease: %+v", got)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(resp.Reply)
	if err != nil || hdr.ID != 0x4242 || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("unexpected reply header: %+v err=%v", hdr, err)
	}
	_ = p.SkipAllQuestions()
	ah, err := p.AnswerHeader()
	if err != nil || ah.TTL > 20 {
		t.Fatalf("reply TTL not clamped by executionCutoff: %+v err=%v", ah, err)
	}
}

func TestRunDomainDNSQueryDomainSetFull(t *testing.T) {
	for _, tc := range []struct {
		name     string
		capacity int
	}{
		{"current", 256},
		{"legacy", 32},
		{"configured", 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newQueryTestHarness(t)
			const set = "cg_d4_0000"
			h.slotState.DomainLeases = &domainLeaseJournal{}
			for i := range tc.capacity - 1 {
				addr := netip.AddrFrom4([4]byte{198, 51, 100 + byte(i>>8), byte(i)})
				h.slotState.DomainLeases.Committed = append(h.slotState.DomainLeases.Committed, domainLeaseEntry{
					SetName: set, Family: "ipv4", Domain: "api.example.com", Address: addr,
					Timeout: time.Minute, ExpiresAt: h.now.Add(time.Minute),
				})
				h.kernel.elems[set][addr] = queryMockKernelRec{timeout: time.Minute, expiry: h.now.Add(time.Minute)}
			}

			inventory := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
			top, err := networkTopology(h.cfg, 1, inventory)
			if err != nil {
				t.Fatal(err)
			}
			top.Generation = h.slotState.Receipt.Generation
			project := egress.Reconstruct
			if tc.name == "legacy" {
				project = egress.ReconstructLegacyDomainSets
			} else if tc.name == "configured" {
				top.MaxDomainSetElements = uint32(tc.capacity)
				h.slotState.MaxDomainSetElements = top.MaxDomainSetElements
			}
			want, err := project(*h.slotState.Policy, top)
			if err != nil {
				t.Fatal(err)
			}
			h.slotState.Receipt.PlanDigest = want.Digest
			h.cfg.MaxDomainSetElements = 512 // Reload must not resize a running generation.
			deps := h.deps()
			deps.inspectNet = func(s state) (uint32, error) {
				plan, err := recordedNetworkPlan(h.cfg, s, inventory)
				if err != nil {
					return 0, err
				}
				return plan.DomainSets[0].MaxSize, nil
			}

			req := firecracker.DomainDNSRequest{
				Version: 1, Receipt: h.slotState.Receipt, ExecutionCutoff: h.now.Add(time.Minute),
				Query: makeGuestQuery(t, 1, "api.example.com", dnsmessage.TypeA),
			}
			ip := [4]byte{203, 0, 113, 25}
			h.onUpstream = func(query []byte) ([]byte, error) { return makeUpstreamAReply(query, ip, 60), nil }
			res, err := runDomainDNSQuery(t.Context(), h.slotState.ID, 1, req, deps.fixedAuthority)
			if err != nil || res.RCode != 0 || res.LeaseExpiresAt.IsZero() || len(h.kernel.elems[set]) != tc.capacity {
				t.Fatalf("last slot not usable: reply=%+v leases=%d err=%v", res, len(h.kernel.elems[set]), err)
			}

			ip[3]++
			saved := h.saveCount.Load()
			res, err = runDomainDNSQuery(t.Context(), h.slotState.ID, 1, req, deps.fixedAuthority)
			if !errors.Is(err, firecracker.ErrDomainSetFull) || errors.Is(err, firecracker.ErrNetworkIntegrity) ||
				err.Error() != "domain_set_full" || len(res.Reply) != 0 {
				t.Fatalf("full set did not return the fixed non-integrity error: reply=%+v err=%v", res, err)
			}
			if len(h.kernel.elems[set]) != tc.capacity || h.saveCount.Load() != saved || h.slotState.DomainLeases.Pending != nil {
				t.Fatal("capacity refusal wrote the journal or touched leases")
			}
			ip[3]-- // refresh an existing address while full
			if _, err := runDomainDNSQuery(t.Context(), h.slotState.ID, 1, req, deps.fixedAuthority); err != nil {
				t.Fatalf("full set could not refresh existing lease: %v", err)
			}

			bad := h.slotState
			bad.Receipt.PlanDigest = strings.Repeat("f", 64)
			if _, err := recordedNetworkPlan(h.cfg, bad, inventory); err == nil {
				t.Fatal("unrecognized legacy/current plan receipt accepted")
			}
		})
	}
}

func TestRunDomainDNSQueryRefusesUnselectedNameAndProtectedIPWithoutLease(t *testing.T) {
	// 1. Disallowed name -> REFUSED without upstream contact or kernel install.
	h := newQueryTestHarness(t)
	req := firecracker.DomainDNSRequest{
		Version:         1,
		Receipt:         h.slotState.Receipt,
		ExecutionCutoff: h.now.Add(time.Minute),
		Query:           makeGuestQuery(t, 0x1111, "other.invalid", dnsmessage.TypeA),
	}
	resp, err := runDomainDNSQuery(context.Background(), "sbx-1", 1, req, h.deps().fixedAuthority)
	if err != nil || resp.RCode != uint16(dnsmessage.RCodeRefused) {
		t.Fatalf("expected REFUSED for unselected name, got resp=%+v err=%v", resp, err)
	}
	if h.upstreamHit.Load() != 0 || h.saveCount.Load() != 0 {
		t.Fatalf("unselected name hit upstream=%d or saved=%d", h.upstreamHit.Load(), h.saveCount.Load())
	}

	// Static, operator and live control protections must all apply to old slots.
	for _, badIP := range [][4]byte{{169, 254, 169, 254}, {198, 18, 1, 2}, {203, 0, 113, 10}, {198, 51, 100, 254}} {
		h2 := newQueryTestHarness(t)
		h2.cfg.ControlCIDRs = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
		ip := badIP
		h2.onUpstream = func(query []byte) ([]byte, error) {
			return makeUpstreamAReply(query, ip, 60), nil
		}
		req2 := firecracker.DomainDNSRequest{
			Version:         1,
			Receipt:         h2.slotState.Receipt,
			ExecutionCutoff: h2.now.Add(time.Minute),
			Query:           makeGuestQuery(t, 0x2222, "api.example.com", dnsmessage.TypeA),
		}
		resp2, err := runDomainDNSQuery(context.Background(), "sbx-1", 1, req2, h2.deps().fixedAuthority)
		if err != nil || resp2.RCode != uint16(dnsmessage.RCodeRefused) {
			t.Fatalf("expected REFUSED for protected IP %v, got resp=%+v err=%v", ip, resp2, err)
		}
		if h2.saveCount.Load() != 0 || len(h2.kernel.elems["cg_d4_0000"]) != 0 {
			t.Fatalf("protected IP %v installed lease", ip)
		}
	}
}

func TestRunDomainDNSQueryCannotLeaseSlotDestinationsThroughLegacyExceptions(t *testing.T) {
	for _, dst := range []struct {
		address [4]byte
		want    dnsmessage.RCode
	}{
		{[4]byte{10, 200, 0, 7}, dnsmessage.RCodeRefused},
		{[4]byte{172, 30, 0, 1}, dnsmessage.RCodeRefused},
		{[4]byte{10, 20, 30, 40}, dnsmessage.RCodeSuccess},
	} {
		h := newQueryTestHarness(t)
		h.cfg.Egress.Domains[0].Ports = []egress.PortRange{{8080, 8080}}
		h.cfg.Egress.ProtectedAllow = []egress.Rule{
			{CIDR: netip.MustParsePrefix("10.0.0.0/8"), Protocol: egress.TCP, Ports: []egress.PortRange{{8080, 8080}}},
			{CIDR: netip.MustParsePrefix("172.16.0.0/12"), Protocol: egress.TCP, Ports: []egress.PortRange{{8080, 8080}}},
		}
		captured, err := egress.Resolve(h.cfg.Egress, egress.Request{AllowDomains: []string{"api.example.com"}})
		nftRequire(t, err)
		h.slotState.Policy, h.slotState.Receipt.PolicyDigest = &captured, captured.Digest
		h.onUpstream = func(query []byte) ([]byte, error) {
			return makeUpstreamAReply(query, dst.address, 60), nil
		}
		req := firecracker.DomainDNSRequest{
			Version: 1, Receipt: h.slotState.Receipt, ExecutionCutoff: h.now.Add(time.Minute),
			Query: makeGuestQuery(t, 1, "api.example.com", dnsmessage.TypeA),
		}
		resp, err := runDomainDNSQuery(t.Context(), h.slotState.ID, h.slotState.Index, req, h.deps().fixedAuthority)
		if err != nil || resp.RCode != uint16(dst.want) {
			t.Fatalf("DNS reply for %v: got %v, want %v (err %v)", dst.address, resp.RCode, dst.want, err)
		}
		_, installed := h.kernel.elems["cg_d4_0000"][netip.AddrFrom4(dst.address)]
		if installed != (dst.want == dnsmessage.RCodeSuccess) {
			t.Fatalf("wrong kernel lease state for %v: installed=%t", dst.address, installed)
		}
		if !installed && h.saveCount.Load() != 0 {
			t.Fatalf("blocked destination %v wrote lease intent", dst.address)
		}
	}
}

func TestRunDomainDNSQueryRefusesPreAndPostExchangeIdentityAndIntegrityFailures(t *testing.T) {
	// Pre-exchange failures MUST abort before upstream contact.
	t.Run("pre_receipt_mismatch", func(t *testing.T) {
		h := newQueryTestHarness(t)
		badReceipt := h.slotState.Receipt
		badReceipt.Birth = "other-birth"
		req := firecracker.DomainDNSRequest{Version: 1, Receipt: badReceipt, ExecutionCutoff: h.now.Add(time.Minute), Query: makeGuestQuery(t, 1, "api.example.com", dnsmessage.TypeA)}
		if _, err := runDomainDNSQuery(context.Background(), "sbx-1", 1, req, h.deps().fixedAuthority); err == nil || h.upstreamHit.Load() != 0 {
			t.Fatalf("receipt mismatch succeeded or contacted upstream: err=%v hits=%d", err, h.upstreamHit.Load())
		}
	})
	t.Run("pre_dead_vmm", func(t *testing.T) {
		h := newQueryTestHarness(t)
		h.vmmLive = false
		req := firecracker.DomainDNSRequest{Version: 1, Receipt: h.slotState.Receipt, ExecutionCutoff: h.now.Add(time.Minute), Query: makeGuestQuery(t, 2, "api.example.com", dnsmessage.TypeA)}
		if _, err := runDomainDNSQuery(context.Background(), "sbx-1", 1, req, h.deps().fixedAuthority); err == nil || h.upstreamHit.Load() != 0 {
			t.Fatalf("dead VMM succeeded or contacted upstream: err=%v hits=%d", err, h.upstreamHit.Load())
		}
	})
	t.Run("pre_expired_cutoff", func(t *testing.T) {
		h := newQueryTestHarness(t)
		req := firecracker.DomainDNSRequest{Version: 1, Receipt: h.slotState.Receipt, ExecutionCutoff: h.now.Add(-time.Second), Query: makeGuestQuery(t, 3, "api.example.com", dnsmessage.TypeA)}
		if _, err := runDomainDNSQuery(context.Background(), "sbx-1", 1, req, h.deps().fixedAuthority); err == nil || h.upstreamHit.Load() != 0 {
			t.Fatalf("expired cutoff succeeded: err=%v hits=%d", err, h.upstreamHit.Load())
		}
	})
	t.Run("pre_integrity_failure", func(t *testing.T) {
		h := newQueryTestHarness(t)
		h.inspectErr = errors.New("installed network policy mismatch")
		req := firecracker.DomainDNSRequest{Version: 1, Receipt: h.slotState.Receipt, ExecutionCutoff: h.now.Add(time.Minute), Query: makeGuestQuery(t, 4, "api.example.com", dnsmessage.TypeA)}
		if _, err := runDomainDNSQuery(context.Background(), "sbx-1", 1, req, h.deps().fixedAuthority); err == nil || err.Error() != "installed network policy mismatch" {
			t.Fatalf("integrity error not preserved: %v", err)
		}
	})

	// Post-exchange failures (VMM exits, slot reassigned, integrity breaks, or
	// cutoff expires mid-exchange) MUST refuse BEFORE installing any lease!
	for _, kind := range []string{"vmm_died", "receipt_changed", "integrity_broken", "cutoff_expired"} {
		t.Run("post_"+kind, func(t *testing.T) {
			h := newQueryTestHarness(t)
			h.onUpstream = func(query []byte) ([]byte, error) {
				switch kind {
				case "vmm_died":
					h.vmmLive = false
				case "receipt_changed":
					h.slotState.Receipt.Birth = "reassigned-birth"
				case "integrity_broken":
					h.inspectErr = errors.New("installed network policy mismatch")
				case "cutoff_expired":
					h.now = h.now.Add(2 * time.Minute)
				}
				return makeUpstreamAReply(query, [4]byte{198, 51, 100, 88}, 60), nil
			}
			req := firecracker.DomainDNSRequest{
				Version:         1,
				Receipt:         h.slotState.Receipt,
				ExecutionCutoff: h.now.Add(time.Minute),
				Query:           makeGuestQuery(t, 5, "api.example.com", dnsmessage.TypeA),
			}
			_, err := runDomainDNSQuery(context.Background(), "sbx-1", 1, req, h.deps().fixedAuthority)
			if err == nil {
				t.Fatalf("post-exchange failure %s did not fail", kind)
			}
			if kind == "integrity_broken" && err.Error() != "installed network policy mismatch" {
				t.Fatalf("post-exchange integrity error masked: %v", err)
			}
			if h.saveCount.Load() != 0 || len(h.kernel.elems["cg_d4_0000"]) != 0 {
				t.Fatalf("post-exchange failure %s mutated slot or kernel", kind)
			}
		})
	}
}

func TestRunDomainDNSQueryWorksDuringDrainingCeilingChange(t *testing.T) {
	// Operator changes current node ceiling to deny during drain; an existing
	// already-applied slot keeps resolving its captured domains while still
	// respecting current operator Protected additions.
	h := newQueryTestHarness(t)
	h.cfg.Egress = egress.Ceiling{
		Version:   egress.SchemaVersion,
		Mode:      egress.Deny,
		Protected: []netip.Prefix{netip.MustParsePrefix("198.51.100.99/32")},
	}
	req := firecracker.DomainDNSRequest{
		Version:         1,
		Receipt:         h.slotState.Receipt,
		ExecutionCutoff: h.now.Add(time.Minute),
		Query:           makeGuestQuery(t, 0x7001, "api.example.com", dnsmessage.TypeA),
	}
	resp, err := runDomainDNSQuery(context.Background(), "sbx-1", 1, req, h.deps().fixedAuthority)
	if err != nil || resp.RCode != 0 {
		t.Fatalf("existing draining slot failed valid domain query: resp=%+v err=%v", resp, err)
	}

	// Newly added operator protected IP 198.51.100.99 MUST still be refused!
	h.onUpstream = func(query []byte) ([]byte, error) {
		return makeUpstreamAReply(query, [4]byte{198, 51, 100, 99}, 60), nil
	}
	resp2, err := runDomainDNSQuery(context.Background(), "sbx-1", 1, req, h.deps().fixedAuthority)
	if err != nil || resp2.RCode != uint16(dnsmessage.RCodeRefused) {
		t.Fatalf("newly protected IP was not refused during drain: resp=%+v err=%v", resp2, err)
	}
}

func TestHelperFlagAllowedNetDNS(t *testing.T) {
	if !helperFlagAllowed("net-dns", "id") || !helperFlagAllowed("net-dns", "slot") {
		t.Fatal("net-dns must allow --id and --slot")
	}
	for _, forbidden := range []string{"guest-port", "host-port", "snapshot", "group", "mode"} {
		if helperFlagAllowed("net-dns", forbidden) {
			t.Fatalf("net-dns must not allow --%s", forbidden)
		}
	}
}

func TestRunDomainDNSQueryMixedNumericDomainSurvivesProtectedAndHostAddrChanges(t *testing.T) {
	now := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
	c := egress.Ceiling{
		Version:    egress.SchemaVersion,
		Mode:       egress.Allowlist,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		Rules: []egress.Rule{
			{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
		},
		Domains: []egress.DomainRule{
			{Domain: "*.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
		},
	}
	captured, err := egress.Resolve(c, egress.Request{
		AllowOut:     []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		AllowDomains: []string{"*.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(captured.Effective) == 0 || len(captured.Domains) == 0 {
		t.Fatalf("expected mixed numeric+domain capture, got %+v", captured)
	}

	h := newQueryTestHarness(t)
	h.now = now
	h.slotState.Policy = &captured
	h.slotState.Receipt.PolicyDigest = captured.Digest
	// After startup, operator adds a Protected CIDR AND host gains a new public
	// interface IP — both overlapping the running sandbox's numeric Effective!
	h.cfg.Egress.Protected = []netip.Prefix{netip.MustParsePrefix("198.51.100.99/32")}
	deps := h.deps()
	deps.hostAddrs = func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.100")}, nil
	}

	// 1. Unrelated allowed domain answer (93.184.216.34) MUST still resolve cleanly
	// without triggering ErrIncompatible / false integrity fencing.
	h.onUpstream = func(query []byte) ([]byte, error) {
		return makeUpstreamAReply(query, [4]byte{93, 184, 216, 34}, 60), nil
	}
	req := firecracker.DomainDNSRequest{
		Version:         1,
		Receipt:         h.slotState.Receipt,
		ExecutionCutoff: h.now.Add(time.Minute),
		Query:           makeGuestQuery(t, 0x8001, "api.example.com", dnsmessage.TypeA),
	}
	resp, err := runDomainDNSQuery(context.Background(), "sbx-1", 1, req, deps.fixedAuthority)
	if err != nil || resp.RCode != 0 {
		t.Fatalf("mixed numeric+domain running sandbox failed unrelated domain query after Protected/hostAddrs change: resp=%+v err=%v", resp, err)
	}
	if _, ok := h.kernel.elems["cg_d4_0000"][netip.MustParseAddr("93.184.216.34")]; !ok {
		t.Fatal("unrelated allowed domain IP was not installed in kernel set")
	}

	// 2. Answers pointing to either newly added Protected (198.51.100.99) or new
	// host interface IP (198.51.100.100) MUST be REFUSED without installing leases!
	for _, blocked := range [][4]byte{{198, 51, 100, 99}, {198, 51, 100, 100}} {
		ip := blocked
		h.onUpstream = func(query []byte) ([]byte, error) {
			return makeUpstreamAReply(query, ip, 60), nil
		}
		respBad, err := runDomainDNSQuery(context.Background(), "sbx-1", 1, req, deps.fixedAuthority)
		if err != nil || respBad.RCode != uint16(dnsmessage.RCodeRefused) {
			t.Fatalf("newly protected/host IP %v was not REFUSED: resp=%+v err=%v", ip, respBad, err)
		}
		if _, ok := h.kernel.elems["cg_d4_0000"][netip.AddrFrom4(ip)]; ok {
			t.Fatalf("newly protected/host IP %v installed a kernel lease", ip)
		}
	}
}
