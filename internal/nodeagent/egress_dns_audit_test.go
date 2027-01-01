package nodeagent

import (
	"context"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressaudit"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/net/dns/dnsmessage"
)

type dnsAuditTestEngine struct {
	*stateEngine
	rulesPolicy
}

func (*dnsAuditTestEngine) NativeIDFor(string) string { return nodeAuditNativeID }

func (e *dnsAuditTestEngine) PlanEgress(ctx context.Context, id string, req egress.Request, mode string, s core.Storage) (egress.Captured, error) {
	c, err := e.rulesPolicy.PlanEgress(ctx, id, req, mode, s)
	if err != nil {
		return egress.Captured{}, err
	}
	// Keep broker intent in the capture but leave its RAM session absent.
	return egress.WithBrokerHosts(c, []string{"broker.example.com"})
}

func TestEgressDNSRefusalAuditReasonsAndDetach(t *testing.T) {
	h := recoveryHarness(t)
	a := h.agent
	now := time.Now().UTC()
	setWallTime(a, now)

	var helperCalls int
	a.mu.Lock()
	a.engine = &dnsAuditTestEngine{stateEngine: h.engine}
	a.egressDNS.listen = loopbackDNSListen
	a.egressDNS.query = func(_ context.Context, _, id string, _ int, req firecracker.DomainDNSRequest) (firecracker.DomainDNSResponse, error) {
		if id != nodeAuditNativeID {
			t.Errorf("DNS helper got sandbox identity %q, want native identity", id)
		}
		helperCalls++
		q, err := egressdns.ParseQuery(req.Query, req.TCP)
		if err != nil {
			return firecracker.DomainDNSResponse{}, err
		}
		switch q.CanonicalName {
		case "protected.example.com":
			wire, err := egressdns.BuildEmptyReply(q, dnsmessage.RCodeRefused, false)
			return firecracker.DomainDNSResponse{Version: 1, RCode: uint16(dnsmessage.RCodeRefused), Reply: wire}, err
		case "full.example.com":
			return firecracker.DomainDNSResponse{}, firecracker.ErrDomainSetFull
		default:
			return firecracker.DomainDNSResponse{Version: 1, Reply: makeDNSAReplyBytes(req.Query, [4]byte{198, 51, 100, 31})}, nil
		}
	}
	a.mu.Unlock()

	yes := true
	req := h.request()
	req.Egress = egress.Request{Internet: &yes, NetworkPresent: true, DenyDomains: []string{"blocked.example.com"}}
	inst, err := h.client.Create(t.Context(), req)
	mustOK(t, err)
	const slot, birth, helper = 1, "dns-audit-birth", "unused-helper"
	receipt := domainTestReceipt(birth, inst.Egress.Digest)
	mustOK(t, a.BindEgressReceipt(inst.ID, slot, receipt))
	store := a.egressAudit.store
	before := store.Snapshot()

	type observation struct {
		name, qtype, protocol string
	}
	want := map[string]observation{}
	query := func(wire []byte, tcp bool, rcode dnsmessage.RCode) {
		t.Helper()
		reply, err := a.handleEgressDNSQuery(t.Context(), slot, birth, helper, wire, tcp)
		mustOK(t, err)
		var parser dnsmessage.Parser
		hdr, err := parser.Start(reply)
		mustOK(t, err)
		if hdr.RCode != rcode || hdr.ID != 123 {
			t.Fatalf("DNS reply code/ID = %v/%d, want %v/123", hdr.RCode, hdr.ID, rcode)
		}
	}
	// The slot is authorized in the journal before a listener is attached.
	// The helper still needs the native ID; the refusal belongs to the logical ID.
	want["protected_destination"] = observation{"protected.example.com", "A", "udp"}
	query(buildTestDNSQuery(t, 123, "Protected.Example.com.", dnsmessage.TypeA), false, dnsmessage.RCodeRefused)
	mustOK(t, a.attachEgressDNS(t.Context(), helper, inst.ID, slot, receipt))
	for _, tc := range []struct {
		reason, qname, canonical, qtype string
		typ                             dnsmessage.Type
		tcp                             bool
	}{
		{"domain_not_permitted", "Other.Example.net.", "other.example.net", "AAAA", dnsmessage.TypeAAAA, true},
		{"domain_denied", "Blocked.Example.com.", "blocked.example.com", "A", dnsmessage.TypeA, false},
		{"broker_unprovisioned", "Broker.Example.com.", "broker.example.com", "A", dnsmessage.TypeA, false},
		{"unsupported_qtype", "_SiP.Example.COM.", "_sip.example.com", "OTHER", dnsmessage.TypeSRV, true},
		{"domain_set_full", "Full.Example.com.", "full.example.com", "A", dnsmessage.TypeA, true},
	} {
		protocol := "udp"
		if tc.tcp {
			protocol = "tcp"
		}
		want[tc.reason] = observation{tc.canonical, tc.qtype, protocol}
		query(buildTestDNSQuery(t, 123, tc.qname, tc.typ), tc.tcp, dnsmessage.RCodeRefused)
	}
	want["malformed_query"] = observation{"", "INVALID", "udp"}
	query(append(makeDNSQueryBytes(t, 123, "normal.example.com"), 0xff), false, dnsmessage.RCodeFormatError)
	query(makeDNSQueryBytes(t, 123, "normal.example.com"), false, dnsmessage.RCodeSuccess)
	if helperCalls != 3 {
		t.Fatalf("local refusals reached helper: %d helper calls, want 3", helperCalls)
	}
	a.mu.Lock()
	fenced := a.egressIntegrityFencedLocked(inst.ID)
	a.mu.Unlock()
	if fenced {
		t.Fatal("domain-set-full refusal fenced network integrity")
	}

	// If custody disappears before listener teardown, attribute the refusal
	// to the attached birth, and do not consult the privileged helper.
	_, err = a.journal.db.Exec("DELETE FROM authority WHERE key='egressSlot:1'")
	mustOK(t, err)
	want["unauthorized"] = observation{"normal.example.com", "A", "udp"}
	query(makeDNSQueryBytes(t, 123, "normal.example.com"), false, dnsmessage.RCodeRefused)
	a.detachEgressDNS(slot, birth)
	page, err := store.Query(t.Context(), inst.ID, "", 25)
	mustOK(t, err)
	if helperCalls != 3 || len(page.Records) != len(want) || page.Counters.DomainSetFull != before.DomainSetFull+1 ||
		page.Counters.Unknown != before.Unknown || page.Counters.Store != before.Store || !egressaudit.ValidCounters(page.Counters) {
		t.Fatalf("unexpected DNS observations after detach: calls=%d records=%d counters=%+v", helperCalls, len(page.Records), page.Counters)
	}
	for _, r := range page.Records {
		if !egressaudit.ValidRecord(r) || r.DNS == nil || r.Kind != "dns_refused_window" || r.SandboxID != inst.ID || r.Owner != inst.Owner.NodeID ||
			r.Birth != birth || !validBootID(r.BootID) || r.BootID != a.bootID || r.Generation != receipt.Generation || r.PolicyDigest != receipt.PolicyDigest ||
			r.Slot != slot || r.Count != 1 || !r.First.Equal(now) || !r.Last.Equal(now) {
			t.Fatalf("bad DNS audit record: %+v", r)
		}
		if got := (observation{r.DNS.QName, r.DNS.QType, r.Packet.Protocol}); got != want[r.DNS.Reason] {
			t.Fatalf("DNS reason %q: got %+v, want %+v", r.DNS.Reason, got, want[r.DNS.Reason])
		}
		delete(want, r.DNS.Reason)
	}
	if len(want) != 0 || !strings.Contains(egressaudit.RenderMetrics(page.Counters), "sandbox_node_egress_domain_set_full_refusals_total 1\n") {
		t.Fatalf("missing DNS refusal reasons or metric: %+v", want)
	}
}

func TestEgressDNSRefusalAuditAfterNetworkUpdate(t *testing.T) {
	h, base := autoPauseHarness(t, 12000, 12001)
	engine := &updateNetworkTestEngine{domainLifecycleEngine: &domainLifecycleEngine{}, genByID: make(map[string]uint32)}
	s := startRemoteSuspensionHarness(t, h, &struct {
		*suspensionStateEngine
		rulesPolicy
		networkUpdateEngine
	}{base, rulesPolicy{}, engine}, true)
	a := h.agent
	a.egressDNS.listen = loopbackDNSListen
	i, err := s.Create(t.Context(), h.request())
	mustOK(t, err)
	update := func(name string) core.Instance {
		t.Helper()
		next, err := a.UpdateNetwork(t.Context(), UpdateNetworkRequest{
			ID: i.ID, OperationID: name, Egress: egress.Request{NetworkPresent: true, AllowDomains: []string{name}},
		})
		mustOK(t, err)
		return next
	}
	first := update("one.example.com")
	birth := "birth-" + i.ID
	a.egressDNS.mu.Lock()
	addr := a.egressDNS.listeners[birth].listener.UDPAddr()
	a.egressDNS.mu.Unlock()
	next := update("two.example.com")
	if first.Egress.Digest == next.Egress.Digest {
		t.Fatal("network update did not change policy")
	}

	// Lose journal custody before detach. The original listener must refuse
	// the query and attribute it to the last applied receipt, not the first.
	_, err = a.journal.db.Exec("DELETE FROM authority WHERE key='egressSlot:1'")
	mustOK(t, err)
	if got := sendLoopbackUDP(t, addr, makeDNSQueryBytes(t, 42, "two.example.com")); got.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("unauthorized DNS response: %v", got.RCode)
	}
	a.detachEgressDNS(1, birth)
	page, err := a.egressAudit.store.Query(t.Context(), i.ID, "", 10)
	mustOK(t, err)
	if len(page.Records) != 1 {
		t.Fatalf("got %d DNS records, want one refusal", len(page.Records))
	}
	r := page.Records[0]
	if r.DNS == nil || r.DNS.Reason != "unauthorized" || r.Birth != birth || r.Generation != 3 || r.PolicyDigest != next.Egress.Digest {
		t.Fatalf("refusal attributed to the wrong network generation: %+v", r)
	}
}

func newDNSAuditRecorder(t *testing.T) (*Agent, *egressaudit.Store) {
	t.Helper()
	dir := t.TempDir()
	mustOK(t, os.Chmod(dir, 0700))
	s, err := egressaudit.Open(dir)
	mustOK(t, err)
	a := &Agent{bootID: "test-boot", egressDNS: newEgressDNSRuntime(t.Context()), egressAudit: &egressAuditRuntime{store: s}}
	t.Cleanup(func() { _ = s.Close() })
	return a, s
}

func TestEgressDNSRefusalAuditFloodAndStop(t *testing.T) {
	for _, tc := range []struct {
		name         string
		wantRows     int
		wantOverflow uint64
	}{
		{"identical", 1, 0},
		{"random-subdomains", 65, 10000 - 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const queries = 10000
			a, store := newDNSAuditRecorder(t)
			now := time.Now().UTC()
			setWallTime(a, now)
			auth := egressDNSAuth{
				id: "audit-flood", owner: "node-a", hasDomains: true, domains: domainTestCeiling().Domains,
				receipt: domainTestReceipt("audit-flood-birth", strings.Repeat("a", 64)),
			}
			rng := rand.New(rand.NewPCG(1, 2))
			const workers = 8
			var wg sync.WaitGroup
			for worker := range workers {
				wires := make([][]byte, queries/workers)
				for i := range wires {
					name := "example.net"
					if tc.wantOverflow > 0 {
						// Random labels with a unique suffix to guarantee exactly 10k keys.
						name = strconv.FormatUint(rng.Uint64(), 36) + "-" + strconv.Itoa(worker*len(wires)+i) + ".example.net"
					}
					wires[i] = makeDNSQueryBytes(t, uint16(i), name)
				}
				wg.Go(func() {
					for _, wire := range wires {
						reply, err := a.handleAuthorizedDNSQuery(t.Context(), 1, "", auth, wire, false)
						var p dnsmessage.Parser
						h, parseErr := p.Start(reply)
						if err != nil || parseErr != nil || h.RCode != dnsmessage.RCodeRefused {
							t.Errorf("flood query not refused: code=%v err=%v parse=%v", h.RCode, err, parseErr)
							return
						}
					}
				})
			}
			wg.Wait()
			before, err := store.Query(t.Context(), auth.id, "", 100)
			mustOK(t, err)
			if len(before.Records) != 0 {
				t.Fatal("DNS recorder wrote directly to SQLite before flush")
			}
			a.stopEgressDNS()
			page, err := store.Query(t.Context(), auth.id, "", 100)
			mustOK(t, err)
			if len(page.Records) != tc.wantRows || page.Counters.Suppressed != tc.wantOverflow || page.Counters.Store != 0 {
				t.Fatalf("bad flush size/counters: rows=%d want=%d counters=%+v", len(page.Records), tc.wantRows, page.Counters)
			}
			var total, overflow uint64
			for _, r := range page.Records {
				if !egressaudit.ValidRecord(r) || r.DNS == nil || !r.First.Equal(now) || !r.Last.Equal(now) {
					t.Fatalf("bad audit record: %+v", r)
				}
				total += r.Count
				if r.DNS.QName == "_overflow_" {
					overflow += r.Count
					if r.DNS.QType != "OTHER" {
						t.Fatalf("bad overflow metadata: %+v", r.DNS)
					}
				}
			}
			if total != queries || overflow != tc.wantOverflow {
				t.Fatalf("incorrect DNS coalescing: total=%d overflow=%d", total, overflow)
			}
		})
	}
}

func TestEgressDNSRefusalAuditGlobalLimitAndWindowRollover(t *testing.T) {
	a, store := newDNSAuditRecorder(t)
	w := &a.egressDNS.audit
	now := time.Now().UTC()
	id := a.dnsIdentity("bounded-sandbox", "node-a", 1, domainTestReceipt("bounded-birth", strings.Repeat("a", 64)))
	first := dnsAuditKey{id, "udp", "first.example.net", "A", "domain_not_permitted"}
	w.record(first, now.Add(time.Millisecond))
	// Keep the first birth's reserved overflow bucket under global pressure.
	for i := range maxDNSAuditKeysTotal + 100 {
		k := first
		k.identity.birth = "birth-" + strconv.Itoa(i)
		w.record(k, now)
		if w.used > maxDNSAuditKeysTotal {
			t.Fatalf("global DNS audit bound exceeded at birth %d: %d", i, w.used)
		}
	}
	if !w.record(dnsAuditKey{id, "tcp", "second.example.net", "AAAA", "domain_denied"}, now) {
		t.Fatal("global cap failed to collapse previously unseen key")
	}
	if !w.record(dnsAuditKey{id, "udp", "third.example.net", "OTHER", "unsupported_qtype"}, now) {
		t.Fatal("mixed overflow protocol and reason bypassed the cap")
	}
	updated := id
	updated.generation++
	if !w.record(dnsAuditKey{updated, "tcp", "fourth.example.net", "A", "domain_not_permitted"}, now) {
		t.Fatal("a new generation bypassed the cap")
	}
	// Repeated exact keys still increment and tolerate inverted clock samples.
	if w.record(first, now) {
		t.Fatal("global cap suppressed an existing key")
	}
	for _, b := range w.births {
		if len(b.keys) > 64 {
			t.Fatal("regular keys exceeded per-birth cap")
		}
	}
	w.flush(store, id.birth)
	if w.used != maxDNSAuditKeysTotal-2 {
		t.Fatalf("detach did not release regular and overflow capacity: %d", w.used)
	}
	// A new event for the flushed birth starts a new window/row.
	if w.record(first, now.Add(time.Second)) {
		t.Fatal("capacity not reusable after flush")
	}
	w.flush(store, id.birth)
	page, err := store.Query(t.Context(), id.sandboxID, "", 25)
	mustOK(t, err)
	if len(page.Records) != 3 {
		t.Fatalf("wrong window rows: %+v", page.Records)
	}
	original, overflow, next := page.Records[0], page.Records[1], page.Records[2]
	if original.Count != 2 || !original.First.Equal(now) || !original.Last.Equal(now.Add(time.Millisecond)) ||
		overflow.DNS.QName != "_overflow_" || overflow.Packet.Protocol != "tcp" || overflow.Count != 2 ||
		next.Count != 1 || !next.First.Equal(now.Add(time.Second)) {
		t.Fatalf("bad timestamps or overflow/rollover: %+v", page.Records)
	}
}
