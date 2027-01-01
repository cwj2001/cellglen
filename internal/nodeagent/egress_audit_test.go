package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	_ "unsafe" // go:linkname for the firecracker test-only peer UID override

	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egress/nflog"
	"github.com/cwj2001/cellglen/internal/egressaudit"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

func TestEgressAuditCommandUnion(t *testing.T) {
	q := command{Operation: "egressAudit", Audit: &EgressAuditQuery{SandboxID: "sandbox-a", Limit: 25}}
	if !validCommand(q) {
		t.Fatal("valid audit query rejected")
	}
	b, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	var decoded command
	if err = json.Unmarshal(b, &decoded); err != nil || decoded.Audit == nil || !validCommand(decoded) {
		t.Fatal("audit wire roundtrip", err)
	}
	q.ID = "sandbox-a"
	if validCommand(q) {
		t.Fatal("accepted mixed audit command")
	}
	for _, operation := range []string{"info", "create", "remove", "diagnostics"} {
		if validCommand(command{Operation: operation, Audit: &EgressAuditQuery{SandboxID: "sandbox-a"}}) {
			t.Fatal("audit payload crossed command union")
		}
	}
}
func TestEgressAuditResultBounds(t *testing.T) {
	q := EgressAuditQuery{SandboxID: "sandbox-a", Limit: 1}
	r := EgressAuditResult{Page: egressaudit.Page{Version: 1, Records: []egressaudit.Record{}}}
	if !ValidateEgressAudit(q, r) {
		t.Fatal("empty retained page rejected")
	}
	r.Page.NextCursor = string(make([]byte, 2049))
	if ValidateEgressAudit(q, r) {
		t.Fatal("oversized cursor accepted")
	}
	r.Page.NextCursor = ""
	r.Page.Counters.Intervals = []egressaudit.LossInterval{{Reason: "private raw error"}}
	if ValidateEgressAudit(q, r) {
		t.Fatal("unsafe loss projection accepted")
	}
}

func TestAuditDiagnosticsRetainPersistenceFailureAcrossRecovery(t *testing.T) {
	h := recoveryHarness(t)
	ctx := context.Background()
	instance, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	fault, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "egress-audit.sqlite"))
	mustOK(t, err)
	defer fault.Close()
	_, err = fault.Exec("CREATE TRIGGER audit_write_failure BEFORE INSERT ON metadata BEGIN SELECT RAISE(FAIL,'fixture write failure'); END")
	mustOK(t, err)
	now := time.Now().UTC()
	if _, err := h.agent.egressAudit.store.Put(ctx, egressaudit.Record{SandboxID: instance.ID, First: now, Last: now, Count: 1}); err == nil {
		t.Fatal("write-failure fixture did not fail persistence")
	}
	for _, available := range []bool{false, true} {
		if available {
			_, err := fault.Exec("DROP TRIGGER audit_write_failure")
			mustOK(t, err)
			mustOK(t, h.agent.egressAudit.store.CheckPersistence(ctx))
		}
		result, err := h.client.EgressAudit(ctx, EgressAuditQuery{SandboxID: instance.ID, Limit: 25})
		mustOK(t, err)
		if result.Page.Counters.PersistenceAvailable != available {
			t.Fatalf("persistence availability lost in authenticated diagnostic round trip: want %v", available)
		}
		retained := false
		for _, interval := range result.Page.Counters.Intervals {
			retained = retained || interval.Reason == "persistence_unavailable"
		}
		if !retained {
			t.Fatal("diagnostic page dropped the persistence-loss interval")
		}
		metric := "sandbox_node_egress_audit_persistence_available 0"
		if available {
			metric = "sandbox_node_egress_audit_persistence_available 1"
		}
		if !strings.Contains(egressaudit.RenderMetrics(result.Page.Counters), metric) {
			t.Fatal("diagnostic metrics unavailable after persistence failure/recovery")
		}
	}
}

// Use the same unprivileged peer fixture as firecracker's daemon tests without
// exposing a production API to change the trusted UID.
//
//go:linkname auditTestServerUID github.com/cwj2001/cellglen/internal/vmm/firecracker.daemonExpectedServerUID
var auditTestServerUID uint32

const nodeAuditNativeID = "sb-11111111111111111111111111111111"

type nativeAuditTestEngine struct {
	*updateNetworkTestEngine
	aliasSID string
}

func (e *nativeAuditTestEngine) NativeIDFor(id string) string {
	if id == e.aliasSID {
		return nodeAuditNativeID
	}
	return ""
}

type nodeAuditDaemon struct {
	id                 string
	receipt            atomic.Pointer[firecracker.NetworkReceipt]
	opens              atomic.Int32
	failOpen           atomic.Bool
	refresh            func() string
	counters           chan firecracker.NetworkReceipt
	denied, suppressed atomic.Uint64
	counterReads       atomic.Int32
}

func (d *nodeAuditDaemon) serveAuditRPC(t *testing.T, conn *net.UnixConn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req, input, err := firecracker.ReadHelperRPCRequest(conn)
	if err != nil {
		t.Error(err)
		return
	}
	if !slices.Equal(req.Args, []string{"--id", d.id, "--slot", "30"}) {
		t.Errorf("wrong audit slot: %+v", req)
		return
	}
	var fd *os.File
	var result any
	receipt := *d.receipt.Load()
	switch req.Verb {
	case "net-audit-open":
		if d.failOpen.Load() {
			_ = firecracker.WriteHelperRPCResponse(conn, firecracker.HelperRPCResponse{Error: "audit helper unavailable"}, nil, nil)
			return
		}
		d.opens.Add(1)
		raw, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
		if err != nil {
			t.Error(err)
			return
		}
		fd = os.NewFile(uintptr(raw), "node-audit")
		defer fd.Close()
	case "net-audit-rules":
		if reason := d.refresh(); reason != "" {
			_ = firecracker.WriteHelperRPCResponse(conn, firecracker.HelperRPCResponse{Error: reason}, nil, nil)
			return
		}
	case "audit-counters":
		var asked firecracker.NetworkReceipt
		if err := json.Unmarshal(input, &asked); err != nil {
			t.Error(err)
			return
		}
		select {
		case d.counters <- asked:
		default:
		}
		d.counterReads.Add(1)
		result = nflog.CounterSnapshot{Birth: asked.Birth, Generation: asked.Generation, ObservedAt: time.Now().UTC(),
			Denied: d.denied.Load(), Suppressed: d.suppressed.Load()}
	default:
		t.Errorf("unexpected audit verb %q", req.Verb)
		return
	}
	if result == nil {
		result = firecracker.AuditOpenResponse{Version: 1, Receipt: receipt, Rules: []egress.RuleIdentity{
			{Number: 0, Class: "deny", ID: "terminal-deny"},
			{Number: 1, Class: "workload", ID: receipt.PolicyDigest},
		}}
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Error(err)
		return
	}
	if err := firecracker.WriteHelperRPCResponse(conn, firecracker.HelperRPCResponse{OK: true}, raw, fd); err != nil {
		t.Error(err)
	}
}

func serveNodeAuditDaemon(t *testing.T, d *nodeAuditDaemon) string {
	t.Helper()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err == unix.EPERM || err == unix.EAFNOSUPPORT {
		t.Skipf("netlink unavailable: %v", err)
	}
	mustOK(t, err)
	_ = unix.Close(fd)
	dir, err := os.MkdirTemp("/tmp", "cg-sock-*")
	mustOK(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "audit.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	mustOK(t, err)
	prev := auditTestServerUID
	auditTestServerUID = uint32(os.Geteuid())
	t.Cleanup(func() { auditTestServerUID = prev })

	done := make(chan struct{})
	go func() {
		defer close(done)
		// A final counter read can run while a policy refresh is still blocked.
		var calls sync.WaitGroup
		defer calls.Wait()
		for {
			conn, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			calls.Go(func() { d.serveAuditRPC(t, conn) })
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	return path
}

func attachNodeAudit(t *testing.T, refresh func() string) (*Agent, *egressAuditStream, *nodeAuditDaemon) {
	t.Helper()
	h := recoveryHarness(t)
	instance, err := h.client.Create(t.Context(), h.request())
	mustOK(t, err)
	receipt := domainTestReceipt("audit-birth", instance.Egress.Digest)
	d := &nodeAuditDaemon{id: nodeAuditNativeID, refresh: refresh, counters: make(chan firecracker.NetworkReceipt, 1)}
	d.receipt.Store(&receipt)
	t.Setenv(firecracker.HelperDaemonSocketEnv, serveNodeAuditDaemon(t, d))
	t.Cleanup(h.stop)
	a := h.agent
	a.mu.Lock()
	a.cfg.Worker.Helper = "/helper"
	a.engine = &nativeAuditTestEngine{aliasSID: instance.ID, updateNetworkTestEngine: &updateNetworkTestEngine{
		domainLifecycleEngine: &domainLifecycleEngine{
			suspensionStateEngine: &suspensionStateEngine{stateEngine: h.engine},
			ceiling:               egress.Ceiling{Version: egress.SchemaVersion, Mode: egress.Deny},
			slots:                 map[string]int{instance.ID: 30},
			births:                map[string]string{instance.ID: receipt.Birth},
		},
		genByID: map[string]uint32{instance.ID: 2},
	}}
	a.mu.Unlock()
	r := a.egressAudit
	r.counterActive = time.Hour // These fixtures drive polls explicitly.
	mustOK(t, a.AttachEgressAudit(t.Context(), "/helper", instance.ID, 30, receipt))
	r.mu.Lock()
	entry := r.streams[receipt.Birth]
	r.mu.Unlock()
	if entry == nil || !entry.stream.IsInProcess() {
		t.Fatal("missing in-process stream")
	}
	return a, entry, d
}

func TestPublishedReceiptRefreshRoutesAuditAndDNS(t *testing.T) {
	ctx := t.Context()
	t.Setenv(firecracker.HelperDaemonSocketEnv, "") // restore the caller's environment on cleanup
	mustOK(t, os.Unsetenv(firecracker.HelperDaemonSocketEnv))
	const helper, slot = "/helper", 30
	type dnsCall struct {
		helper, id string
		slot       int
		request    firecracker.DomainDNSRequest
	}
	queries := make(chan dnsCall, 3)
	installLoopbackDNSHooks(t, func(_ context.Context, helper, id string, slot int, req firecracker.DomainDNSRequest) (firecracker.DomainDNSResponse, error) {
		queries <- dnsCall{helper, id, slot, req}
		if req.TCP {
			return firecracker.DomainDNSResponse{}, firecracker.ErrNetworkIntegrity
		}
		return firecracker.DomainDNSResponse{
			Version:        1,
			Reply:          makeDNSAReplyBytes(req.Query, [4]byte{198, 51, 100, 10}),
			LeaseExpiresAt: time.Now().Add(time.Minute),
		}, nil
	})
	h := peerAdmissionHarness(t)
	daemon := &nodeAuditDaemon{id: nodeAuditNativeID, refresh: func() string { return "" }, counters: make(chan firecracker.NetworkReceipt, 1)}
	h.cfg.Worker.HelperSocket = serveNodeAuditDaemon(t, daemon)
	h.engine.cfg = h.cfg.Worker
	model := &domainLifecycleEngine{
		suspensionStateEngine: &suspensionStateEngine{stateEngine: h.engine},
		ceiling:               domainTestCeiling(),
		slots:                 make(map[string]int),
		births:                make(map[string]string),
	}
	engine := &nativeAuditTestEngine{updateNetworkTestEngine: &updateNetworkTestEngine{domainLifecycleEngine: model}}
	a, err := New(h.cfg, engine, h.resources)
	mustOK(t, err)
	h.agent = a
	t.Cleanup(h.stop)
	// The lifecycle fixture never calls a native network helper; this test
	// attaches the same network receipt callbacks the worker uses.
	mustOK(t, model.SetEgressAuditObserver(nil, nil))
	create := h.request()
	create.Egress.Internet = new(true)
	engine.aliasSID = create.ID
	i, err := a.Create(ctx, create)
	mustOK(t, err)
	first := domainTestReceipt("published-birth", i.Egress.Digest)
	daemon.receipt.Store(&first)
	mustOK(t, a.AttachEgressAudit(ctx, helper, i.ID, slot, first))
	a.egressAudit.mu.Lock()
	reader := a.egressAudit.streams[first.Birth]
	a.egressAudit.mu.Unlock()
	a.egressDNS.mu.Lock()
	dns := a.egressDNS.listeners[first.Birth]
	a.egressDNS.mu.Unlock()
	if reader == nil || dns == nil {
		t.Fatal("initial receipt did not attach audit and DNS")
	}
	checkCall := func(expected firecracker.NetworkReceipt) {
		t.Helper()
		select {
		case call := <-queries:
			if call.helper != helper || call.id != nodeAuditNativeID || call.slot != slot ||
				call.request.Receipt != expected || !call.request.ExecutionCutoff.Equal(i.ExpiresAt) {
				t.Fatalf("DNS helper got wrong identity, receipt, or execution cutoff: %+v", call)
			}
		default:
			t.Fatal("DNS reused a cached response instead of consulting the helper")
		}
	}
	query := func(qid uint16, expected firecracker.NetworkReceipt) {
		t.Helper()
		hdr := sendLoopbackUDP(t, dns.listener.UDPAddr(), makeDNSQueryBytes(t, qid, "api.example.com"))
		if hdr.ID != qid || hdr.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("DNS failed with generation %d: %+v", expected.Generation, hdr)
		}
		checkCall(expected)
	}
	query(1, first)
	next := first
	next.Generation++
	next.PlanDigest = strings.Repeat("c", 64)
	next.EnforcementDigest = strings.Repeat("d", 64)
	daemon.receipt.Store(&next)
	// The worker first binds the new receipt and then invokes the
	// publication observer to refresh the audit rules in place.
	mustOK(t, a.AttachEgressAudit(ctx, helper, i.ID, slot, next))
	mustOK(t, a.reattachEgressAudit(ctx, helper, i.ID, slot, next))
	query(2, next)
	a.egressAudit.mu.Lock()
	current := a.egressAudit.streams[first.Birth]
	a.egressAudit.mu.Unlock()
	a.egressDNS.mu.Lock()
	currentDNS := a.egressDNS.listeners[first.Birth]
	a.egressDNS.mu.Unlock()
	if current != reader || *reader.receipt.Load() != next || daemon.opens.Load() != 1 || currentDNS != dns {
		t.Fatal("receipt refresh lost the live audit reader or DNS listener")
	}
	boundID, _, ok := a.egressBindingForSlot(slot, next.Birth)
	if !ok || boundID != i.ID {
		t.Fatalf("audit slot no longer belongs to the logical sandbox: %q", boundID)
	}
	// A transport change misses the UDP cache. An integrity refusal from the
	// native helper must fence the logical sandbox that authorized the query.
	reply, err := a.handleEgressDNSQuery(ctx, slot, next.Birth, helper, makeDNSQueryBytes(t, 3, "api.example.com"), true, dns)
	mustOK(t, err)
	var response dnsmessage.Message
	mustOK(t, response.Unpack(reply))
	checkCall(next)
	if response.Header.RCode != dnsmessage.RCodeServerFailure || !a.egressIntegrityFenced(i.ID) || a.egressIntegrityFenced(nodeAuditNativeID) {
		t.Fatalf("native DNS integrity failure did not fence logical sandbox: %+v", response.Header)
	}
	var fencedID string
	mustOK(t, a.journal.db.QueryRow("SELECT id FROM integrity_fences WHERE id IN (?, ?)", i.ID, nodeAuditNativeID).Scan(&fencedID))
	if fencedID != i.ID {
		t.Fatalf("persisted DNS integrity fence under %q, want %q", fencedID, i.ID)
	}
}

func TestReattachEgressAuditInPlaceAndFence(t *testing.T) {
	var tampered atomic.Bool
	a, entry, d := attachNodeAudit(t, func() string {
		if tampered.Load() {
			return "installed network policy mismatch"
		}
		return ""
	})
	initial := *entry.receipt.Load()
	next := initial
	next.Generation++
	next.PolicyDigest = strings.Repeat("c", 64)
	d.receipt.Store(&next)
	r := a.egressAudit
	r.mu.Lock()
	r.degraded[entry.id] = egressAuditProblem{slot: entry.slot, birth: entry.birth}
	r.mu.Unlock()
	start := time.Now()
	err := a.reattachEgressAudit(t.Context(), "/helper", entry.id, entry.slot, next)
	elapsed := time.Since(start)
	mustOK(t, err)
	r.mu.Lock()
	current := r.streams[entry.birth]
	_, degraded := r.degraded[entry.id]
	r.mu.Unlock()
	if elapsed >= 500*time.Millisecond || current != entry || degraded || d.opens.Load() != 1 || entry.life.Err() != nil || *entry.receipt.Load() != next {
		t.Fatalf("refresh replaced or stalled reader: %s, opens=%d, degraded=%t", elapsed, d.opens.Load(), degraded)
	}
	if err := entry.stream.UpdateReceipt(initial, []egress.RuleIdentity{{Number: 0, Class: "deny", ID: "terminal-deny"}}); err == nil {
		t.Fatal("stream did not advance generation")
	}
	pollCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	entry.refreshCounters(pollCtx)
	select {
	case asked := <-d.counters:
		if asked != next {
			t.Fatalf("counter poll still uses %+v, want %+v", asked, next)
		}
	default:
		t.Fatal("counter poller did not survive refresh")
	}

	// Conflicting policy digest at equal generation must fail closed with
	// ErrNetworkIntegrity instead of falling through to destructive reopen.
	conflicting := next
	conflicting.PolicyDigest = strings.Repeat("d", 64)
	d.receipt.Store(&conflicting)
	if err := a.reattachEgressAudit(t.Context(), "/helper", entry.id, entry.slot, conflicting); !errors.Is(err, firecracker.ErrNetworkIntegrity) || d.opens.Load() != 1 {
		t.Fatalf("equal-gen conflicting receipt not rejected in-place: err=%v opens=%d", err, d.opens.Load())
	}
	d.receipt.Store(&next)

	tampered.Store(true)
	if err := a.reattachEgressAudit(t.Context(), "/helper", entry.id, entry.slot, next); !errors.Is(err, firecracker.ErrNetworkIntegrity) {
		t.Fatalf("integrity failure downgraded: %v", err)
	}
	// Exercise the real caller: an inspection failure must be durable and
	// cannot be retried as an availability failure by opening another reader.
	q := UpdateNetworkRequest{ID: entry.id, OperationID: "tampered-audit"}
	out := a.executeUpdateNetwork(t.Context(), command{Operation: "updateNetwork", ID: entry.id, UpdateNetwork: &q})
	if !out.Pending || out.Code != "execution_failed" || !a.egressIntegrityFenced(entry.id) || d.opens.Load() != 1 || *entry.receipt.Load() != next {
		t.Fatalf("missing integrity fence or reopened after mismatch: %+v", out)
	}
	var phase string
	mustOK(t, a.journal.db.QueryRow("SELECT phase FROM bindings WHERE id=?", entry.id).Scan(&phase))
	if phase != egressIntegrityUnknownPhase {
		t.Fatalf("integrity fence not persisted: %q", phase)
	}
}

func TestReattachEgressAuditReopensOnTransientFailure(t *testing.T) {
	a, old, d := attachNodeAudit(t, func() string { return "audit helper unavailable" })
	next := *old.receipt.Load()
	next.Generation++
	d.receipt.Store(&next)
	mustOK(t, a.reattachEgressAudit(t.Context(), "/helper", old.id, old.slot, next))
	r := a.egressAudit
	r.mu.Lock()
	current := r.streams[old.birth]
	r.mu.Unlock()
	if current == nil || current == old || *current.receipt.Load() != next || old.life.Err() == nil || d.opens.Load() != 2 {
		t.Fatal("transient refresh failure did not replace the reader exactly once")
	}
}

func TestReattachAliasedLegacyAuditStream(t *testing.T) {
	h := recoveryHarness(t)
	a := h.agent
	i, err := h.client.Create(t.Context(), h.request())
	mustOK(t, err)
	a.mu.Lock()
	a.engine = &nativeAuditTestEngine{aliasSID: i.ID, updateNetworkTestEngine: &updateNetworkTestEngine{
		domainLifecycleEngine: &domainLifecycleEngine{suspensionStateEngine: &suspensionStateEngine{stateEngine: h.engine}},
	}}
	a.mu.Unlock()

	const helper, slot = "/helper", 30
	bin := t.TempDir()
	messagePath := filepath.Join(bin, "attached")
	mustOK(t, os.WriteFile(filepath.Join(bin, "sudo"), []byte(`#!/bin/sh
[ "$*" = "-n /helper net-audit --id $AUDIT_NATIVE_ID --slot 30" ] || exit 42
IFS= read -r attached < "$AUDIT_ATTACHMENT" || exit 43
printf '%s\n' "$attached"
exec /bin/sleep 60
`), 0700))
	t.Setenv("PATH", bin)
	t.Setenv("AUDIT_NATIVE_ID", nodeAuditNativeID)
	t.Setenv("AUDIT_ATTACHMENT", messagePath)
	t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
	t.Cleanup(h.stop)
	a.egressAudit.counterActive = time.Hour

	first := domainTestReceipt("legacy-birth", i.Egress.Digest)
	writeAttachment := func(r firecracker.NetworkReceipt) {
		t.Helper()
		out, err := json.Marshal(firecracker.AuditMessage{Version: 1, Kind: "attached", Reason: "attach",
			SandboxID: nodeAuditNativeID, Birth: r.Birth, BootID: r.BootID, PolicyDigest: r.PolicyDigest,
			Generation: r.Generation, ReceivedAt: time.Now().UTC(), Receipt: &r})
		mustOK(t, err)
		mustOK(t, os.WriteFile(messagePath, append(out, '\n'), 0600))
	}
	readStream := func() *egressAuditStream {
		t.Helper()
		r := a.egressAudit
		r.mu.Lock()
		defer r.mu.Unlock()
		s := r.streams[first.Birth]
		if s == nil || s.stream.IsInProcess() {
			t.Fatal("missing legacy stream")
		}
		return s
	}

	writeAttachment(first)
	mustOK(t, a.AttachEgressAudit(t.Context(), helper, i.ID, slot, first))
	old := readStream()
	next := first
	next.Generation++
	writeAttachment(next)
	mustOK(t, a.reattachEgressAudit(t.Context(), helper, i.ID, slot, next))
	if current := readStream(); current == old || old.life.Err() == nil || *current.receipt.Load() != next {
		t.Fatal("legacy reader did not reattach to the updated native slot")
	}
}

func TestReattachEgressAuditMarksDegradedWhenReplacementFails(t *testing.T) {
	a, old, d := attachNodeAudit(t, func() string { return "audit helper unavailable" })
	next := *old.receipt.Load()
	next.Generation++
	d.receipt.Store(&next)
	d.failOpen.Store(true)
	if err := a.reattachEgressAudit(t.Context(), "/helper", old.id, old.slot, next); err == nil {
		t.Fatal("expected replacement open failure")
	}
	r := a.egressAudit
	r.mu.Lock()
	stream := r.streams[old.birth]
	problem, degraded := r.degraded[old.id]
	r.mu.Unlock()
	if stream != nil || !degraded || problem.slot != old.slot || problem.birth != old.birth {
		t.Fatalf("failed replacement did not mark degraded: stream=%v degraded=%t problem=%+v", stream, degraded, problem)
	}
	diag := a.egressAuditCommand(t.Context(), command{Operation: "egressAudit", Audit: &EgressAuditQuery{SandboxID: old.id, Limit: 25}}, nil)
	if diag.Audit == nil || !diag.Audit.Page.AttachmentUnavailable || diag.Audit.Page.LostCountKnown {
		t.Fatalf("diagnostics did not report degraded attachment: %+v", diag)
	}
	// Once helper recovers, a subsequent reattach must see degraded==true and reattach.
	d.failOpen.Store(false)
	mustOK(t, a.reattachEgressAudit(t.Context(), "/helper", old.id, old.slot, next))
	r.mu.Lock()
	recovered := r.streams[old.birth]
	_, stillDegraded := r.degraded[old.id]
	r.mu.Unlock()
	if recovered == nil || stillDegraded || d.opens.Load() != 2 {
		t.Fatalf("subsequent reattach did not recover degraded stream: recovered=%v degraded=%t opens=%d", recovered, stillDegraded, d.opens.Load())
	}
}

func TestReattachEgressAuditDetachDuringRefresh(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	a, old, d := attachNodeAudit(t, func() string {
		close(entered)
		<-release
		return ""
	})
	defer unblock()
	next := *old.receipt.Load()
	next.Generation++
	d.receipt.Store(&next)
	result := make(chan error, 1)
	go func() { result <- a.reattachEgressAudit(t.Context(), "/helper", old.id, old.slot, next) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh did not start")
	}
	a.DetachEgressAudit(old.slot, old.birth)
	unblock()
	mustOK(t, <-result)
	r := a.egressAudit
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.streams[old.birth] != nil || r.attaching[old.birth] != nil || d.opens.Load() != 1 || old.life.Err() == nil {
		t.Fatal("refresh resurrected a detached reader")
	}
}

func TestEgressCounterPollsStaggerAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A saturated pool records each attempted poll without spawning a helper.
		r := &egressAuditRuntime{store: &egressaudit.Store{}, counterSlots: make(chan struct{}, 1),
			counterIdle: 120 * time.Second, counterActive: 30 * time.Second}
		r.counterSlots <- struct{}{}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		for _, slot := range []int{30, 31} {
			go r.pollEgressCountersDynamic(&egressAuditStream{life: ctx, slot: slot}, "/helper", firecracker.ReadAuditCounters)
		}
		delayed, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.pollEgressCountersDynamic(&egressAuditStream{life: delayed, slot: 29}, "/helper", firecracker.ReadAuditCounters)
		}()
		synctest.Wait()
		stop()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("poller did not exit during its initial delay")
		}
		// Stagger the baseline, then keep the two idle streams quiet for
		// four active intervals rather than polling both every 30 seconds.
		for _, step := range []struct {
			seconds int
			want    uint64
		}{{1, 1}, {1, 2}, {30, 2}, {88, 2}, {1, 3}, {1, 4}} {
			time.Sleep(time.Duration(step.seconds) * time.Second)
			synctest.Wait()
			if got := r.store.Snapshot().Unknown; got != step.want {
				t.Fatalf("got %d poll attempts, want %d", got, step.want)
			}
		}
	})
}

func TestEgressCounterActivityAcceleratesThenReturnsToIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r := &egressAuditRuntime{store: &egressaudit.Store{}, counterSlots: make(chan struct{}, 1),
			counterIdle: 120 * time.Millisecond, counterActive: 30 * time.Millisecond}
		collector := egressaudit.NewCollector(ctx, r.store, "node", func(int, string) (string, string, bool) {
			return "", "", false
		})
		defer collector.Close()
		s := &egressAuditStream{id: "logical", helperID: nodeAuditNativeID, slot: 29, life: ctx, activity: make(chan struct{}, 1)}
		s.receipt.Store(&firecracker.NetworkReceipt{Birth: "test", Generation: 1})
		var calls atomic.Int32
		var denied, suppressed atomic.Uint64
		go r.pollEgressCountersDynamic(s, "/helper", func(_ context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) (nflog.CounterSnapshot, error) {
			if id != nodeAuditNativeID || helper != "/helper" || slot != s.slot {
				t.Errorf("periodic poll targeted %q %q slot %d", helper, id, slot)
			}
			calls.Add(1)
			return nflog.CounterSnapshot{Birth: receipt.Birth, Generation: receipt.Generation, ObservedAt: time.Now(), Denied: denied.Load(), Suppressed: suppressed.Load()}, nil
		})
		check := func(ms time.Duration, want int32) {
			t.Helper()
			time.Sleep(ms * time.Millisecond)
			synctest.Wait()
			if got := calls.Load(); got != want {
				t.Fatalf("got %d reads, want %d", got, want)
			}
		}
		check(30, 1) // baseline
		// A port-only update must not discard the intervening counter delta.
		s.receipt.Store(&firecracker.NetworkReceipt{Birth: "test", Generation: 2, EgressGeneration: 1})
		s.offer(collector, firecracker.AuditMessage{Kind: "packet", Verdict: "allow"})
		check(30, 1)
		denied.Store(5)
		s.offer(collector, firecracker.AuditMessage{Kind: "packet", Verdict: "deny"})
		check(0, 2)
		for range 50 {
			s.offer(collector, firecracker.AuditMessage{Kind: "packet", Verdict: "deny"})
		}
		check(29, 2) // a burst is not a burst of RPCs
		check(1, 3)
		check(30, 4)
		check(30, 4) // quiet
		s.offer(collector, firecracker.AuditMessage{Kind: "loss", Reason: "netlink_overrun"})
		check(0, 5)
		check(30, 6)
		suppressed.Store(3)
		check(119, 6)
		check(1, 7)
		check(30, 8) // suppression delta alone reactivated the stream
		if got := r.store.Snapshot(); got.DeniedPackets != 5 || got.Suppressed != 3 {
			t.Fatalf("wrong aggregate deltas: %+v", got)
		}
	})
}

func TestEgressCounterDiagnosticsAndFinalFlush(t *testing.T) {
	a, s, d := attachNodeAudit(t, func() string { return "" })
	query := func(id string) egressaudit.Counters {
		t.Helper()
		out := a.egressAuditCommand(t.Context(), command{Operation: "egressAudit", Audit: &EgressAuditQuery{SandboxID: id}}, nil)
		if out.Audit == nil {
			t.Fatalf("diagnostics: %s", out.Code)
		}
		return out.Audit.Page.Counters
	}
	query("unrelated")
	query(nodeAuditNativeID)
	if n := d.counterReads.Load(); n != 0 {
		t.Fatalf("unrelated query polled the stream %d times", n)
	}
	query(s.id) // establish the real helper baseline
	d.denied.Store(9)
	d.suppressed.Store(2)
	if got := query(s.id); got.DeniedPackets != 9 || got.Suppressed != 2 {
		t.Fatalf("diagnostics returned stale counters: %+v", got)
	}
	d.denied.Store(17)
	d.suppressed.Store(6)
	a.DetachEgressAudit(s.slot, s.birth)
	if got := a.egressAudit.store.Snapshot(); got.DeniedPackets != 17 || got.Suppressed != 6 {
		t.Fatalf("teardown missed final deltas: %+v", got)
	}
	if s.life.Err() == nil {
		t.Fatal("final poll left the stream running")
	}
	a.DetachEgressAudit(s.slot, s.birth)
	query(s.id)
	if n := d.counterReads.Load(); n != 3 {
		t.Fatalf("got %d helper calls, want two diagnostics and one final poll", n)
	}
}

func TestEgressCounterDetachBoundsWedgedRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		life, cancel := context.WithCancel(t.Context())
		defer cancel()
		s := &egressAuditStream{life: life, cancel: cancel, id: "test", birth: "birth", slot: 1,
			polls: make(chan counterRequest), activity: make(chan struct{}, 1)}
		s.receipt.Store(&firecracker.NetworkReceipt{Birth: s.birth, Generation: 1})
		r := &egressAuditRuntime{ctx: t.Context(), store: &egressaudit.Store{}, streams: map[string]*egressAuditStream{s.birth: s},
			counterSlots: make(chan struct{}, 1), counterIdle: 120 * time.Second, counterActive: 30 * time.Second}
		a := &Agent{egressAudit: r}
		entered := make(chan struct{})
		go r.pollEgressCountersDynamic(s, "/helper", func(ctx context.Context, _, id string, _ int, _ firecracker.NetworkReceipt) (nflog.CounterSnapshot, error) {
			if id != s.id {
				t.Errorf("empty helper ID did not default to sandbox ID: got %q", id)
			}
			close(entered)
			<-ctx.Done()
			return nflog.CounterSnapshot{}, ctx.Err()
		})
		start := time.Now()
		done := make(chan struct{})
		go func() { a.DetachEgressAudit(s.slot, s.birth); close(done) }()
		<-entered
		if !r.mu.TryLock() {
			t.Fatal("teardown held the registry lock across a helper call")
		}
		r.mu.Unlock()
		<-done
		if elapsed := time.Since(start); elapsed > time.Second || life.Err() == nil {
			t.Fatalf("wedged final poll blocked detach: %s, %v", elapsed, life.Err())
		}
	})
}

func TestCheckEgressAuditPersistenceCoalescesBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, err := egressaudit.Open(filepath.Join(t.TempDir(), "audit"))
		mustOK(t, err)
		defer store.Close()
		var calls atomic.Int32
		release := make(chan struct{})
		a := &Agent{egressAudit: &egressAuditRuntime{
			store: store,
			probeFn: func(ctx context.Context) error {
				calls.Add(1)
				<-release
				return store.CheckPersistence(ctx)
			},
		}}
		const callers = 256
		results := make(chan error, callers)
		for range callers {
			go func() { results <- a.checkEgressAuditPersistence(t.Context()) }()
		}
		// All callers have joined the flight before its SQLite write can start.
		synctest.Wait()
		close(release)
		for range callers {
			mustOK(t, <-results)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("%d concurrent callers ran %d probes", callers, got)
		}
		time.Sleep(egressAuditPersistenceProbeTTL - time.Nanosecond)
		for range 3 {
			mustOK(t, a.checkEgressAuditPersistence(t.Context()))
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls inside TTL ran %d probes", got)
		}
		time.Sleep(time.Nanosecond)
		mustOK(t, a.checkEgressAuditPersistence(t.Context()))
		if got := calls.Load(); got != 2 {
			t.Fatalf("at TTL expiry got %d probes, want 2", got)
		}
	})
}

func TestCheckEgressAuditPersistenceIsolatesCancelledCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		a := &Agent{egressAudit: &egressAuditRuntime{
			ctx: t.Context(),
			probeFn: func(ctx context.Context) error {
				calls.Add(1)
				<-release
				return ctx.Err()
			},
		}}
		leader, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := make(chan error, 1)
		go func() { first <- a.checkEgressAuditPersistence(leader) }()
		synctest.Wait()
		others := make(chan error, 8)
		for range cap(others) {
			go func() { others <- a.checkEgressAuditPersistence(t.Context()) }()
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case err := <-first:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("cancelled caller returned %v", err)
			}
		default:
			t.Error("cancelled caller stayed blocked on the shared probe")
		}
		close(release)
		for range cap(others) {
			mustOK(t, <-others)
		}
		if err := a.checkEgressAuditPersistence(leader); !errors.Is(err, context.Canceled) {
			t.Fatalf("already-cancelled caller received cached result: %v", err)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("cancelling the first caller caused %d probes, want 1", got)
		}
	})
}

func TestCheckEgressAuditPersistenceNeverCachesErrorsAndInvalidatesOnFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	store, err := egressaudit.Open(dir)
	mustOK(t, err)
	defer store.Close()
	var calls atomic.Int32
	now := time.Now().UTC()
	a := &Agent{egressAudit: &egressAuditRuntime{
		store:    store,
		probeNow: func() time.Time { return now },
		probeFn: func(ctx context.Context) error {
			calls.Add(1)
			return store.CheckPersistence(ctx)
		},
	}}
	ctx := t.Context()
	mustOK(t, a.checkEgressAuditPersistence(ctx))
	fault, err := sql.Open("sqlite3", filepath.Join(dir, "egress-audit.sqlite"))
	mustOK(t, err)
	defer fault.Close()
	_, err = fault.Exec("CREATE TRIGGER audit_write_failure BEFORE INSERT ON metadata BEGIN SELECT RAISE(FAIL,'fixture write failure'); END")
	mustOK(t, err)
	if _, err := store.Put(ctx, egressaudit.Record{SandboxID: "sandbox", First: now, Last: now, Count: 1}); err == nil {
		t.Fatal("trigger did not fail the audit write")
	}
	// The probe clock has not advanced: the prior success would still be valid.
	for want := int32(2); want <= 4; want++ {
		if err := a.checkEgressAuditPersistence(ctx); !errors.Is(err, egressaudit.ErrPersistenceUnavailable) {
			t.Fatalf("probe %d after failed write: %v", want, err)
		}
		if got := calls.Load(); got != want {
			t.Fatalf("got %d probes, want %d; failure was cached", got, want)
		}
	}
	_, err = fault.Exec("DROP TRIGGER audit_write_failure")
	mustOK(t, err)
	mustOK(t, a.checkEgressAuditPersistence(ctx))
	if got := calls.Load(); got != 5 {
		t.Fatalf("recovery ran %d probes, want 5", got)
	}
}

func TestEgressAuditPersistenceProbeToleratesBriefWriteContention(t *testing.T) {
	if egressAuditPersistenceProbeTimeout < time.Second {
		t.Fatalf("probe timeout %v too short under high-concurrency SQLite WAL contention", egressAuditPersistenceProbeTimeout)
	}
	h := recoveryHarness(t)
	ctx := context.Background()
	// Hold a brief SQLite IMMEDIATE transaction (>100ms old timeout, <1s new timeout)
	// to prove concurrent audit writes do not falsely trip egress_audit_unavailable.
	contender, err := sql.Open("sqlite3", filepath.Join(h.cfg.StateDir, "egress-audit.sqlite")+"?_busy_timeout=5000")
	mustOK(t, err)
	defer contender.Close()
	tx, err := contender.Begin()
	mustOK(t, err)
	_, err = tx.Exec("UPDATE metadata SET body=body WHERE id=-1")
	mustOK(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		time.Sleep(200 * time.Millisecond)
		_ = tx.Rollback()
	}()
	err = h.agent.checkEgressAuditPersistence(ctx)
	<-done
	if err != nil {
		t.Fatalf("persistence probe failed under 200ms write contention: %v", err)
	}
}
