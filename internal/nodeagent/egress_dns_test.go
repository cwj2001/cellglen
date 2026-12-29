package nodeagent

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressdns"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/net/dns/dnsmessage"
)

func domainTestCeiling() egress.Ceiling {
	return egress.Ceiling{
		Version:    egress.SchemaVersion,
		Mode:       egress.Allowlist,
		DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		Domains: []egress.DomainRule{
			{Domain: "*.example.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
		},
	}
}

func domainTestReceipt(birth, policyDigest string) firecracker.NetworkReceipt {
	return firecracker.NetworkReceipt{
		Version:           1,
		Birth:             birth,
		BootID:            "00000000-0000-0000-0000-000000000001",
		NamespaceDevice:   7,
		NamespaceInode:    100,
		PolicyDigest:      policyDigest,
		CompilerVersion:   egress.CompilerVersion,
		PlanDigest:        strings.Repeat("a", 64),
		EnforcementDigest: strings.Repeat("b", 64),
		Generation:        1,
	}
}

func makeDNSQueryBytes(t *testing.T, id uint16, name string) []byte {
	t.Helper()
	wire, err := egressdns.BuildUpstreamQuery(id, name, dnsmessage.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func makeDNSAReplyBytes(query []byte, ip [4]byte) []byte {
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
		TTL:   30,
	}, dnsmessage.AResource{A: ip})
	out, err := b.Finish()
	if err != nil {
		panic(err)
	}
	return out
}

func sendLoopbackUDP(t *testing.T, target netip.AddrPort, payload []byte) dnsmessage.Header {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteToUDPAddrPort(payload, target); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, egressdns.MaxTCPResponseBytes)
	n, _, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func sendLoopbackTCP(t *testing.T, target netip.AddrPort, payload []byte) dnsmessage.Header {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", target.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	framed := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(payload)))
	copy(framed[2:], payload)
	if _, err := conn.Write(framed); err != nil {
		t.Fatal(err)
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatal(err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func loopbackDNSListen(slot int, handler egressdns.QueryHandler) (slotDNSListener, error) {
	return egressdns.ListenSlot(egressdns.SlotListenerConfig{
		ListenAddr:   netip.MustParseAddrPort("127.0.0.1:0"),
		PinnedPeer:   netip.MustParseAddr("127.0.0.1"),
		Handler:      handler,
		MaxInFlight:  egressdns.DefaultMaxInFlight,
		QueryTimeout: 2 * time.Second,
	})
}

func installLoopbackDNSHooks(t *testing.T, queryFn func(context.Context, string, string, int, firecracker.DomainDNSRequest) (firecracker.DomainDNSResponse, error)) {
	t.Helper()
	origListen, origQuery := defaultEgressDNSListen, defaultEgressDNSQuery
	defaultEgressDNSListen = loopbackDNSListen
	defaultEgressDNSQuery = queryFn
	t.Cleanup(func() {
		defaultEgressDNSListen = origListen
		defaultEgressDNSQuery = origQuery
	})
}

type domainLifecycleEngine struct {
	*suspensionStateEngine
	ceiling        egress.Ceiling
	helper         string
	mu             sync.Mutex
	nextSlot       int
	slots          map[string]int
	births         map[string]string
	attach         func(context.Context, string, string, int, firecracker.NetworkReceipt) error
	detach         func(int, string)
	reattachID     string
	reattachDigest string
}

func (e *domainLifecycleEngine) PlanEgress(_ context.Context, _ string, req egress.Request, _ string, _ core.Storage) (egress.Captured, error) {
	e.mu.Lock()
	c := e.ceiling
	e.mu.Unlock()
	return egress.Resolve(c, req)
}

func (e *domainLifecycleEngine) CheckEgressRestore(_ context.Context, _ string, captured egress.Captured, _ string, _ core.Storage) error {
	e.mu.Lock()
	c := e.ceiling
	e.mu.Unlock()
	return egress.CheckRestore(c, captured)
}

func (e *domainLifecycleEngine) SetEgressAuditObserver(attach func(context.Context, string, string, int, firecracker.NetworkReceipt) error, detach func(int, string)) error {
	e.mu.Lock()
	e.attach, e.detach = attach, detach
	id := e.reattachID
	digest := e.reattachDigest
	slot := e.slots[id]
	birth := e.births[id]
	helper := e.helper
	e.mu.Unlock()
	if id != "" && slot > 0 && birth != "" && digest != "" {
		return attach(context.Background(), helper, id, slot, domainTestReceipt(birth, digest))
	}
	return nil
}

func (e *domainLifecycleEngine) attachNewSlot(ctx context.Context, i core.Instance) error {
	e.mu.Lock()
	e.nextSlot++
	slot := e.nextSlot
	birth := "birth-slot-" + string(rune('0'+slot))
	e.slots[i.ID] = slot
	e.births[i.ID] = birth
	attach := e.attach
	helper := e.helper
	e.mu.Unlock()
	if attach != nil {
		return attach(ctx, helper, i.ID, slot, domainTestReceipt(birth, i.Egress.Digest))
	}
	return nil
}

func (e *domainLifecycleEngine) Provision(ctx context.Context, i core.Instance, s core.Storage) (core.LifecycleResult, error) {
	if err := e.attachNewSlot(ctx, i); err != nil {
		return core.LifecycleResult{}, err
	}
	return e.suspensionStateEngine.Provision(ctx, i, s)
}

func (e *domainLifecycleEngine) RestoreSuspended(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot, intent worker.SuspensionIntent) error {
	if err := e.attachNewSlot(ctx, i); err != nil {
		return err
	}
	return e.suspensionStateEngine.RestoreSuspended(ctx, i, s, snap, intent)
}

func (e *domainLifecycleEngine) Remove(ctx context.Context, i core.Instance) error {
	e.mu.Lock()
	slot := e.slots[i.ID]
	birth := e.births[i.ID]
	detach := e.detach
	delete(e.slots, i.ID)
	delete(e.births, i.ID)
	e.mu.Unlock()
	if detach != nil && birth != "" {
		detach(slot, birth)
	}
	return e.suspensionStateEngine.Remove(ctx, i)
}

func TestEgressDNSLifecyclePauseResumeHibernateRestoreExpiryAndDelete(t *testing.T) {
	var (
		queryMu    sync.Mutex
		queryCalls []firecracker.DomainDNSRequest
		querySlots []int
	)
	installLoopbackDNSHooks(t, func(_ context.Context, _ string, _ string, slot int, req firecracker.DomainDNSRequest) (firecracker.DomainDNSResponse, error) {
		queryMu.Lock()
		queryCalls = append(queryCalls, req)
		querySlots = append(querySlots, slot)
		queryMu.Unlock()
		return firecracker.DomainDNSResponse{
			Version: 1,
			Reply:   makeDNSAReplyBytes(req.Query, [4]byte{198, 51, 100, 10}),
			RCode:   0,
		}, nil
	})

	// Fake sudo/helper for OpenAudit: immediately returns a non-integrity exit
	// during startup or open? Wait: for fresh create OpenAudit MUST succeed so
	// AttachEgressAudit passes! Provide a tiny fake audit stream helper that
	// emits a valid "attached" line with the exact birth/receipt and blocks until killed.
	h := recoveryHarness(t)
	ctx := context.Background()
	model := &suspensionStateEngine{
		stateEngine: h.engine,
		paused:      make(map[string]bool),
		freeze:      make(map[string]string),
		pauseACK:    make(map[string]bool),
		completed:   make(map[string]worker.SuspensionIntent),
	}
	model.mu.Lock()
	model.version = "0.11.0"
	model.mu.Unlock()

	engine := &domainLifecycleEngine{
		suspensionStateEngine: model,
		ceiling:               domainTestCeiling(),
		helper:                filepath.Join(t.TempDir(), "unused-helper"),
		slots:                 make(map[string]int),
		births:                make(map[string]string),
	}

	// Set controllable wall clock on agent so expiry is deterministic.
	setWallTime(h.agent, time.Now().UTC())
	h.agent.mu.Lock()
	h.agent.engine = engine
	h.agent.egressDNS.listen = loopbackDNSListen
	h.agent.egressDNS.query = defaultEgressDNSQuery
	mustOK(t, h.agent.loadEgressCustody(ctx))
	h.agent.mu.Unlock()

	// Wire engine attach directly to BindEgressReceipt + attachEgressDNS (mirroring
	// AttachEgressAudit without requiring root net-audit subprocess) and DetachEgressAudit.
	mustOK(t, engine.SetEgressAuditObserver(func(c context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) error {
		if err := h.agent.BindEgressReceipt(id, slot, receipt); err != nil {
			return err
		}
		return h.agent.attachEgressDNS(c, helper, id, slot, receipt)
	}, h.agent.DetachEgressAudit))

	// 1. Numeric-only sandbox attaches ZERO DNS listeners.
	numReq := h.request()
	numInst, err := h.client.Create(ctx, numReq)
	mustOK(t, err)
	h.agent.egressDNS.mu.Lock()
	numListeners := len(h.agent.egressDNS.listeners)
	h.agent.egressDNS.mu.Unlock()
	if numListeners != 0 {
		t.Fatalf("numeric sandbox attached %d DNS listeners", numListeners)
	}
	mustOK(t, h.client.Remove(ctx, numInst.ID))

	// 2. Domain-bearing sandbox attaches a real UDP+TCP listener on slot 2 before ready.
	domReq := h.request()
	yes := true
	domReq.Egress.Internet = &yes
	domInst, err := h.client.Create(ctx, domReq)
	mustOK(t, err)

	engine.mu.Lock()
	slot1 := engine.slots[domInst.ID]
	birth1 := engine.births[domInst.ID]
	engine.mu.Unlock()

	h.agent.egressDNS.mu.Lock()
	binding1 := h.agent.egressDNS.listeners[birth1]
	h.agent.egressDNS.mu.Unlock()
	if binding1 == nil {
		t.Fatal("domain sandbox did not attach per-slot DNS listener")
	}

	// Both UDP and TCP DNS queries succeed and carry exact receipt + cutoff + TCP flag.
	if hdr := sendLoopbackUDP(t, binding1.listener.UDPAddr(), makeDNSQueryBytes(t, 0x1001, "api.example.com")); hdr.ID != 0x1001 || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("UDP query failed while ready: %+v", hdr)
	}
	if hdr := sendLoopbackTCP(t, binding1.listener.TCPAddr(), makeDNSQueryBytes(t, 0x1002, "api.example.com")); hdr.ID != 0x1002 || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("TCP query failed while ready: %+v", hdr)
	}
	queryMu.Lock()
	if len(queryCalls) != 2 || queryCalls[0].TCP || !queryCalls[1].TCP || queryCalls[0].Receipt.Birth != birth1 || !queryCalls[0].ExecutionCutoff.Equal(domInst.ExpiresAt) || querySlots[0] != slot1 {
		t.Fatalf("unexpected helper requests: calls=%+v slots=%v", queryCalls, querySlots)
	}
	queryMu.Unlock()

	// 3. Resident pause: listener stays bound, queries immediately REFUSED locally without calling helper!
	_, err = h.agent.Suspend(ctx, domInst.ID, "resident", "dns-pause-1")
	mustOK(t, err)
	if hdr := sendLoopbackUDP(t, binding1.listener.UDPAddr(), makeDNSQueryBytes(t, 0x1003, "api.example.com")); hdr.ID != 0x1003 || hdr.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("paused sandbox must REFUSE DNS locally, got %+v", hdr)
	}
	queryMu.Lock()
	callsWhilePaused := len(queryCalls)
	queryMu.Unlock()
	if callsWhilePaused != 2 {
		t.Fatalf("paused sandbox invoked root helper (%d calls)", callsWhilePaused)
	}

	// 4. Resident resume: queries succeed again on the SAME slot & receipt!
	_, err = h.agent.Resume(ctx, domInst.ID, "dns-resume-1")
	mustOK(t, err)
	if hdr := sendLoopbackUDP(t, binding1.listener.UDPAddr(), makeDNSQueryBytes(t, 0x1004, "api.example.com")); hdr.ID != 0x1004 || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("resumed sandbox failed DNS: %+v", hdr)
	}

	// 5. Hibernate detaches and closes old slot listener completely!
	_, err = h.agent.Suspend(ctx, domInst.ID, "hibernate", "dns-hib-1")
	mustOK(t, err)
	h.agent.egressDNS.mu.Lock()
	hibListeners := len(h.agent.egressDNS.listeners)
	h.agent.egressDNS.mu.Unlock()
	if hibListeners != 0 {
		t.Fatalf("hibernated sandbox retained %d active DNS listeners", hibListeners)
	}

	// 6. Hibernate restore attaches brand-new slot listener and routes queries with new slot/receipt!
	_, err = h.agent.Resume(ctx, domInst.ID, "dns-hib-restore-1")
	mustOK(t, err)
	engine.mu.Lock()
	slot2 := engine.slots[domInst.ID]
	birth2 := engine.births[domInst.ID]
	engine.mu.Unlock()
	if slot2 == slot1 || birth2 == birth1 {
		t.Fatalf("hibernate restore did not allocate new slot/birth: slot1=%d slot2=%d", slot1, slot2)
	}
	h.agent.egressDNS.mu.Lock()
	binding2 := h.agent.egressDNS.listeners[birth2]
	h.agent.egressDNS.mu.Unlock()
	if binding2 == nil {
		t.Fatal("hibernate restore did not attach new slot DNS listener")
	}
	if hdr := sendLoopbackUDP(t, binding2.listener.UDPAddr(), makeDNSQueryBytes(t, 0x1005, "api.example.com")); hdr.ID != 0x1005 || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("restored sandbox failed DNS: %+v", hdr)
	}
	queryMu.Lock()
	lastSlot := querySlots[len(querySlots)-1]
	lastBirth := queryCalls[len(queryCalls)-1].Receipt.Birth
	callsBeforeExpiry := len(queryCalls)
	queryMu.Unlock()
	if lastSlot != slot2 || lastBirth != birth2 {
		t.Fatalf("restored DNS query used stale slot/birth: slot=%d birth=%s", lastSlot, lastBirth)
	}

	// 7. Wall-clock expiry immediately refuses DNS locally without invoking root helper!
	setWallTime(h.agent, domInst.ExpiresAt.Add(time.Second))
	if hdr := sendLoopbackUDP(t, binding2.listener.UDPAddr(), makeDNSQueryBytes(t, 0x1006, "api.example.com")); hdr.ID != 0x1006 || hdr.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("expired sandbox must REFUSE DNS locally, got %+v", hdr)
	}
	queryMu.Lock()
	callsAfterExpiry := len(queryCalls)
	queryMu.Unlock()
	if callsAfterExpiry != callsBeforeExpiry {
		t.Fatalf("expired sandbox invoked root helper (%d -> %d)", callsBeforeExpiry, callsAfterExpiry)
	}

	// 8. Delete retires listener cleanly with zero residual entries.
	mustOK(t, h.client.Remove(ctx, domInst.ID))
	h.agent.egressDNS.mu.Lock()
	finalListeners := len(h.agent.egressDNS.listeners)
	h.agent.egressDNS.mu.Unlock()
	if finalListeners != 0 {
		t.Fatalf("deleted sandbox retained %d DNS listeners", finalListeners)
	}
}

func TestEgressDNSNodeRestartReattachesAndIntegrityFailureFencesBinding(t *testing.T) {
	var failIntegrity atomic.Bool
	installLoopbackDNSHooks(t, func(_ context.Context, _ string, _ string, _ int, req firecracker.DomainDNSRequest) (firecracker.DomainDNSResponse, error) {
		if failIntegrity.Load() {
			return firecracker.DomainDNSResponse{}, errors.Join(firecracker.ErrNetworkIntegrity, errors.New("installed network policy mismatch"))
		}
		return firecracker.DomainDNSResponse{
			Version: 1,
			Reply:   makeDNSAReplyBytes(req.Query, [4]byte{198, 51, 100, 20}),
			RCode:   0,
		}, nil
	})

	h := recoveryHarness(t)
	ctx := context.Background()
	model := &suspensionStateEngine{
		stateEngine: h.engine,
		paused:      make(map[string]bool),
		freeze:      make(map[string]string),
		pauseACK:    make(map[string]bool),
		completed:   make(map[string]worker.SuspensionIntent),
	}
	model.mu.Lock()
	model.version = "0.11.0"
	model.mu.Unlock()

	bin := t.TempDir()
	// Non-integrity sudo failure for net-audit during restart proves that audit
	// reader outage on restart does NOT revoke a surviving domain sandbox's DNS proxy!
	mustOK(t, os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\nexit 1\n"), 0700))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

	engine := &domainLifecycleEngine{
		suspensionStateEngine: model,
		ceiling:               domainTestCeiling(),
		helper:                filepath.Join(bin, "vmm-helper"),
		slots:                 make(map[string]int),
		births:                make(map[string]string),
	}
	h.agent.mu.Lock()
	h.agent.engine = engine
	mustOK(t, h.agent.loadEgressCustody(ctx))
	h.agent.mu.Unlock()

	req := h.request()
	yes := true
	req.Egress.Internet = &yes
	inst, err := h.client.Create(ctx, req)
	mustOK(t, err)

	// Record surviving slot custody before restarting node agent.
	engine.mu.Lock()
	engine.slots[inst.ID] = 1
	engine.births[inst.ID] = "restart-birth-1"
	engine.reattachID = inst.ID
	engine.reattachDigest = inst.Egress.Digest
	engine.mu.Unlock()
	h.stop()

	// Reopen node agent: SetEgressAuditObserver runs during New(), reattaching
	// the domain DNS listener even though net-audit helper is unavailable!
	reopened, err := New(h.cfg, engine, h.resources)
	mustOK(t, err)
	defer reopened.Close()

	reopened.egressDNS.mu.Lock()
	binding := reopened.egressDNS.listeners["restart-birth-1"]
	reopened.egressDNS.mu.Unlock()
	if binding == nil {
		t.Fatal("node restart did not reattach surviving domain DNS listener")
	}

	// Surviving sandbox resolves DNS immediately after restart!
	if hdr := sendLoopbackUDP(t, binding.listener.UDPAddr(), makeDNSQueryBytes(t, 0x2001, "api.example.com")); hdr.ID != 0x2001 || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("restarted sandbox DNS failed: %+v", hdr)
	}

	// If root net-dns reports ErrNetworkIntegrity, nodeagent MUST durably fence
	// the sandbox UNKNOWN, retire its DNS listener, block data access, and keep exact Remove working!
	// Because fencing immediately tears down the slot listener, the guest MUST
	// never receive a positive reply (either SERVFAIL or closed/dropped socket).
	failIntegrity.Store(true)
	{
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		mustOK(t, err)
		_ = conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
		_, err = conn.WriteToUDPAddrPort(makeDNSQueryBytes(t, 0x2002, "api.example.com"), binding.listener.UDPAddr())
		mustOK(t, err)
		buf := make([]byte, egressdns.MaxTCPResponseBytes)
		if n, _, readErr := conn.ReadFromUDPAddrPort(buf); readErr == nil {
			var p dnsmessage.Parser
			hdr, perr := p.Start(buf[:n])
			if perr != nil || hdr.RCode != dnsmessage.RCodeServerFailure {
				t.Fatalf("integrity failure emitted non-SERVFAIL reply: %+v err=%v", hdr, perr)
			}
		}
		_ = conn.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		reopened.egressDNS.mu.Lock()
		rem := len(reopened.egressDNS.listeners)
		reopened.egressDNS.mu.Unlock()
		if rem == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("integrity-fenced sandbox retained %d DNS listeners", rem)
		}
		time.Sleep(10 * time.Millisecond)
	}
	current, readErr := reopened.Instance(ctx, inst.ID)
	if readErr == nil || current.State != "unknown" {
		t.Fatalf("net-dns integrity error did not fence sandbox UNKNOWN: state=%s err=%v", current.State, readErr)
	}
	if _, _, err := reopened.DataTarget(ctx, inst.ID, inst.AccessToken, core.EnvdPort); err == nil {
		t.Fatal("integrity-fenced sandbox retained data-plane access")
	}

	// Exact-ID deletion remains available after integrity fence.
	mustOK(t, reopened.Remove(ctx, inst.ID))
}

func TestEgressDNSCacheRespectsLeaseExpiryAndDetach(t *testing.T) {
	var calls atomic.Int32
	now := time.Now().UTC()
	var clockMu sync.Mutex

	installLoopbackDNSHooks(t, func(_ context.Context, _ string, _ string, _ int, req firecracker.DomainDNSRequest) (firecracker.DomainDNSResponse, error) {
		calls.Add(1)
		clockMu.Lock()
		leaseExp := now.Add(10 * time.Second)
		clockMu.Unlock()
		return firecracker.DomainDNSResponse{
			Version:        1,
			Reply:          makeDNSAReplyBytes(req.Query, [4]byte{198, 51, 100, 30}),
			RCode:          0,
			LeaseExpiresAt: leaseExp,
		}, nil
	})

	h := recoveryHarness(t)
	ctx := context.Background()
	model := &suspensionStateEngine{
		stateEngine: h.engine,
		paused:      make(map[string]bool),
		freeze:      make(map[string]string),
		pauseACK:    make(map[string]bool),
		completed:   make(map[string]worker.SuspensionIntent),
	}
	model.mu.Lock()
	model.version = "0.11.0"
	model.mu.Unlock()

	engine := &domainLifecycleEngine{
		suspensionStateEngine: model,
		ceiling:               domainTestCeiling(),
		helper:                filepath.Join(t.TempDir(), "unused-helper"),
		slots:                 make(map[string]int),
		births:                make(map[string]string),
	}

	setWallTime(h.agent, now)
	h.agent.mu.Lock()
	h.agent.engine = engine
	h.agent.egressDNS.listen = loopbackDNSListen
	h.agent.egressDNS.query = defaultEgressDNSQuery
	mustOK(t, h.agent.loadEgressCustody(ctx))
	h.agent.mu.Unlock()

	mustOK(t, engine.SetEgressAuditObserver(func(c context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) error {
		if err := h.agent.BindEgressReceipt(id, slot, receipt); err != nil {
			return err
		}
		return h.agent.attachEgressDNS(c, helper, id, slot, receipt)
	}, h.agent.DetachEgressAudit))

	req := h.request()
	yes := true
	req.Egress.Internet = &yes
	inst, err := h.client.Create(ctx, req)
	mustOK(t, err)

	engine.mu.Lock()
	birth := engine.births[inst.ID]
	engine.mu.Unlock()
	h.agent.egressDNS.mu.Lock()
	binding := h.agent.egressDNS.listeners[birth]
	h.agent.egressDNS.mu.Unlock()
	if binding == nil {
		t.Fatal("missing DNS listener")
	}

	// First query populates cache; next 5 queries hit cache with patched IDs (still 1 helper call).
	for i := uint16(0); i < 6; i++ {
		txID := uint16(0x3000) + i
		hdr := sendLoopbackUDP(t, binding.listener.UDPAddr(), makeDNSQueryBytes(t, txID, "api.example.com"))
		if hdr.ID != txID || hdr.RCode != dnsmessage.RCodeSuccess {
			t.Fatalf("query %d failed: %+v", i, hdr)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 helper call with cache, got %d", got)
	}

	// Advance past half the 10s lease (5s): cache expires before kernel lease, forcing refresh.
	clockMu.Lock()
	now = now.Add(6 * time.Second)
	setWallTime(h.agent, now)
	clockMu.Unlock()
	hdr := sendLoopbackUDP(t, binding.listener.UDPAddr(), makeDNSQueryBytes(t, 0x3010, "api.example.com"))
	if hdr.ID != 0x3010 || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("refresh query failed: %+v", hdr)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2nd helper call after half-lease expiry, got %d", got)
	}

	// Removing sandbox clears cache entries for its birth.
	mustOK(t, h.client.Remove(ctx, inst.ID))
	h.agent.egressDNS.mu.Lock()
	remaining, births := h.agent.egressDNS.globalCount, len(h.agent.egressDNS.cache)
	h.agent.egressDNS.mu.Unlock()
	if remaining != 0 || births != 0 {
		t.Fatalf("expected empty cache after remove, got %d entries from %d births", remaining, births)
	}
}

func TestEgressDNSShortCircuitsIPv4AAAAAndCoalescesConcurrentQueries(t *testing.T) {
	var calls atomic.Int32
	gate := make(chan struct{})
	started := make(chan struct{}, 1)

	installLoopbackDNSHooks(t, func(_ context.Context, _ string, _ string, _ int, req firecracker.DomainDNSRequest) (firecracker.DomainDNSResponse, error) {
		calls.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-gate
		return firecracker.DomainDNSResponse{
			Version:        1,
			Reply:          makeDNSAReplyBytes(req.Query, [4]byte{198, 51, 100, 40}),
			RCode:          0,
			LeaseExpiresAt: time.Now().UTC().Add(10 * time.Second),
		}, nil
	})

	h := recoveryHarness(t)
	ctx := context.Background()
	model := &suspensionStateEngine{
		stateEngine: h.engine,
		paused:      make(map[string]bool),
		freeze:      make(map[string]string),
		pauseACK:    make(map[string]bool),
		completed:   make(map[string]worker.SuspensionIntent),
	}
	model.mu.Lock()
	model.version = "0.11.0"
	model.mu.Unlock()

	engine := &domainLifecycleEngine{
		suspensionStateEngine: model,
		ceiling:               domainTestCeiling(),
		helper:                filepath.Join(t.TempDir(), "unused-helper"),
		slots:                 make(map[string]int),
		births:                make(map[string]string),
	}
	h.agent.mu.Lock()
	h.agent.engine = engine
	h.agent.egressDNS.listen = loopbackDNSListen
	h.agent.egressDNS.query = defaultEgressDNSQuery
	mustOK(t, h.agent.loadEgressCustody(ctx))
	h.agent.mu.Unlock()

	mustOK(t, engine.SetEgressAuditObserver(func(c context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) error {
		if err := h.agent.BindEgressReceipt(id, slot, receipt); err != nil {
			return err
		}
		return h.agent.attachEgressDNS(c, helper, id, slot, receipt)
	}, h.agent.DetachEgressAudit))

	req := h.request()
	yes := true
	req.Egress.Internet = &yes
	inst, err := h.client.Create(ctx, req)
	mustOK(t, err)
	defer h.client.Remove(ctx, inst.ID)

	engine.mu.Lock()
	birth := engine.births[inst.ID]
	engine.mu.Unlock()
	h.agent.egressDNS.mu.Lock()
	binding := h.agent.egressDNS.listeners[birth]
	h.agent.egressDNS.mu.Unlock()

	// 1. AAAA query on IPv4-only sandbox must return empty NOERROR locally with 0 helper calls.
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4001, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("api.example.com."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET})
	aaaaWire, err := b.Finish()
	mustOK(t, err)
	if hdr := sendLoopbackUDP(t, binding.listener.UDPAddr(), aaaaWire); hdr.ID != 0x4001 || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("IPv4 AAAA short-circuit failed: %+v", hdr)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("IPv4 AAAA query invoked helper %d times, want 0", got)
	}

	// 2. 6 concurrent cold A queries for the same domain coalesce into a single helper call.
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := uint16(0); i < 6; i++ {
		wg.Add(1)
		go func(idx uint16) {
			defer wg.Done()
			txID := uint16(0x4100) + idx
			hdr := sendLoopbackUDP(t, binding.listener.UDPAddr(), makeDNSQueryBytes(t, txID, "api.example.com"))
			if hdr.ID != txID || hdr.RCode != dnsmessage.RCodeSuccess {
				errs <- errors.New("coalesced query returned wrong header")
			}
		}(i)
	}
	<-started
	time.Sleep(40 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 6 concurrent cold queries to coalesce into 1 helper call, got %d", got)
	}
}

func TestEgressDNSAllowsSuspensionPendingRunningStageAndRefusesPauseIntent(t *testing.T) {
	installLoopbackDNSHooks(t, func(_ context.Context, _ string, _ string, _ int, req firecracker.DomainDNSRequest) (firecracker.DomainDNSResponse, error) {
		return firecracker.DomainDNSResponse{
			Version: 1,
			Reply:   makeDNSAReplyBytes(req.Query, [4]byte{198, 51, 100, 30}),
			RCode:   0,
		}, nil
	})

	h := recoveryHarness(t)
	ctx := context.Background()
	model := &suspensionStateEngine{
		stateEngine: h.engine,
		paused:      make(map[string]bool),
		freeze:      make(map[string]string),
		pauseACK:    make(map[string]bool),
		completed:   make(map[string]worker.SuspensionIntent),
	}
	model.mu.Lock()
	model.version = "0.11.0"
	model.mu.Unlock()
	engine := &domainLifecycleEngine{
		suspensionStateEngine: model,
		ceiling:               domainTestCeiling(),
		helper:                filepath.Join(t.TempDir(), "unused-helper"),
		slots:                 make(map[string]int),
		births:                make(map[string]string),
	}
	h.agent.mu.Lock()
	h.agent.engine = engine
	h.agent.egressDNS.listen = loopbackDNSListen
	h.agent.egressDNS.query = defaultEgressDNSQuery
	mustOK(t, h.agent.loadEgressCustody(ctx))
	h.agent.mu.Unlock()

	req := h.request()
	yes := true
	req.Egress.Internet = &yes
	inst, err := h.client.Create(ctx, req)
	mustOK(t, err)

	receipt := domainTestReceipt("birth-stage-1", inst.Egress.Digest)
	mustOK(t, h.agent.BindEgressReceipt(inst.ID, 1, receipt))
	mustOK(t, h.agent.attachEgressDNS(ctx, engine.helper, inst.ID, 1, receipt))

	h.agent.mu.Lock()
	tx, err := h.agent.journal.db.Begin()
	mustOK(t, err)
	_, err = tx.Exec("UPDATE bindings SET phase='suspension-pending' WHERE id=?", inst.ID)
	mustOK(t, err)
	mustOK(t, putSuspension(tx, inst.ID, suspensionRecord{
		Key:       "resume-op-1",
		Digest:    strings.Repeat("a", 64),
		Stage:     "running",
		Origin:    "paused",
		FreezeKey: "freeze-op-1",
	}))
	mustOK(t, tx.Commit())
	h.agent.mu.Unlock()

	if _, ok := h.agent.authorizeEgressDNSQuery(ctx, 1, receipt.Birth); !ok {
		t.Fatal("suspension-pending with stage=running must remain authorized for DNS")
	}

	h.agent.mu.Lock()
	tx2, err := h.agent.journal.db.Begin()
	mustOK(t, err)
	mustOK(t, putSuspension(tx2, inst.ID, suspensionRecord{
		Key:       "pause-op-1",
		Digest:    strings.Repeat("b", 64),
		Stage:     "pause-intent",
		Origin:    "ready",
		FreezeKey: "pause-op-1",
	}))
	mustOK(t, tx2.Commit())
	h.agent.mu.Unlock()

	if _, ok := h.agent.authorizeEgressDNSQuery(ctx, 1, receipt.Birth); ok {
		t.Fatal("suspension-pending with stage=pause-intent must refuse DNS")
	}

	h.agent.DetachEgressAudit(1, receipt.Birth)
}

func TestEgressDNSCacheClampsTTLAndPreserves0x20Case(t *testing.T) {
	// 1. Verify clampDNSReplyTTL caps RR TTL to remaining firewall lease seconds.
	qWire := makeDNSQueryBytes(t, 0x1234, "Api.Example.Com")
	replyWire := makeDNSAReplyBytes(qWire, [4]byte{198, 51, 100, 42}) // original TTL = 30s
	now := time.Now()
	clamped := clampDNSReplyTTL(replyWire, 0x5678, now.Add(5*time.Second), now)

	var msg dnsmessage.Message
	if err := msg.Unpack(clamped); err != nil {
		t.Fatalf("failed to unpack clamped DNS reply: %v", err)
	}
	if msg.Header.ID != 0x5678 {
		t.Fatalf("clamped DNS ID = 0x%x, want 0x5678", msg.Header.ID)
	}
	if len(msg.Answers) != 1 || msg.Answers[0].Header.TTL > 5 || msg.Answers[0].Header.TTL < 1 {
		t.Fatalf("expected answer TTL clamped to 1..5s, got %+v", msg.Answers)
	}

	// 2. Verify cacheLookup separates 0x20 casing and RecursionDesired bit!
	rt := newEgressDNSRuntime(t.Context())
	defer rt.cancel()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	kUpper := egressDNSCacheKey{
		birth:        "b1",
		policyDigest: "d1",
		generation:   1,
		qname:        "Api.Example.Com.",
		qtype:        dnsmessage.TypeA,
		rd:           true,
	}
	kLower := kUpper
	kLower.qname = "api.example.com."
	kNoRD := kUpper
	kNoRD.rd = false

	rt.cacheStoreLocked(kUpper, replyWire, now.Add(20*time.Second), now.Add(60*time.Second), now)
	if _, hit := rt.cacheLookupLocked(kUpper, now.Add(time.Second)); !hit {
		t.Fatal("expected exact 0x20 + RD cache hit")
	}
	if _, hit := rt.cacheLookupLocked(kLower, now.Add(time.Second)); hit {
		t.Fatal("0x20 casing mismatch must not hit cache")
	}
	if _, hit := rt.cacheLookupLocked(kNoRD, now.Add(time.Second)); hit {
		t.Fatal("RD bit mismatch must not hit cache")
	}
}

func TestEgressDNSCacheBirthLimitAndAccounting(t *testing.T) {
	d := newEgressDNSRuntime(t.Context())
	defer d.cancel()
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Unix(100, 0)
	reply := make([]byte, 12)
	put := func(key egressDNSCacheKey, cutoff time.Duration) {
		d.cacheStoreLocked(key, reply, now.Add(60*time.Second), now.Add(cutoff), now)
	}
	key := func(i int) egressDNSCacheKey {
		return egressDNSCacheKey{birth: "busy", qname: fmt.Sprintf("%d.example.com.", i)}
	}
	quiet := egressDNSCacheKey{birth: "quiet", qname: "api.example.com."}
	put(quiet, time.Second)
	put(key(0), 2*time.Second)
	put(key(1), 3*time.Second)
	for i := 2; i < 64; i++ {
		put(key(i), 10*time.Second)
	}

	// Replacing the oldest key at capacity changes its reply and expiry
	// without losing any other key or consuming capacity.
	reply[0] = 42
	put(key(0), 10*time.Second)
	if entry, hit := d.cacheLookupLocked(key(0), now); !hit || entry.reply[0] != 42 || !entry.expiresAt.Equal(now.Add(10*time.Second)) {
		t.Fatal("replacement failed to update reply and clamp to the execution cutoff")
	}
	if d.globalCount != 65 || len(d.cache["busy"]) != 64 {
		t.Fatalf("replacement changed occupancy: global=%d birth=%d", d.globalCount, len(d.cache["busy"]))
	}
	put(key(64), 10*time.Second)
	if _, hit := d.cacheLookupLocked(key(1), now); hit {
		t.Fatal("a full birth did not evict its oldest entry")
	}
	if _, hit := d.cacheLookupLocked(quiet, now); !hit {
		t.Fatal("a full birth evicted another birth's older entry")
	}
	if _, hit := d.cacheLookupLocked(quiet, now.Add(time.Second)); hit {
		t.Fatal("reply remained usable at its execution cutoff")
	}
	if d.globalCount != 64 || len(d.cache) != 1 || len(d.cache["busy"]) != 64 {
		t.Fatalf("after expiry: global=%d births=%d busy=%d", d.globalCount, len(d.cache), len(d.cache["busy"]))
	}
	d.purgeCacheBirthLocked("busy")
	d.purgeCacheBirthLocked("busy")
	if d.globalCount != 0 || len(d.cache) != 0 {
		t.Fatalf("after purge: global=%d births=%d", d.globalCount, len(d.cache))
	}
}

func TestEgressDNSCacheGlobalLimitPrefersRequestingBirth(t *testing.T) {
	d := newEgressDNSRuntime(t.Context())
	defer d.cancel()
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Unix(100, 0)
	reply := make([]byte, 12)
	put := func(key egressDNSCacheKey, at time.Time, cutoff time.Duration) {
		d.cacheStoreLocked(key, reply, at.Add(time.Minute), at.Add(cutoff), at)
	}
	oldest := egressDNSCacheKey{birth: "oldest", qname: "oldest.example.com."}
	put(oldest, now, 2*time.Second)
	put(egressDNSCacheKey{birth: "expiring", qname: "first.example.com."}, now, 3*time.Second)
	put(egressDNSCacheKey{birth: "expiring", qname: "second.example.com."}, now, 4*time.Second)
	preferred := egressDNSCacheKey{birth: "requesting", qname: "first.example.com."}
	put(preferred, now, 12*time.Second)
	for i := range 2048 - 4 {
		put(egressDNSCacheKey{birth: fmt.Sprintf("birth-%d", i/64), qname: fmt.Sprintf("%d.example.com.", i)}, now, 20*time.Second)
	}

	// At the global limit, replacement leaves every entry in place.
	put(preferred, now, time.Minute)
	if d.globalCount != 2048 || len(d.cache[preferred.birth]) != 1 {
		t.Fatalf("global replacement changed occupancy: global=%d requesting=%d", d.globalCount, len(d.cache[preferred.birth]))
	}
	next := egressDNSCacheKey{birth: preferred.birth, qname: "second.example.com."}
	put(next, now, 12*time.Second)
	if _, hit := d.cacheLookupLocked(preferred, now); hit {
		t.Fatal("global eviction did not prefer the requesting birth")
	}
	if _, hit := d.cacheLookupLocked(oldest, now); !hit {
		t.Fatal("global eviction stole another birth's entry despite a local candidate")
	}
	if _, hit := d.cacheLookupLocked(next, now); !hit || d.globalCount != 2048 {
		t.Fatal("global eviction lost capacity or the new entry")
	}

	// A new birth has no local eviction candidate, so the globally oldest
	// entry makes room; its now-empty bucket must disappear.
	put(egressDNSCacheKey{birth: "new", qname: "new.example.com."}, now, time.Minute)
	if _, found := d.cache[oldest.birth]; found || d.globalCount != 2048 {
		t.Fatalf("oldest birth survived or count diverged: found=%v global=%d", found, d.globalCount)
	}

	// Expired entries make room before evicting any live answer.
	put(egressDNSCacheKey{birth: "another", qname: "new.example.com."}, now.Add(5*time.Second), time.Minute)
	if _, found := d.cache["expiring"]; found || d.globalCount != 2047 {
		t.Fatalf("global expiry left empty bucket or wrong count: found=%v global=%d", found, d.globalCount)
	}
	if _, hit := d.cacheLookupLocked(next, now.Add(5*time.Second)); !hit {
		t.Fatal("global expiry evicted a live answer")
	}
}

func TestEgressDNSCacheDiscardsLateCompletion(t *testing.T) {
	for _, scenario := range []string{"detach", "reattach same birth", "receipt generation changes"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			j := newCacheJournal(t)
			d := newEgressDNSRuntime(ctx)
			d.listen = loopbackDNSListen
			inst := insertCacheBinding(t, j, "sandbox")
			yes := true
			var err error
			inst.Egress, err = egress.Resolve(domainTestCeiling(), egress.Request{Internet: &yes})
			mustOK(t, err)
			_, err = j.db.Exec("UPDATE bindings SET payload=? WHERE id=?", fixtureJSON(t, instanceWire(inst)), inst.ID)
			mustOK(t, err)
			a := &Agent{cfg: Config{ID: inst.Owner.NodeID}, journal: j, egressDNS: d}
			t.Cleanup(a.stopEgressDNS)
			now := time.Now()
			setWallTime(a, now)
			const slot, birth, helper = 1, "sandbox-birth", "unused-helper"
			receipt := domainTestReceipt(birth, inst.Egress.Digest)
			started, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			var old sync.WaitGroup
			defer func() {
				unblock()
				old.Wait()
			}()
			var calls atomic.Int32
			oldIP, newIP := [4]byte{198, 51, 100, 1}, [4]byte{198, 51, 100, 2}
			d.query = func(_ context.Context, _, _ string, _ int, req firecracker.DomainDNSRequest) (firecracker.DomainDNSResponse, error) {
				ip := newIP
				if calls.Add(1) == 1 {
					close(started)
					<-release // in-flight helper may complete successfully despite detach
					ip = oldIP
				}
				return firecracker.DomainDNSResponse{
					Version: 1, Reply: makeDNSAReplyBytes(req.Query, ip), LeaseExpiresAt: now.Add(time.Minute),
				}, nil
			}
			mustOK(t, a.BindEgressReceipt(inst.ID, slot, receipt))
			mustOK(t, a.attachEgressDNS(ctx, helper, inst.ID, slot, receipt))
			d.mu.Lock()
			original := d.listeners[birth]
			d.mu.Unlock()

			wire := makeDNSQueryBytes(t, 12, "api.example.com")
			old.Go(func() {
				_, _ = a.handleEgressDNSQuery(ctx, slot, birth, helper, wire, false, original)
			})
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("initial DNS query did not reach the helper")
			}

			checkFreshAnswer := func() {
				t.Helper()
				reply, err := a.handleEgressDNSQuery(ctx, slot, birth, helper, wire, false)
				mustOK(t, err)
				var msg dnsmessage.Message
				mustOK(t, msg.Unpack(reply))
				if len(msg.Answers) != 1 {
					t.Fatalf("expected a fresh DNS answer, got %+v", msg)
				}
				if answer, ok := msg.Answers[0].Body.(*dnsmessage.AResource); !ok || answer.A != newIP {
					t.Fatalf("unexpected DNS answer after binding change: %v", msg.Answers[0].Body)
				}
			}
			switch scenario {
			case "detach":
				a.detachEgressDNS(slot, birth)
				unblock()
				old.Wait()
				d.mu.Lock()
				count := d.globalCount
				d.mu.Unlock()
				if count != 0 {
					t.Fatalf("detached query repopulated %d entries", count)
				}
				mustOK(t, a.attachEgressDNS(ctx, helper, inst.ID, slot, receipt))
			case "reattach same birth":
				a.detachEgressDNS(slot, birth)
				mustOK(t, a.attachEgressDNS(ctx, helper, inst.ID, slot, receipt))
			case "receipt generation changes":
				receipt.Generation++
				mustOK(t, a.BindEgressReceipt(inst.ID, slot, receipt))
				mustOK(t, a.attachEgressDNS(ctx, helper, inst.ID, slot, receipt))
			}
			checkFreshAnswer()
			unblock()
			old.Wait()
			checkFreshAnswer()
			d.mu.Lock()
			count := d.globalCount
			d.mu.Unlock()
			if count != 1 || calls.Load() != 2 {
				t.Fatalf("expected only the fresh lease cached: entries=%d helper calls=%d", count, calls.Load())
			}
		})
	}
}
