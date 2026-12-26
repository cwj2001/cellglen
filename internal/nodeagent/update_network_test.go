package nodeagent

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/net/dns/dnsmessage"
)

type updateNetworkTestEngine struct {
	*domainLifecycleEngine
	updMu       sync.Mutex
	genByID     map[string]uint32
	lastBroker  worker.BrokerInitData
	updateCalls int
	failNext    error
}

func (e *updateNetworkTestEngine) UpdateNetwork(_ context.Context, i core.Instance, newEgress egress.Captured, brokerInit worker.BrokerInitData) (int, firecracker.NetworkReceipt, error) {
	e.updMu.Lock()
	defer e.updMu.Unlock()
	e.updateCalls++
	if err := e.failNext; err != nil {
		e.failNext = nil
		return 0, firecracker.NetworkReceipt{}, err
	}
	e.domainLifecycleEngine.mu.Lock()
	slot := e.slots[i.ID]
	birth := e.births[i.ID]
	e.domainLifecycleEngine.mu.Unlock()
	if slot < 1 {
		slot = 1
	}
	if birth == "" {
		birth = "birth-" + i.ID
	}
	gen := e.genByID[i.ID]
	if gen < 1 {
		gen = 1
	}
	gen++
	e.genByID[i.ID] = gen
	e.lastBroker = brokerInit
	receipt := domainTestReceipt(birth, newEgress.Digest)
	receipt.Generation = gen
	return slot, receipt, nil
}

func assertNoSecretInJournalDB(t *testing.T, a *Agent, secrets ...string) {
	t.Helper()
	tables := []struct {
		query string
		cols  int
	}{
		{"SELECT id, payload FROM bindings", 2},
		{"SELECT key, payload FROM intents", 2},
		{"SELECT key, result FROM operations", 2},
		{"SELECT key, value FROM authority", 2},
	}
	for _, tbl := range tables {
		rows, err := a.journal.db.Query(tbl.query)
		mustOK(t, err)
		for rows.Next() {
			var c1, c2 string
			mustOK(t, rows.Scan(&c1, &c2))
			for _, sec := range secrets {
				if strings.Contains(c1, sec) || strings.Contains(c2, sec) {
					rows.Close()
					t.Fatalf("SECRET %q LEAKED INTO SQLITE (%s): %s / %s", sec, tbl.query, c1, c2)
				}
			}
		}
		rows.Close()
	}
}

func TestDynamicCredentialsAndRuntimeUpdateNetwork(t *testing.T) {
	origBrokerListen := defaultEgressBrokerListen
	origDNSListen := defaultEgressDNSListen
	defaultEgressBrokerListen = loopbackBrokerListen
	defaultEgressDNSListen = loopbackDNSListen
	t.Cleanup(func() {
		defaultEgressBrokerListen = origBrokerListen
		defaultEgressDNSListen = origDNSListen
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

	domEngine := &domainLifecycleEngine{
		suspensionStateEngine: model,
		ceiling: egress.Ceiling{
			Version: egress.SchemaVersion,
			Mode:    egress.Allowlist,
			Domains: []egress.DomainRule{
				{Domain: "api.openai.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
				{Domain: "*.anthropic.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
				{Domain: "api.stripe.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
				{Domain: "api.github.com", Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}},
			},
			DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		},
		helper: "/usr/bin/true",
		slots:  make(map[string]int),
		births: make(map[string]string),
	}
	eng := &updateNetworkTestEngine{
		domainLifecycleEngine: domEngine,
		genByID:               make(map[string]uint32),
	}

	h.agent.mu.Lock()
	h.agent.stopEgressBroker()
	mustOK(t, h.agent.startEgressBroker(h.agent.lifeCtx, nil))
	h.agent.stopEgressDNS()
	h.agent.egressDNS = newEgressDNSRuntime(h.agent.lifeCtx)
	h.agent.engine = eng
	mustOK(t, h.agent.loadEgressCustody(ctx))
	h.agent.mu.Unlock()

	mustOK(t, domEngine.SetEgressAuditObserver(func(c context.Context, helper, id string, slot int, receipt firecracker.NetworkReceipt) error {
		if err := h.agent.BindEgressReceipt(id, slot, receipt); err != nil {
			return err
		}
		if err := h.agent.attachEgressDNS(c, helper, id, slot, receipt); err != nil {
			return err
		}
		return h.agent.attachEgressBroker(c, id, slot, receipt)
	}, h.agent.DetachEgressAudit))

	const secret1 = "fixture-dynamic-alpha-999888"
	const secret2 = "fixture-dynamic-beta-777666"
	const secret3 = "fixture-dynamic-gamma-555444"

	// 1. Create sandbox with DynamicCredentials + allow_internet_access under Allowlist
	//    ceiling + DenyDomains -> zero secret in SQLite, RAM session & synthetic wildcard
	//    DNS active, and DomainDeny strictly enforced over wildcard rules.
	allowNet := true
	req := h.request()
	req.TimeoutSeconds = 120
	req.Egress = egress.Request{
		Internet:       &allowNet,
		NetworkPresent: true,
		DenyDomains:    []string{"blocked.anthropic.com"},
	}
	req.DynamicCredentials = []egressbroker.DynamicRoute{
		{Host: "api.openai.com", Headers: map[string][]byte{"Authorization": []byte("Bearer " + secret1)}},
		{Host: "*.anthropic.com", Headers: map[string][]byte{"x-api-key": []byte(secret1)}},
	}
	inst, err := h.client.Create(ctx, req)
	mustOK(t, err)
	if len(inst.Egress.BrokerHosts) != 2 {
		t.Fatalf("expected 2 BrokerHosts in created instance, got %+v", inst.Egress.BrokerHosts)
	}
	assertNoSecretInJournalDB(t, h.agent, secret1)

	// Verify RAM session holds dynamic routes and BrokerInitFor returns ephemeral CA.
	ca1, _, dyn1 := h.agent.sandboxBrokerSessionFor(inst.ID)
	defer egressbroker.ClearDynamicRoutes(dyn1)
	if ca1 == nil || len(dyn1) != 2 {
		t.Fatalf("expected active RAM broker session with 2 dynamic routes, got ca=%v len=%d", ca1 != nil, len(dyn1))
	}
	init1, err := h.agent.BrokerInitFor(inst.ID, nil)
	mustOK(t, err)
	if init1.CAPEM == "" {
		t.Fatal("expected BrokerInitFor to return ephemeral CA PEM for dynamic-only broker session")
	}

	// Verify synthetic DNS resolves allowed wildcard subdomain to 172.30.0.1
	// AND refuses denied subdomain under wildcard!
	domEngine.mu.Lock()
	slot1 := domEngine.slots[inst.ID]
	birth1 := domEngine.births[inst.ID]
	domEngine.mu.Unlock()
	dnsReply, err := h.agent.handleEgressDNSQuery(ctx, slot1, birth1, "/usr/bin/true", buildTestDNSQuery(t, 42, "v1.anthropic.com.", dnsmessage.TypeA), false)
	mustOK(t, err)
	var msg dnsmessage.Message
	mustOK(t, msg.Unpack(dnsReply))
	if msg.Header.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 1 {
		t.Fatalf("expected synthetic A answer for v1.anthropic.com, got rcode=%v answers=%d", msg.Header.RCode, len(msg.Answers))
	}
	deniedReply, err := h.agent.handleEgressDNSQuery(ctx, slot1, birth1, "/usr/bin/true", buildTestDNSQuery(t, 43, "blocked.anthropic.com.", dnsmessage.TypeA), false)
	mustOK(t, err)
	var deniedMsg dnsmessage.Message
	mustOK(t, deniedMsg.Unpack(deniedReply))
	if deniedMsg.Header.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("expected REFUSED for denied subdomain blocked.anthropic.com, got rcode=%v", deniedMsg.Header.RCode)
	}

	// 2. Runtime UpdateNetwork replaces policy + rotates dynamic secret seamlessly (reusing CA),
	//    keeps the broker listener bound in-place (zero close+rebind EADDRINUSE window),
	//    AND preserves valid EnvdObservation on Instance() and Instances() (no 409 regression!).
	h.agent.egressBroker.mu.Lock()
	brokerBeforeUpdate := h.agent.egressBroker.listeners[birth1]
	var brokerAddrBefore netip.AddrPort
	if brokerBeforeUpdate != nil {
		brokerAddrBefore = brokerBeforeUpdate.listener.Addr()
	}
	h.agent.egressBroker.mu.Unlock()
	if brokerBeforeUpdate == nil || !brokerAddrBefore.IsValid() {
		t.Fatal("expected active broker listener before UpdateNetwork")
	}

	updated, err := h.client.UpdateNetwork(ctx, UpdateNetworkRequest{
		ID:          inst.ID,
		OperationID: "upd-1",
		Egress: egress.Request{
			NetworkPresent: true,
			AllowDomains:   []string{"api.stripe.com"},
		},
		DynamicCredentials: []egressbroker.DynamicRoute{
			{Host: "api.stripe.com", Headers: map[string][]byte{"Authorization": []byte("Bearer " + secret2)}},
		},
	})
	mustOK(t, err)
	h.agent.egressBroker.mu.Lock()
	brokerAfterUpdate := h.agent.egressBroker.listeners[birth1]
	h.agent.egressBroker.mu.Unlock()
	if brokerAfterUpdate != brokerBeforeUpdate || brokerAfterUpdate.listener.Addr() != brokerAddrBefore {
		t.Fatalf("expected UpdateNetwork broker->broker to keep listener bound in-place (no close+rebind): before=%p(%s) after=%p",
			brokerBeforeUpdate, brokerAddrBefore, brokerAfterUpdate)
	}
	if brokerAfterUpdate.receipt.PolicyDigest != updated.Egress.Digest || brokerAfterUpdate.receipt.Generation != 2 {
		t.Fatalf("expected in-place broker binding metadata updated, got digest=%s gen=%d",
			brokerAfterUpdate.receipt.PolicyDigest, brokerAfterUpdate.receipt.Generation)
	}
	if len(updated.Egress.BrokerHosts) != 1 || updated.Egress.BrokerHosts[0] != "api.stripe.com" {
		t.Fatalf("expected updated BrokerHosts=[api.stripe.com], got %+v", updated.Egress.BrokerHosts)
	}
	readBack, err := h.client.Instance(ctx, inst.ID)
	mustOK(t, err)
	if ver, ok := readBack.EnvdVersion(); !ok || ver == "" {
		t.Fatalf("Instance() lost EnvdObservation after UpdateNetwork: ok=%v ver=%q", ok, ver)
	}
	page, err := h.client.Instances(ctx, CatalogRequest{Limit: 10})
	mustOK(t, err)
	if len(page.Items) != 1 {
		t.Fatalf("expected 1 instance in catalog, got %d", len(page.Items))
	}
	if ver, ok := page.Items[0].EnvdVersion(); !ok || ver == "" {
		t.Fatalf("Instances() lost EnvdObservation after UpdateNetwork: ok=%v ver=%q", ok, ver)
	}
	assertNoSecretInJournalDB(t, h.agent, secret1, secret2)

	ca2, _, dyn2 := h.agent.sandboxBrokerSessionFor(inst.ID)
	defer egressbroker.ClearDynamicRoutes(dyn2)
	if ca2 != ca1 {
		t.Fatal("expected UpdateNetwork to reuse ephemeral CA when static routes did not change")
	}
	if len(dyn2) != 1 || string(dyn2[0].Headers["Authorization"]) != "Bearer "+secret2 {
		t.Fatalf("expected rotated dynamic secret in RAM, got %+v", dyn2)
	}

	// 3. Reject dynamic rule targeting host NOT allowed by allowOut!
	if _, err := h.client.UpdateNetwork(ctx, UpdateNetworkRequest{
		ID:          inst.ID,
		OperationID: "upd-deny-host",
		Egress: egress.Request{
			NetworkPresent: true,
			AllowDomains:   []string{"api.stripe.com"},
		},
		DynamicCredentials: []egressbroker.DynamicRoute{
			{Host: "evil.example.com", Headers: map[string][]byte{"Authorization": []byte("Bearer " + secret3)}},
		},
	}); err == nil || !NotAccepted(err) {
		t.Fatalf("expected pre-acceptance refusal for rule outside allowOut, got %v", err)
	}
	assertNoSecretInJournalDB(t, h.agent, secret3)

	// 4. Refusals and unknown engine failures both discard the staged broker
	// session; only a typed no-NIC refusal has a clean, authenticated outcome.
	for _, tc := range []struct {
		code  string
		cause error
		clean bool
	}{
		{"immutable_network_mode", &worker.ImmutableNetworkModeError{}, true},
		{"execution_failed", errors.New("air-gapped VM has no network device"), false},
	} {
		eng.updMu.Lock()
		eng.failNext = tc.cause
		eng.updMu.Unlock()
		_, err := h.client.UpdateNetwork(ctx, UpdateNetworkRequest{
			ID:          inst.ID,
			OperationID: "upd-engine-" + tc.code,
			Egress: egress.Request{
				NetworkPresent: true,
				AllowDomains:   []string{"api.stripe.com"},
			},
			DynamicCredentials: []egressbroker.DynamicRoute{
				{Host: "api.stripe.com", Headers: map[string][]byte{"Authorization": []byte("Bearer " + secret3)}},
			},
		})
		var execution *Error
		if !errors.As(err, &execution) || !execution.AuthenticatedDisposition() || execution.Code != tc.code ||
			execution.Pending == tc.clean || execution.Started == tc.clean || NotAccepted(err) != tc.clean {
			t.Fatalf("unexpected disposition for %s: %+v", tc.code, execution)
		}
		_, _, retained := h.agent.sandboxBrokerSessionFor(inst.ID)
		unchanged := len(retained) == 1 && string(retained[0].Headers["Authorization"]) == "Bearer "+secret2
		egressbroker.ClearDynamicRoutes(retained)
		if !unchanged {
			t.Fatalf("staged rules replaced the active broker session on %s", tc.code)
		}
	}

	// 5. UpdateNetwork to default-deny ({}) detaches DNS & broker listeners and wipes RAM session!
	cleared, err := h.client.UpdateNetwork(ctx, UpdateNetworkRequest{
		ID:          inst.ID,
		OperationID: "upd-clear",
		Egress:      egress.Request{},
	})
	mustOK(t, err)
	if cleared.Egress.HasBroker() || len(cleared.Egress.Domains) != 0 {
		t.Fatalf("expected cleared egress, got %+v", cleared.Egress)
	}
	caCleared, _, dynCleared := h.agent.sandboxBrokerSessionFor(inst.ID)
	if caCleared != nil || len(dynCleared) != 0 {
		t.Fatalf("expected broker session retired & wiped on clear, got ca=%v dyn=%d", caCleared != nil, len(dynCleared))
	}
	h.agent.egressDNS.mu.Lock()
	dnsCount := len(h.agent.egressDNS.listeners)
	h.agent.egressDNS.mu.Unlock()
	h.agent.egressBroker.mu.Lock()
	brokerCount := len(h.agent.egressBroker.listeners)
	h.agent.egressBroker.mu.Unlock()
	if dnsCount != 0 || brokerCount != 0 {
		t.Fatalf("expected DNS and broker listeners detached after deny update, got dns=%d broker=%d", dnsCount, brokerCount)
	}

	// 6. Transition from deny -> broker attaches fresh DNS & broker listeners dynamically!
	reEnabled, err := h.client.UpdateNetwork(ctx, UpdateNetworkRequest{
		ID:          inst.ID,
		OperationID: "upd-reenable",
		Egress: egress.Request{
			NetworkPresent: true,
			AllowDomains:   []string{"api.github.com"},
		},
		DynamicCredentials: []egressbroker.DynamicRoute{
			{Host: "api.github.com", Headers: map[string][]byte{"Authorization": []byte("Bearer " + secret3)}},
		},
	})
	mustOK(t, err)
	if !reEnabled.Egress.HasBroker() {
		t.Fatal("expected broker re-enabled")
	}
	h.agent.egressDNS.mu.Lock()
	dnsCount = len(h.agent.egressDNS.listeners)
	h.agent.egressDNS.mu.Unlock()
	h.agent.egressBroker.mu.Lock()
	brokerCount = len(h.agent.egressBroker.listeners)
	h.agent.egressBroker.mu.Unlock()
	if dnsCount != 1 || brokerCount != 1 {
		t.Fatalf("expected DNS and broker listeners re-attached, got dns=%d broker=%d", dnsCount, brokerCount)
	}

	// 7. Paused sandbox refuses UpdateNetwork with invalid_state.
	_, err = h.client.Suspend(ctx, inst.ID, "resident", "pause-net-test")
	mustOK(t, err)
	_, err = h.client.UpdateNetwork(ctx, UpdateNetworkRequest{
		ID:          inst.ID,
		OperationID: "upd-while-paused",
		Egress:      egress.Request{},
	})
	var execErr *Error
	if !errors.As(err, &execErr) || execErr.Code != "invalid_state" {
		t.Fatalf("expected invalid_state on paused sandbox, got %v", err)
	}

	// 8. Re-attaching a new birth onto the same slot synchronously closes stale
	//    prior DNS/broker listeners on that slot so rapid slot reuse cannot collide.
	h.agent.egressBroker.mu.Lock()
	staleBroker := h.agent.egressBroker.listeners[birth1]
	h.agent.egressBroker.mu.Unlock()
	h.agent.egressDNS.mu.Lock()
	staleDNS := h.agent.egressDNS.listeners[birth1]
	h.agent.egressDNS.mu.Unlock()
	if staleBroker == nil || staleDNS == nil {
		t.Fatalf("expected active broker and DNS listeners before stale-slot replacement: broker=%v dns=%v", staleBroker != nil, staleDNS != nil)
	}
	nextReceipt := domainTestReceipt("birth-slot-reused", reEnabled.Egress.Digest)
	mustOK(t, h.agent.attachEgressDNS(ctx, "/usr/bin/true", inst.ID, slot1, nextReceipt))
	mustOK(t, h.agent.attachEgressBroker(ctx, inst.ID, slot1, nextReceipt))
	h.agent.egressDNS.mu.Lock()
	_, oldDNSStillPresent := h.agent.egressDNS.listeners[birth1]
	_, newDNSPresent := h.agent.egressDNS.listeners[nextReceipt.Birth]
	h.agent.egressDNS.mu.Unlock()
	h.agent.egressBroker.mu.Lock()
	_, oldBrokerStillPresent := h.agent.egressBroker.listeners[birth1]
	_, newBrokerPresent := h.agent.egressBroker.listeners[nextReceipt.Birth]
	h.agent.egressBroker.mu.Unlock()
	if oldDNSStillPresent || !newDNSPresent || oldBrokerStillPresent || !newBrokerPresent {
		t.Fatalf("expected stale same-slot listeners evicted on reuse: oldDNS=%v newDNS=%v oldBroker=%v newBroker=%v",
			oldDNSStillPresent, newDNSPresent, oldBrokerStillPresent, newBrokerPresent)
	}
}

func TestParallelSnapshotRestoresShareImmutableSnapshotRef(t *testing.T) {
	h := recoveryHarness(t)
	ctx := context.Background()

	src, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	snap, err := h.client.Capture(ctx, src.ID, "snap-parallel")
	mustOK(t, err)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	ids := make([]string, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r := h.request()
			r.TemplateID = ""
			cl, cerr := h.client.RestoreSandbox(ctx, snap.ID, r)
			errs[idx] = cerr
			ids[idx] = cl.ID
		}(i)
	}
	wg.Wait()
	for i, cerr := range errs {
		if cerr != nil {
			t.Fatalf("parallel restore %d failed: %v", i, cerr)
		}
		if ids[i] == "" || ids[i] == src.ID {
			t.Fatalf("parallel restore %d returned invalid id %q", i, ids[i])
		}
	}
	mustOK(t, h.client.RemoveSnapshot(ctx, snap.ID))
}
