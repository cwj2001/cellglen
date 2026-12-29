package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/worker"
)

func portPolicy(version uint64, p *HTTPPortPolicy) NodePolicy {
	return NodePolicy{Version: version, MaxInstances: 5, MaxSnapshots: 5, HTTPPortPolicy: p}
}

func TestHTTPPortPolicyValidation(t *testing.T) {
	p := HTTPPortPolicy{Mode: "allowlist", Ports: []int{65535, 1}, Ranges: []PortRange{{8080, 8090}, {49984, 49984}}}
	mustOK(t, p.Validate())
	for _, port := range []int{1, 8080, 8085, 8090, 49984, 65535} {
		if !p.Allows(port) {
			t.Fatalf("allowed port %d rejected", port)
		}
	}
	for _, port := range []int{0, -1, 8079, 8091, core.EnvdPort, 65536} {
		if p.Allows(port) {
			t.Fatalf("invalid port %d accepted", port)
		}
	}
	for _, invalid := range []HTTPPortPolicy{
		{Mode: "all"}, {Ports: []int{80}}, {Mode: "any_app", Ports: []int{80}},
		{Mode: "allowlist", Ports: []int{core.EnvdPort}}, {Mode: "allowlist", Ports: []int{0}}, {Mode: "allowlist", Ports: []int{65536}},
		{Mode: "allowlist", Ranges: []PortRange{{1, 65535}}}, {Mode: "allowlist", Ranges: []PortRange{{core.EnvdPort, core.EnvdPort}}},
		{Mode: "allowlist", Ranges: []PortRange{{0, 1}}}, {Mode: "allowlist", Ranges: []PortRange{{2, 1}}}, {Mode: "allowlist", Ranges: []PortRange{{60000, 65536}}},
		{Mode: "allowlist", Ports: slices.Repeat([]int{80}, 129)}, {Mode: "allowlist", Ranges: slices.Repeat([]PortRange{{1, 10}}, 33)},
	} {
		if invalid.Validate() == nil || invalid.Allows(core.EnvdPort) {
			t.Fatalf("invalid policy allowed: %+v", invalid)
		}
	}
	anyApp := HTTPPortPolicy{Mode: "any_app"}
	for port := 0; port <= 65536; port++ {
		if anyApp.Allows(port) != (port > 0 && port <= 65535 && port != core.EnvdPort) {
			t.Fatalf("any_app(%d)", port)
		}
	}
}

type publishingPeerEngine struct {
	admissionPeerEngine
	created []egress.PortRange
	updated map[string][]egress.PortRange
	fail    bool
}

func (e *publishingPeerEngine) Provision(ctx context.Context, i core.Instance, s core.Storage) (core.LifecycleResult, error) {
	e.created = worker.PublishedTCPRangesFromContext(ctx)
	return e.admissionPeerEngine.Provision(ctx, i, s)
}

func (e *publishingPeerEngine) UpdatePublishedPorts(_ context.Context, i core.Instance, ports []uint16, ranges []egress.PortRange) error {
	if e.fail || !slices.Contains(ports, core.EnvdPort) {
		return errors.New("publication failed")
	}
	e.updated[i.ID] = slices.Clone(ranges)
	return nil
}

func TestDirectPeerPublishesLivePolicyAndRetriesUnfinishedSlots(t *testing.T) {
	h := peerAdmissionHarness(t)
	h.cfg.HTTPPorts = []int{8080}
	e := &publishingPeerEngine{admissionPeerEngine: admissionPeerEngine{h.engine}, updated: make(map[string][]egress.PortRange)}
	a, err := New(h.cfg, e, h.resources)
	mustOK(t, err)
	h.agent = a
	ctx := t.Context()
	first, err := a.Create(ctx, h.request())
	mustOK(t, err)
	if !slices.Equal(e.created, []egress.PortRange{{8080, 8080}}) {
		t.Fatalf("static application set not published: %v", e.created)
	}
	p := portPolicy(1, &HTTPPortPolicy{Mode: "allowlist", Ports: []int{8080, 9000}, Ranges: []PortRange{{3000, 3010}}})
	e.fail = true
	if err := a.ApplyPolicy(ctx, p); err == nil {
		t.Fatal("acknowledged incomplete native update")
	}
	e.fail = false
	mustOK(t, a.ApplyPolicy(ctx, p))
	if !slices.Equal(e.updated[first.ID], []egress.PortRange{{8080, 8080}, {9000, 9000}, {3000, 3010}}) {
		t.Fatalf("running guest did not gain allowed ports: %v", e.updated)
	}
	clear(e.updated)
	mustOK(t, a.ApplyPolicy(ctx, p))
	if len(e.updated) != 0 {
		t.Fatal("replay changed an already applied generation")
	}
	mustOK(t, a.ApplyPolicy(ctx, portPolicy(2, &HTTPPortPolicy{Mode: "any_app"})))
	second, err := a.Create(ctx, h.request())
	mustOK(t, err)
	if !slices.Equal(e.created, []egress.PortRange{{1, 65535}}) || !slices.Equal(e.updated[first.ID], e.created) || !slices.Equal(second.GuestPorts(), []int{core.EnvdPort}) {
		t.Fatalf("any_app boot and live publication disagree: %v %v", e.created, e.updated)
	}
	mustOK(t, a.ApplyPolicy(ctx, portPolicy(3, &HTTPPortPolicy{Mode: "allowlist"})))
	for _, id := range []string{first.ID, second.ID} {
		if got, ok := e.updated[id]; !ok || len(got) != 0 {
			t.Fatalf("empty allowlist retained inherited ports for %s: %v", id, got)
		}
	}
}

func TestCustodyFenceRetainsPendingPortPublication(t *testing.T) {
	h := peerAdmissionHarness(t)
	e := &publishingPeerEngine{admissionPeerEngine: admissionPeerEngine{h.engine}, updated: make(map[string][]egress.PortRange)}
	a, err := New(h.cfg, e, h.resources)
	mustOK(t, err)
	h.agent = a
	i, err := a.Create(t.Context(), h.request())
	mustOK(t, err)
	a.fenceCustody(i.ID)
	requirePending(t, a.ApplyPolicy(t.Context(), portPolicy(1, &HTTPPortPolicy{Mode: "any_app"})))
	var queued bool
	mustOK(t, a.journal.reader().QueryRow("SELECT EXISTS(SELECT 1 FROM authority WHERE key=?)", "publishTCP:"+i.ID).Scan(&queued))
	if _, updated := e.updated[i.ID]; updated || !queued {
		t.Fatalf("unproven slot updated=%t pending=%t", updated, queued)
	}
}

func TestPublishedPortsKeepUnsettledBindingsUntilReconciliation(t *testing.T) {
	h := peerAdmissionHarness(t)
	h.cfg.MaxInstances = 20
	e := &publishingPeerEngine{admissionPeerEngine: admissionPeerEngine{h.engine}, updated: make(map[string][]egress.PortRange)}
	a, err := New(h.cfg, e, h.resources)
	mustOK(t, err)
	h.agent = a
	ctx := t.Context()
	unsettled := []string{"queued", "starting", "creating", "rewind-pending", "suspension-pending", "removing", "cancelling", egressIntegrityUnknownPhase}
	ids := make(map[string]string)
	for _, phase := range append(slices.Clone(unsettled), "ready", "paused", "removed", "cancelled", "hibernated", "remote-hibernated") {
		i, err := a.Create(ctx, h.request())
		mustOK(t, err)
		ids[phase] = i.ID
	}
	for phase, id := range ids {
		_, err := a.journal.db.ExecContext(ctx, "UPDATE bindings SET phase=? WHERE id=?", phase, id)
		mustOK(t, err)
	}
	absent, err := a.newID(false)
	mustOK(t, err)
	for _, id := range []string{ids["removed"], ids["cancelled"], absent, ids["hibernated"], ids["remote-hibernated"]} {
		_, err := a.journal.db.ExecContext(ctx, "INSERT INTO authority VALUES(?, '')", "publishTCP:"+id)
		mustOK(t, err)
	}
	hasMarker := func(id string) bool {
		t.Helper()
		var has bool
		mustOK(t, a.journal.reader().QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM authority WHERE key=?)", "publishTCP:"+id).Scan(&has))
		return has
	}
	p := portPolicy(1, &HTTPPortPolicy{Mode: "allowlist", Ports: []int{9000}})
	if err := a.ApplyPolicy(ctx, p); err == nil {
		t.Fatal("acknowledged unsettled publication")
	}
	for _, phase := range unsettled {
		id := ids[phase]
		if !hasMarker(id) || e.updated[id] != nil {
			t.Fatalf("unsettled %s lost publication authority or received a native update", phase)
		}
	}
	for _, phase := range []string{"ready", "paused"} {
		id := ids[phase]
		if hasMarker(id) || !slices.Equal(e.updated[id], []egress.PortRange{{9000, 9000}}) {
			t.Fatalf("serving %s was not reconciled", phase)
		}
	}
	for _, id := range []string{ids["removed"], ids["cancelled"], absent} {
		if hasMarker(id) || e.updated[id] != nil {
			t.Fatal("terminal or absent binding retained publication authority")
		}
	}
	for _, phase := range unsettled {
		next := "ready"
		if phase == "removing" || phase == "cancelling" || phase == egressIntegrityUnknownPhase {
			next = "cancelled"
		}
		_, err := a.journal.db.ExecContext(ctx, "UPDATE bindings SET phase=? WHERE id=?", next, ids[phase])
		mustOK(t, err)
	}
	clear(e.updated)
	mustOK(t, a.ApplyPolicy(ctx, p))
	for _, phase := range unsettled {
		id := ids[phase]
		wantUpdate := phase != "removing" && phase != "cancelling" && phase != egressIntegrityUnknownPhase
		if hasMarker(id) || slices.Equal(e.updated[id], []egress.PortRange{{9000, 9000}}) != wantUpdate {
			t.Fatalf("incorrect reconciliation after %s settled: %v", phase, e.updated[id])
		}
	}
	for _, phase := range []string{"ready", "paused"} {
		if e.updated[ids[phase]] != nil {
			t.Fatalf("replayed finished %s slot", phase)
		}
	}
	for _, phase := range []string{"hibernated", "remote-hibernated"} {
		id := ids[phase]
		if !hasMarker(id) || e.updated[id] != nil {
			t.Fatalf("settled %s binding lost queued publication or received a native update", phase)
		}
	}
}

func TestDirectPeerPolicyCustodyHotUpdateAndRevocation(t *testing.T) {
	h := peerAdmissionHarness(t)
	h.cfg.HTTPPorts, h.cfg.PublicAppPorts = []int{8080, 8081}, []int{8080}
	a := openPeerAgent(t, h)
	ctx := t.Context()
	q := createIntentRequest(h)
	i, err := a.Create(ctx, q)
	mustOK(t, err)
	inc := a.Incarnation()
	access := func(ctx context.Context, port int, key string, want bool) {
		t.Helper()
		u, _, err := a.DataTarget(ctx, i.ID, key, port)
		if (err == nil) != want || want && u.Port() != strconv.Itoa(port) {
			t.Fatalf("access port %d: %v, want %v", port, err, want)
		}
	}
	access(ctx, 9000, i.AccessToken, false)
	access(guestproxy.WithPublicAppAccess(ctx), 8080, "", true)
	h.stop()
	// A v0.6 journal with the old mappings and a changed static list.
	h.cfg.HTTPPorts = []int{8080, 9000}
	a = openPeerAgent(t, h)
	if a.Incarnation() != inc {
		t.Fatal("port change rotated execution owner")
	}
	lookupCreateResult(t, a, q, true, "accepted", "ready")
	access(ctx, 8081, i.AccessToken, false)
	access(ctx, 9000, i.AccessToken, true)
	mustOK(t, a.ApplyPolicy(ctx, portPolicy(1, &HTTPPortPolicy{Mode: "any_app"})))
	for _, port := range []int{1, 6379, 65535} {
		access(ctx, port, i.AccessToken, true)
		access(guestproxy.WithPublicAppAccess(ctx), port, "", false)
	}
	access(guestproxy.WithPublicAppAccess(ctx), core.EnvdPort, "", false)
	access(ctx, core.EnvdPort, i.AccessToken, true)
	access(ctx, 65536, i.AccessToken, false)
	access(ctx, 0, i.AccessToken, false)
	u, rt, err := a.DataTarget(ctx, i.ID, i.AccessToken, 6379)
	mustOK(t, err)
	stream, _, finish, err := rt.(*localDataTransport).registerStream(ctx, guestproxy.TargetSelection(ctx, i.ID, i.AccessToken, 6379), false)
	mustOK(t, err)
	defer finish()
	p := &HTTPPortPolicy{Mode: "allowlist", Ports: []int{8000}, Ranges: []PortRange{{8500, 9500}}}
	mustOK(t, a.ApplyPolicy(ctx, portPolicy(2, p)))
	select {
	case <-stream.Done():
		if !errors.Is(context.Cause(stream), errDataStreamRevoked) {
			t.Fatal("unexpected stream termination")
		}
	case <-time.After(time.Second):
		t.Fatal("active grant survived revocation")
	}
	finish()
	req, err := http.NewRequestWithContext(ctx, "GET", u.String()+"/", nil)
	mustOK(t, err)
	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("previously resolved transport bypassed live policy")
	}
	p.Ports[0], p.Ranges[0].Min = 6379, 1
	info, err := a.Info(ctx)
	mustOK(t, err)
	if !info.DynamicHTTPPorts || info.PolicyVersion != 2 || info.HTTPPortPolicy == nil || !info.AllowsHTTPPort(9000) || info.AllowsHTTPPort(6379) || info.AllowsHTTPPort(core.EnvdPort) {
		t.Fatalf("bad projection: %+v", info.HTTPPortPolicy)
	}
	info.HTTPPortPolicy.Ports[0] = 6379
	info.HTTPPortPolicy.Ranges[0].Min = 1
	access(ctx, 6379, i.AccessToken, false)
	access(guestproxy.WithPublicAppAccess(ctx), 8080, "", false)
	access(ctx, 9000, i.AccessToken, true)
	if err := a.ApplyPolicy(ctx, portPolicy(3, &HTTPPortPolicy{Mode: "allowlist", Ranges: []PortRange{{49000, 50000}}})); !NotAccepted(err) {
		t.Fatalf("invalid update: %v", err)
	}
	mustOK(t, a.ApplyPolicy(ctx, portPolicy(3, nil)))
	h.stop()
	h.cfg.HTTPPorts, h.cfg.PublicAppPorts = nil, nil
	a = openPeerAgent(t, h)
	access(ctx, 8000, i.AccessToken, true)
	access(ctx, 9000, i.AccessToken, true)
	access(ctx, 6379, i.AccessToken, false)
	mustOK(t, a.ApplyPolicy(ctx, portPolicy(4, &HTTPPortPolicy{})))
	access(ctx, 9000, i.AccessToken, false)
	h.stop()
	h.cfg.HTTPPorts = []int{9999}
	a = openPeerAgent(t, h)
	access(ctx, 9999, i.AccessToken, true)
}

func TestDynamicPeerAdmissionRestoreAndStepFork(t *testing.T) {
	h := peerAdmissionHarness(t)
	ports := make([]int, 20)
	for n := range ports {
		ports[n] = 8000 + n
	}
	h.cfg.HTTPPorts = ports
	a := openPeerAgent(t, h)
	ctx := t.Context()
	// The real management protocol must preserve both the policy and Info.
	server, err := a.newHTTPServer()
	mustOK(t, err)
	h.server = httptest.NewUnstartedServer(server.Handler)
	h.server.TLS = server.TLSConfig
	h.server.StartTLS()
	h.client, err = NewClient(ClientConfig{Address: h.server.URL, TLS: h.controller, NodeID: h.cfg.ID, Incarnation: a.Incarnation(), ControllerIdentity: h.cfg.ControllerIdentity, ClusterID: h.cfg.ClusterID, Worker: h.cfg.Worker})
	mustOK(t, err)
	mustOK(t, h.client.ApplyPolicy(ctx, portPolicy(1, &HTTPPortPolicy{Mode: "any_app"})))
	info, err := h.client.Info(ctx)
	mustOK(t, err)
	if info.Placement == nil || !info.DynamicHTTPPorts || !info.AllowsHTTPPort(6379) || !slices.Equal(info.HTTPPorts, ports) {
		t.Fatal("dynamic placement was downgraded")
	}
	plain, err := a.Create(ctx, h.request())
	mustOK(t, err)
	if !slices.Equal(plain.GuestPorts(), []int{core.EnvdPort}) {
		t.Fatal("expanded any_app into persistent mappings")
	}
	q := h.request()
	raw, _ := json.Marshal(ports)
	q.Metadata[guestproxy.HTTPPortsMetadata] = string(raw)
	q.Metadata[guestproxy.TCPPortsMetadata] = q.ID + `:[6379]`
	src, err := a.Create(ctx, q)
	mustOK(t, err)
	if !core.IsDirectPortMappings(src.Ports) || len(src.Ports) != 22 || !src.HasGuestPort(6379) || !src.HasGuestPort(core.EnvdPort) || allocationRows(t, a) != 0 {
		t.Fatalf("wrong declaration set: %v", src.Ports)
	}
	if _, _, err := a.DataTarget(ctx, src.ID, src.AccessToken, 8019); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.DataTarget(ctx, src.ID, src.AccessToken, 6379); err == nil {
		t.Fatal("TCP opt-in widened HTTP subset")
	}
	snap, err := a.Capture(ctx, src.ID, "dynamic")
	mustOK(t, err)
	step := captureForkStep(t, a, src)
	fork := func() ForkFromStepResult {
		result, _ := a.StepForker().ForkFromStep(ctx, ForkFromStepRequest{SourceSandboxID: src.ID, StepName: step.Name, Count: 1})
		return result
	}
	mustOK(t, a.ApplyPolicy(ctx, portPolicy(2, &HTTPPortPolicy{Mode: "allowlist", Ports: []int{6379}})))
	if _, err := a.RestoreSandbox(ctx, snap.ID, h.request()); !NotAccepted(err) {
		t.Fatalf("disallowed restore: %v", err)
	}
	if result := fork(); result.Created != 0 || result.Failed != 1 {
		t.Fatalf("disallowed fork: %+v", result)
	}
	for _, async := range []bool{false, true} {
		for _, raw := range []string{`[8000]`, `[49983]`, `null`, `[65536]`} {
			q := h.request()
			q.Async = async
			q.Metadata[guestproxy.HTTPPortsMetadata] = raw
			if _, err := a.Create(ctx, q); !NotAccepted(err) {
				t.Errorf("bad HTTP declaration %s: %v", raw, err)
			}
		}
		q := h.request()
		q.Async = async
		q.Metadata[guestproxy.TCPPortsMetadata] = q.ID + `:[9000]`
		if _, err := a.Create(ctx, q); !NotAccepted(err) {
			t.Errorf("disallowed TCP request: %v", err)
		}
	}
	mustOK(t, a.ApplyPolicy(ctx, portPolicy(3, &HTTPPortPolicy{Mode: "allowlist", Ports: []int{6379}, Ranges: []PortRange{{8000, 8019}}})))
	child, err := a.RestoreSandbox(ctx, snap.ID, h.request())
	mustOK(t, err)
	if !slices.Equal(child.Ports, src.Ports) || guestproxy.TCPPortExposed(&child, 6379) {
		t.Fatal("restore changed declarations or copied the parent's TCP grant")
	}
	if result := fork(); result.Created != 1 {
		t.Fatalf("allowed fork failed: %+v", result.Branches)
	}
}

func TestDynamicPolicyAsyncRechecksQueue(t *testing.T) {
	h := asyncHarness(t, 41100, 41104)
	h.stop()
	a := openPeerAgent(t, h)
	ctx := t.Context()
	mustOK(t, a.ApplyPolicy(ctx, portPolicy(1, &HTTPPortPolicy{Mode: "any_app"})))
	release, err := h.resources.AcquireStartupSlot(ctx, 100000)
	mustOK(t, err)
	defer release()
	q := h.request()
	q.Async = true
	q.Metadata[guestproxy.HTTPPortsMetadata] = `[9000]`
	i, err := a.Create(ctx, q)
	mustOK(t, err)
	mustOK(t, a.ApplyPolicy(ctx, portPolicy(2, &HTTPPortPolicy{Mode: "allowlist", Ports: []int{9001}})))
	release()
	waitIdlePhase(t, a, i.ID, "cancelled", time.Now().Add(3*time.Second))
	q = h.request()
	q.Async = true
	q.Metadata[guestproxy.HTTPPortsMetadata] = `[9001]`
	i, err = a.Create(ctx, q)
	mustOK(t, err)
	waitIdlePhase(t, a, i.ID, "ready", time.Now().Add(3*time.Second))
	if _, _, err := a.DataTarget(ctx, i.ID, i.AccessToken, 9001); err != nil {
		t.Fatal(err)
	}
}

func TestHostPoolRefusesDynamicPolicyAndCustodyChanges(t *testing.T) {
	h := portSetHarness(t, 6)
	if err := h.agent.ApplyPolicy(t.Context(), portPolicy(1, &HTTPPortPolicy{Mode: "any_app"})); !NotAccepted(err) {
		t.Fatalf("host pool accepted dynamic policy: %v", err)
	}
	h.stop()
	h.cfg.HTTPPorts = []int{9000}
	if a, err := New(h.cfg, h.engine, h.resources); err == nil {
		a.Close()
		t.Fatal("host pool abandoned HTTP custody")
	}
	h.cfg.HTTPPorts = []int{8080, 8081}
	h.start()
}
