package nodeagent

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Keep the same live executions across agent restarts, including instances
// provisioned by the host-port engine before an upgrade.
type admissionPeerEngine struct{ *stateEngine }

func (e admissionPeerEngine) DirectPeerAddr(id string) (netip.Addr, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.live[id]; !ok {
		return netip.Addr{}, errors.New("no live peer")
	}
	return netip.MustParseAddr("10.200.0.3"), nil
}

func (e admissionPeerEngine) Provision(_ context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !core.IsDirectPortMappings(i.Ports) || core.ValidateGuestPortMappings(i.Ports) != nil || !storageSelectionMatches(i, storage, e.storage) {
		return core.LifecycleResult{}, errors.New("invalid direct provision")
	}
	if _, exists := e.live[i.ID]; exists {
		return core.LifecycleResult{}, errors.New("duplicate provision")
	}
	e.starts++
	e.live[i.ID] = i
	return core.LifecycleResult{EnvdVersion: e.version}, nil
}

func peerAdmissionHarness(t *testing.T) *harness {
	t.Helper()
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	h := newHarnessConfig(t, r, 20000, 20000)
	h.cfg.MaxInstances = 3
	h.engine.version = "1.2.3"
	return h
}

func openPeerAgent(t *testing.T, h *harness) *Agent {
	t.Helper()
	a, err := New(h.cfg, admissionPeerEngine{h.engine}, h.resources)
	mustOK(t, err)
	h.agent = a
	return a
}

func requirePeerSlots(t *testing.T, a *Agent, want int) {
	t.Helper()
	info, err := a.Info(t.Context())
	mustOK(t, err)
	mustOK(t, ValidatePlacementInfo(info))
	if info.Placement == nil || info.Placement.CreateGate.AvailableSlots == nil || *info.Placement.CreateGate.AvailableSlots != want {
		t.Fatalf("expected %d available slots, got %+v", want, info.Placement)
	}
}

func TestDirectPeerAdmissionAndRecovery(t *testing.T) {
	h := peerAdmissionHarness(t)
	h.cfg.HTTPPorts = []int{60000, 8080}
	auto := h.cfg
	auto.MaxInstances = 0
	if _, err := NormalizeConfigFields(auto, false); err == nil {
		t.Fatal("the legacy automatic limit cannot fit one complete set")
	}
	a := openPeerAgent(t, h)
	ctx := t.Context()
	requirePeerSlots(t, a, 3)
	q := createIntentRequest(h)
	first, err := a.Create(ctx, q)
	mustOK(t, err)
	requireEnvdVersion(t, first, h.engine.version)
	requirePeerSlots(t, a, 2)
	second, err := a.Create(ctx, h.request())
	mustOK(t, err)
	snapshot, err := a.Capture(ctx, second.ID, "peer-fork")
	mustOK(t, err)
	child, err := a.RestoreSandbox(ctx, snapshot.ID, h.request())
	mustOK(t, err)
	for _, instance := range []core.Instance{first, second, child} {
		if !core.IsDirectPortMappings(instance.Ports) || !slices.Equal(instance.GuestPorts(), []int{8080, core.EnvdPort, 60000}) {
			t.Fatalf("unexpected direct allocation: %+v", instance.Ports)
		}
	}
	requirePeerSlots(t, a, 0)
	if _, err := a.Create(ctx, h.request()); !NotAccepted(err) {
		t.Fatalf("explicit capacity did not limit direct sandboxes: %v", err)
	}
	if allocationRows(t, a) != 0 {
		t.Fatal("guest-only declarations used host port rows")
	}
	extended, err := a.SetTimeout(ctx, TimeoutRequest{ID: first.ID, OperationID: "extend", TimeoutSeconds: 7200})
	mustOK(t, err)
	if !extended.ExpiresAt.After(first.ExpiresAt) || !sameTestPorts(first, extended) {
		t.Fatal("lease extension lost the direct reservation")
	}
	h.stop()
	a = openPeerAgent(t, h)
	requirePeerSlots(t, a, 0)
	out := lookupCreateResult(t, a, q, true, "accepted", "ready")
	if out.Instance == nil || !sameTestPorts(first, *out.Instance) || out.Instance.AccessToken != first.AccessToken || !out.Instance.ExpiresAt.Equal(extended.ExpiresAt) {
		t.Fatal("restart lost the original direct allocation, token or lease")
	}
	requireEnvdVersion(t, *out.Instance, h.engine.version)
	mustOK(t, a.Remove(ctx, child.ID))
	requirePeerSlots(t, a, 1)
	if allocationRows(t, a) != 0 || slices.Contains(a.freePorts, 0) {
		t.Fatal("recovery or release manufactured a host reservation")
	}
}

func TestDirectPeerUpgradeRetainsLegacyReservations(t *testing.T) {
	h := peerAdmissionHarness(t)
	ctx := t.Context()
	var err error
	h.agent, err = New(h.cfg, h.engine, h.resources)
	mustOK(t, err)
	q := createIntentRequest(h)
	legacy, err := h.agent.Create(ctx, q)
	mustOK(t, err)
	requirePeerSlots(t, h.agent, 0)
	h.stop()
	a := openPeerAgent(t, h)
	requirePeerSlots(t, a, 2)
	direct, err := a.Create(ctx, h.request())
	mustOK(t, err)
	if !core.IsDirectPortMappings(direct.Ports) || allocationRows(t, a) != 1 {
		t.Fatal("new allocation consumed or replaced the legacy reservation")
	}
	h.stop()
	a = openPeerAgent(t, h)
	requirePeerSlots(t, a, 1)
	out := lookupCreateResult(t, a, q, true, "accepted", "ready")
	if out.Instance == nil || !sameTestPorts(legacy, *out.Instance) || len(a.freePorts) != 0 {
		t.Fatal("mixed recovery changed a legacy mapping")
	}
	u, _, err := a.DataTarget(ctx, legacy.ID, legacy.AccessToken, core.EnvdPort)
	mustOK(t, err)
	if u.Host != "10.200.0.3:49983" {
		t.Fatalf("upgraded execution still uses the proxy: %s", u.Host)
	}
	mustOK(t, a.Remove(ctx, legacy.ID))
	if allocationRows(t, a) != 0 || !slices.Equal(a.freePorts, []int{h.cfg.PortMin}) {
		t.Fatal("legacy host reservation not released exactly once")
	}
	h.stop()
	if old, err := New(h.cfg, h.engine, h.resources); err == nil {
		old.Close()
		t.Fatal("legacy engine admitted a direct binding without a dial target")
	}
}

func TestDirectPeerReservationMismatchFailsClosed(t *testing.T) {
	h := peerAdmissionHarness(t)
	a := openPeerAgent(t, h)
	q := createIntentRequest(h)
	i, err := a.Create(t.Context(), q)
	mustOK(t, err)
	lookupCreateResult(t, a, q, false, "accepted", "ready")
	a.mu.Lock()
	reserved := a.reservedPorts[i.ID]
	delete(a.reservedPorts, i.ID)
	a.mu.Unlock()
	lookupCreateResult(t, a, q, false, "accepted", "unknown")
	a.mu.Lock()
	a.reservedPorts[i.ID] = reserved
	_, err = a.journal.db.Exec("INSERT INTO binding_ports(id,guest_port,host_port) VALUES(?,?,?)", i.ID, core.EnvdPort, h.cfg.PortMin)
	a.mu.Unlock()
	mustOK(t, err)
	lookupCreateResult(t, a, q, false, "accepted", "unknown")
	current, err := a.Instance(t.Context(), i.ID)
	mustOK(t, err)
	requireEnvdVersion(t, current, "")
	_, err = a.SetTimeout(t.Context(), TimeoutRequest{ID: i.ID, OperationID: "stray-port", TimeoutSeconds: 7200})
	requirePending(t, err)
	h.stop()
	if restarted, err := New(h.cfg, admissionPeerEngine{h.engine}, h.resources); err == nil {
		restarted.Close()
		t.Fatal("direct binding with a stray host reservation survived restart")
	}
}
