package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// Exercise the real helper decoder, slot projection and journal without
// requiring the test process to own the installed root policy.
type policyFileEngine struct {
	admissionPeerEngine
	path  string
	hosts []netip.Addr
}

func (e *policyFileEngine) EgressPolicy() (firecracker.JailConfig, []netip.Addr, error) {
	data, err := os.ReadFile(e.path)
	if err != nil {
		return firecracker.JailConfig{}, nil, err
	}
	cfg, err := firecracker.DecodeJailConfig(data)
	return cfg, e.hosts, err
}

func (e *policyFileEngine) PlanEgress(_ context.Context, _ string, r egress.Request, _ string, _ core.Storage) (egress.Captured, error) {
	cfg, hosts, err := e.EgressPolicy()
	if err != nil {
		return egress.Captured{}, err
	}
	top, err := cfg.NetworkTopology(1, hosts)
	if err != nil {
		return egress.Captured{}, err
	}
	return egress.Resolve(cfg.BoundCeiling(top), r)
}

func testPolicyFile(t *testing.T, h *harness) (*policyFileEngine, *firecracker.JailConfig, func()) {
	t.Helper()
	e := &policyFileEngine{admissionPeerEngine{h.engine}, filepath.Join(t.TempDir(), "vmm-helper.json"), []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	c := &firecracker.JailConfig{Home: h.cfg.Worker.Home, UIDBase: 2000000, Slots: 10, NodeUID: 1004, StateDir: "/run/cellglen-vmm", CgroupRoot: "/sys/fs/cgroup/node", Kernel: "/opt/kernel", Firecracker: "/opt/firecracker", MaxCaptureMiB: 64,
		ControlAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.100")},
		Egress:           egress.Ceiling{Version: 1, Mode: egress.Allowlist, Rules: []egress.Rule{{CIDR: netip.MustParsePrefix("203.0.113.8/32"), Protocol: egress.TCP, Ports: []egress.PortRange{{443, 443}}}}}}
	return e, c, func() {
		t.Helper()
		data, err := json.Marshal(c)
		mustOK(t, err)
		mustOK(t, os.WriteFile(e.path+".next", data, 0600))
		mustOK(t, os.Rename(e.path+".next", e.path))
	}
}

type delayedTransitionEngine struct {
	*policyFileEngine
	ctx  context.Context
	gate atomic.Pointer[stampedeStage]
}

func (e *delayedTransitionEngine) EgressPolicy() (firecracker.JailConfig, []netip.Addr, error) {
	if gate := e.gate.Load(); gate != nil {
		if err := gate.enter(e.ctx, "inventory"); err != nil {
			return firecracker.JailConfig{}, nil, err
		}
	}
	return e.policyFileEngine.EgressPolicy()
}

func TestEgressForegroundTransitionDoesNotBlockInstanceReads(t *testing.T) {
	h := peerAdmissionHarness(t)
	engine, policy, publish := testPolicyFile(t, h)
	publish()
	ctx := t.Context()
	e := &delayedTransitionEngine{policyFileEngine: engine, ctx: ctx}
	a, err := New(h.cfg, e, h.resources)
	mustOK(t, err)
	h.agent = a
	first, err := a.Create(ctx, h.request())
	mustOK(t, err)

	// The planner still resolves through the real file. Stall only the
	// additional inventory used to prove a monotonic transition.
	policy.Egress.Rules[0].CIDR = netip.MustParsePrefix("203.0.113.0/24")
	publish()
	gate := newStampedeStage()
	release := sync.OnceFunc(func() { close(gate.resume) })
	defer release()
	e.gate.Store(gate)
	done := make(chan error, 1)
	req := h.request()
	go func() {
		_, err := a.Create(ctx, req)
		done <- err
	}()
	awaitFenceEvent(t, gate.entered, "foreground policy inventory")
	read := make(chan struct{})
	go func() {
		defer close(read)
		if got, err := a.Instance(ctx, first.ID); err != nil || got.ID != first.ID {
			t.Errorf("existing instance unavailable during transition: %v", err)
		}
	}()
	awaitFenceEvent(t, read, "instance read during policy inventory")
	release()
	mustOK(t, <-done)
}

func TestLiveEgressCustodyTransitions(t *testing.T) {
	for _, change := range []string{"narrow", "protect granted IP", "changed host", "missing evidence", "corrupt evidence", "corrupt custody", "unverified digest"} {
		t.Run(change, func(t *testing.T) {
			h := peerAdmissionHarness(t)
			h.cfg.MaxInstances = 8
			e, c, publish := testPolicyFile(t, h)
			open := func() {
				t.Helper()
				var err error
				h.agent, err = New(h.cfg, e, h.resources)
				mustOK(t, err)
			}
			create := func() core.Instance {
				t.Helper()
				q := h.request()
				q.Egress.Internet = new(true)
				i, err := h.agent.Create(t.Context(), q)
				mustOK(t, err)
				return i
			}
			publish()
			open()
			original := create()
			c.Egress.Rules[0].CIDR = netip.MustParsePrefix("203.0.113.0/24")
			publish()
			wider := create()
			if wider.Egress.CeilingDigest == original.Egress.CeilingDigest || !egress.EffectiveAllowsIP(wider.Egress.Effective, netip.MustParseAddr("203.0.113.9"), egress.TCP, 443) {
				t.Fatal("new admission did not use wider policy")
			}
			c.ControlAddresses[0] = netip.MustParseAddr("192.0.2.101")
			publish()
			moved := create()
			if moved.Egress.CeilingDigest == wider.Egress.CeilingDigest {
				t.Fatal("control address change did not advance custody")
			}
			h.stop()
			c.ControlCIDRs = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
			publish()
			open()
			reopened := create()
			if reopened.Egress.CeilingDigest == moved.Egress.CeilingDigest {
				t.Fatal("control CIDR change across restart did not advance custody")
			}
			requirePeerSlots(t, h.agent, 4)
			c.Slots++
			c.ControlAddresses[0] = netip.MustParseAddr("192.0.2.102")
			switch change {
			case "narrow":
				c.Egress.Rules[0].CIDR = netip.MustParsePrefix("203.0.113.8/32")
			case "protect granted IP":
				c.ControlAddresses[0] = netip.MustParseAddr("203.0.113.9")
			case "changed host":
				e.hosts = []netip.Addr{netip.MustParseAddr("192.0.2.2")}
			case "missing evidence":
				_, err := h.agent.journal.db.Exec("DELETE FROM authority WHERE key='egressPolicy'")
				mustOK(t, err)
			case "corrupt evidence", "corrupt custody":
				key := "egressPolicy"
				if change == "corrupt custody" {
					key = "egressCustody"
				}
				_, err := h.agent.journal.db.Exec("UPDATE authority SET value='{}' WHERE key=?", key)
				mustOK(t, err)
			}
			publish()
			if change == "unverified digest" {
				evidence := readEgressPolicy(e)
				h.agent.mu.Lock()
				err := h.agent.acceptEgressCeilingWithEvidenceLocked(t.Context(), strings.Repeat("f", 64), evidence)
				h.agent.mu.Unlock()
				mustOK(t, err)
			}
			_, err := h.agent.Create(t.Context(), h.request())
			var refusal *Error
			if !NotAccepted(err) || !errors.As(err, &refusal) || refusal.Code != "egress_ceiling_changed_requires_drain" {
				t.Fatalf("unsafe transition admitted: %v", err)
			}
			requirePeerSlots(t, h.agent, 0)
			got, err := h.agent.Instance(t.Context(), original.ID)
			mustOK(t, err)
			if got.Egress.Digest != original.Egress.Digest {
				t.Fatal("ceiling transition rewrote original capture")
			}
		})
	}
}
