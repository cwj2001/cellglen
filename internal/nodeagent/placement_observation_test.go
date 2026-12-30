package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/worker"
)

func placementHintHarness(t *testing.T) *harness {
	t.Helper()
	h := batchHarness(t, 2, 1)
	ctx := t.Context()
	// Wait for a valid counter delta before exercising the real command wire.
	claim, err := h.resources.Acquire(ctx, "prime", "/owned/home", 1000, 1<<20)
	mustOK(t, err)
	mustOK(t, claim.Finish(false, false))
	mustOK(t, h.client.ApplyPolicy(ctx, NodePolicy{Version: 1, MaxInstances: 1, MaxSnapshots: 1}))
	return h
}

func TestAsyncQueuedPlacementAndPhysicalAdmission(t *testing.T) {
	for _, limit := range []string{"cpu", "memory", "disk", "inodes", "measured"} {
		t.Run(limit, func(t *testing.T) {
			ctx := t.Context()
			root := t.TempDir()
			source := &staticDiskObservationSource{obs: worker.ResourceObservation{
				CPUCount: 4, MemoryTotalBytes: 16 << 30, MemoryAvailableBytes: 12 << 30,
				Disk: &worker.DiskObservation{TotalBytes: 20 << 30, AvailableBytes: 10 << 30, TotalInodes: 100000, FreeInodes: 50000, SameFS: true,
					StateTotalBytes: 20 << 30, StateAvailBytes: 10 << 30, StateTotalInodes: 100000, StateFreeInodes: 50000},
			}}
			cfg := worker.NodeResourceConfig{
				StateDir: filepath.Join(root, "resources"), MemoryPolicy: worker.Guaranteed, MemoryPoolBytes: 1 << 30,
				StartupOverflow: &worker.StartupOverflowConfig{Mode: "queue", MaxQueued: 16, MaxWaitSeconds: 10},
				Disk: &worker.DiskQuotaConfig{Root: root, PoolBytes: 2 << 30, HeadroomBytes: 512 << 20, RecoveryReserveBytes: 512 << 20,
					InodePool: 256, HeadroomInodes: 100, RecoveryReserveInodes: 100, MaxSandboxDiskBytes: 256 << 20,
					MaxSandboxInodes: 65536, PerSandboxHostInodes: 32, CacheBudgetBytes: 1 << 30, CacheBudgetInodes: 64},
			}
			memory := int64(64 << 20)
			switch limit {
			case "cpu":
				// Queue policy defers CPU until dispatch, but the projected
				// planning FIFO must still refuse the third promise.
				source.obs.CPUCount = 1
				cfg.StartupOverflow.MaxQueued = 2
			case "memory":
				cfg.MemoryPoolBytes = 2 * memory
			case "disk":
				cfg.Disk.PoolBytes = 512 << 20
			case "inodes":
				cfg.Disk.InodePool = 64
			case "measured":
				memory = 22 << 20 // 33% of 64 MiB rounded up, per sandbox.
				cfg.MemoryPolicy, cfg.StartupMemoryPercent, cfg.MemoryPoolBytes = worker.MeasuredHeadroom, 33, 2*memory
			}
			r, err := worker.NewNodeResourcesWithObservationSource(cfg, source)
			mustOK(t, err)
			t.Cleanup(func() { r.Close() })
			h := newHarnessConfig(t, r, 41200, 41215)
			h.engine.entered, h.engine.release = make(chan struct{}, 2), make(chan struct{})
			h.start()
			waitBalloonCapacity(t, h.agent)
			// Keep jobs in the agent FIFO without charging the worker's CPU
			// slots so both headroom projections can be checked independently.
			h.agent.mu.Lock()
			h.agent.starts.limit, h.agent.starts.workers = 1, 1
			h.agent.mu.Unlock()
			var hint *PlacementCapacityHint
			h.client.SetPlacementHintObserver(func(got *PlacementCapacityHint, _ time.Duration) { hint = got })
			check := func(n int64) {
				t.Helper()
				info, err := h.client.Info(ctx)
				mustOK(t, err)
				mustOK(t, ValidatePlacementInfo(info))
				v := info.Placement.Capacity.Values
				ceiling := int64(source.obs.CPUCount) * 1000
				cpu := max(0, ceiling-n*1000)
				if limit == "cpu" && info.Heartbeat.Accepting != (n < 2) {
					t.Fatalf("queue depth %d: accepting=%t", n, info.Heartbeat.Accepting)
				}
				ram := cfg.MemoryPoolBytes - n*memory
				if hint == nil || hint.CapacityCPUMilli == nil || *hint.CapacityCPUMilli != ceiling ||
					hint.Waiting != n || hint.AvailableCPUMilli != cpu || hint.AvailableMemoryBytes != ram ||
					*v.CapacityCPUMilli != ceiling || *v.Waiting != n || *v.AvailableCPUMilli != cpu || *v.AvailableMemoryBytes != ram ||
					*v.PendingMemoryBytes != n*memory || *v.CommittedMemoryBytes != n*memory {
					t.Fatalf("queued=%d hint=%+v; cpu=%d memory=%d pending=%d waiting=%d", n, hint, *v.AvailableCPUMilli, *v.AvailableMemoryBytes, *v.PendingMemoryBytes, *v.Waiting)
				}
				d := v.Disk
				if d == nil || *d.PendingBytes != n*(256<<20) || *d.AvailableBytes != cfg.Disk.PoolBytes-n*(256<<20) ||
					*d.PendingInodes != n*32 || *d.AvailableInodes != cfg.Disk.InodePool-n*32 {
					t.Fatalf("queued=%d disk=%+v", n, d)
				}
			}
			submit := func() (string, error) {
				q := h.request()
				q.Async = true
				_, err := h.client.Create(ctx, q)
				return q.ID, err
			}
			first, err := submit()
			mustOK(t, err)
			check(1)
			second, err := submit()
			mustOK(t, err)
			check(2)
			refused := func() {
				t.Helper()
				_, err := submit()
				var refusal *Error
				if !NotAccepted(err) || !errors.As(err, &refusal) || refusal.Code != "node_capacity" {
					t.Fatalf("accepted beyond %s headroom: %v", limit, err)
				}
			}
			refused()
			check(2)
			mustOK(t, h.client.Remove(ctx, first))
			check(1)
			replacement, err := submit()
			mustOK(t, err)
			check(2)
			mustOK(t, h.client.Remove(ctx, second))
			check(1)
			h.agent.wg.Go(h.agent.drainAsync)
			awaitAsyncStart(t, h)
			// The engine is between the journal claim and its physical claim.
			// The same headroom must remain visible on both sides of Acquire.
			handoff := func() {
				t.Helper()
				hint = h.agent.placementHint()
				info, err := h.client.Info(ctx)
				mustOK(t, err)
				v := info.Placement.Capacity.Values
				d := v.Disk
				if hint.Waiting != 0 || hint.AvailableMemoryBytes != cfg.MemoryPoolBytes-memory || hint.ActiveStartupClaims != 1 ||
					*v.PendingMemoryBytes != memory || *v.CommittedMemoryBytes != memory || *v.AvailableMemoryBytes != cfg.MemoryPoolBytes-memory ||
					*d.PendingBytes != 256<<20 || *d.CommittedBytes != 256<<20 || *d.AvailableBytes != cfg.Disk.PoolBytes-256<<20 ||
					*d.PendingInodes != 32 || *d.CommittedInodes != 32 || *d.AvailableInodes != cfg.Disk.InodePool-32 {
					t.Fatalf("handoff: hint=%+v pending RAM=%d disk=%d inodes=%d", hint, *v.PendingMemoryBytes, *d.PendingBytes, *d.PendingInodes)
				}
				if limit != "cpu" {
					other, err := submit()
					mustOK(t, err)
					refused()
					mustOK(t, h.client.Remove(ctx, other))
				}
			}
			handoff()
			claim, err := r.AcquireWithDisk(ctx, replacement, h.cfg.Worker.Home, 1000, 64<<20, 256<<20, 32)
			mustOK(t, err)
			handoff()
			mustOK(t, claim.Finish(false, false))
			close(h.engine.release)
			waitIdlePhase(t, h.agent, replacement, "ready", time.Now().Add(3*time.Second))
			mustOK(t, h.client.Remove(ctx, replacement))
			check(0)
		})
	}
}

func TestCommandPlacementHints(t *testing.T) {
	h := placementHintHarness(t)
	ctx := t.Context()
	info, err := h.client.Info(ctx)
	mustOK(t, err)
	seq := info.Placement.ResourceSequence
	var got *PlacementCapacityHint
	h.client.SetPlacementHintObserver(func(hint *PlacementCapacityHint, rtt time.Duration) {
		if rtt < 0 || got != nil {
			t.Fatalf("unexpected command feedback: %v %+v", rtt, got)
		}
		got = hint
	})
	check := func(version uint64, slots int) {
		t.Helper()
		if got == nil || got.ResourceEpoch != info.Placement.ResourceEpoch || got.ResourceSequence <= seq ||
			got.PolicyVersion != version || got.CreateGateOpen != (slots > 0) || got.AvailableSlots != slots ||
			got.CapacityCPUMilli == nil || *got.CapacityCPUMilli != *info.Placement.Capacity.Values.CapacityCPUMilli ||
			got.ActiveStartupClaims != 0 || got.Waiting != 0 || got.AvailableCPUMilli != 2000 || got.AvailableMemoryBytes != 8<<30 {
			t.Fatalf("incorrect post-command placement: %+v", got)
		}
		seq, got = got.ResourceSequence, nil
	}
	refusedCreate := func(code string, version uint64) {
		t.Helper()
		_, err := h.client.Create(ctx, h.request())
		var e *Error
		if !errors.As(err, &e) || !e.AuthenticatedDisposition() || !NotAccepted(err) || e.Code != code || e.PlacementHint != got {
			t.Fatalf("missing authenticated %s feedback: %v", code, err)
		}
		check(version, 0)
	}
	instance, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	check(1, 0)
	refusedCreate("node_capacity", 1)
	snap, err := h.client.Capture(ctx, instance.ID, "hint-source")
	mustOK(t, err)
	mustOK(t, h.client.Remove(ctx, instance.ID))
	check(1, 1)
	restored, err := h.client.RestoreSandbox(ctx, snap.ID, h.request())
	mustOK(t, err)
	check(1, 0)
	mustOK(t, h.client.Remove(ctx, restored.ID))
	check(1, 1)
	mustOK(t, h.client.ApplyPolicy(ctx, NodePolicy{Version: 2, Draining: true, MaxInstances: 1, MaxSnapshots: 1}))
	refusedCreate("node_draining", 2)

	fenced := placementCorruptingClient(t, h, func(raw []byte) []byte {
		var out response
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Error(err)
		}
		out.Owner.Generation++
		body, _ := json.Marshal(out)
		return body
	})
	fenced.SetPlacementHintObserver(func(*PlacementCapacityHint, time.Duration) { t.Error("unfenced hint") })
	_, err = fenced.Create(ctx, h.request())
	var e *Error
	if !errors.As(err, &e) || e.AuthenticatedDisposition() || NotAccepted(err) || e.PlacementHint != nil {
		t.Fatalf("owner mismatch supplied a disposition or hint: %v", err)
	}
}

func TestPlacementRefusalHintPreservesZeroCPUCeiling(t *testing.T) {
	body, err := json.Marshal(response{
		Code: "node_capacity", CleanupConfirmed: true,
		PlacementHint: &PlacementCapacityHint{CapacityCPUMilli: new(int64)},
	})
	mustOK(t, err)
	var out peerResponse
	mustOK(t, json.Unmarshal(body, &out))
	if hint := out.PlacementHint; hint == nil || hint.CapacityCPUMilli == nil || *hint.CapacityCPUMilli != 0 {
		t.Fatalf("zero ceiling was not preserved in refusal feedback: %+v", hint)
	}
}

type delayedPlacementRead struct {
	context.Context
	checks int
	delay  func()
}

func (c *delayedPlacementRead) Err() error {
	c.checks++
	if c.checks == 2 { // Capacity checks cancellation after Info has loaded the gate.
		c.delay()
	}
	return c.Context.Err()
}

func TestPlacementDelayedInfoCannotReopenGateAfterCreate(t *testing.T) {
	h := placementHintHarness(t)
	ctx := t.Context()
	var hint *PlacementCapacityHint
	h.client.SetPlacementHintObserver(func(got *PlacementCapacityHint, _ time.Duration) { hint = got })
	delayed := &delayedPlacementRead{Context: ctx, delay: func() {
		_, err := h.client.Create(ctx, h.request())
		mustOK(t, err)
	}}
	info := h.agent.routineInfo(delayed).Info
	if hint == nil || hint.CreateGateOpen || hint.ResourceSequence == 0 {
		t.Fatalf("create did not publish a closed gate: %+v", hint)
	}
	p := info.Placement
	if p.ResourceSequence <= hint.ResourceSequence || p.CreateGate.State != "closed" || info.Heartbeat.Accepting {
		t.Fatalf("delayed Info after hint %d: sequence=%d gate=%s", hint.ResourceSequence, p.ResourceSequence, p.CreateGate.State)
	}
}

func TestRoutineInfoReportsCachedGateWithoutWaitingForAgentMutex(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, service Service) {
		baseline, err := service.Info(context.Background())
		mustOK(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		type result struct {
			info NodeInfo
			err  error
		}
		returned := make(chan result, 1)
		h.agent.mu.Lock()
		locked := true
		defer func() {
			if locked {
				h.agent.mu.Unlock()
			}
		}()
		go func() {
			info, err := service.Info(ctx)
			returned <- result{info, err}
		}()
		var got result
		select {
		case got = <-returned:
		case <-time.After(500 * time.Millisecond):
			h.agent.mu.Unlock()
			locked = false
			// Drain the original read after releasing its fixture lock. This
			// never resubmits a mutation or makes teardown wait on that lock.
			select {
			case <-returned:
			case <-time.After(time.Second):
			}
			t.Fatal("routine Info joined the agent mutex queue instead of returning cached evidence")
		}
		h.agent.mu.Unlock()
		locked = false
		mustOK(t, got.err)
		if got.info.Owner != baseline.Owner || got.info.PoolIdentity != baseline.PoolIdentity || got.info.NativeHomeIdentity != baseline.NativeHomeIdentity {
			t.Fatal("contended Info changed owner/custody")
		}
		p := got.info.Placement
		if p == nil || !reflect.DeepEqual(p.CreateGate, baseline.Placement.CreateGate) || p.Capacity == nil || p.Capacity.ReasonCode == "agent_busy" || p.Capacity.ReasonCode == "resource_busy" {
			t.Fatal("contended Info hid the published create gate or capacity")
		}
	})
}

func TestRoutineInfoRejectsCancelledContext(t *testing.T) {
	h := protocolHarness(t)
	t.Run("local", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		info, err := h.agent.Info(ctx)
		var refusal *Error
		if !errors.As(err, &refusal) || refusal.Code != "request_cancelled" || !refusal.Cleaned || refusal.Started || refusal.Pending || info.Owner.NodeID != "" {
			t.Fatalf("cancelled local Info returned success or changed refusal: info=%+v err=%v", info, err)
		}
	})
	t.Run("authenticated", func(t *testing.T) {
		// Cancel the authenticated server-side context, not the client's
		// transport: the test must exercise the Info delivery shortcut.
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			h.agent.Handler().ServeHTTP(w, r.WithContext(ctx))
		}))
		var err error
		server.TLS, err = tlsMaterial(h.cfg.TLS, h.cfg.ID)
		mustOK(t, err)
		server.StartTLS()
		t.Cleanup(server.Close)
		cfg := h.client.cfg
		cfg.Address = server.URL
		client, err := NewClient(cfg)
		mustOK(t, err)
		t.Cleanup(func() { client.Close() })
		info, err := client.Info(context.Background())
		var refusal *Error
		if !errors.As(err, &refusal) || refusal.Code != "request_cancelled" || !refusal.Cleaned || refusal.Started || refusal.Pending || info.Owner.NodeID != "" {
			t.Fatalf("cancelled authenticated Info returned success or changed refusal: info=%+v err=%v", info, err)
		}
	})
}

func TestPlacementGateCountsCompletePortSetsAndAppliedPolicy(t *testing.T) {
	resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, 40001, 40005)
	h.cfg.HTTPPorts = []int{8080, 8081}
	h.start()
	ctx := context.Background()
	mustOK(t, h.client.ApplyPolicy(ctx, NodePolicy{Version: 1, MaxInstances: 10, MaxSnapshots: 10}))
	for _, s := range []Service{h.agent, h.client} {
		info, err := s.Info(ctx)
		mustOK(t, err)
		g := info.Placement.CreateGate
		if g.State != "open" || g.AvailableSlots == nil || *g.AvailableSlots != 1 || g.PolicyVersion == nil || *g.PolicyVersion != 1 || info.PolicyVersion != 1 {
			t.Fatalf("incomplete port sets advertised: %+v", g)
		}
	}
	created, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	for _, s := range []Service{h.agent, h.client} {
		info, err := func() (NodeInfo, error) {
			h.agent.mu.Lock()
			defer h.agent.mu.Unlock()
			return s.Info(ctx)
		}()
		mustOK(t, err)
		if info.Placement.CreateGate.State != "closed" || *info.Placement.CreateGate.AvailableSlots != 0 {
			t.Fatal("remaining individual ports became a create slot")
		}
	}
	mustOK(t, h.client.Remove(ctx, created.ID))
	for _, s := range []Service{h.agent, h.client} {
		info, err := func() (NodeInfo, error) {
			h.agent.mu.Lock()
			defer h.agent.mu.Unlock()
			return s.Info(ctx)
		}()
		mustOK(t, err)
		if info.Placement.CreateGate.State != "open" || *info.Placement.CreateGate.AvailableSlots != 1 {
			t.Fatal("released admission did not publish its complete port set")
		}
	}
	mustOK(t, h.client.ApplyPolicy(ctx, NodePolicy{Version: 2, Draining: true, MaxInstances: 10, MaxSnapshots: 10}))
	info, err := h.client.Info(ctx)
	mustOK(t, err)
	if info.PolicyVersion != 2 || *info.Placement.CreateGate.PolicyVersion != 2 || info.Placement.CreateGate.State != "closed" || *info.Placement.CreateGate.AvailableSlots != 0 || info.Heartbeat.Accepting {
		t.Fatal("draining policy was not applied to gate")
	}
	h.agent.mu.Lock()
	cached := h.agent.routineInfo(ctx)
	h.agent.mu.Unlock()
	if cached.Info.PolicyVersion != 2 || cached.Info.Placement.CreateGate.State != "closed" || cached.Info.Heartbeat.Accepting {
		t.Fatal("immutable gate retained an old policy")
	}
}

// This is an adversarial wire projection, not a sampled or physical frame.
func placementNumericFixture(info *NodeInfo) {
	n := &[11]int64{0, 300, 4000, 3000, 1000, 1 << 30, 1 << 28, 1 << 27, 1 << 29, 1, 0}
	info.Placement.ResourceEpoch = strings.Repeat("a", 32)
	info.Placement.ResourceSequence = 1
	info.Placement.Capacity = &PlacementCapacity{Availability: "available", Values: &PlacementCapacityValues{SampleAgeMillis: &n[0], SourceMaxAgeMillis: &n[1], CapacityCPUMilli: &n[2], AvailableCPUMilli: &n[3], ClaimedCPUMilli: &n[4], StartupCPUMilliPerVCPU: 1000, MemoryPolicy: "guaranteed", MemoryPoolBytes: &n[5], CommittedMemoryBytes: &n[6], PendingMemoryBytes: &n[7], AvailableMemoryBytes: &n[8], ActiveStartupClaims: &n[9], Waiting: &n[10]}}
	info.Placement.Capacity.Values.StartupMemoryPercent = 100
	info.Placement.Capacity.Values.StartupOverflowMode = "reject"
	info.Placement.Capacity.Values.StartupOverflowMaxQueued = new(int)
}

func placementCorruptingClient(t *testing.T, h *harness, mutate func([]byte) []byte) *Client {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorded := httptest.NewRecorder()
		h.agent.Handler().ServeHTTP(&managementDeadlineRecorder{ResponseRecorder: recorded, writer: w}, r)
		if recorded.Code != http.StatusOK {
			t.Error("real Info producer unavailable")
			w.WriteHeader(recorded.Code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(mutate(recorded.Body.Bytes()))
	}))
	var err error
	server.TLS, err = tlsMaterial(h.cfg.TLS, h.cfg.ID)
	mustOK(t, err)
	server.StartTLS()
	t.Cleanup(server.Close)
	cfg := h.client.cfg
	cfg.Address = server.URL
	client, err := NewClient(cfg)
	mustOK(t, err)
	t.Cleanup(func() { client.Close() })
	return client
}

func TestPlacementMTLSConsumerRejectsMalformedNumericGroups(t *testing.T) {
	h := protocolHarness(t)
	for _, test := range []struct {
		name   string
		mutate func(*NodeInfo)
	}{
		{"version", func(i *NodeInfo) { i.Placement.Version = 2 }},
		{"missing-capacity", func(i *NodeInfo) { i.Placement.Capacity = nil }},
		{"missing-gate", func(i *NodeInfo) { i.Placement.CreateGate = nil }},
		{"missing-storage", func(i *NodeInfo) { i.Placement.Storage = nil }},
		{"missing-number", func(i *NodeInfo) { i.Placement.Capacity.Values.AvailableCPUMilli = nil }},
		{"missing-startup-cpu", func(i *NodeInfo) { i.Placement.Capacity.Values.StartupCPUMilliPerVCPU = 0 }},
		{"negative-startup-cpu", func(i *NodeInfo) { i.Placement.Capacity.Values.StartupCPUMilliPerVCPU = -1 }},
		{"excessive-startup-cpu", func(i *NodeInfo) { i.Placement.Capacity.Values.StartupCPUMilliPerVCPU = 1001 }},
		{"missing-startup-memory", func(i *NodeInfo) { i.Placement.Capacity.Values.StartupMemoryPercent = 0 }},
		{"negative-startup-memory", func(i *NodeInfo) { i.Placement.Capacity.Values.StartupMemoryPercent = -1 }},
		{"excessive-startup-memory", func(i *NodeInfo) { i.Placement.Capacity.Values.StartupMemoryPercent = 101 }},
		{"guaranteed-startup-memory", func(i *NodeInfo) { i.Placement.Capacity.Values.StartupMemoryPercent = 10 }},
		{"negative-number", func(i *NodeInfo) { *i.Placement.Capacity.Values.Waiting = -1 }},
		{"zero-denominator", func(i *NodeInfo) { *i.Placement.Capacity.Values.CapacityCPUMilli = 0 }},
		{"expired-age", func(i *NodeInfo) { *i.Placement.Capacity.Values.SampleAgeMillis = 301 }},
		{"excessive-source-age", func(i *NodeInfo) { *i.Placement.Capacity.Values.SourceMaxAgeMillis = 24*60*60*1000 + 1 }},
		{"missing-epoch", func(i *NodeInfo) { i.Placement.ResourceEpoch = "" }},
		{"zero-sequence", func(i *NodeInfo) { i.Placement.ResourceSequence = 0 }},
		{"unavailable-values", func(i *NodeInfo) { i.Placement.Capacity.Availability = "unavailable" }},
		{"cpu-budget", func(i *NodeInfo) { *i.Placement.Capacity.Values.AvailableCPUMilli = 3001 }},
		{"memory-budget", func(i *NodeInfo) { *i.Placement.Capacity.Values.AvailableMemoryBytes = 1 << 30 }},
		{"pending-budget", func(i *NodeInfo) { *i.Placement.Capacity.Values.PendingMemoryBytes = 1 << 29 }},
		{"claims", func(i *NodeInfo) { *i.Placement.Capacity.Values.ActiveStartupClaims = 0 }},
		{"unknown-slots", func(i *NodeInfo) { i.Placement.CreateGate.State = "unknown" }},
		{"wrong-policy", func(i *NodeInfo) { *i.Placement.CreateGate.PolicyVersion++ }},
		{"storage-order", func(i *NodeInfo) { i.Placement.Storage.Bindings = []string{"z", "a"} }},
		{"storage-cap", func(i *NodeInfo) { i.Placement.Storage.Bindings = make([]string, 65) }},
		{"catalog-capability", func(i *NodeInfo) { i.TemplateCatalog = []TemplateInfo{} }},
		{"raw-reason", func(i *NodeInfo) {
			i.Placement.Capacity = &PlacementCapacity{Availability: "unavailable", ReasonCode: "private host details"}
			i.Placement.ResourceEpoch = ""
			i.Placement.ResourceSequence = 0
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := placementCorruptingClient(t, h, func(raw []byte) []byte {
				var out response
				if err := json.Unmarshal(raw, &out); err != nil {
					t.Error(err)
					return raw
				}
				placementNumericFixture(out.Info)
				test.mutate(out.Info)
				body, err := json.Marshal(out)
				if err != nil {
					t.Error(err)
				}
				return body
			})
			if _, err := client.Info(context.Background()); err == nil {
				t.Fatal("malformed placement evidence reached the authenticated consumer")
			}
		})
	}
}

func TestPlacementInfoActualEnvelopeOverflowAndTrailingData(t *testing.T) {
	h := protocolHarness(t)
	for _, test := range []struct {
		name   string
		limit  int
		legacy bool
		extra  string
		accept bool
	}{
		{"v1-exact", PlacementMaxInfoBytes, false, "", true},
		{"v1-overflow", PlacementMaxInfoBytes + 1, false, "", false},
		{"legacy-exact", PlacementMaxInfoBytes, true, "", true},
		{"legacy-overflow", PlacementMaxInfoBytes + 1, true, "", false},
		{"v1-trailing-value", 0, false, "{}", false},
		{"legacy-trailing-value", 0, true, "{}", false},
		{"numeric-overflow", 0, false, "numeric-overflow", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := placementCorruptingClient(t, h, func(raw []byte) []byte {
				if test.legacy {
					var out response
					if err := json.Unmarshal(raw, &out); err != nil {
						t.Error(err)
					}
					out.Info.Placement = nil
					raw, _ = json.Marshal(out)
				}
				if test.extra == "numeric-overflow" {
					var out response
					if err := json.Unmarshal(raw, &out); err != nil {
						t.Error(err)
					}
					placementNumericFixture(out.Info)
					raw, _ = json.Marshal(out)
					return bytes.Replace(raw, []byte(`"waiting":0`), []byte(`"waiting":9223372036854775808`), 1)
				}
				if test.limit > len(raw) {
					return append(raw, bytes.Repeat([]byte(" "), test.limit-len(raw))...)
				}
				return append(raw, []byte(test.extra)...)
			})
			_, err := client.Info(context.Background())
			if (err == nil) != test.accept {
				t.Fatalf("actual wire envelope acceptance=%v want=%v", err == nil, test.accept)
			}
		})
	}
}

func TestPlacementConsumerKeepsRetainedObligationsAboveNewCapacity(t *testing.T) {
	h := protocolHarness(t)
	client := placementCorruptingClient(t, h, func(raw []byte) []byte {
		var out response
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Error(err)
			return raw
		}
		placementNumericFixture(out.Info)
		v := out.Info.Placement.Capacity.Values
		*v.CapacityCPUMilli = 500
		*v.AvailableCPUMilli = 0
		*v.MemoryPoolBytes = 1 << 27
		*v.AvailableMemoryBytes = 0
		body, err := json.Marshal(out)
		if err != nil {
			t.Error(err)
		}
		return body
	})
	info, err := client.Info(context.Background())
	mustOK(t, err)
	v := info.Placement.Capacity.Values
	if *v.CommittedMemoryBytes <= *v.MemoryPoolBytes || *v.ClaimedCPUMilli <= *v.CapacityCPUMilli || *v.AvailableCPUMilli != 0 || *v.AvailableMemoryBytes != 0 {
		t.Fatal("retained obligations were dropped or became prospective budget")
	}
}

func TestPlacementUnsupportedStaticProfilesRemainExplicitlyLegacy(t *testing.T) {
	for _, kind := range []string{"ports", "bindings"} {
		t.Run(kind, func(t *testing.T) {
			resources, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
			mustOK(t, err)
			t.Cleanup(func() { resources.Close() })
			h := newHarnessConfig(t, resources, 42001, 42500)
			if kind == "ports" {
				for n := range PlacementMaxHTTPPorts + 1 {
					h.cfg.HTTPPorts = append(h.cfg.HTTPPorts, 8000+n)
				}
			} else {
				binding := h.cfg.StorageBindings[0]
				for n := range PlacementMaxStorageBindings {
					binding.ID = fmt.Sprintf("binding-%02d", n)
					h.cfg.StorageBindings = append(h.cfg.StorageBindings, binding)
				}
			}
			h.start()
			for _, s := range []Service{h.agent, h.client} {
				info, err := s.Info(context.Background())
				mustOK(t, err)
				if info.Placement != nil || info.Owner.NodeID != h.cfg.ID || info.PoolIdentity != resources.Identity() {
					t.Fatal("unsupported static profile fabricated a zero placement group or lost original identity")
				}
			}
		})
	}
}

// Match the JSON envelope including the producer's trailing newline.
func infoResponseAtSize(t *testing.T, info NodeInfo, size int) response {
	t.Helper()
	info.RouteTag = ""
	out := response{Owner: info.Owner, Info: &info}
	body, err := json.Marshal(out)
	mustOK(t, err)
	info.RouteTag = strings.Repeat("a", size-len(body)-1)
	return out
}

func TestPlacementLocalAdapterRejectsMalformedAndOversizedInfo(t *testing.T) {
	h := protocolHarness(t)
	ctx := t.Context()
	baseline, err := h.agent.Info(ctx)
	mustOK(t, err)
	localInfo := func(out response) error {
		methods := serviceMethods{invoke: func(context.Context, command) (response, error) { return out, nil }}
		_, err := methods.Info(ctx)
		return err
	}
	t.Run("malformed", func(t *testing.T) {
		info := baseline
		placement := *info.Placement
		placement.CreateGate = &PlacementCreateGate{State: "open"}
		info.Placement = &placement
		if err := localInfo(response{Owner: info.Owner, Info: &info}); err == nil {
			t.Fatal("local Info adapter bypassed shared semantic validation")
		}
	})
	for _, name := range []string{"placement", "legacy"} {
		t.Run(name, func(t *testing.T) {
			info := baseline
			if name == "legacy" {
				info.Placement = nil
			}
			mustOK(t, localInfo(infoResponseAtSize(t, info, PlacementMaxInfoBytes)))
			if err := localInfo(infoResponseAtSize(t, info, PlacementMaxInfoBytes+1)); err == nil {
				t.Fatal("local Info adapter accepted a byte over the limit")
			}
		})
	}
}

func TestPlacementAnswerRejectsOversizedInfoBeforePublishingSuccess(t *testing.T) {
	h := protocolHarness(t)
	ctx := context.Background()
	placement, err := h.agent.Info(ctx)
	mustOK(t, err)
	proof, err := ProveQuiescent(ctx, h.agent)
	mustOK(t, err)
	if !proof.Quiescent || proof.Placement != nil {
		t.Fatal("fixture did not obtain the genuine legacy full-inventory proof envelope")
	}
	for _, test := range []struct {
		name string
		info NodeInfo
	}{
		{"placement", placement},
		{"legacy-proof", proof},
	} {
		t.Run(test.name, func(t *testing.T) {
			exact := httptest.NewRecorder()
			answer(exact, infoResponseAtSize(t, test.info, PlacementMaxInfoBytes))
			var accepted response
			if exact.Code != http.StatusOK || exact.Body.Len() != PlacementMaxInfoBytes || json.Unmarshal(exact.Body.Bytes(), &accepted) != nil || accepted.Info == nil || accepted.Info.Owner != test.info.Owner || accepted.Info.Quiescent != test.info.Quiescent {
				t.Fatal("producer did not accept an Info envelope at the exact wire limit")
			}
			recorded := httptest.NewRecorder()
			// Exercise the production encoder itself, not corruption middleware
			// after a previously successful encoder/HTTP status commitment.
			answer(recorded, infoResponseAtSize(t, test.info, PlacementMaxInfoBytes+1))
			var rejected response
			decoded := json.Unmarshal(recorded.Body.Bytes(), &rejected)
			if recorded.Code != http.StatusInternalServerError || decoded == nil && rejected.Info != nil {
				t.Fatal("oversized producer envelope committed an HTTP/JSON Info success")
			}
		})
	}
}

func TestHeartbeatActiveInstancesTracksCreateAndRemove(t *testing.T) {
	h := protocolHarness(t)
	ctx := context.Background()
	info, err := h.agent.Info(ctx)
	mustOK(t, err)
	if info.Heartbeat.ActiveInstances != 0 {
		t.Fatalf("expected 0 active instances before create, got %d", info.Heartbeat.ActiveInstances)
	}
	inst, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	info, err = h.agent.Info(ctx)
	mustOK(t, err)
	if info.Heartbeat.ActiveInstances != 1 {
		t.Fatalf("routineInfo ActiveInstances=%d after create, want 1", info.Heartbeat.ActiveInstances)
	}
	proof, err := ProveQuiescent(ctx, h.agent)
	mustOK(t, err)
	if proof.Heartbeat.ActiveInstances != 1 || proof.Quiescent {
		t.Fatalf("describe(prove=true) ActiveInstances=%d Quiescent=%t, want 1/false", proof.Heartbeat.ActiveInstances, proof.Quiescent)
	}
	mustOK(t, h.client.Remove(ctx, inst.ID))
	info, err = h.agent.Info(ctx)
	mustOK(t, err)
	if info.Heartbeat.ActiveInstances != 0 {
		t.Fatalf("routineInfo ActiveInstances=%d after remove, want 0", info.Heartbeat.ActiveInstances)
	}
}
