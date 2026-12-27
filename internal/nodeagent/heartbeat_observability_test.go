//go:build linux

package nodeagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestNodeConditionsInfoAndHeartbeat(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	src := &staticDiskObservationSource{obs: worker.ResourceObservation{
		CPUCount: 4, MemoryTotalBytes: 16 << 30, MemoryAvailableBytes: 12 << 30,
		Disk: &worker.DiskObservation{TotalBytes: 20 << 30, AvailableBytes: 10 << 30, TotalInodes: 100000, FreeInodes: 50000, SameFS: true,
			StateTotalBytes: 20 << 30, StateAvailBytes: 10 << 30, StateTotalInodes: 100000, StateFreeInodes: 50000},
	}}
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(root, "resources"), MemoryPolicy: worker.Guaranteed, MemoryPoolBytes: 4 << 30,
		Disk: &worker.DiskQuotaConfig{Root: root, PoolBytes: 2 << 30, HeadroomBytes: 512 << 20, RecoveryReserveBytes: 512 << 20,
			InodePool: 128, HeadroomInodes: 100, RecoveryReserveInodes: 100, MaxSandboxDiskBytes: 1 << 30,
			MaxSandboxInodes: 65536, PerSandboxHostInodes: 64, CacheBudgetBytes: 1 << 30, CacheBudgetInodes: 64},
	}, src)
	mustOK(t, err)
	t.Cleanup(func() { resources.Close() })
	h := newHarnessConfig(t, resources, 12000, 12003)
	h.cfg.Conditions = &NodeConditionConfig{MemoryPressurePercent: 25, DiskPressurePercent: 50}
	h.cfg.PSI = &PSIConfig{Enabled: true, CgroupRoot: root}
	posts := make(chan []byte, 1)
	controller := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/internal/nodes/heartbeat" {
			t.Errorf("unexpected heartbeat target: %s %s", r.Method, r.URL.Path)
		}
		if tc, ok, err := observability.ExtractTraceparent(r.Header); err != nil || !ok || tc.IsSampled() {
			t.Error("heartbeat did not propagate an explicit unsampled traceparent")
		}
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		posts <- b
		w.WriteHeader(http.StatusNoContent)
	}))
	controller.TLS, err = tlsMaterial(h.controller, h.cfg.ControllerIdentity)
	mustOK(t, err)
	controller.StartTLS()
	defer controller.Close()
	h.cfg.ControlPlaneURL = controller.URL
	h.start()
	a := h.agent
	waitBalloonCapacity(t, a)
	now := time.Now().UTC()
	setWallTime(a, now)
	check := func(since time.Time, want map[string]string) {
		t.Helper()
		info, err := h.client.Info(ctx)
		mustOK(t, err)
		proof, err := ProveQuiescent(ctx, h.client)
		mustOK(t, err)
		a.heartbeat(ctx)
		var body []byte
		select {
		case body = <-posts:
		default:
			t.Fatal("controller did not receive heartbeat")
		}
		var posted HeartbeatPayload
		d := json.NewDecoder(bytes.NewReader(body))
		d.DisallowUnknownFields()
		mustOK(t, d.Decode(&posted))
		if len(info.Conditions) != len(want) || !slices.Equal(posted.Conditions, info.Conditions) || !slices.Equal(proof.Conditions, info.Conditions) {
			t.Fatalf("conditions differ: info=%+v proof=%+v post=%+v want=%v", info.Conditions, proof.Conditions, posted.Conditions, want)
		}
		for _, c := range info.Conditions {
			if c.Status != "True" || c.Reason == "" || c.Reason != want[c.Type] || !c.LastTransitionTime.Equal(since) {
				t.Fatalf("unexpected transition: %+v; want %v since %s", c, want, since)
			}
		}
		if len(want) == 0 {
			var legacy core.NodeHeartbeat
			d := json.NewDecoder(bytes.NewReader(body))
			d.DisallowUnknownFields()
			mustOK(t, d.Decode(&legacy))
			if info.Conditions != nil || bytes.Contains(fixtureJSON(t, info), []byte(`"conditions"`)) || !bytes.Equal(body, fixtureJSON(t, info.Heartbeat)) {
				t.Fatal("healthy node changed legacy wire bytes")
			}
		}
	}
	check(now, nil)
	claim, err := resources.AcquireWithDisk(ctx, "fill", h.cfg.Worker.Home, 500, 1<<30, 1<<30, 64)
	mustOK(t, err)
	fail := func() error { return os.ErrNotExist }
	a.SetConditionProbes(fail, fail)
	want := map[string]string{"KVMUnavailable": "KVMDeviceUnavailable", "HelperDegraded": "HelperProbeFailed", "MemoryPressure": "HighMemoryUtilization", "DiskPressure": "HighDiskUtilization"}
	check(now, want)
	setWallTime(a, now.Add(time.Minute))
	writeWiringPSI(t, root, 8, 0)
	a.samplePSI()
	a.mu.Lock()
	a.egressAdmissionFence = "egress_ceiling_unavailable"
	a.publishPlacementGateLocked()
	a.mu.Unlock()
	want["MemoryPressure"], want["HelperDegraded"] = "PSIMemoryHigh", "EgressHelperFenced"
	check(now, want) // A reason change alone is not a transition.
	mustOK(t, claim.Finish(false, false))
	a.mu.Lock()
	a.egressAdmissionFence = ""
	a.publishPlacementGateLocked()
	a.mu.Unlock()
	a.SetConditionProbes(nil, nil)
	writeWiringPSI(t, root, 0, 0)
	a.samplePSI()
	check(now, nil)
	a.SetConditionProbes(fail, nil)
	check(now.Add(time.Minute), map[string]string{"KVMUnavailable": "KVMDeviceUnavailable"})
}

func TestDefaultPhysicalPressureConditions(t *testing.T) {
	const (
		gib          = 1 << 30
		reserve      = 4 * gib
		physical     = 20 * gib
		memoryPool   = 4 * gib
		diskPool     = gib
		memoryReason = "HighPhysicalMemoryUtilization"
		diskReason   = "HighDiskUtilization"
	)
	ctx, root := t.Context(), t.TempDir()
	src := &staticDiskObservationSource{obs: worker.ResourceObservation{
		CPUCount: 4, MemoryTotalBytes: reserve + physical, MemoryAvailableBytes: reserve + 16*gib,
		Disk: &worker.DiskObservation{TotalBytes: physical, AvailableBytes: 10 * gib, TotalInodes: 100000, FreeInodes: 50000, SameFS: true},
	}}
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir: filepath.Join(root, "resources"), MemoryPolicy: worker.Guaranteed, MemoryPoolBytes: memoryPool,
		Disk: &worker.DiskQuotaConfig{Root: root, PoolBytes: diskPool, HeadroomBytes: gib / 2, RecoveryReserveBytes: gib / 2,
			InodePool: 128, HeadroomInodes: 100, RecoveryReserveInodes: 100, MaxSandboxDiskBytes: diskPool,
			MaxSandboxInodes: 65536, PerSandboxHostInodes: 64, CacheBudgetBytes: gib, CacheBudgetInodes: 64},
	}, src)
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, resources.Close()) })
	a := &Agent{resources: resources}
	waitBalloonCapacity(t, a)

	check := func(capacity diagnostics.Capacity, memory, disk string) {
		t.Helper()
		var want []string
		if memory != "" {
			want = append(want, NodeConditionMemoryPressure+"="+memory)
		}
		if disk != "" {
			want = append(want, NodeConditionDiskPressure+"="+disk)
		}
		var got []string
		for _, report := range a.observeNodeConditions(ctx, capacity, "") {
			if report.Status != ConditionTrue {
				t.Fatalf("unexpected pressure status: %+v", report)
			}
			got = append(got, report.Type+"="+report.Reason)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("pressure conditions: got %v, want %v", got, want)
		}
	}
	stale := func(capacity diagnostics.Capacity) diagnostics.Capacity {
		capacity.Availability, capacity.ReasonCode, capacity.Stale = "partial", "resource_stale", true
		disk := *capacity.Disk
		disk.AvailableBytes = 0 // A stale zero budget is not evidence of disk exhaustion.
		capacity.Disk = &disk
		return capacity
	}
	publish := func(memoryFree, diskFree int64) diagnostics.Capacity {
		t.Helper()
		src.mu.Lock()
		src.obs.MemoryAvailableBytes = reserve + memoryFree
		src.obs.Disk.AvailableBytes = diskFree
		src.mu.Unlock()
		deadline := time.Now().Add(3 * time.Second)
		for {
			mem, memOK := resources.ObservePhysicalMemory(ctx)
			disk, diskOK := resources.ObservePhysicalDisk(ctx)
			capacity := resources.ObserveCapacity(ctx)
			if memOK && diskOK && mem.AvailableBytes == memoryFree && disk.AvailableBytes == diskFree && capacity.Availability == "available" {
				return capacity
			}
			if time.Now().After(deadline) {
				t.Fatalf("sample not published: memory=%+v disk=%+v capacity=%+v", mem, disk, capacity)
			}
			time.Sleep(time.Millisecond)
		}
	}

	// A fully committed guaranteed memory pool and nearly full disk pool
	// have no default pressure while their physical backing has headroom.
	claim, err := resources.AcquireWithDisk(ctx, "fill", root, 500, memoryPool, diskPool-1, 64)
	mustOK(t, err)
	mustOK(t, claim.Finish(true, true))
	c := resources.ObserveCapacity(ctx)
	if c.Availability != "available" || c.CommittedMemoryBytes != memoryPool || c.AvailableMemoryBytes != 0 || c.Disk == nil || c.Disk.AvailableBytes != 1 {
		t.Fatalf("pool was not filled: %+v, disk=%+v", c, c.Disk)
	}
	check(c, "", "")
	a.cfg.Conditions = &NodeConditionConfig{MemoryPressurePercent: 50, DiskPressurePercent: 50}
	check(c, "HighMemoryUtilization", diskReason)
	check(stale(c), "", "")
	mustOK(t, resources.ConfirmAbsent("fill", root))

	// Neither PSI nor a capacity shrink should seed the physical hysteresis.
	const memoryPSI = "PSIMemoryHigh"
	c = publish(3*gib, 3*gib) // Exactly 85%, still inactive.
	a.cfg.Conditions = nil
	a.psiObservation.Store(&psiObservation{decision: PSIDecision{Supported: true, MemoryLevel: PressureLevelHigh}})
	check(c, memoryPSI, "")
	c.Availability, c.ReasonCode = "partial", "memory_limit_shrank"
	check(c, "MemoryLimitShrank", "")
	a.psiObservation.Store(nil)
	c.ReasonCode = "disk_limit_shrank"
	check(c, "", "DiskLimitShrank")
	check(resources.ObserveCapacity(ctx), "", "")
	check(publish(2*gib+1, 2*gib+1), "", "") // Just below the trigger.

	c = publish(2*gib, 2*gib)
	check(stale(c), "", "")
	check(c, memoryReason, diskReason) // Exactly 90%.
	a.psiObservation.Store(&psiObservation{decision: PSIDecision{Supported: true, MemoryLevel: PressureLevelHigh}})
	check(c, memoryPSI, diskReason)
	c.Availability, c.ReasonCode = "partial", "memory_limit_shrank"
	check(c, "MemoryLimitShrank", diskReason)
	a.psiObservation.Store(nil)
	c.ReasonCode = "disk_limit_shrank"
	check(c, memoryReason, "DiskLimitShrank")
	check(stale(c), memoryReason, diskReason)
	check(publish(3*gib, 3*gib), memoryReason, diskReason) // Exactly 85% holds.
	check(publish(3*gib+1, 3*gib+1), "", "")               // Just below clears.

	// At 86% backing utilization, logical exhaustion must clear immediately
	// on refund, without waiting for physical utilization to fall below 85%.
	check(publish(4*gib, physical*14/100), "", "")
	claim, err = resources.AcquireWithDisk(ctx, "disk-fill", root, 500, gib, diskPool, 64)
	mustOK(t, err)
	check(resources.ObserveCapacity(ctx), "", diskReason)
	mustOK(t, claim.Finish(false, false))
	check(resources.ObserveCapacity(ctx), "", "")

	// Hold a request after it captures the physical snapshot, then let a
	// newer observation reach the hysteresis tracker first.
	delayed := func(older diagnostics.Capacity, update func()) []NodeConditionReport {
		entered, resume := make(chan struct{}), make(chan struct{})
		a.SetConditionProbes(func() error {
			close(entered)
			<-resume
			return nil
		}, nil)
		done := make(chan []NodeConditionReport, 1)
		go func() { done <- a.observeNodeConditions(ctx, older, "") }()
		<-entered
		a.SetConditionProbes(nil, nil)
		func() {
			defer close(resume)
			update()
		}()
		return <-done
	}

	// Neither the late 84% response nor the next 86% sample may clear 92%.
	older := publish(physical*16/100, physical*16/100)
	got := delayed(older, func() {
		check(publish(physical*8/100, physical*8/100), memoryReason, diskReason)
	})
	if len(got) != 2 || got[0].Reason != memoryReason || got[1].Reason != diskReason {
		t.Fatalf("older observation cleared newer pressure: %+v", got)
	}
	check(publish(physical*14/100, physical*14/100), memoryReason, diskReason)
	older = publish(physical*16/100, physical*16/100)
	check(older, "", "")

	// Freeze the sampler: a pending 2 GiB startup raises usage from 84% to
	// 94% without advancing ObservedAt. Only a later refund may clear it.
	func() {
		src.mu.Lock()
		defer src.mu.Unlock()
		older := resources.ObserveCapacity(ctx)
		got := delayed(older, func() {
			claim, err = resources.AcquireWithDisk(ctx, "pending", root, 500, 2*gib, 1<<20, 64)
			mustOK(t, err)
			newer := resources.ObserveCapacity(ctx)
			if !newer.ObservedAt.Equal(older.ObservedAt) || newer.PendingMemoryBytes != 2*gib {
				t.Fatalf("expected same-frame pending charge: old=%+v new=%+v", older, newer)
			}
			check(newer, memoryReason, "")
		})
		if len(got) != 1 || got[0].Reason != memoryReason || got[0].Status != ConditionTrue {
			t.Fatalf("late 84%% observation cleared same-frame pressure: %+v", got)
		}
		mustOK(t, claim.Finish(false, false))
		check(resources.ObserveCapacity(ctx), "", "")
	}()

	// A present empty object and explicit zero both disable the utilization
	// conditions, even though the nil config would report physical pressure.
	c = publish(gib, 2*gib)
	for _, raw := range []string{`{}`, `{"memoryPressurePercent":0,"diskPressurePercent":0}`} {
		var conditions NodeConditionConfig
		mustOK(t, json.Unmarshal([]byte(raw), &conditions))
		a.cfg.Conditions = &conditions
		check(c, "", "")
	}
	a.cfg.Conditions = nil
	check(c, memoryReason, diskReason)
}

func TestNodeConditionsGrammarAndDeviceChecks(t *testing.T) {
	h, _ := autoPauseHarness(t, 12000, 12003)
	for _, cfg := range []NodeConditionConfig{{MemoryPressurePercent: -1}, {DiskPressurePercent: 101}, {MemoryPressurePercent: math.NaN()}, {KVMDevicePath: "bad\x00path"}} {
		h.cfg.Conditions = &cfg
		if _, err := NormalizeConfigFields(h.cfg, true); err == nil {
			t.Fatal("accepted invalid probe configuration")
		}
	}
	path := filepath.Join(t.TempDir(), "device")
	h.cfg.Conditions = &NodeConditionConfig{KVMDevicePath: path, CheckHelperBinary: true}
	h.cfg.Worker.Helper = path
	a := &Agent{cfg: h.cfg}
	for _, tc := range []struct{ code, reason string }{{"memory_limit_shrank", "MemoryLimitShrank"}, {"disk_limit_shrank", "DiskLimitShrank"}} {
		got := a.observeNodeConditions(t.Context(), diagnostics.Capacity{ReasonCode: tc.code}, "")
		if len(got) != 3 || got[0].Reason != "KVMDeviceUnavailable" || got[1].Reason != tc.reason || got[2].Reason != "HelperBinaryUnavailable" {
			t.Fatalf("wrong device or capacity report: %+v", got)
		}
	}
	mustOK(t, os.WriteFile(path, nil, 0600))
	if got := a.observeNodeConditions(t.Context(), diagnostics.Capacity{}, ""); len(got) != 1 || got[0].Type != "HelperDegraded" {
		t.Fatalf("non-executable helper: %+v", got)
	}
	mustOK(t, os.Chmod(path, 0700))
	if a.observeNodeConditions(t.Context(), diagnostics.Capacity{}, "") != nil {
		t.Fatal("recovered device was still reported")
	}
	valid := NodeConditionReport{Type: "StorageUnreachable", Status: "Unknown", Reason: "A" + strings.Repeat("_", 127), Message: strings.Repeat("x", 1024)}
	mustOK(t, ValidatePlacementInfo(NodeInfo{Conditions: []NodeConditionReport{valid, {Type: "DiskPressure", Status: "False"}}}))
	for _, bad := range [][]NodeConditionReport{
		{valid, valid}, {{Type: "Other", Status: "True"}}, {{Type: "MemoryPressure", Status: "true"}},
		{{Type: valid.Type, Status: valid.Status, Reason: "Not-Allowed"}}, {{Type: valid.Type, Status: valid.Status, Reason: "1Invalid"}},
		{{Type: valid.Type, Status: valid.Status, Reason: valid.Reason + "x"}}, {{Type: valid.Type, Status: valid.Status, Message: valid.Message + "x"}},
		{{Type: valid.Type, Status: valid.Status, Message: "control\u0080"}}, {{Type: valid.Type, Status: valid.Status, Message: "\xff"}},
	} {
		if ValidatePlacementInfo(NodeInfo{Conditions: bad}) == nil {
			t.Fatal("invalid conditions accepted on a legacy placement envelope")
		}
	}
}

func checkAgentMetrics(t *testing.T, m *observability.REDMetrics, lines ...string) {
	t.Helper()
	var scrape strings.Builder
	mustOK(t, m.WritePrometheus(&scrape))
	for _, line := range lines {
		if !strings.Contains(scrape.String(), "\n"+line+"\n") {
			t.Errorf("missing Prometheus series: %s", line)
		}
	}
}

func TestAgentObservabilityLifecycle(t *testing.T) {
	h, base := autoPauseHarness(t, 12000, 12003)
	root := t.TempDir()
	writeWiringPSI(t, root, 8, 0)
	h.cfg.PSI = &PSIConfig{Enabled: true, CgroupRoot: root}
	h.cfg.TieredDemotion = &TieredDemoterConfig{SweepInterval: time.Hour, Tier1MaxIdleDuration: time.Second}
	h.cfg.EventSink = &EventSinkConfig{JSONLPath: filepath.Join(root, "events.jsonl"), FlushIntervalMs: 60000}
	s := startRemoteSuspensionHarness(t, h, &volumeEngine{suspensionStateEngine: base}, true)
	a, ctx := h.agent, t.Context()
	installTestVolumes(t, a, "work")
	q := h.request()
	q.AutoPause, q.Volumes = true, []VolumeAttachmentRequest{{VolumeID: "work"}}
	lab := newBalloonLab(t, BalloonReclaimConfig{MinGuestHeadroomMiB: 8, MinStepMiB: 4}, q.ID)
	a.SetBalloonController(lab.BalloonReclaimController)
	m := a.REDMetrics()
	i, err := s.Create(ctx, q)
	mustOK(t, err)
	// Stale timer deliveries must not inflate the hibernate or delete rates.
	for _, op := range []string{"remove", "hibernate"} {
		key := op + ":" + i.ID
		if op == "hibernate" {
			key += ":stale"
		}
		mustOK(t, remoteError(a.executeExpiryTask(ctx, command{Operation: op, ID: i.ID, Key: key, expiry: true})))
	}
	waitBalloonCapacity(t, a)
	lab.advance(i.CreatedAt.Add(time.Minute).Sub(lab.now()))
	report, err := a.ReconcileBalloon(ctx)
	mustOK(t, err)
	reclaimed := lab.Metrics().CurrentReclaimedBytes
	if report.Inflated != 1 || reclaimed <= 0 {
		t.Fatalf("idle guest did not reclaim memory: %+v", report)
	}
	checkAgentMetrics(t, m, fmt.Sprint("sandbox_balloon_reclaimed_bytes ", reclaimed), "sandbox_psi_memory_some_avg10 8")
	setWallTime(a, i.ExpiresAt)
	a.expiryWheel.Advance(i.ExpiresAt)
	waitAutoPausePhase(t, a, i.ID, "paused")
	mustOK(t, a.TieredDemoter().Sweep(ctx))
	waitAutoPausePhase(t, a, i.ID, "hibernated")
	checkAgentMetrics(t, m, "sandbox_balloon_reclaimed_bytes 0", "sandbox_tiered_demotions_total 1")
	_, err = a.Resume(ctx, i.ID, "resume")
	mustOK(t, err)
	mustOK(t, s.Remove(ctx, i.ID))
	for _, op := range []string{"create", "restore", "hibernate", "delete"} {
		checkAgentMetrics(t, m, `sandbox_operation_duration_seconds_count{operation="`+op+`"} 1`, `sandbox_operation_errors_total{operation="`+op+`"} 0`)
	}
	m.SetPSIMemoryAvg10(0)
	_, err = a.Diagnostics(ctx, diagnostics.Query{Kind: "summary"})
	mustOK(t, err)
	checkAgentMetrics(t, m, "sandbox_psi_memory_some_avg10 8")
	mustOK(t, os.Remove(filepath.Join(root, "memory.pressure")))
	a.samplePSI()
	checkAgentMetrics(t, m, "sandbox_psi_memory_some_avg10 0")
	mustOK(t, a.Close()) // Flush the owned sink without waiting for its interval.
	data, err := os.ReadFile(h.cfg.EventSink.JSONLPath)
	mustOK(t, err)
	d := json.NewDecoder(bytes.NewReader(data))
	for _, kind := range []observability.EventType{observability.EventVolumeAttached, observability.EventSandboxCreated,
		observability.EventSandboxSuspended, observability.EventSandboxSuspended, observability.EventSandboxResumed,
		observability.EventVolumeDetached, observability.EventSandboxDeleted} {
		var ev observability.RuntimeEvent
		mustOK(t, d.Decode(&ev))
		if ev.Type != kind || ev.NodeID != h.cfg.ID || ev.SandboxID != i.ID || ev.Time.IsZero() {
			t.Fatalf("expected %s for %s, got %+v", kind, i.ID, ev)
		}
		if kind == observability.EventVolumeAttached || kind == observability.EventVolumeDetached {
			if ev.VolumeID != "work" {
				t.Fatal("volume event lost its ID")
			}
		} else if ev.TemplateID != i.TemplateID || ev.Resources.VCPUs != i.CPUCount || ev.Resources.MemoryMB != i.MemoryMB || ev.Resources.DiskMB != i.DiskSizeMB {
			t.Fatal("sandbox event lost its template or resource profile")
		}
	}
	if d.Decode(new(observability.RuntimeEvent)) != io.EOF {
		t.Fatal("duplicate or malformed trailing lifecycle event")
	}
}

func TestAgentObservabilityOperations(t *testing.T) {
	ctx := t.Context()
	h, e := autoPauseHarness(t, 12000, 12003)
	h.cfg.MaxInstances = 2
	s := startSuspensionHarness(t, h, e, true)
	m := &observability.REDMetrics{}
	h.agent.SetREDMetrics(m)
	i, err := s.Create(ctx, h.request())
	mustOK(t, err)
	step := captureForkStep(t, h.agent, i)
	result, err := h.agent.StepForker().ForkFromStep(ctx, ForkFromStepRequest{SourceSandboxID: i.ID, StepName: step.Name, Count: 1})
	mustOK(t, err)
	if result.Created != 1 {
		t.Fatal("fork did not commit a child")
	}
	var capacity *Error
	if _, err := s.Create(ctx, h.request()); !errors.As(err, &capacity) || capacity.Code != "node_capacity" || !NotAccepted(err) {
		t.Fatalf("expected capacity refusal: %v", err)
	}
	checkAgentMetrics(t, m, `sandbox_operation_duration_seconds_count{operation="create"} 3`, `sandbox_operation_errors_total{operation="create"} 1`,
		`sandbox_admission_rejections_total{reason="capacity"} 1`, `sandbox_operation_duration_seconds_count{operation="restore"} 0`)
	mustOK(t, s.Remove(ctx, result.Branches[0].Identity.SandboxID))
	mustOK(t, s.Remove(ctx, i.ID))

	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "event-source")
	target, _ := checkpointHarness(t, store, "event-target")
	_, _, receipt := capturePublished(t, source)
	restored, err := target.client.RestoreCheckpoint(ctx, receipt, target.request())
	mustOK(t, err)
	checkAgentMetrics(t, target.agent.REDMetrics(), `sandbox_operation_duration_seconds_count{operation="restore"} 1`)
	mustOK(t, target.client.Remove(ctx, restored.ID))
}

func TestAgentObservabilitySinkOwnershipAndValidation(t *testing.T) {
	t.Run("direct", func(t *testing.T) { testAgentEventSink(t, "") })
	t.Run("durable", func(t *testing.T) { testAgentEventSink(t, filepath.Join(t.TempDir(), "outbox")) })
}

func testAgentEventSink(t *testing.T, outboxDir string) {
	h, base := autoPauseHarness(t, 12000, 12003)
	cache := t.TempDir()
	for _, sink := range []EventSinkConfig{
		{JSONLPath: "/log", HTTPEndpoint: "https://example.test"}, {HTTPEndpoint: "file:///events"}, {HTTPEndpoint: "http://"},
		{JSONLPath: "./events"}, {JSONLPath: "/bad/../path"}, {JSONLPath: filepath.Join(cache, "log")},
		{OutboxDir: "/outbox"}, {HTTPEndpoint: "https://example.test", OutboxDir: "./outbox"},
		{HTTPEndpoint: "https://example.test", OutboxDir: filepath.Join(cache, "outbox")},
		{MaxBytes: -1}, {MaxBackups: -1}, {QueueSize: -1}, {BatchSize: -1}, {FlushIntervalMs: -1},
	} {
		cfg := h.cfg
		cfg.TemplateCacheDir, cfg.EventSink = cache, &sink
		if _, err := NormalizeConfigFields(cfg, true); err == nil {
			t.Fatalf("accepted invalid sink: %+v", sink)
		}
	}
	arrived, release := make(chan observability.RuntimeEvent, 1), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch struct{ Events []observability.RuntimeEvent }
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil || len(batch.Events) != 1 {
			t.Error("invalid event batch")
			return
		}
		arrived <- batch.Events[0]
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer close(release)
	h.cfg.EventSink = &EventSinkConfig{HTTPEndpoint: server.URL, BatchSize: 1, OutboxDir: outboxDir}
	s := startSuspensionHarness(t, h, base, true)
	owned := h.agent.EventSink()
	ctx := t.Context()
	request := h.request()
	created := make(chan error, 1)
	go func() {
		_, err := s.Create(ctx, request)
		created <- err
	}()
	select {
	case ev := <-arrived:
		if ev.EventID == "" || ev.SandboxID != request.ID || ev.Type != observability.EventSandboxCreated {
			t.Fatal("HTTP sink missed creation")
		}
		if outboxDir != "" {
			checkAgentMetrics(t, h.agent.REDMetrics(), "cellglen_event_outbox_depth 1", "cellglen_event_outbox_evicted_total 0")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP delivery stalled")
	}
	select {
	case err := <-created:
		mustOK(t, err)
	case <-time.After(time.Second):
		t.Fatal("create blocked on HTTP delivery")
	}
	release <- struct{}{}
	file, err := observability.NewJSONLFileBackend(filepath.Join(t.TempDir(), "injected"), 0, 0)
	mustOK(t, err)
	injected := observability.NewAsyncEventSink(file, observability.AsyncSinkOptions{})
	defer injected.Close(ctx)
	h.agent.SetEventSink(injected)
	if owned.Emit(observability.RuntimeEvent{}) {
		t.Fatal("replaced config sink still accepts events")
	}
	mustOK(t, s.Remove(ctx, request.ID))
	mustOK(t, s.Close())
	if !injected.Emit(observability.RuntimeEvent{Type: observability.EventSandboxDeleted, SandboxID: "caller"}) {
		t.Fatal("agent closed caller-owned sink")
	}
}
