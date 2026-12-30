package nodeagent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestTerminalRetentionCoversReplayWindow(t *testing.T) {
	var a Agent
	for _, op := range []time.Duration{time.Minute, 40 * time.Minute} {
		a.cfg.Worker.OperationTimeoutSeconds = int(op / time.Second)
		if got, want := a.terminalRetentionWindow(), max(time.Hour, 2*op)+5*time.Minute; got != want {
			t.Fatalf("operation timeout %v: retention %v, want %v", op, got, want)
		}
	}
}

func TestPruneTerminalEntitiesReclaimsRowsAndWitnesses(t *testing.T) {
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{
		StateDir:        filepath.Join(t.TempDir(), "resources"),
		MemoryPoolBytes: 1 << 20,
	})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })

	h := newHarness(t, r)
	now := time.Now().UTC()
	h.agent.mu.Lock()
	setWallTime(h.agent, now)
	h.agent.terminalRetention = time.Minute
	h.agent.mu.Unlock()

	ctx := context.Background()
	liveReq := h.request()
	liveInst, err := h.client.Create(ctx, liveReq)
	mustOK(t, err)

	deadReq := h.request()
	deadInst, err := h.client.Create(ctx, deadReq)
	mustOK(t, err)
	mustOK(t, h.client.Remove(ctx, deadInst.ID))
	_, err = h.agent.journal.db.Exec("INSERT INTO authority(key,value) VALUES(?,?)", unexpectedExitKey+deadInst.ID, "{}")
	mustOK(t, err)

	outcomesDir := filepath.Join(h.cfg.StateDir, "outcomes")
	beforeEntries, err := os.ReadDir(outcomesDir)
	mustOK(t, err)
	if len(beforeEntries) < 2 {
		t.Fatalf("expected >=2 witness files before prune, got %d", len(beforeEntries))
	}

	// First scan records terminalSeen; within retention nothing is pruned.
	if pruned := h.agent.pruneTerminalEntities(); pruned != 0 {
		t.Fatalf("pruned %d entities before retention elapsed", pruned)
	}

	// Advance past retention and prune.
	setWallTime(h.agent, now.Add(2*time.Minute))

	if pruned := h.agent.pruneTerminalEntities(); pruned != 1 {
		t.Fatalf("expected 1 pruned terminal entity, got %d", pruned)
	}

	// Dead entity rows must be gone from bindings/operations/intents.
	var deadBindings, deadOps int
	mustOK(t, h.agent.journal.db.QueryRow("SELECT COUNT(*) FROM bindings WHERE id=?", deadInst.ID).Scan(&deadBindings))
	mustOK(t, h.agent.journal.db.QueryRow("SELECT COUNT(*) FROM operations WHERE sid=?", deadInst.ID).Scan(&deadOps))
	obs, err := h.agent.pendingUnexpectedExit(ctx, deadInst.ID)
	mustOK(t, err)
	if deadBindings != 0 || deadOps != 0 || obs != nil {
		t.Fatalf("dead entity rows still present: bindings=%d ops=%d exit=%+v", deadBindings, deadOps, obs)
	}

	// Live entity and its witness remain untouched and readable.
	gotLive, err := h.client.Instance(ctx, liveInst.ID)
	mustOK(t, err)
	if gotLive.ID != liveInst.ID {
		t.Fatalf("live instance mismatch: %s != %s", gotLive.ID, liveInst.ID)
	}

	afterEntries, err := os.ReadDir(outcomesDir)
	mustOK(t, err)
	if len(afterEntries) >= len(beforeEntries) {
		t.Fatalf("expected witness count to decrease: before=%d after=%d", len(beforeEntries), len(afterEntries))
	}

	// Verify schema validation still accepts the journal with the new catalog read index.
	var version int
	mustOK(t, h.agent.journal.db.QueryRow("PRAGMA user_version").Scan(&version))
	mustOK(t, validateAgentSchema(h.agent.journal.db, version))
}

func TestPruneTerminalEntitiesReclaimsSettledPendingCreateOp(t *testing.T) {
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{
		StateDir:        filepath.Join(t.TempDir(), "resources"),
		MemoryPoolBytes: 1 << 20,
	})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })

	h := newHarness(t, r)
	now := time.Now().UTC()
	h.agent.mu.Lock()
	setWallTime(h.agent, now)
	h.agent.terminalRetention = time.Minute
	h.agent.mu.Unlock()

	ctx := context.Background()
	req := h.request()
	inst, err := h.client.Create(ctx, req)
	mustOK(t, err)
	mustOK(t, h.client.Remove(ctx, inst.ID))

	// Simulate an orphaned create op left pending after post-boot failure + reclaim.
	_, err = h.agent.journal.db.Exec("UPDATE operations SET phase='pending' WHERE key=?", "create:"+inst.ID)
	mustOK(t, err)

	if pruned := h.agent.pruneTerminalEntities(); pruned != 0 {
		t.Fatalf("pruned %d before retention", pruned)
	}
	setWallTime(h.agent, now.Add(2*time.Minute))
	if pruned := h.agent.pruneTerminalEntities(); pruned != 1 {
		t.Fatalf("expected settled removed entity with stale pending create op to be pruned, got %d", pruned)
	}
}

func TestPruneTerminalEntitiesReclaimsPauseAndHibernateSuspensionWitnesses(t *testing.T) {
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{
		StateDir:        filepath.Join(t.TempDir(), "resources"),
		MemoryPoolBytes: 1 << 20,
	})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })

	h := newHarnessConfig(t, r, 12000, 12003)
	e := &suspensionStateEngine{
		stateEngine: h.engine,
		paused:      map[string]bool{},
		freeze:      map[string]string{},
		pauseACK:    map[string]bool{},
		completed:   map[string]worker.SuspensionIntent{},
	}
	s := startSuspensionHarness(t, h, e, true)
	now := time.Now().UTC()
	h.agent.mu.Lock()
	setWallTime(h.agent, now)
	h.agent.terminalRetention = time.Minute
	h.agent.mu.Unlock()

	ctx := context.Background()
	inst, err := s.Create(ctx, h.request())
	mustOK(t, err)
	_, err = h.agent.Suspend(ctx, inst.ID, "resident", "p1")
	mustOK(t, err)
	_, err = h.agent.Resume(ctx, inst.ID, "r1")
	mustOK(t, err)
	_, err = h.agent.Suspend(ctx, inst.ID, "hibernate", "h1")
	mustOK(t, err)
	mustOK(t, s.Remove(ctx, inst.ID))

	outcomesDir := filepath.Join(h.cfg.StateDir, "outcomes")
	pauseWitness := filepath.Join(outcomesDir, digestPayload([]byte("pause:"+inst.ID+":p1:paused"))+".suspension.json")
	hibWitness := filepath.Join(outcomesDir, digestPayload([]byte("hibernate:"+inst.ID+":h1:hibernated"))+".suspension.json")
	for _, p := range []string{pauseWitness, hibWitness} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected suspension witness %s to exist before prune: %v", filepath.Base(p), err)
		}
	}

	if pruned := h.agent.pruneTerminalEntities(); pruned != 0 {
		t.Fatalf("pruned %d before retention", pruned)
	}
	setWallTime(h.agent, now.Add(2*time.Minute))
	if pruned := h.agent.pruneTerminalEntities(); pruned < 1 {
		t.Fatalf("expected pruned entity, got %d", pruned)
	}

	for _, p := range []string{pauseWitness, hibWitness} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("suspension witness %s was not removed by GC (err=%v)", filepath.Base(p), err)
		}
	}
}

func TestPruneTerminalEntitiesReclaimsSettledPendingSuspensionOps(t *testing.T) {
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{
		StateDir:        filepath.Join(t.TempDir(), "resources"),
		MemoryPoolBytes: 1 << 20,
	})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })

	h := newHarness(t, r)
	now := time.Now().UTC()
	h.agent.mu.Lock()
	setWallTime(h.agent, now)
	h.agent.terminalRetention = time.Minute
	h.agent.mu.Unlock()

	ctx := context.Background()
	inst, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	mustOK(t, h.client.Remove(ctx, inst.ID))

	// Simulate Track F remove-vs-pause/hibernate/resume races leaving stale
	// 'pending' suspension operations against an already-removed instance.
	for _, opKey := range []string{
		"pause:" + inst.ID + ":p1",
		"hibernate:" + inst.ID + ":h1",
		"remoteHibernate:" + inst.ID + ":rh1",
		"suspend:" + inst.ID + ":s1",
		"resume:" + inst.ID + ":r1",
	} {
		_, err = h.agent.journal.db.Exec(
			"INSERT INTO operations(key,sid,digest,phase,result) VALUES(?,?,?,'pending',?)",
			opKey, inst.ID, digestPayload([]byte(opKey)), []byte(`{"pending":true}`),
		)
		mustOK(t, err)
	}

	if pruned := h.agent.pruneTerminalEntities(); pruned != 0 {
		t.Fatalf("pruned %d before retention", pruned)
	}
	setWallTime(h.agent, now.Add(2*time.Minute))
	if pruned := h.agent.pruneTerminalEntities(); pruned != 1 {
		t.Fatalf("expected removed binding with stale pending suspension ops to be pruned, got %d", pruned)
	}
	var remainingOps int
	mustOK(t, h.agent.journal.db.QueryRow("SELECT COUNT(*) FROM operations WHERE sid=?", inst.ID).Scan(&remainingOps))
	if remainingOps != 0 {
		t.Fatalf("expected 0 remaining ops for pruned instance, got %d", remainingOps)
	}
}

func TestReapAbandonedStartingSnapshotReleasesDiskCacheAndRespectsWitness(t *testing.T) {
	base := t.TempDir()
	diskCfg := &worker.DiskQuotaConfig{
		Root:                  base,
		PoolBytes:             2 << 30,
		HeadroomBytes:         512 << 20,
		RecoveryReserveBytes:  512 << 20,
		InodePool:             256,
		HeadroomInodes:        100,
		RecoveryReserveInodes: 100,
		MaxSandboxDiskBytes:   1 << 30,
		MaxSandboxInodes:      65536,
		PerSandboxHostInodes:  64,
		CacheBudgetBytes:      1 << 30,
		CacheBudgetInodes:     64,
	}
	src := &staticDiskObservationSource{
		obs: worker.ResourceObservation{
			CPUCount:             4,
			MemoryTotalBytes:     16 << 30,
			MemoryAvailableBytes: 12 << 30,
			Disk: &worker.DiskObservation{
				TotalBytes:       20 << 30,
				AvailableBytes:   10 << 30,
				TotalInodes:      100000,
				FreeInodes:       50000,
				SameFS:           true,
				StateTotalBytes:  20 << 30,
				StateAvailBytes:  10 << 30,
				StateTotalInodes: 100000,
				StateFreeInodes:  50000,
			},
		},
	}
	r, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{
		StateDir:        filepath.Join(base, "resources"),
		MemoryPolicy:    worker.Guaranteed,
		MemoryPoolBytes: 4 << 30,
		Disk:            diskCfg,
	}, src)
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if r.ObserveCapacity(context.Background()).Availability == "available" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	h := newHarness(t, r)
	now := time.Now().UTC()
	h.agent.mu.Lock()
	setWallTime(h.agent, now)
	h.agent.abandonedStartingGrace = time.Minute
	h.agent.mu.Unlock()

	ctx := context.Background()
	srcInst, err := h.client.Create(ctx, h.request())
	mustOK(t, err)

	// Helper to inject a SIGKILL-interrupted phase='starting' capture with empty EngineRef.
	injectStartingSnap := func(opSuffix string, withWitness bool) string {
		snapID, idErr := h.agent.newID(true)
		mustOK(t, idErr)
		s := core.Snapshot{
			ID:               snapID,
			StorageBindingID: srcInst.StorageBindingID,
			StorageMode:      srcInst.StorageMode,
			SourceID:         srcInst.ID,
			AccessToken:      srcInst.AccessToken,
			Owner:            h.agent.owner(1),
			State:            "starting",
			Egress:           srcInst.Egress,
		}
		h.agent.mu.Lock()
		tx, txErr := h.agent.journal.db.Begin()
		mustOK(t, txErr)
		mustOK(t, putBinding(tx, s.ID, "snapshot", snapshotWire(s), nil, "starting"))
		forkRaw, _ := json.Marshal(forkWire(srcInst, srcInst.GuestPorts()))
		_, err = tx.Exec("INSERT INTO forks VALUES(?,?)", s.ID, forkRaw)
		mustOK(t, err)
		opKey := "capture:" + opSuffix
		acc := pending()
		d := snapshotWire(s)
		acc.Snapshot = &d
		accRaw, _ := json.Marshal(acc)
		_, err = tx.Exec(
			"INSERT INTO operations(key,sid,digest,phase,result) VALUES(?,?,?,'pending',?)",
			opKey, srcInst.ID, digestPayload([]byte(opKey)), accRaw,
		)
		mustOK(t, err)
		mustOK(t, tx.Commit())
		h.agent.snapshotCount++
		h.agent.reservedSnapshots[s.ID] = true
		h.agent.mu.Unlock()

		// Reserve physical disk cache in phase='reserving' (exact SIGKILL mid-capture state).
		_, resErr := r.ReserveCache(ctx, "snapshot:"+s.ID, worker.DiskCacheSnapshot, h.cfg.Worker.Home, 256<<20, 4)
		mustOK(t, resErr)

		if withWitness {
			witnessPath := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(opKey))+".json")
			mustOK(t, os.MkdirAll(filepath.Dir(witnessPath), 0700))
			mustOK(t, os.WriteFile(witnessPath, []byte(`{"witness":true}`), 0600))
		}
		return s.ID
	}

	abandonedID := injectStartingSnap("sigkill-abandoned", false)
	witnessedID := injectStartingSnap("sigkill-witnessed", true)

	// First scan records first-seen; neither is reaped before grace window elapses.
	if reaped := h.agent.reapAbandonedStarting(ctx); reaped != 0 {
		t.Fatalf("reaped %d snapshots before grace window", reaped)
	}

	// Advance past abandonedStartingGrace: only the unwitnessed abandoned snapshot is reaped.
	setWallTime(h.agent, now.Add(2*time.Minute))

	if reaped := h.agent.reapAbandonedStarting(ctx); reaped != 1 {
		_, p1, e1 := h.agent.journal.snapshot(abandonedID)
		_, p2, e2 := h.agent.journal.snapshot(witnessedID)
		h.agent.mu.Lock()
		seen := len(h.agent.startingAbandonedSeen)
		h.agent.mu.Unlock()
		t.Fatalf("expected 1 reaped abandoned starting snapshot, got %d (seen=%d p1=%q/%v p2=%q/%v)", reaped, seen, p1, e1, p2, e2)
	}

	_, abandonedPhase, err := h.agent.journal.snapshot(abandonedID)
	mustOK(t, err)
	if abandonedPhase != "removed" {
		t.Fatalf("abandoned snapshot phase=%q want removed", abandonedPhase)
	}

	_, witnessedPhase, err := h.agent.journal.snapshot(witnessedID)
	mustOK(t, err)
	if witnessedPhase != "starting" {
		t.Fatalf("witnessed starting snapshot must not be reaped, got phase=%q", witnessedPhase)
	}

	// Snapshot count and disk_cache reservation must reflect only the retained witnessed snapshot.
	h.agent.mu.Lock()
	snapCount := h.agent.snapshotCount
	_, abandonedReserved := h.agent.reservedSnapshots[abandonedID]
	h.agent.mu.Unlock()
	if snapCount != 1 || abandonedReserved {
		t.Fatalf("abandoned snapshot admission not released: count=%d reserved=%v", snapCount, abandonedReserved)
	}

	// Verify disk_cache bytes were reclaimed for abandonedID by reserving 768 MiB
	// (only fits in 1 GiB cache budget if abandonedID's 256 MiB reservation was released).
	probeClaim, err := r.ReserveCache(ctx, "snapshot:probe-reclaimed", worker.DiskCacheSnapshot, h.cfg.Worker.Home, 768<<20, 4)
	mustOK(t, err)
	mustOK(t, probeClaim.Release())
}

func TestReapAbandonedStartingInstanceReleasesPortsAndRespectsWitness(t *testing.T) {
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{
		StateDir:        filepath.Join(t.TempDir(), "resources"),
		MemoryPoolBytes: 1 << 20,
	})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })

	h := newHarness(t, r)
	now := time.Now().UTC()
	h.agent.mu.Lock()
	setWallTime(h.agent, now)
	h.agent.abandonedStartingGrace = time.Minute
	h.agent.mu.Unlock()

	ctx := context.Background()
	sampleInst, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	mustOK(t, h.client.Remove(ctx, sampleInst.ID))

	injectStartingInstance := func(withWitness bool) string {
		req := h.request()
		h.agent.mu.Lock()
		ports := []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: h.agent.freePorts[0]}}
		h.agent.freePorts = h.agent.freePorts[1:]
		inst := core.Instance{
			ID:               req.ID,
			StorageBindingID: req.StorageBindingID,
			StorageMode:      req.StorageMode,
			TemplateID:       req.TemplateID,
			Ports:            ports,
			AccessToken:      randomID(),
			CPUCount:         h.cfg.Worker.CPUCount,
			MemoryMB:         h.cfg.Worker.MemoryMB,
			DiskSizeMB:       h.cfg.Worker.DiskSizeMB,
			Owner:            h.agent.owner(1),
			State:            "starting",
			Egress:           sampleInst.Egress,
			CreatedAt:        now.Add(-5 * time.Minute),
			ExpiresAt:        now.Add(time.Hour),
		}
		tx, txErr := h.agent.journal.db.Begin()
		mustOK(t, txErr)
		mustOK(t, putBinding(tx, inst.ID, "instance", instanceWire(inst), inst.Ports, "starting"))
		opKey := "create:" + inst.ID
		acc := pending()
		d := instanceWire(inst)
		acc.Instance = &d
		accRaw, _ := json.Marshal(acc)
		_, err = tx.Exec(
			"INSERT INTO operations(key,sid,digest,phase,result) VALUES(?,?,?,'pending',?)",
			opKey, inst.ID, digestPayload([]byte(opKey)), accRaw,
		)
		mustOK(t, err)
		mustOK(t, tx.Commit())
		h.agent.instanceCount++
		h.agent.reservedPorts[inst.ID] = inst.Ports
		h.agent.mu.Unlock()

		// Simulate an orphan process left running in the engine after SIGKILL.
		h.engine.mu.Lock()
		h.engine.live[inst.ID] = inst
		h.engine.mu.Unlock()

		if withWitness {
			witnessPath := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(opKey))+".json")
			mustOK(t, os.MkdirAll(filepath.Dir(witnessPath), 0700))
			mustOK(t, os.WriteFile(witnessPath, []byte(`{"witness":true}`), 0600))
		}
		return inst.ID
	}

	abandonedID := injectStartingInstance(false)
	witnessedID := injectStartingInstance(true)

	if reaped := h.agent.reapAbandonedStarting(ctx); reaped != 0 {
		t.Fatalf("reaped %d instances before grace window", reaped)
	}

	setWallTime(h.agent, now.Add(2*time.Minute))

	if reaped := h.agent.reapAbandonedStarting(ctx); reaped != 1 {
		_, p1, e1 := h.agent.journal.instance(abandonedID)
		_, p2, e2 := h.agent.journal.instance(witnessedID)
		h.agent.mu.Lock()
		seen := len(h.agent.startingAbandonedSeen)
		h.agent.mu.Unlock()
		t.Fatalf("expected 1 reaped abandoned starting instance, got %d (seen=%d p1=%q/%v p2=%q/%v)", reaped, seen, p1, e1, p2, e2)
	}

	_, abandonedPhase, err := h.agent.journal.instance(abandonedID)
	mustOK(t, err)
	if abandonedPhase != "removed" {
		t.Fatalf("abandoned instance phase=%q want removed", abandonedPhase)
	}

	_, witnessedPhase, err := h.agent.journal.instance(witnessedID)
	mustOK(t, err)
	if witnessedPhase != "starting" {
		t.Fatalf("witnessed starting instance must not be reaped, got phase=%q", witnessedPhase)
	}

	h.agent.mu.Lock()
	instCount := h.agent.instanceCount
	abandonedPorts := len(h.agent.reservedPorts[abandonedID])
	h.agent.mu.Unlock()
	if instCount != 1 || abandonedPorts != 0 {
		t.Fatalf("abandoned instance admission/ports not released: count=%d ports=%d", instCount, abandonedPorts)
	}

	h.engine.mu.Lock()
	_, abandonedLive := h.engine.live[abandonedID]
	_, witnessedLive := h.engine.live[witnessedID]
	h.engine.mu.Unlock()
	if abandonedLive || !witnessedLive {
		t.Fatalf("unexpected live state: abandonedLive=%v witnessedLive=%v", abandonedLive, witnessedLive)
	}
}

func TestGCProtectsNativeCompleteSnapshotAndSourceWithStartingCapture(t *testing.T) {
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{
		StateDir:        filepath.Join(t.TempDir(), "resources"),
		MemoryPoolBytes: 1 << 20,
	})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })

	h := newHarness(t, r)
	now := time.Now().UTC()
	h.agent.mu.Lock()
	setWallTime(h.agent, now)
	h.agent.abandonedStartingGrace = time.Minute
	h.agent.terminalRetention = time.Minute
	h.agent.mu.Unlock()

	ctx := context.Background()
	srcInst, err := h.client.Create(ctx, h.request())
	mustOK(t, err)

	// Inject a starting snapshot with NO witness file yet, but WITH a completed
	// native snapshot ref ("platform-<id>:capture") simulating crash-before-witness.
	snapID, err := h.agent.newID(true)
	mustOK(t, err)
	s := core.Snapshot{
		ID:               snapID,
		StorageBindingID: srcInst.StorageBindingID,
		StorageMode:      srcInst.StorageMode,
		SourceID:         srcInst.ID,
		AccessToken:      srcInst.AccessToken,
		Owner:            h.agent.owner(1),
		State:            "starting",
		Egress:           srcInst.Egress,
	}
	opKey := "capture:crash-before-witness"
	h.agent.mu.Lock()
	tx, err := h.agent.journal.db.Begin()
	mustOK(t, err)
	mustOK(t, putBinding(tx, s.ID, "snapshot", snapshotWire(s), nil, "starting"))
	acc := pending()
	d := snapshotWire(s)
	acc.Snapshot = &d
	accRaw, _ := json.Marshal(acc)
	_, err = tx.Exec("INSERT INTO operations(key,sid,digest,phase,result) VALUES(?,?,?,'pending',?)",
		opKey, srcInst.ID, digestPayload([]byte(opKey)), accRaw)
	mustOK(t, err)
	mustOK(t, tx.Commit())
	h.agent.snapshotCount++
	h.agent.reservedSnapshots[s.ID] = true
	h.agent.mu.Unlock()

	h.engine.mu.Lock()
	h.engine.artifacts["platform-"+s.ID+":capture"] = srcInst
	h.engine.mu.Unlock()

	// Remove source instance while the starting snapshot still references it.
	mustOK(t, h.client.Remove(ctx, srcInst.ID))

	// First scan records timestamps; advance past both grace & retention windows.
	h.agent.reapAbandonedStarting(ctx)
	h.agent.pruneTerminalEntities()
	setWallTime(h.agent, now.Add(3*time.Minute))

	// 1. Native-complete starting snapshot must NOT be reaped!
	if reaped := h.agent.reapAbandonedStarting(ctx); reaped != 0 {
		t.Fatalf("native-complete starting snapshot was reaped (%d)", reaped)
	}
	_, snapPhase, err := h.agent.journal.snapshot(s.ID)
	mustOK(t, err)
	if snapPhase != "starting" {
		t.Fatalf("native-complete snapshot phase=%q want starting", snapPhase)
	}

	// 2. Removed source instance must NOT be pruned while starting capture still references it!
	if pruned := h.agent.pruneTerminalEntities(); pruned != 0 {
		t.Fatalf("source instance with active starting capture was pruned (%d)", pruned)
	}
	var opCount int
	mustOK(t, h.agent.journal.db.QueryRow("SELECT COUNT(*) FROM operations WHERE key=?", opKey).Scan(&opCount))
	if opCount != 1 {
		t.Fatalf("capture operation row was deleted while snapshot still starting: count=%d", opCount)
	}
}
