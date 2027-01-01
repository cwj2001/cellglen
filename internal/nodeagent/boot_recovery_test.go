package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/mattn/go-sqlite3"
)

type bootRecoveryEngine struct {
	*volumeEngine
	resources *worker.NodeResources
	removed   atomic.Int32
}

func (e *bootRecoveryEngine) Remove(ctx context.Context, i core.Instance) error {
	if err := e.volumeEngine.Remove(ctx, i); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(e.cfg.Home, "vms", i.ID)); err != nil {
		return err
	}
	if err := e.resources.ConfirmAbsent(i.ID, e.cfg.Home); err != nil {
		return err
	}
	e.removed.Add(1)
	return nil
}

func (e *bootRecoveryEngine) ForgetSuspension(_ context.Context, i core.Instance) error {
	e.mu.Lock()
	delete(e.completed, i.ID)
	e.mu.Unlock()
	return nil
}

func TestBootIDChangeReclaimsVolatilePreservesHibernatedAndVerifiesUnfenced(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	resourceConfig := worker.NodeResourceConfig{
		StateDir: filepath.Join(root, "resources"), MemoryPolicy: worker.Guaranteed, MemoryPoolBytes: 4 << 30,
		AllowCrashRebootRebind: true,
		Disk: &worker.DiskQuotaConfig{
			Root: root, PoolBytes: 2 << 30, HeadroomBytes: 512 << 20, RecoveryReserveBytes: 512 << 20,
			InodePool: 128, HeadroomInodes: 100, RecoveryReserveInodes: 100, MaxSandboxDiskBytes: 1 << 30,
			MaxSandboxInodes: 65536, PerSandboxHostInodes: 64, CacheBudgetBytes: 1 << 30, CacheBudgetInodes: 64,
		},
	}
	src := &staticDiskObservationSource{obs: worker.ResourceObservation{
		CPUCount: 4, MemoryTotalBytes: 16 << 30, MemoryAvailableBytes: 12 << 30,
		Disk: &worker.DiskObservation{TotalBytes: 20 << 30, AvailableBytes: 10 << 30, TotalInodes: 100000, FreeInodes: 50000, SameFS: true,
			StateTotalBytes: 20 << 30, StateAvailBytes: 10 << 30, StateTotalInodes: 100000, StateFreeInodes: 50000},
	}}
	resources, err := worker.NewNodeResourcesWithObservationSource(resourceConfig, src)
	mustOK(t, err)
	defer func() { resources.Close() }()
	h := newHarnessConfig(t, resources, 12000, 12015)
	h.cfg.Worker.Home = filepath.Join(root, "home")
	mustOK(t, os.Mkdir(h.cfg.Worker.Home, 0700))
	h.engine.cfg.Home = h.cfg.Worker.Home
	e := &bootRecoveryEngine{volumeEngine: fenceTestVolumeEngine(h), resources: resources}
	var mode atomic.Int32
	mode.Store(http.StatusServiceUnavailable)
	fenceTestController(t, h, func(w http.ResponseWriter, r *http.Request) {
		if status := int(mode.Load()); status == http.StatusConflict {
			sendFenceHeartbeat(w, one(r, HeaderNodeID), one(r, HeaderIncarnation))
		} else {
			w.WriteHeader(status)
		}
	})
	bootID := "abcdef00-1234-4123-8123-123456789abc"
	h.cfg.BootIDReader = func() (string, error) { return bootID, nil }
	manager, catalog, objects := fenceTestObjectVolumes(t, nil, "work", "sleeping")
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	defer h.stop()
	startRemoteSuspensionHarness(t, h, e, false)
	s := h.agent
	waitBalloonCapacity(t, s)
	const diskBytes, inodes = 32 << 20, 16
	charge := func(i core.Instance) {
		t.Helper()
		claim, err := resources.AcquireWithDisk(ctx, i.ID, h.cfg.Worker.Home, 500, 64<<20, diskBytes, inodes)
		mustOK(t, err)
		mustOK(t, claim.Finish(true, true))
		mustOK(t, os.MkdirAll(filepath.Join(e.cfg.Home, "vms", i.ID), 0700))
	}
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
	running, err := s.Create(ctx, q)
	mustOK(t, err)
	charge(running)
	dirtyStage := e.drives[0].HostPath
	writeVolumeMarker(t, dirtyStage, "unpublished before reboot")
	paused, err := s.Create(ctx, h.request())
	mustOK(t, err)
	charge(paused)
	snapshot, err := s.Capture(ctx, paused.ID, "boot-control-snapshot")
	mustOK(t, err)
	_, err = s.Suspend(ctx, paused.ID, "resident", "boot-paused")
	mustOK(t, err)
	q = h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "sleeping"}}
	hibernated, err := s.Create(ctx, q)
	mustOK(t, err)
	charge(hibernated)
	writeVolumeMarker(t, e.drives[0].HostPath, "committed before hibernate")
	hibernated, err = s.Suspend(ctx, hibernated.ID, "hibernate", "boot-hibernated")
	mustOK(t, err)
	suspendedLease, err := catalog.GetAttachment(ctx, "sleeping", hibernated.ID)
	mustOK(t, err)
	if suspendedLease.State != volumes.AttachmentStateSuspendedBound {
		t.Fatalf("test did not enter durable hibernation: %+v", suspendedLease)
	}
	if st := resources.Status(); st.TrackedResidents != 2 || st.CommittedDiskBytes != 2*diskBytes || st.CommittedDiskInodes != 2*inodes || st.CommittedMemoryBytes != 128<<20 {
		t.Fatalf("test did not leave pre-reboot physical charges: %+v", st)
	}
	var stored string
	mustOK(t, h.agent.journal.db.QueryRowContext(ctx, `SELECT value FROM authority WHERE key='bootID'`).Scan(&stored))
	if stored != bootID {
		t.Fatalf("first boot identity not persisted: %q", stored)
	}
	// Retain an interrupted operation in the journal, and let the simulated
	// kernel reboot destroy guests but leave files and physical charges intact.
	unfinished := recordInterruptedBootRefresh(t, h.agent, running.ID)
	before := objects.puts.Load()
	h.stop()
	mustOK(t, resources.Close())
	e.mu.Lock()
	clear(e.live)
	delete(e.paused, paused.ID)
	delete(e.freeze, paused.ID)
	e.mu.Unlock()
	newResources, err := worker.NewNodeResourcesWithObservationSource(resourceConfig, src)
	mustOK(t, err)
	resources, h.resources, e.resources = newResources, newResources, newResources
	bootID = "abcdef01-1234-4123-8123-123456789abc"
	startRemoteSuspensionHarness(t, h, e, false)
	s = h.agent
	waitBalloonCapacity(t, s)
	for _, i := range []core.Instance{running, paused} {
		if _, err := s.Instance(ctx, i.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("volatile sandbox %s survived reboot: %v", i.ID, err)
		}
		if _, err := os.Stat(filepath.Join(e.cfg.Home, "vms", i.ID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("volatile sandbox %s retained its disk: %v", i.ID, err)
		}
	}
	if st := resources.Status(); st.TrackedResidents != 0 || st.CommittedMemoryBytes != 0 || st.CommittedDiskBytes != 0 || st.CommittedDiskInodes != 0 {
		t.Fatalf("physical accounting retained dead sandboxes after reboot: %+v", st)
	}
	if _, err := os.Stat(dirtyStage); !errors.Is(err, os.ErrNotExist) || objects.puts.Load() != before {
		t.Fatalf("pre-crash dirty stage not discarded: %v, puts=%d", err, objects.puts.Load()-before)
	}
	if _, err := catalog.GetAttachment(ctx, "work", running.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("pre-crash active lease not detached: %v", err)
	}
	stillSuspended, err := catalog.GetAttachment(ctx, "sleeping", hibernated.ID)
	mustOK(t, err)
	if stillSuspended.State != volumes.AttachmentStateSuspendedBound || stillSuspended.FenceToken != suspendedLease.FenceToken {
		t.Fatalf("boot recovery changed suspended-bound custody: %+v", stillSuspended)
	}
	kept, err := s.Instance(ctx, hibernated.ID)
	mustOK(t, err)
	sameSuspensionIdentity(t, hibernated, kept, "hibernated")
	keptSnapshot, err := s.Snapshot(ctx, snapshot.ID)
	mustOK(t, err)
	if keptSnapshot.Owner != snapshot.Owner || keptSnapshot.SourceID != snapshot.SourceID {
		t.Fatalf("boot recovery changed independent snapshot custody: %+v", keptSnapshot)
	}
	var phase string
	var raw []byte
	mustOK(t, h.agent.journal.db.QueryRowContext(ctx, "SELECT phase,result FROM operations WHERE key=?", unfinished.Key).Scan(&phase, &raw))
	var out response
	mustOK(t, json.Unmarshal(raw, &out))
	if phase != "done" || out.Code != "execution_failed" || !out.CleanupConfirmed {
		t.Fatalf("interrupted operation not settled after cleanup: phase=%q response=%+v", phase, out)
	}
	assertFenceAdmission(t, h, AdmissionFenceBootVerify)
	_, err = s.Create(ctx, h.request())
	assertFenceRefusal(t, AdmissionFenceBootVerify, err)
	_, err = s.Resume(ctx, hibernated.ID, "before-verified")
	assertFenceRefusal(t, AdmissionFenceBootVerify, err)

	// The reboot has been recorded, but a process restart while the controller
	// is still unavailable must not erase the outstanding verification fence.
	h.stop()
	startRemoteSuspensionHarness(t, h, e, false)
	s = h.agent
	assertFenceAdmission(t, h, AdmissionFenceBootVerify)
	mode.Store(http.StatusOK)
	h.agent.heartbeat(ctx)
	assertFenceAdmission(t, h, "")
	if err := h.agent.journal.db.QueryRowContext(ctx, "SELECT value FROM authority WHERE key='bootFencePending'").Scan(&stored); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("successful heartbeat did not clear the durable verification gate: %v", err)
	}
	resumed, err := s.Resume(ctx, hibernated.ID, "after-verified")
	mustOK(t, err)
	sameSuspensionIdentity(t, hibernated, resumed, "running")
	checkVolumeMarker(t, e.drives[0].HostPath, "committed before hibernate")
	mode.Store(http.StatusConflict)
	h.agent.heartbeat(ctx)
	assertFenceAdmission(t, h, AdmissionFenceNodeFenced)
	ids, err := e.RunningIDs(ctx)
	mustOK(t, err)
	if len(ids) != 0 {
		t.Fatalf("explicit fence after reboot left a resumed VM: %v", ids)
	}
}

func recordInterruptedBootRefresh(t *testing.T, a *Agent, id string) command {
	t.Helper()
	q := command{Operation: "refresh", ID: id, Key: "refresh:interrupted-at-reboot"}
	intent, err := json.Marshal(q)
	mustOK(t, err)
	_, err = a.journal.db.ExecContext(t.Context(), "INSERT INTO operations(key,sid,digest,phase) VALUES(?,?,?,'pending')", q.Key, id, digestPayload(intent))
	mustOK(t, err)
	_, err = a.journal.db.ExecContext(t.Context(), "INSERT INTO intents(key,payload) VALUES(?,?)", q.Key, intent)
	mustOK(t, err)
	return q
}

func TestBootIDChangeSettlesAdmittedUnexpectedExit(t *testing.T) {
	for _, name := range []string{"admitted", "admission-full"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			h, base := fenceTestHarness(t)
			e := &bootRecoveryEngine{volumeEngine: base, resources: h.resources}
			manager, catalog, objects := fenceTestObjectVolumes(t, nil, "work")
			h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
			checkpoints := checkpointS3(t)
			h.cfg.CheckpointStore = &checkpoints.config
			bootID := "abcdef00-1234-4123-8123-123456789abc"
			h.cfg.BootIDReader = func() (string, error) { return bootID, nil }
			s := startRemoteSuspensionHarness(t, h, e, true)
			waitBalloonCapacity(t, h.agent)

			req := h.request()
			req.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
			i, err := s.Create(ctx, req)
			mustOK(t, err)
			lifecycle := s.(SuspensionService)
			_, err = lifecycle.Suspend(ctx, i.ID, "resident", "before-exit")
			mustOK(t, err)
			_, err = lifecycle.Resume(ctx, i.ID, "before-exit")
			mustOK(t, err)
			e.mu.Lock()
			_, hasWitness := e.completed[i.ID]
			e.mu.Unlock()
			if !hasWitness {
				t.Fatal("fixture did not leave suspension evidence")
			}
			disk := filepath.Join(e.cfg.Home, "vms", i.ID)
			mustOK(t, os.MkdirAll(disk, 0700))
			stage := e.drives[0].HostPath
			writeVolumeMarker(t, stage, "unpublished before exit")
			puts := objects.puts.Load()
			receipt := checkpointstore.Receipt{Version: 1, ID: "boot-exit-checkpoint", ManifestSHA256: strings.Repeat("a", 64)}
			mustOK(t, h.agent.checkpoints.PutPin(ctx, checkpointstore.Pin{
				Version: 1, CheckpointID: receipt.ID, ManifestSHA256: receipt.ManifestSHA256,
				SandboxID: i.ID, NodeID: h.cfg.ID, PinnedAt: time.Now().UTC(),
			}))
			mustOK(t, retainCheckpointPin(h.agent.journal.db, i.ID, receipt))
			unfinished := recordInterruptedBootRefresh(t, h.agent, i.ID)

			// The runtime is gone, but the pre-reboot process cannot complete
			// native cleanup. In the full case it also cannot initially admit
			// the canonical operation; only its crash-retry marker is durable.
			e.mu.Lock()
			delete(e.live, i.ID)
			e.removeErr = true
			e.mu.Unlock()
			emergency := name == "admission-full"
			if emergency {
				h.agent.mu.Lock()
				h.agent.journal.commitAdmission = func(tx *sql.Tx) error {
					if err := tx.Rollback(); err != nil {
						return err
					}
					return sqlite3.Error{Code: sqlite3.ErrFull}
				}
				h.agent.mu.Unlock()
			}
			remove := command{Operation: "remove", Key: "remove:" + i.ID, ID: i.ID}
			obs, err := observedOOM(ctx, i)
			mustOK(t, err)
			out := h.agent.executeWithOptions(ctx, remove, executionOptions{exitInspector: &exitProbe{
				inspect: func(context.Context, core.Instance) (worker.UnexpectedExitObservation, error) { return obs, nil },
			}})
			if !out.Pending {
				t.Fatalf("fixture did not interrupt removal: %+v", out)
			}
			pendingExit, err := h.agent.pendingUnexpectedExit(ctx, i.ID)
			mustOK(t, err)
			if pendingExit == nil || pendingExit.Reason != obs.Reason || pendingExit.Run != obs.Run {
				t.Fatalf("admission did not persist the exit observation: %+v", pendingExit)
			}
			var phase string
			var cancelled, hasOperation, hasIntent bool
			mustOK(t, h.agent.journal.reader().QueryRowContext(ctx, `SELECT phase,
				EXISTS(SELECT 1 FROM cancellations WHERE id=bindings.id),
				EXISTS(SELECT 1 FROM operations WHERE key=? AND phase='pending'),
				EXISTS(SELECT 1 FROM intents WHERE key=?)
				FROM bindings WHERE id=?`, remove.Key, remove.Key, i.ID).Scan(&phase, &cancelled, &hasOperation, &hasIntent))
			if phase != "cancelling" || !cancelled || hasOperation == emergency || hasIntent == emergency {
				t.Fatalf("wrong retry custody before reboot: phase=%q cancelled=%t operation=%t intent=%t", phase, cancelled, hasOperation, hasIntent)
			}
			checkAgentMetrics(t, h.agent.REDMetrics(), `cellglen_sandbox_unexpected_exits_total{reason="oom_killed"} 0`)

			h.stop()
			e.mu.Lock()
			e.removeErr = false
			e.mu.Unlock()
			bootID = "abcdef01-1234-4123-8123-123456789abc"
			events := filepath.Join(t.TempDir(), "events.jsonl")
			h.cfg.EventSink = &EventSinkConfig{JSONLPath: events}
			s = startRemoteSuspensionHarness(t, h, e, true)

			var opPhase, dg string
			var result, intent []byte
			mustOK(t, h.agent.journal.reader().QueryRowContext(ctx, `SELECT b.phase,o.phase,o.digest,o.result,n.payload
				FROM bindings b JOIN operations o ON o.sid=b.id JOIN intents n ON n.key=o.key
				WHERE b.id=? AND o.key=?`, i.ID, remove.Key).Scan(&phase, &opPhase, &dg, &result, &intent))
			success, err := json.Marshal(response{})
			mustOK(t, err)
			if _, ok := acceptedCommand(intent, dg, remove); !ok || phase != "removed" || opPhase != "done" || string(result) != string(success) {
				t.Fatalf("boot did not settle the canonical removal: binding=%q operation=%q validIntent=%t result=%s", phase, opPhase, ok, result)
			}
			mustOK(t, h.agent.journal.reader().QueryRowContext(ctx, "SELECT phase,result FROM operations WHERE key=?", unfinished.Key).Scan(&opPhase, &result))
			out = response{}
			mustOK(t, json.Unmarshal(result, &out))
			if opPhase != "done" || out.Code != "execution_failed" || !out.CleanupConfirmed {
				t.Fatalf("boot did not fail unrelated unfinished work: phase=%q response=%+v", opPhase, out)
			}
			var retained bool
			mustOK(t, h.agent.journal.reader().QueryRowContext(ctx, `SELECT
				EXISTS(SELECT 1 FROM cancellations WHERE id=?)
				OR EXISTS(SELECT 1 FROM deadlines WHERE id=?)
				OR EXISTS(SELECT 1 FROM authority WHERE key IN (?,?,?))`,
				i.ID, i.ID, unexpectedExitKey+i.ID, "suspension:"+i.ID, checkpointPinKey+i.ID).Scan(&retained))
			e.mu.Lock()
			_, hasWitness = e.completed[i.ID]
			e.mu.Unlock()
			pinned, err := h.agent.checkpoints.HasPin(ctx, receipt.ID, i.ID)
			mustOK(t, err)
			if retained || hasWitness || pinned {
				t.Fatalf("reboot left exit custody: journal=%t witness=%t checkpoint pin=%t", retained, hasWitness, pinned)
			}
			for _, path := range []string{stage, disk} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("reboot retained crash artifact: %v", err)
				}
			}
			if _, err := catalog.GetAttachment(ctx, "work", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) || objects.puts.Load() != puts {
				t.Fatalf("reboot did not abort and detach dirty volume: %v, puts=%d", err, objects.puts.Load()-puts)
			}
			if got := requireTerminalOOM(t, s, i.ID); !got.Exit.Timestamp.Equal(obs.ObservedAt) {
				t.Fatal("reboot changed the original OOM timestamp")
			}
			mustOK(t, s.Remove(ctx, i.ID))
			requireFailureDismissed(t, s, i.ID)
			checkCustodyProjection(t, h.agent, i.ID, "cancelled", false, false)
			checkAgentMetrics(t, h.agent.REDMetrics(), `cellglen_sandbox_unexpected_exits_total{reason="oom_killed"} 1`)
			h.stop()

			// A process restart on the new boot must replay the settlement,
			// not reclaim the same sandbox or publish its attribution again.
			s = startRemoteSuspensionHarness(t, h, e, true)
			n, err := h.agent.Diagnostics(ctx, diagnostics.Query{Kind: "logs", SandboxID: i.ID})
			mustOK(t, err)
			if exit := n.Logs.Exit; exit == nil || exit.Reason != "oom_killed" || !exit.OOMKilled ||
				exit.Signal != 0 || exit.ExitCode != nil || !exit.Timestamp.Equal(obs.ObservedAt) {
				t.Fatalf("boot recovery lost the original OOM observation: %+v", exit)
			}
			mustOK(t, s.Remove(ctx, i.ID))
			if calls := e.removed.Load(); calls != 1 {
				t.Fatalf("remove replay repeated native cleanup: %d", calls)
			}
			checkAgentMetrics(t, h.agent.REDMetrics(), `cellglen_sandbox_unexpected_exits_total{reason="oom_killed"} 0`)
			h.stop()
			file, err := os.Open(events)
			mustOK(t, err)
			defer file.Close()
			decoder := json.NewDecoder(file)
			var terminated int
			for {
				var event observability.RuntimeEvent
				err := decoder.Decode(&event)
				if errors.Is(err, io.EOF) {
					break
				}
				mustOK(t, err)
				switch event.Type {
				case observability.EventSandboxDeleted:
					t.Fatal("unexpected exit replay emitted an ordinary deletion")
				case observability.EventSandboxTerminated:
					if event.SandboxID != i.ID || event.Reason != obs.Reason || event.OOMKilled != obs.OOMKilled {
						t.Fatalf("wrong persisted exit attribution: %+v", event)
					}
					terminated++
				}
			}
			if terminated != 1 {
				t.Fatalf("expected one terminal observation across reboot and replay, got %d", terminated)
			}
		})
	}
}

func TestBootIDChangeSettlesAsyncStartupRemoval(t *testing.T) {
	ctx := t.Context()
	h, base := fenceTestHarness(t)
	e := &bootRecoveryEngine{volumeEngine: base, resources: h.resources}
	bootID := "abcdef00-1234-4123-8123-123456789abc"
	h.cfg.BootIDReader = func() (string, error) { return bootID, nil }

	// Simulate a launch with incomplete native cleanup. Let the real startup
	// worker admit its canonical removal, but leave it pending at reboot.
	e.removeErr = true
	s := startRemoteSuspensionHarness(t, h, &startupProbe{Engine: e, err: disposition{}}, true)
	waitBalloonCapacity(t, h.agent)
	req := h.request()
	req.Async = true
	disk := filepath.Join(e.cfg.Home, "vms", req.ID)
	mustOK(t, os.MkdirAll(disk, 0700))
	i, err := s.Create(ctx, req)
	mustOK(t, err)
	waitIdlePhase(t, h.agent, i.ID, "removing", time.Now().Add(2*time.Second))

	remove := command{Operation: "remove", Key: "remove:" + i.ID, ID: i.ID}
	readOperation := func(key string) (string, []byte) {
		t.Helper()
		var phase, dg string
		var result, intent []byte
		mustOK(t, h.agent.journal.reader().QueryRowContext(ctx, `SELECT o.phase,o.result,o.digest,n.payload
			FROM operations o JOIN intents n ON n.key=o.key WHERE o.key=? AND o.sid=?`,
			key, i.ID).Scan(&phase, &result, &dg, &intent))
		if key == remove.Key {
			if _, ok := acceptedCommand(intent, dg, remove); !ok {
				t.Fatal("invalid canonical removal intent")
			}
		}
		return phase, result
	}
	if phase, _ := readOperation(remove.Key); phase != "pending" {
		t.Fatalf("fixture left removal in %q, want pending", phase)
	}
	requireFailed := func() {
		t.Helper()
		got, err := s.Instance(ctx, i.ID)
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != "execution_failed" || got.ID != i.ID ||
			got.State != "failed" || got.ErrorCode != "execution_failed" || got.AccessToken != "" || got.Exit != nil {
			t.Fatalf("startup failure: state=%q code=%q exit=%+v err=%v", got.State, got.ErrorCode, got.Exit, err)
		}
	}
	requireFailed()
	h.stop()

	e.removeErr = false
	bootID = "abcdef01-1234-4123-8123-123456789abc"
	s = startRemoteSuspensionHarness(t, h, e, true)

	if _, err := os.Stat(disk); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reboot retained startup artifacts: %v", err)
	}
	checkCustodyProjection(t, h.agent, i.ID, "removed", false, false)
	phase, raw := readOperation(remove.Key)
	success, err := json.Marshal(response{})
	mustOK(t, err)
	if phase != "done" || string(raw) != string(success) {
		t.Fatalf("reboot did not settle removal separately: phase=%q response=%s", phase, raw)
	}
	phase, raw = readOperation("create:" + i.ID)
	var failed response
	mustOK(t, json.Unmarshal(raw, &failed))
	if phase != "done" || failed.Code != "execution_failed" || failed.Pending || !failed.CleanupConfirmed {
		t.Fatalf("reboot did not retain launch failure: phase=%q response=%s", phase, raw)
	}
	requireFailed()
	mustOK(t, s.Remove(WithInternalRemove(ctx), i.ID))
	requireFailed()
	mustOK(t, s.Remove(ctx, i.ID))
	requireFailureDismissed(t, s, i.ID)
	mustOK(t, s.Remove(ctx, i.ID))
	if calls := e.removed.Load(); calls != 1 {
		t.Fatalf("remove replay repeated native cleanup: %d", calls)
	}
}

func TestClearBootFenceVerificationKeepsAgentAvailableDuringWrite(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reason   string
		deleted  bool
		reopened bool
	}{
		{name: "verified", deleted: true, reopened: true},
		{name: "fenced", reason: AdmissionFenceNodeFenced, deleted: true},
		{name: "closed", reason: AdmissionFenceBootVerify, deleted: true},
		{name: "delete_failure", reason: AdmissionFenceBootVerify},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, engine := fenceTestHarness(t)
			startRemoteSuspensionHarness(t, h, engine, false)
			a := h.agent
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			_, err := a.journal.db.ExecContext(ctx, `INSERT INTO authority(key,value) VALUES('bootFencePending','1')`)
			mustOK(t, err)
			a.mu.Lock()
			a.bootFencePending = true
			a.lastPruneAt = a.wallTime() // Keep unrelated maintenance off the test writer.
			a.publishPlacementGateLocked()
			a.mu.Unlock()
			if !tc.deleted {
				_, err := a.journal.db.ExecContext(ctx, `CREATE TRIGGER refuse_boot_verification
					BEFORE DELETE ON authority WHEN OLD.key='bootFencePending'
					BEGIN SELECT RAISE(ABORT,'boot verification delete failed'); END`)
				mustOK(t, err)
			}

			// Hold an actual write transaction on the journal's sole writer.
			writer, err := a.journal.db.BeginTx(ctx, nil)
			mustOK(t, err)
			defer writer.Rollback()
			_, err = writer.ExecContext(ctx, `UPDATE authority SET value='1' WHERE key='bootFencePending'`)
			mustOK(t, err)
			waits := a.journal.db.Stats().WaitCount
			done, allowClose := make(chan struct{}), make(chan struct{})
			var reopened bool
			// As with a heartbeat, Close joins verification before closing SQLite.
			a.wg.Go(func() {
				reopened = a.clearBootFenceVerification(ctx)
				close(done)
				<-allowClose
			})
			defer func() {
				_ = writer.Rollback()
				<-done
				close(allowClose)
			}()
			for a.journal.db.Stats().WaitCount == waits {
				select {
				case <-ctx.Done():
					t.Fatal("boot verification did not reach the blocked journal writer")
				case <-time.After(time.Millisecond):
				}
			}
			if !a.mu.TryLock() {
				t.Fatal("boot verification holds Agent.mu while waiting for SQLite")
			}
			a.mu.Unlock()

			if tc.name == "fenced" {
				a.selfFenceNode(ErrorCodeNodeIncarnationFenced)
			} else if tc.name == "closed" {
				go func() { _ = a.Close() }()
				select {
				case <-a.lifeCtx.Done():
				case <-ctx.Done():
					t.Fatal("Close could not reach the lifetime guard while the delete was blocked")
				}
			}
			mustOK(t, writer.Commit())
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("boot verification did not finish after releasing SQLite")
			}

			var markerExists bool
			mustOK(t, a.journal.reader().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM authority WHERE key='bootFencePending')`).Scan(&markerExists))
			a.mu.Lock()
			pending := a.bootFencePending
			a.mu.Unlock()
			got := a.infoEnvelope.current.Load()
			if reopened != tc.reopened || pending == tc.reopened || markerExists == tc.deleted || got.admissionReason != tc.reason || got.closed != (tc.name == "closed") {
				t.Fatalf("boot verification reopened=%t pending=%t durable marker=%t reason=%q closed=%t", reopened, pending, markerExists, got.admissionReason, got.closed)
			}
		})
	}
}
