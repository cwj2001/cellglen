package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestAdoptVolumeLeasesWireAuthority(t *testing.T) {
	req := CreateRequest{OperationID: "move", AdoptVolumeLeases: true}
	q := command{Operation: "checkpointRestore", Key: "checkpointRestore:move", Create: &req, Checkpoint: &checkpointstore.Receipt{}}
	if !validCommand(q) {
		t.Fatal("valid checkpoint adoption rejected")
	}
	for _, invalid := range []command{
		{Operation: "create", Create: &req}, {Operation: "restore", ID: "artifact", Create: &req},
		{Operation: "createResult", CreateResult: &CreateResultRequest{Expected: &req}},
	} {
		if validCommand(invalid) {
			t.Fatalf("%s accepted an adoption grant", invalid.Operation)
		}
	}
	req.RestoreFidelity = checkpointstore.FidelityRootfs
	if validCommand(q) {
		t.Fatal("accepted cold boot adoption")
	}
	req.RestoreFidelity = ""
	req.Async = true
	if validCommand(q) {
		t.Fatal("accepted asynchronous adoption")
	}
	req.Async = false
	req.Volumes = []VolumeAttachmentRequest{{VolumeID: "extra"}}
	if validCommand(q) {
		t.Fatal("accepted explicit replacement volume")
	}
	for _, raw := range []string{
		`{"format":3,"code":"execution_failed","cleanupComplete":true,"volumesAbortedSuspended":null}`,
		`{"format":3,"code":"execution_failed","pending":true,"cleanupComplete":true,"volumesAbortedSuspended":true}`,
		`{"format":3,"code":"execution_failed","volumesAbortedSuspended":true}`,
	} {
		var peer peerResponse
		if json.Unmarshal([]byte(raw), &peer) == nil {
			t.Fatalf("accepted invalid proof %s", raw)
		}
	}
}

type adoptionTestEngine struct {
	*checkpointModel
	slots   int
	calls   atomic.Int32
	observe func(context.Context, core.Instance)
}

func (e *adoptionTestEngine) SupportsVolumeDrives(_ string, count int, readOnly bool) bool {
	return !readOnly && count <= e.slots
}

func (e *adoptionTestEngine) RestoreCheckpoint(ctx context.Context, i core.Instance, storage core.Storage, snapshot core.Snapshot, runtime checkpointstore.RuntimeIdentity) (core.LifecycleResult, error) {
	e.calls.Add(1)
	if e.observe != nil {
		e.observe(ctx, i)
	}
	return e.checkpointModel.RestoreCheckpoint(ctx, i, storage, snapshot, runtime)
}

// Model a controller with no per-sandbox attachment lookup. A failed second
// reattach can commit even when its caller never receives the response.
type adoptionTestCatalog struct {
	*volumes.SQLiteStore
	loseSecond, offline atomic.Bool
	reattaches          atomic.Int32
}

func (s *adoptionTestCatalog) GetAttachment(context.Context, string, string) (volumes.Attachment, error) {
	return volumes.Attachment{}, volumes.ErrUnsupportedState
}
func (s *adoptionTestCatalog) ListNodeAttachments(ctx context.Context, id string) ([]volumes.Attachment, error) {
	if s.offline.Load() {
		return nil, errors.New("inventory offline")
	}
	return s.SQLiteStore.ListNodeAttachments(ctx, id)
}
func (s *adoptionTestCatalog) ReattachOnResume(ctx context.Context, spec volumes.ReattachSpec, now time.Time) (volumes.Volume, volumes.Attachment, error) {
	v, lease, err := s.SQLiteStore.ReattachOnResume(ctx, spec, now)
	if s.reattaches.Add(1) == 2 && s.loseSecond.Load() && err == nil {
		s.offline.Store(true)
		return volumes.Volume{}, volumes.Attachment{}, errors.New("lost reattach acknowledgement")
	}
	return v, lease, err
}

type adoptionFixture struct {
	*harness
	backend       *adoptionTestEngine
	catalog       *adoptionTestCatalog
	objects       *fenceRecordingObjects
	manager       *volumes.Manager
	req           CreateRequest
	receipt, free checkpointstore.Receipt
	refs          []checkpointstore.WorkspaceVolumeRef
	tokens        map[string]uint64
}

func newAdoptionFixture(t *testing.T, drift bool) *adoptionFixture {
	t.Helper()
	ctx := t.Context()
	f := &adoptionFixture{tokens: make(map[string]uint64)}
	s3 := checkpointS3(t)
	source, model := checkpointHarness(t, s3, "source-node")
	instance, snapshot, free := capturePublished(t, source)
	f.free = free
	target, backend := checkpointHarness(t, s3, "target-node")
	f.harness = target
	f.req = target.request()
	f.req.OperationID = f.req.ID
	f.req.AdoptCheckpointPin, f.req.AdoptVolumeLeases = true, true
	f.manager, _, f.objects = fenceTestObjectVolumes(t, func(c *volumes.SQLiteStore) volumes.Store {
		f.catalog = &adoptionTestCatalog{SQLiteStore: c}
		return f.catalog
	}, "work", "assets")
	f.refs = []checkpointstore.WorkspaceVolumeRef{{Slot: 1, VolumeID: "work", MountPath: "/workspace"}, {Slot: 5, VolumeID: "assets", MountPath: "/mnt/assets", ReadOnly: true}}
	for n := range f.refs {
		ref := &f.refs[n]
		_, lease, err := f.manager.Attach(ctx, volumes.AttachSpec{VolumeID: ref.VolumeID, MountPath: ref.MountPath, ReadOnly: ref.ReadOnly, SandboxID: instance.ID, NodeID: source.cfg.ID})
		mustOK(t, err)
		_, _, err = f.manager.PrepareSuspend(ctx, ref.VolumeID, instance.ID, lease.FenceToken)
		mustOK(t, err)
		head, _, err := f.manager.ReadCommittedHead(ctx, ref.VolumeID, instance.ID, source.cfg.ID, lease.FenceToken)
		mustOK(t, err)
		ref.ManifestKey, ref.ManifestSHA256 = head.ManifestKey, head.ManifestSHA256
		ref.ImageSHA256, ref.SizeBytes = head.ImageSHA256, head.SizeBytes
	}
	if drift {
		f.refs[1].ImageSHA256 = strings.Repeat("0", 64)
	}
	captured, err := source.agent.capturedCheckpoint(snapshot.ID)
	mustOK(t, err)
	captured.Spec.WorkspaceLeases = checkpointstore.WorkspaceLeased
	captured.Spec.WorkspaceVolumes = f.refs
	path := filepath.Join(t.TempDir(), "archive")
	mustOK(t, model.ExportCheckpoint(ctx, snapshot, captured.Evidence, path))
	f.receipt, err = source.agent.checkpoints.Publish(ctx, "cp-relocatable", path, captured.Spec)
	mustOK(t, err)
	moved, err := f.manager.RelocateSuspendedAttachments(ctx, instance.ID, source.cfg.ID, f.req.ID, target.cfg.ID, volumes.MaxLeaseTTL)
	mustOK(t, err)
	for _, lease := range moved {
		f.tokens[lease.VolumeID] = lease.FenceToken
	}
	mustOK(t, source.agent.checkpoints.PutPin(ctx, checkpointstore.Pin{Version: 1, CheckpointID: f.receipt.ID, ManifestSHA256: f.receipt.ManifestSHA256, SandboxID: f.req.ID, NodeID: target.cfg.ID, PinnedAt: time.Now().UTC(), AdoptedFrom: instance.ID}))
	f.backend = &adoptionTestEngine{checkpointModel: backend, slots: 6}
	target.cfg.Volumes = &VolumeNodeConfig{Manager: f.manager}
	// A restart here must not treat the new PG inventory as an ordinary
	// boot set or lose sparse slot numbers when adoption starts later.
	restartCheckpointHarness(t, target, f.backend)
	return f
}

func (f *adoptionFixture) checkAborted(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	for _, ref := range f.refs {
		lease, err := f.catalog.SQLiteStore.GetAttachment(ctx, ref.VolumeID, f.req.ID)
		mustOK(t, err)
		if lease.State != volumes.AttachmentStateSuspendedBound || lease.FenceToken != f.tokens[ref.VolumeID] || lease.NodeID != f.cfg.ID {
			t.Fatalf("abort released or changed lease: %+v", lease)
		}
	}
	var retained bool
	mustOK(t, f.agent.journal.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM authority WHERE key IN (?,?))`, "volume-slots:"+f.req.ID, checkpointPinKey+f.req.ID).Scan(&retained))
	pinned, err := f.agent.checkpoints.HasPin(ctx, f.receipt.ID, f.req.ID)
	mustOK(t, err)
	if retained || !pinned {
		t.Fatal("pre-ready cleanup kept local intent or deleted controller pin")
	}
	if files, err := os.ReadDir(f.agent.volumeStageDir(f.req.ID)); !errors.Is(err, os.ErrNotExist) && (err != nil || len(files) != 0) {
		t.Fatalf("working images survived abort: %v %v", files, err)
	}
	_, err = f.client.RestoreCheckpoint(ctx, f.receipt, f.req)
	var failure *Error
	if !errors.As(err, &failure) || !failure.Cleaned || failure.Pending || !failure.VolumesAbortedSuspended || !failure.AuthenticatedDisposition() {
		t.Fatalf("lost durable rollback proof on replay: %#v", err)
	}
}

func TestVolumeAdoptionPreflightAndReadyCustody(t *testing.T) {
	ctx := t.Context()
	f := newAdoptionFixture(t, false)
	info, err := f.client.Info(ctx)
	mustOK(t, err)
	if !info.SupportsRelocatableVolumes {
		t.Fatal("object receiver omitted relocation capability")
	}
	checkRefusal := func(req CreateRequest, receipt checkpointstore.Receipt, code string) {
		t.Helper()
		_, err := f.client.RestoreCheckpoint(ctx, receipt, req)
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != code || !NotAccepted(err) {
			t.Fatalf("expected pre-admission %s, got %#v", code, err)
		}
	}
	checkRefusal(f.req, f.free, "invalid_request")
	req := f.req
	req.AdoptVolumeLeases = false
	checkRefusal(req, f.receipt, "checkpoint_incompatible")
	for _, fidelity := range []checkpointstore.RestoreFidelity{checkpointstore.FidelityMemory, checkpointstore.FidelityRootfs, checkpointstore.FidelityVolumesOnly} {
		req = f.req
		req.RestoreFidelity = fidelity
		checkRefusal(req, f.receipt, "checkpoint_incompatible")
	}
	req = f.req
	req.MinFidelity = checkpointstore.FidelityRootfs
	checkRefusal(req, f.receipt, "checkpoint_incompatible")
	f.backend.slots = 5
	checkRefusal(f.req, f.receipt, "checkpoint_incompatible")
	f.backend.slots = 6
	f.agent.mu.Lock()
	hold := VolumeAttachmentRequest{VolumeID: "assets"}
	f.agent.starts.holdVolume(hold)
	f.agent.mu.Unlock()
	_, err = f.client.RestoreCheckpoint(ctx, f.receipt, f.req)
	requirePending(t, err)
	f.agent.mu.Lock()
	f.agent.starts.releaseVolume(hold)
	f.agent.mu.Unlock()
	var count int
	mustOK(t, f.agent.journal.db.QueryRow(`SELECT COUNT(*) FROM checkpoint_imports`).Scan(&count))
	if count != 0 || f.backend.importAttempts != 0 || f.catalog.reattaches.Load() != 0 {
		t.Fatal("preflight crossed import or lease fence")
	}
	f.backend.observe = func(run context.Context, i core.Instance) {
		drives := worker.VolumeDrivesFromContext(run)
		if worker.VolumeMountModeFromContext(run) != worker.MountRequireExisting || len(drives) != 2 || drives[0].Slot != 1 || drives[1].Slot != 5 || !drives[1].ReadOnly {
			t.Errorf("wrong native adoption drives: %+v", drives)
		}
		positions, err := readVolumePositions(run, f.agent.journal.db, i.ID)
		if err != nil || !matchesAdoption(positions, f.refs, true) {
			t.Errorf("missing durable dispatch fence: %v", err)
		}
		var pin bool
		err = f.agent.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM authority WHERE key=?)", checkpointPinKey+i.ID).Scan(&pin)
		if err != nil || pin {
			t.Error("receiver took pin before ready")
		}
		f.agent.mu.Lock()
		defer f.agent.mu.Unlock()
		if !f.agent.starts.volumes["work"].writer || f.agent.starts.volumes["assets"].readers != 1 {
			t.Error("volume reservation ended before dispatch")
		}
	}
	i, err := f.client.RestoreCheckpoint(ctx, f.receipt, f.req)
	mustOK(t, err)
	if i.ID != f.req.ID || i.State != "running" {
		t.Fatalf("invalid ready receiver: %s", i.State)
	}
	positions, err := readVolumePositions(ctx, f.agent.journal.db, i.ID)
	mustOK(t, err)
	for _, ref := range f.refs {
		if p := positions[ref.VolumeID]; p.Adopted || p.DispatchAuthorized || p.CommittedManifestKey != "" || p.Slot != ref.Slot || p.FenceToken != f.tokens[ref.VolumeID] {
			t.Fatalf("ready did not settle intent: %+v", p)
		}
	}
	var artifact string
	mustOK(t, f.agent.journal.db.QueryRow(`SELECT id FROM checkpoint_imports WHERE target_sid=?`, i.ID).Scan(&artifact))
	if _, err := f.client.RestoreSandbox(ctx, artifact, f.request()); !NotAccepted(err) {
		t.Fatal("ordinary memory fork reused leased import")
	}
	restartCheckpointHarness(t, f.harness, f.backend)
	_, err = f.client.RestoreCheckpoint(ctx, f.receipt, f.req)
	mustOK(t, err)
	if f.backend.calls.Load() != 1 {
		t.Fatal("replayed a dispatched restore")
	}
	mustOK(t, f.client.Remove(ctx, i.ID))
	pinned, err := f.agent.checkpoints.HasPin(ctx, f.receipt.ID, i.ID)
	mustOK(t, err)
	if pinned {
		t.Fatal("ready replacement did not retire its pin")
	}
	leases, err := f.manager.ListNodeAttachments(ctx, f.cfg.ID)
	mustOK(t, err)
	if len(leases) != 0 {
		t.Fatalf("ready removal retained leases: %+v", leases)
	}
}

func TestVolumeAdoptionAbortAndPreReadyCleanup(t *testing.T) {
	for _, path := range []string{"clean-failure", "head-drift", "gc", "reboot", "self-fence", "cancel"} {
		t.Run(path, func(t *testing.T) {
			ctx := t.Context()
			f := newAdoptionFixture(t, path == "head-drift")
			before := f.objects.puts.Load()
			clean := path == "clean-failure" || path == "head-drift"
			f.backend.restoreErr = startupDisposition{clean: clean, started: true}
			if !clean {
				// Crash at dispatch: do not let the cancellation worker run
				// before the recovery owner chosen by this test.
				_, err := f.agent.journal.db.Exec(`CREATE TRIGGER stop_cancel BEFORE UPDATE OF phase ON bindings WHEN NEW.phase='cancelling' BEGIN SELECT RAISE(FAIL,'interrupted'); END`)
				mustOK(t, err)
			}
			_, err := f.client.RestoreCheckpoint(ctx, f.receipt, f.req)
			var failure *Error
			if !errors.As(err, &failure) || NotAccepted(err) || failure.Pending == clean || failure.VolumesAbortedSuspended != clean {
				t.Fatalf("incorrect disposition: %#v", err)
			}
			if path == "head-drift" && f.backend.calls.Load() != 0 {
				t.Fatal("stale head reached native restore")
			}
			if !clean {
				_, err := f.agent.journal.db.Exec(`DROP TRIGGER stop_cancel`)
				mustOK(t, err)
				positions, err := readVolumePositions(ctx, f.agent.journal.db, f.req.ID)
				mustOK(t, err)
				if !matchesAdoption(positions, f.refs, true) {
					t.Fatal("unknown outcome lost dispatch fence")
				}
				_, err = f.client.RestoreCheckpoint(ctx, f.receipt, f.req)
				requirePending(t, err)
				if f.backend.calls.Load() != 1 {
					t.Fatal("unknown native outcome redispatched")
				}
				files, err := os.ReadDir(f.agent.volumeStageDir(f.req.ID))
				mustOK(t, err)
				if len(files) != len(f.refs) {
					t.Fatal("unproven absence discarded a stage")
				}
				switch path {
				case "gc":
					f.agent.reapAbandonedStarting(ctx)
					setWallTime(f.agent, time.Now().Add(defaultAbandonedStartingGrace+time.Minute))
					if f.agent.reapAbandonedStarting(ctx) != 1 {
						t.Fatal("GC did not settle abandoned adoption")
					}
				case "reboot":
					f.cfg.BootIDReader = func() (string, error) { return "abcdef01-1234-4123-8123-123456789abc", nil }
					restartCheckpointHarness(t, f.harness, f.backend)
				case "self-fence":
					f.agent.selfFenceNode(ErrorCodeNodeIncarnationFenced)
				case "cancel":
					mustOK(t, f.client.Remove(ctx, f.req.ID))
				}
			}
			f.checkAborted(t)
			if f.objects.puts.Load() != before {
				t.Fatal("pre-ready abort published working data")
			}
		})
	}
}

func TestFenceConvergesAfterLateVolumeAdoption(t *testing.T) {
	f := newAdoptionFixture(t, false)
	ctx := t.Context()
	unrelated, err := f.agent.Create(ctx, f.request())
	mustOK(t, err)
	effect := newLateFenceEffect()
	before := f.objects.puts.Load()
	f.backend.observe = func(run context.Context, i core.Instance) {
		close(effect.entered)
		<-run.Done()
		close(effect.cancelled)
		<-effect.release // the first native kill has completed
		for _, ref := range f.refs {
			lease, err := f.catalog.SQLiteStore.GetAttachment(ctx, ref.VolumeID, i.ID)
			if err != nil || lease.State != volumes.AttachmentStateAttached || lease.FenceToken != f.tokens[ref.VolumeID] {
				t.Errorf("fence released %s before the dispatched start settled: %+v, %v", ref.VolumeID, lease, err)
			}
		}
		// The checkpoint model now launches despite cancellation. The
		// second native pass must stop it before settling the handoff.
	}
	result := make(chan error, 1)
	go func() {
		_, err := f.agent.RestoreCheckpoint(ctx, f.receipt, f.req)
		result <- err
	}()
	verifyConvergedFence(t, f.harness, effect, result, core.Instance{ID: f.req.ID}, unrelated)
	f.checkAborted(t)
	if f.backend.restores != 1 || f.objects.puts.Load() != before {
		t.Fatal("expected one late native start and no fenced publication")
	}
}

func TestVolumeAdoptionRestartBeforeDispatchAndReady(t *testing.T) {
	for _, cut := range []string{"reattach", "ready"} {
		t.Run(cut, func(t *testing.T) {
			ctx := t.Context()
			f := newAdoptionFixture(t, false)
			phase := "ready"
			if cut == "reattach" {
				phase = "cancelling"
				f.catalog.loseSecond.Store(true)
			}
			_, err := f.agent.journal.db.Exec(`CREATE TRIGGER interrupt_adoption BEFORE UPDATE OF phase ON bindings WHEN NEW.kind='instance' AND NEW.phase='` + phase + `' BEGIN SELECT RAISE(FAIL,'crash'); END`)
			mustOK(t, err)
			_, err = f.client.RestoreCheckpoint(ctx, f.receipt, f.req)
			requirePending(t, err)
			_, err = f.agent.journal.db.Exec(`DROP TRIGGER interrupt_adoption`)
			mustOK(t, err)
			positions, err := readVolumePositions(ctx, f.agent.journal.db, f.req.ID)
			mustOK(t, err)
			if !matchesAdoption(positions, f.refs, cut == "ready") {
				t.Fatalf("incorrect interrupted intent: %+v", positions)
			}
			f.catalog.offline.Store(false)
			restartCheckpointHarness(t, f.harness, f.backend)
			i, err := f.client.RestoreCheckpoint(ctx, f.receipt, f.req)
			mustOK(t, err)
			if i.State != "running" || f.backend.calls.Load() != 1 || f.catalog.reattaches.Load() != 2 {
				t.Fatal("recovery duplicated native execution or lease mutation")
			}
			var pin bool
			mustOK(t, f.agent.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM authority WHERE key=?)", checkpointPinKey+i.ID).Scan(&pin))
			if !pin {
				t.Fatal("recovered ready commit lacks pin custody")
			}
			mustOK(t, f.client.Remove(ctx, i.ID))
		})
	}
}

func TestAdoptionDiskQuotaReservation(t *testing.T) {
	ctx := t.Context()
	service, model, resources, _ := openDiskCheckpointTestAgent(t, t.TempDir(), 1<<20)
	manager, _, _ := fenceTestObjectVolumes(t, nil, "work")
	a := &Agent{cfg: service.cfg, checkpoints: service.checkpoints, resources: resources, volumeMgr: manager, engine: &adoptionTestEngine{checkpointModel: model, slots: 4}}
	refs := []checkpointstore.WorkspaceVolumeRef{{Slot: 2, VolumeID: "work", SizeBytes: 2 << 30}}
	_, _, refusal := a.reserveAdoption(ctx, "target", a.cfg.TemplateID, refs)
	if refusal.Code != "node_capacity" {
		t.Fatalf("oversized adoption: %s", refusal.Code)
	}
	refs[0].SizeBytes = 3 << 20
	_, release, failure := a.reserveAdoption(ctx, "target", a.cfg.TemplateID, refs)
	if failure.Code != "" {
		t.Fatalf("retry after refused reservation: %s", failure.Code)
	}
	keys, err := resources.ListCacheKeys(a.cfg.Worker.Home, volumeQuotaPrefix)
	mustOK(t, err)
	if len(keys) != 1 {
		t.Fatal("no durable image reservation")
	}
	release()
	keys, err = resources.ListCacheKeys(a.cfg.Worker.Home, volumeQuotaPrefix)
	mustOK(t, err)
	if len(keys) != 0 {
		t.Fatal("failed preflight leaked image reservation")
	}
}
