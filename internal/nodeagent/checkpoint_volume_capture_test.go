package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

type volumeCaptureEngine struct {
	*remoteSuspensionEngine
	pauseDrives     []worker.FCVolumeDrive
	syncOK          bool
	losePauseResult bool
	blockRemove     bool
	proofAfterEnd   bool
	onCaptureProof  func(core.Snapshot)
}

func (*volumeCaptureEngine) SupportsVolumeDrives(string, int, bool) bool { return true }

func (*volumeCaptureEngine) BackingStillReferenced(context.Context, string, string, string) (bool, error) {
	return false, nil
}

func (e *volumeCaptureEngine) PauseResidentPortable(ctx context.Context, i core.Instance, intent worker.SuspensionIntent) error {
	e.pauseDrives = worker.VolumeDrivesFromContext(ctx)
	if err := e.remoteSuspensionEngine.PauseResidentPortable(ctx, i, intent); err != nil {
		return err
	}
	if e.losePauseResult {
		e.losePauseResult = false
		return disposition{}
	}
	return nil
}

func (e *volumeCaptureEngine) ResidentVolumesSynced(i core.Instance) bool {
	return e.syncOK && len(e.pauseDrives) != 0 && e.ProveResidentPaused(context.Background(), i) == nil
}

func (e *volumeCaptureEngine) ProveSuspendedCheckpoint(ctx context.Context, i core.Instance, s core.Snapshot, intent worker.SuspensionIntent) (worker.CheckpointCapture, error) {
	if e.proofAfterEnd && intent.Origin != "hibernated" {
		return worker.CheckpointCapture{}, worker.ErrSuspensionPortableUnavailable
	}
	proof, err := e.remoteSuspensionEngine.ProveSuspendedCheckpoint(ctx, i, s, intent)
	if err == nil && e.onCaptureProof != nil {
		e.onCaptureProof(s)
	}
	return proof, err
}

func (e *volumeCaptureEngine) Remove(ctx context.Context, i core.Instance) error {
	if e.blockRemove {
		return errors.New("native resident has not yet ended")
	}
	return e.remoteSuspensionEngine.Remove(ctx, i)
}

func startVolumeCapture(t *testing.T, object bool) (*harness, *volumeCaptureEngine, core.Instance) {
	t.Helper()
	ctx := t.Context()
	h, base := autoPauseHarness(t, 12000, 12015)
	s3 := checkpointS3(t)
	h.cfg.CheckpointStore = &s3.config
	var manager *volumes.Manager
	if object {
		manager, _, _ = fenceTestObjectVolumes(t, nil, "work", "cache")
	} else {
		manager, _ = openTestVolumeManager(t, t.TempDir(), nil)
		for _, id := range []string{"work", "cache"} {
			_, err := manager.Create(ctx, volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
			mustOK(t, err)
		}
	}
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	model := newCheckpointModel(h.engine)
	model.poolUUID = h.resources.Identity()
	e := &volumeCaptureEngine{
		remoteSuspensionEngine: &remoteSuspensionEngine{
			suspensionStateEngine: base, checkpointBackend: model, model: model,
			portable: make(map[string]string), restoreIntents: make(map[string]worker.SuspensionIntent),
		},
		syncOK: true,
	}
	service := startRemoteSuspensionHarness(t, h, e, true)
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work", MountPath: "/data/work"}, {VolumeID: "cache", MountPath: "/mnt/cache", ReadOnly: true}}
	i, err := service.Create(ctx, q)
	mustOK(t, err)
	return h, e, i
}

func requireCapturedVolumeState(t *testing.T, a *Agent, snapshotID, state string) capturedCheckpoint {
	t.Helper()
	c, err := a.capturedCheckpoint(snapshotID)
	mustOK(t, err)
	if c.VolumeState != state || c.Spec.WorkspaceLeases != checkpointstore.WorkspaceLeased || len(c.ExpectedVolumes) != 2 {
		t.Fatalf("capture does not retain its original two volume bindings: state=%q leases=%q inventory=%+v", c.VolumeState, c.Spec.WorkspaceLeases, c.ExpectedVolumes)
	}
	return c
}

func requireCommittedSlotPins(t *testing.T, a *Agent, id string, want bool) {
	t.Helper()
	positions, err := readVolumePositions(t.Context(), a.journal.db, id)
	mustOK(t, err)
	if len(positions) != 2 {
		t.Fatalf("unexpected volume-slot custody: %+v", positions)
	}
	for _, p := range positions {
		if (p.CommittedManifestKey != "") != want || (p.CommittedManifestSHA256 != "") != want {
			t.Fatalf("durable committed pin present=%t, expected %t: %+v", p.CommittedManifestKey != "", want, p)
		}
	}
}

func TestSuspendedVolumeCaptureFinalizesAndClearsPinsOnlyAfterProvenResume(t *testing.T) {
	for _, level := range []string{"hibernate", "remote"} {
		t.Run(level, func(t *testing.T) {
			ctx := t.Context()
			h, e, i := startVolumeCapture(t, true)
			a := h.agent
			e.losePauseResult, e.blockRemove = true, true
			_, err := a.Suspend(ctx, i.ID, level, "suspend")
			requirePending(t, err)
			r, err := a.suspension(i.ID)
			mustOK(t, err)
			if r.Stage != "pause-intent" || r.VolumesSynced {
				t.Fatalf("lost pause ACK projected a completion: %+v", r)
			}
			_, err = a.Suspend(ctx, i.ID, level, "suspend")
			requirePending(t, err)
			r, err = a.suspension(i.ID)
			mustOK(t, err)
			if r.Stage != "remove-intent" || !r.VolumesSynced || e.pauseCalls != 1 || len(e.pauseDrives) != 2 || !e.pauseDrives[1].ReadOnly {
				t.Fatalf("replay lost or repeated the worker's frozen drive cut: stage=%q synced=%t calls=%d drives=%+v", r.Stage, r.VolumesSynced, e.pauseCalls, e.pauseDrives)
			}
			pending := requireCapturedVolumeState(t, a, r.SnapshotID, captureVolumesPending)
			pub := command{Operation: "checkpointPublish", ID: r.SnapshotID, Key: "publish:premature"}
			if out := a.publishCheckpoint(ctx, pub, e); out.Code != "checkpoint_not_finalized" || out.Checkpoint != nil {
				t.Fatalf("published a pending capture: %+v", out)
			}
			var count int
			mustOK(t, a.journal.db.QueryRow("SELECT COUNT(*) FROM checkpoint_publications").Scan(&count))
			if count != 0 || e.model.exports != 0 {
				t.Fatal("publication crossed admission or export before finalization")
			}

			e.blockRemove = false
			_, err = a.Suspend(ctx, i.ID, level, "suspend")
			mustOK(t, err)
			final := requireCapturedVolumeState(t, a, r.SnapshotID, captureVolumesFinal)
			if !slices.Equal(final.ExpectedVolumes, pending.ExpectedVolumes) || len(final.Spec.WorkspaceVolumes) != 2 {
				t.Fatalf("finalization changed the frozen inventory: %+v", final)
			}
			for n, ref := range final.Spec.WorkspaceVolumes {
				v := final.ExpectedVolumes[n]
				head, _, err := h.cfg.Volumes.Manager.ReadCommittedHead(ctx, v.VolumeID, i.ID, a.cfg.ID, v.FenceToken)
				mustOK(t, err)
				if !v.matchesRef(ref) || ref.ManifestKey != head.ManifestKey || ref.ManifestSHA256 != head.ManifestSHA256 || ref.ImageSHA256 != head.ImageSHA256 || ref.SizeBytes != head.SizeBytes {
					t.Fatalf("capture is not pinned to its suspended object head: %+v (head %+v)", ref, head)
				}
			}
			requireCommittedSlotPins(t, a, i.ID, true)

			e.runningProofFault = func(core.Instance) error { return errors.New("native Running not proved") }
			_, err = a.Resume(ctx, i.ID, "resume")
			requirePending(t, err)
			requireCommittedSlotPins(t, a, i.ID, true)
			if e.restores != 1 {
				t.Fatalf("expected one native restore, got %d", e.restores)
			}
			e.runningProofFault = nil
			_, err = a.journal.db.Exec(`CREATE TRIGGER block_resume_pin_clear BEFORE INSERT ON authority
				WHEN NEW.key GLOB 'volume-slots:*' AND instr(CAST(NEW.value AS TEXT), 'committedManifestKey')=0
				BEGIN SELECT RAISE(ABORT,'pin clear unavailable'); END`)
			mustOK(t, err)
			_, err = a.Resume(ctx, i.ID, "resume")
			requirePending(t, err)
			requireCommittedSlotPins(t, a, i.ID, true)
			_, err = a.journal.db.Exec("DROP TRIGGER block_resume_pin_clear")
			mustOK(t, err)
			running, err := a.Resume(ctx, i.ID, "resume")
			mustOK(t, err)
			if running.State != "running" || e.restores != 1 {
				t.Fatalf("pin clear replay reran restore or did not finish running: state=%q restores=%d", running.State, e.restores)
			}
			requireCommittedSlotPins(t, a, i.ID, false)
		})
	}
}

func TestRemovePublishesResumedVolumeWhenPinClearFails(t *testing.T) {
	ctx := t.Context()
	h, e, i := startVolumeCapture(t, true)
	a, manager := h.agent, h.cfg.Volumes.Manager
	set, unlock := a.lockVolumes(i.ID)
	drive := set.drives()[0]
	unlock()
	writeVolumeMarker(t, drive.HostPath, "before resume")

	_, err := a.Suspend(ctx, i.ID, "hibernate", "suspend")
	mustOK(t, err)
	source, _, err := manager.ReadCommittedHead(ctx, drive.VolumeID, i.ID, a.cfg.ID, drive.FenceToken)
	mustOK(t, err)
	_, err = a.journal.db.Exec(`CREATE TRIGGER block_resume_pin_clear BEFORE INSERT ON authority
		WHEN NEW.key GLOB 'volume-slots:*'
			AND json_extract(CAST(NEW.value AS TEXT), '$.work.detached') IS NULL
			AND json_extract(CAST(NEW.value AS TEXT), '$.work.committedManifestKey') IS NULL
		BEGIN SELECT RAISE(ABORT,'pin clear unavailable'); END;
		CREATE TRIGGER reject_overlapping_volume_refs BEFORE INSERT ON authority
		WHEN NEW.key GLOB 'volume-slots:*'
			AND json_extract(CAST(NEW.value AS TEXT), '$.work.pendingManifestKey') IS NOT NULL
			AND json_extract(CAST(NEW.value AS TEXT), '$.work.committedManifestKey') IS NOT NULL
		BEGIN SELECT RAISE(ABORT,'pending publication must replace the source pin'); END`)
	mustOK(t, err)
	_, err = a.Resume(ctx, i.ID, "resume")
	requirePending(t, err)
	r, err := a.suspension(i.ID)
	mustOK(t, err)
	if r.Stage != "restored" || e.restores != 1 {
		t.Fatalf("resume did not reach pin clear after native restore: stage=%q restores=%d", r.Stage, e.restores)
	}
	requireCommittedSlotPins(t, a, i.ID, true)
	checkVolumeMarker(t, drive.HostPath, "before resume")
	writeVolumeMarker(t, drive.HostPath, "writes after resume")

	mustOK(t, a.Remove(ctx, i.ID))
	_, reader, err := manager.Attach(ctx, volumes.AttachSpec{VolumeID: drive.VolumeID, SandboxID: "reader", NodeID: a.cfg.ID, ReadOnly: true})
	mustOK(t, err)
	latest, _, err := manager.ReadCommittedHead(ctx, drive.VolumeID, reader.SandboxID, a.cfg.ID, reader.FenceToken)
	mustOK(t, err)
	if latest.Generation != source.Generation+1 || latest.ManifestKey == source.ManifestKey {
		t.Fatalf("removed volume did not advance from restored generation: source=%+v latest=%+v", source, latest)
	}
	stage, err := manager.Stage(ctx, drive.VolumeID, reader.FenceToken, t.TempDir())
	mustOK(t, err)
	checkVolumeMarker(t, stage.HostPath, "writes after resume")
	mustOK(t, manager.DiscardStage(ctx, stage))
	_, err = manager.Detach(ctx, drive.VolumeID, reader.SandboxID, reader.FenceToken)
	mustOK(t, err)
}

func TestHibernatedVolumeDemotionFinalizesPreviouslyUnpublishedCapture(t *testing.T) {
	ctx := t.Context()
	h, e, i := startVolumeCapture(t, true)
	a := h.agent
	e.proofAfterEnd = true // Cannot record portable proof until the VM is gone.
	_, err := a.Suspend(ctx, i.ID, "hibernate", "hibernate-for-demotion")
	mustOK(t, err)
	local, err := a.suspension(i.ID)
	mustOK(t, err)
	if local.Stage != "hibernated" || !local.VolumesSynced {
		t.Fatalf("local hibernation lost the worker's frozen volume witness: %+v", local)
	}
	if _, err = a.capturedCheckpoint(local.SnapshotID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("fixture did not defer portable capture proof: %v", err)
	}
	mustOK(t, a.DemoteToTier3(ctx, i.ID))
	remote, err := a.suspension(i.ID)
	mustOK(t, err)
	if remote.Stage != "remote-hibernated" || !remote.VolumesSynced || remote.SnapshotID != local.SnapshotID || e.captures != 1 {
		t.Fatalf("demotion did not finalize this exact prior freeze: old=%+v new=%+v captures=%d", local, remote, e.captures)
	}
	capture := requireCapturedVolumeState(t, a, remote.SnapshotID, captureVolumesFinal)
	_, publication, phase, err := a.remotePublication(i, remote)
	mustOK(t, err)
	if phase != "done" || len(capture.Spec.WorkspaceVolumes) != 2 || !slices.Equal(capture.Spec.WorkspaceVolumes, publication.Captured.Spec.WorkspaceVolumes) {
		t.Fatalf("demotion published without matching finalized pins: phase=%q capture=%+v publication=%+v", phase, capture.Spec.WorkspaceVolumes, publication.Captured.Spec.WorkspaceVolumes)
	}
}

func TestSuspensionNeverCertifiesUnsyncedPausedLocalOrDisabledVolumeCuts(t *testing.T) {
	for _, cause := range []string{"unsynced", "paused", "local", "disabled"} {
		t.Run(cause, func(t *testing.T) {
			ctx := t.Context()
			h, e, i := startVolumeCapture(t, cause != "local")
			a := h.agent
			switch cause {
			case "unsynced":
				e.syncOK = false
			case "paused":
				_, err := a.Suspend(ctx, i.ID, "resident", "pause-only")
				mustOK(t, err)
				if !e.ResidentVolumesSynced(i) {
					t.Fatal("plain Pause did not produce a worker volume sync witness")
				}
			case "disabled":
				// Existing bindings keep their original manager; this node no
				// longer advertises the coordinated relocation capability.
				a.SetVolumeManager(nil)
			}
			_, err := a.Suspend(ctx, i.ID, "hibernate", "hibernate-not-relocatable")
			mustOK(t, err)
			r, err := a.suspension(i.ID)
			mustOK(t, err)
			c := requireCapturedVolumeState(t, a, r.SnapshotID, captureVolumesLocal)
			if r.VolumesSynced != (cause == "local" || cause == "disabled") || len(c.Spec.WorkspaceVolumes) != 0 {
				t.Fatalf("invalid sync or relocation claim: synced=%t refs=%+v", r.VolumesSynced, c.Spec.WorkspaceVolumes)
			}
		})
	}
}

func TestSuspensionCaptureDoesNotRetainInventoryAfterCancellation(t *testing.T) {
	t.Run("context", func(t *testing.T) {
		h, e, i := startVolumeCapture(t, true)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e.onCaptureProof = func(core.Snapshot) { cancel() }
		_, err := h.agent.Suspend(ctx, i.ID, "hibernate", "cancelled-capture")
		requirePending(t, err)
		r, err := h.agent.suspension(i.ID)
		mustOK(t, err)
		if _, err = h.agent.capturedCheckpoint(r.SnapshotID); r.Stage != "capture-intent" || !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("capture persisted after context cancellation: stage=%q error=%v", r.Stage, err)
		}
		mustOK(t, e.ProveResidentPaused(t.Context(), i))
	})
	t.Run("snapshot cancellation", func(t *testing.T) {
		ctx := t.Context()
		h, e, i := startVolumeCapture(t, true)
		a := h.agent
		e.onCaptureProof = func(s core.Snapshot) {
			a.mu.Lock()
			_, err := a.journal.db.Exec("INSERT INTO cancellations VALUES(?,'snapshot')", s.ID)
			a.mu.Unlock()
			mustOK(t, err)
		}
		_, err := a.Suspend(ctx, i.ID, "hibernate", "cancelled-capture")
		requirePending(t, err)
		r, err := a.suspension(i.ID)
		mustOK(t, err)
		if _, err = a.capturedCheckpoint(r.SnapshotID); r.Stage != "capture-intent" || !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("capture persisted despite a durable cancellation: stage=%q error=%v", r.Stage, err)
		}
		mustOK(t, e.ProveResidentPaused(ctx, i))
	})
}

func TestSuspendedVolumeFinalizationRejectsDriftCancellationAndExistingPublication(t *testing.T) {
	ctx := t.Context()
	h, e, i := startVolumeCapture(t, true)
	a := h.agent
	set, unlock := a.lockVolumes(i.ID)
	// Recovering an unordered sparse drive set must not renumber either slot.
	set.bindings[0].slot, set.bindings[1].slot = 1, 6
	slices.Reverse(set.bindings)
	unlock()
	e.blockRemove = true
	_, err := a.Suspend(ctx, i.ID, "hibernate", "drift")
	requirePending(t, err)
	r, err := a.suspension(i.ID)
	mustOK(t, err)
	pending := requireCapturedVolumeState(t, a, r.SnapshotID, captureVolumesPending)
	if pending.ExpectedVolumes[0].Slot != 1 || pending.ExpectedVolumes[1].Slot != 6 || !pending.ExpectedVolumes[1].ReadOnly {
		t.Fatalf("capture compacted, reordered, or lost a drive: %+v", pending.ExpectedVolumes)
	}
	e.blockRemove = false
	mustOK(t, e.Remove(ctx, i))
	mustOK(t, a.releaseSandboxVolumes(ctx, i.ID, true, false))

	set, unlock = a.lockVolumes(i.ID)
	original := slices.Clone(set.bindings)
	unlock()
	for name, mutate := range map[string]func(*sandboxVolumes){
		"missing":    func(s *sandboxVolumes) { s.bindings = s.bindings[:1] },
		"extra":      func(s *sandboxVolumes) { s.bindings = append(s.bindings, s.bindings[0]) },
		"duplicate":  func(s *sandboxVolumes) { s.bindings[1] = s.bindings[0] },
		"slot":       func(s *sandboxVolumes) { s.bindings[0].slot++ },
		"volume":     func(s *sandboxVolumes) { s.bindings[0].VolumeID = "wrong" },
		"mount":      func(s *sandboxVolumes) { s.bindings[0].MountPath = "/data/wrong" },
		"mode":       func(s *sandboxVolumes) { s.bindings[0].ReadOnly = !s.bindings[0].ReadOnly },
		"fence":      func(s *sandboxVolumes) { s.bindings[0].FenceToken++ },
		"not parked": func(s *sandboxVolumes) { s.bindings[0].State = volumes.AttachmentStateAttached },
		"pending":    func(s *sandboxVolumes) { s.bindings[0].pending.ManifestKey = "incomplete" },
		"missing pin": func(s *sandboxVolumes) {
			s.bindings[0].committed.ManifestSHA256 = ""
		},
		"wrong size": func(s *sandboxVolumes) { s.bindings[0].committed.SizeBytes *= 2 },
	} {
		t.Run(name, func(t *testing.T) {
			set, unlock := a.lockVolumes(i.ID)
			set.bindings = slices.Clone(original)
			mutate(set)
			unlock()
			if err := a.finalizeSuspendedCaptureVolumes(ctx, i.ID, r.SnapshotID); err == nil {
				t.Fatal("drift finalized a relocatable checkpoint")
			}
			requireCapturedVolumeState(t, a, r.SnapshotID, captureVolumesPending)
		})
	}
	set, unlock = a.lockVolumes(i.ID)
	set.bindings = original
	unlock()

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err = a.finalizeSuspendedCaptureVolumes(cancelled, i.ID, r.SnapshotID); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled finalization: %v", err)
	}
	_, err = a.journal.db.Exec("INSERT INTO cancellations VALUES(?,'instance')", i.ID)
	mustOK(t, err)
	if err = a.finalizeSuspendedCaptureVolumes(ctx, i.ID, r.SnapshotID); err == nil {
		t.Fatal("durably cancelled SID finalized")
	}
	_, err = a.journal.db.Exec("DELETE FROM cancellations WHERE id=?", i.ID)
	mustOK(t, err)
	payload, err := json.Marshal(struct {
		SnapshotID string `json:"snapshotID"`
	}{r.SnapshotID})
	mustOK(t, err)
	_, err = a.journal.db.Exec("INSERT INTO checkpoint_publications VALUES('publish:existing','accepted','export',?)", payload)
	mustOK(t, err)
	if err = a.finalizeSuspendedCaptureVolumes(ctx, i.ID, r.SnapshotID); err == nil {
		t.Fatal("finalized after publication admission")
	}
	requireCapturedVolumeState(t, a, r.SnapshotID, captureVolumesPending)
	_, err = a.journal.db.Exec("DELETE FROM checkpoint_publications WHERE key='publish:existing'")
	mustOK(t, err)
	mustOK(t, a.finalizeSuspendedCaptureVolumes(ctx, i.ID, r.SnapshotID))
	final := requireCapturedVolumeState(t, a, r.SnapshotID, captureVolumesFinal)
	if !slices.Equal(final.ExpectedVolumes, pending.ExpectedVolumes) {
		t.Fatal("finalization rewrote the original lease inventory")
	}

	// Reproof under Agent.mu must use the immutable original pins without
	// waiting for the volume operation lock or observing a later lease.
	snapshot, valid := a.suspensionSnapshot(r, i)
	if !valid {
		t.Fatal("snapshot lost its original source identity")
	}
	set, unlock = a.lockVolumes(i.ID)
	set.bindings[0].FenceToken++
	type reproof struct {
		record capturedCheckpoint
		err    error
	}
	done := make(chan reproof, 1)
	go func() {
		a.mu.Lock()
		record, err := a.captureRecordContext(ctx, snapshot, &final.Evidence)
		a.mu.Unlock()
		done <- reproof{record, err}
	}()
	select {
	case got := <-done:
		unlock()
		mustOK(t, got.err)
		reproved := got.record
		if !slices.Equal(reproved.ExpectedVolumes, final.ExpectedVolumes) || !slices.Equal(reproved.Spec.WorkspaceVolumes, final.Spec.WorkspaceVolumes) || reproved.VolumeState != final.VolumeState || reproved.Spec.WorkspaceLeases != final.Spec.WorkspaceLeases {
			t.Fatalf("reproof lost the original inventory: %+v", reproved)
		}
	case <-time.After(2 * time.Second):
		unlock()
		<-done
		t.Fatal("reproof attempted to acquire the volume lock")
	}
	mustOK(t, a.finalizeSuspendedCaptureVolumes(ctx, i.ID, r.SnapshotID))

	good, err := json.Marshal(final)
	mustOK(t, err)
	for _, field := range []string{"volumeState", "expectedVolumes"} {
		var fields map[string]json.RawMessage
		mustOK(t, json.Unmarshal(good, &fields))
		fields[field] = json.RawMessage("null")
		bad, err := json.Marshal(fields)
		mustOK(t, err)
		if json.Unmarshal(bad, new(capturedCheckpoint)) == nil {
			t.Fatalf("null %s accepted in durable capture", field)
		}
	}
	mismatch := final
	mismatch.ExpectedVolumes = slices.Clone(final.ExpectedVolumes)
	mismatch.ExpectedVolumes[0].MountPath = "/data/wrong"
	bad, err := json.Marshal(mismatch)
	mustOK(t, err)
	_, err = a.journal.db.Exec("UPDATE checkpoint_captures SET payload=? WHERE id=?", bad, r.SnapshotID)
	mustOK(t, err)
	if _, err = a.captureRecordContext(ctx, snapshot, &final.Evidence); err == nil {
		t.Fatal("durable reproof accepted a pin that did not match the frozen inventory")
	}

	// A verified imported v3 spec retains the public pins but never receives
	// the source's local fence tokens. Missing inventory without that import
	// authority must not silently get the same exception.
	synthetic := final
	synthetic.VolumeState, synthetic.ExpectedVolumes = "", nil
	wire, err := json.Marshal(synthetic)
	mustOK(t, err)
	_, err = a.journal.db.Exec("UPDATE checkpoint_captures SET payload=? WHERE id=?", wire, r.SnapshotID)
	mustOK(t, err)
	if _, err = a.captureRecordContext(ctx, snapshot, &final.Evidence); err == nil {
		t.Fatal("local capture reproof accepted pins without their inventory")
	}
	imported, err := json.Marshal(struct {
		ID   string                   `json:"id"`
		Spec checkpointstore.ForkSpec `json:"spec"`
	}{r.SnapshotID, synthetic.Spec})
	mustOK(t, err)
	_, err = a.journal.db.Exec("INSERT INTO checkpoint_imports VALUES(?,?,?,'verified',?)", r.SnapshotID, "import-target", "digest", imported)
	mustOK(t, err)
	proof, err := a.captureRecordContext(ctx, snapshot, &final.Evidence)
	mustOK(t, err)
	if proof.VolumeState != "" || len(proof.ExpectedVolumes) != 0 || !slices.Equal(proof.Spec.WorkspaceVolumes, synthetic.Spec.WorkspaceVolumes) {
		t.Fatal("a verified imported v3 capture lost or invented source inventory")
	}
}

func TestSuspensionVolumeWitnessRejectsNullAndPausedOrigin(t *testing.T) {
	r := suspensionRecord{Key: "hibernate:sid:cut", Digest: strings.Repeat("e", 64), Stage: "captured", Origin: "ready", FreezeKey: "hibernate:sid:cut", SnapshotID: "snap", VolumesSynced: true}
	good, err := json.Marshal(r)
	mustOK(t, err)
	decoded, err := decodeSuspensionAuthority(good)
	mustOK(t, err)
	if !decoded.VolumesSynced {
		t.Fatal("durable authority lost the worker sync witness")
	}
	for _, bad := range [][]byte{
		bytes.Replace(good, []byte(`"volumesSynced":true`), []byte(`"volumesSynced":null`), 1),
		bytes.Replace(good, []byte(`"origin":"ready"`), []byte(`"origin":"paused"`), 1),
	} {
		if _, err := decodeSuspensionAuthority(bad); err == nil {
			t.Fatalf("invalid durable freeze witness accepted: %s", bad)
		}
	}
}
