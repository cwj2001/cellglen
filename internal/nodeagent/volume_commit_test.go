package nodeagent

import (
	"errors"
	"os"
	"testing"

	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestSuspendedObjectVolumeCommitRestart(t *testing.T) {
	for _, cut := range []string{"before-head", "after-head", "missing-image"} {
		t.Run(cut, func(t *testing.T) {
			ctx := t.Context()
			manager, _, objects := fenceTestObjectVolumes(t, nil, "work")
			h, _ := autoPauseHarness(t, 13000, 13009)
			h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
			h.start()
			const id = "box"
			drives, err := h.agent.AttachSandboxVolumes(ctx, id, []VolumeAttachmentRequest{{VolumeID: "work"}})
			mustOK(t, err)
			drive := drives[0]
			writeVolumeMarker(t, drive.HostPath, "frozen bytes")
			if cut == "after-head" {
				_, err = h.agent.journal.db.Exec(`CREATE TRIGGER reject_commit BEFORE INSERT ON authority
					WHEN NEW.key='volume-slots:box' AND json_extract(CAST(NEW.value AS TEXT),'$.work.committedManifestKey') IS NOT NULL
					BEGIN SELECT RAISE(FAIL,'commit interrupted'); END`)
				mustOK(t, err)
				if err := h.agent.releaseSandboxVolumes(ctx, id, true, false); err == nil {
					t.Fatal("discarded before SQLite commit")
				}
				_, err = h.agent.journal.db.Exec(`DROP TRIGGER reject_commit`)
				mustOK(t, err)
			} else {
				set, unlock := h.agent.lockVolumes(id)
				b := &set.bindings[0]
				interrupted := errors.New("interrupted before CAS")
				_, err = manager.CommitStage(ctx, b.staged, func(pending volumes.ObjectManifestRef) error {
					b.pending = pending
					if err := h.agent.saveVolumeSlots(ctx, id, set); err != nil {
						return err
					}
					return interrupted
				})
				unlock()
				if !errors.Is(err, interrupted) {
					t.Fatal(err)
				}
			}
			positions, err := readVolumePositions(ctx, h.agent.journal.db, id)
			mustOK(t, err)
			pending := positions["work"]
			if pending.PendingManifestKey == "" || pending.PendingManifestSHA256 == "" || pending.CommittedManifestKey != "" {
				t.Fatalf("lost prepare record: %+v", pending)
			}
			checkVolumeMarker(t, drive.HostPath, "frozen bytes")
			h.stop()
			if cut == "missing-image" {
				mustOK(t, os.Remove(drive.HostPath))
				if a, err := New(h.cfg, h.engine, h.resources); err == nil {
					a.Close()
					t.Fatal("accepted missing working image with uncommitted head")
				}
				return
			}
			before := objects.puts.Load()
			h.start()
			mustOK(t, h.agent.releaseSandboxVolumes(ctx, id, true, false))
			positions, err = readVolumePositions(ctx, h.agent.journal.db, id)
			mustOK(t, err)
			committed := positions["work"]
			if committed.PendingManifestKey != "" || committed.CommittedManifestKey != pending.PendingManifestKey || committed.CommittedManifestSHA256 != pending.PendingManifestSHA256 || committed.CommittedSizeBytes != 1<<20 {
				t.Fatalf("wrong recovered head: %+v", committed)
			}
			if cut == "after-head" && objects.puts.Load() != before {
				t.Fatal("replayed an acknowledged generation")
			}
			if _, err := os.Stat(drive.HostPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("committed working image was not discarded")
			}
			run, err := h.agent.resumeVolumes(ctx, id)
			mustOK(t, err)
			checkVolumeMarker(t, worker.VolumeDrivesFromContext(run)[0].HostPath, "frozen bytes")
			mustOK(t, h.agent.releaseSandboxVolumes(ctx, id, true, true))
			positions, err = readVolumePositions(ctx, h.agent.journal.db, id)
			mustOK(t, err)
			if positions["work"] != committed {
				t.Fatal("failed continuation dropped pin")
			}
			// Advance S3 under the same token outside this node's journal.
			// Continuation must not silently stage the newer generation.
			_, lease, err := manager.ReattachOnResume(ctx, volumes.ReattachSpec{VolumeID: "work", SandboxID: id, NodeID: h.cfg.ID, PreserveFenceToken: true, FenceToken: drive.FenceToken})
			mustOK(t, err)
			stage, err := manager.Stage(ctx, "work", lease.FenceToken, t.TempDir())
			mustOK(t, err)
			writeVolumeMarker(t, stage.HostPath, "changed")
			mustOK(t, manager.SyncAndRelease(ctx, stage))
			_, _, err = manager.PrepareSuspend(ctx, "work", id, lease.FenceToken)
			mustOK(t, err)
			if _, err := h.agent.resumeVolumes(ctx, id); !errors.Is(err, volumes.ErrPreconditionFailed) {
				t.Fatalf("mutable resume accepted: %v", err)
			}
		})
	}
}
