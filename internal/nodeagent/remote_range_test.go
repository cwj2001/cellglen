package nodeagent

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

func publishRangeCompanion(t *testing.T, a *Agent, receipt checkpointstore.Receipt, corrupt bool) {
	t.Helper()
	desc, err := a.checkpoints.Inspect(t.Context(), receipt)
	mustOK(t, err)
	if corrupt {
		mustOK(t, a.checkpoints.PutRangeChunkObject(t.Context(), desc.ArchiveSHA256, make([]byte, checkpointstore.RangeChunkFooterSize)))
		return
	}
	dir := t.TempDir()
	mem, err := os.CreateTemp(dir, "ram-")
	mustOK(t, err)
	defer mem.Close()
	size := int64(desc.Runtime.MemoryMB) << 20
	mustOK(t, mem.Truncate(size))
	file, err := os.CreateTemp(dir, "range-")
	mustOK(t, err)
	defer file.Close()
	n, sum, err := checkpointstore.EncodeRangeChunkedToFile(t.Context(), mem, file, size, 1<<20, checkpointstore.EncodeRangeChunkOptions{Zstd: true, SparseZeros: true})
	mustOK(t, err)
	mustOK(t, a.checkpoints.PutRangeChunkFile(t.Context(), desc.ArchiveSHA256, file, n, sum))
}

type rangeCheckpointEngine struct {
	*checkpointModel
	reader *checkpointstore.RangeChunkReader
	take   bool
	pager  *worker.RangeChunkUFFDBacking
}

func (e *rangeCheckpointEngine) RestoreCheckpoint(ctx context.Context, i core.Instance, storage core.Storage, snapshot core.Snapshot, runtime checkpointstore.RuntimeIdentity) (core.LifecycleResult, error) {
	if e.take {
		e.reader = worker.TakeRemoteRangeReader(ctx)
		pager, err := worker.NewRangeChunkUFFDBacking(ctx, e.reader, nil, false)
		if err != nil {
			return core.LifecycleResult{}, err
		}
		e.pager = pager
	} else {
		e.reader = worker.RemoteRangeReaderFromContext(ctx)
	}
	return e.checkpointModel.RestoreCheckpoint(ctx, i, storage, snapshot, runtime)
}

func TestAgentRangeCheckpointRestoreAndLegacyFallback(t *testing.T) {
	for _, mode := range []string{"range", "disabled", "reload-pinned", "missing", "corrupt", "restore-error", "retained-error"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			store := checkpointS3(t)
			source, _ := checkpointHarness(t, store, "range-source")
			_, _, receipt := capturePublished(t, source)
			target, model := checkpointHarness(t, store, "range-target")
			target.stop()
			target.cfg.EnableRangeUFFDRestore = mode != "disabled"
			e := &rangeCheckpointEngine{checkpointModel: model, take: mode == "retained-error"}
			s := startRemoteSuspensionHarness(t, target, e, true)
			if mode == "reload-pinned" {
				next := target.cfg
				next.EnableRangeUFFDRestore = false
				mustOK(t, target.agent.ReloadEmbeddedPolicy(next))
			}
			if mode != "missing" {
				publishRangeCompanion(t, target.agent, receipt, mode == "corrupt")
			}
			switch mode {
			case "restore-error":
				e.restoreErr = startupDisposition{clean: true, stage: "retired lifecycle hooks"}
			case "retained-error":
				e.restoreErr = startupDisposition{started: true, stage: "vmm restore"}
			}
			i, err := s.RestoreCheckpoint(ctx, receipt, target.request())
			if mode == "retained-error" {
				if err == nil || e.pager == nil {
					t.Fatalf("expected ambiguous startup with pager custody: %v", err)
				}
				t.Cleanup(func() { mustOK(t, e.pager.Close()) })
				if _, err := e.reader.ReadChunk(ctx, 0); err != nil {
					t.Fatalf("ambiguous startup closed the active pager's range reader: %v", err)
				}
				mustOK(t, e.pager.Close())
			} else if mode == "restore-error" {
				if !errors.Is(err, worker.ErrRetiredCheckpointHooks) || e.reader == nil {
					t.Fatalf("range-backed restore lost the hook refusal: %v", err)
				}
			} else {
				mustOK(t, err)
				if (e.reader != nil) != (mode == "range" || mode == "reload-pinned") || i.State != "running" {
					t.Fatalf("range selection for %s: reader=%t state=%s", mode, e.reader != nil, i.State)
				}
				if e.reader != nil {
					chunk, err := e.reader.ReadChunk(ctx, 0)
					mustOK(t, err)
					if len(chunk) != 1<<20 {
						t.Fatal("range image not readable after startup")
					}
				}
				mustOK(t, s.Remove(ctx, i.ID))
			}
			if e.reader != nil {
				if _, err := e.reader.ReadChunk(ctx, 0); !errors.Is(err, os.ErrClosed) {
					t.Fatalf("range reader outlived VM: %v", err)
				}
			}
		})
	}
}

type rangeSuspensionEngine struct {
	*remoteSuspensionEngine
	reader *checkpointstore.RangeChunkReader
	drives []worker.FCVolumeDrive
}

func (*rangeSuspensionEngine) SupportsVolumeDrives(string, int, bool) bool { return true }

func (e *rangeSuspensionEngine) RestoreSuspendedCheckpoint(ctx context.Context, i core.Instance, s core.Storage, snap core.Snapshot, runtime checkpointstore.RuntimeIdentity, op worker.SuspensionIntent) error {
	e.reader = worker.RemoteRangeReaderFromContext(ctx)
	e.drives = worker.VolumeDrivesFromContext(ctx)
	return e.remoteSuspensionEngine.RestoreSuspendedCheckpoint(ctx, i, s, snap, runtime, op)
}

func TestAgentRemoteResumeBindsRangeAndVolumes(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, _ *remoteSuspensionStore, _ Service, local bool) {
		h.stop()
		h.cfg.EnableRangeUFFDRestore = true
		e := &rangeSuspensionEngine{remoteSuspensionEngine: base}
		s := startRemoteSuspensionHarness(t, h, e, local)
		store := installTestVolumes(t, h.agent, "remote")
		q := h.request()
		q.Volumes = []VolumeAttachmentRequest{{VolumeID: "remote", MountPath: "/mnt/durable"}}
		ctx := t.Context()
		i, err := s.Create(ctx, q)
		mustOK(t, err)
		_, err = s.(SuspensionService).Suspend(ctx, i.ID, "remote", "remote-sleep")
		mustOK(t, err)
		lease, err := store.GetAttachment(ctx, "remote", i.ID)
		mustOK(t, err)
		if lease.State != volumes.AttachmentStateSuspendedBound {
			t.Fatal("remote hibernation released the binding")
		}
		r, err := h.agent.suspension(i.ID)
		mustOK(t, err)
		if local {
			publishRangeCompanion(t, h.agent, r.Remote.Receipt, false)
		}
		resumed, err := s.(SuspensionService).Resume(ctx, i.ID, "remote-wake")
		mustOK(t, err)
		sameSuspensionIdentity(t, i, resumed, "running")
		if (e.reader != nil) != local || len(e.drives) != 1 || e.drives[0].FenceToken != lease.FenceToken || e.drives[0].MountPath != lease.MountPath {
			t.Fatal("remote resume lost range or volume context")
		}
		mustOK(t, s.Remove(ctx, i.ID))
		v, err := store.GetVolume(ctx, "remote")
		mustOK(t, err)
		if v.State != volumes.VolumeStateAvailable {
			t.Fatal("remote resume leaked volume")
		}
	})
}
