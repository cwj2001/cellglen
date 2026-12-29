package worker

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func TestCheckpointImportCrashSettlement(t *testing.T) {
	for _, boundary := range []string{"pre-mkdir", "pre-descriptor", "torn-descriptor", "mismatched-descriptor", "pre-pin", "post-pin-pre-rename", "post-rename", "orphan"} {
		t.Run(boundary, func(t *testing.T) {
			ctx := t.Context()
			f, snapshot := fcCheckpointFixture(t)
			home := f.Config().Home
			n, _ := openDiskNumeric(t, filepath.Join(home, "resources"), testDiskConfig(home), testDiskFrame(), Guaranteed)
			f.w.resources = n
			store, err := templatebuild.OpenBaseStore(t.TempDir())
			fcMust(t, err)
			f.BaseStore = store
			base := filepath.Join(t.TempDir(), "base.ext4")
			fcMust(t, os.WriteFile(base, make([]byte, 4096), 0600))
			image, err := store.AcquireBase(ctx, base)
			fcMust(t, err)
			const id = "p-crashed"
			stage := f.importStaging(id)
			original := filepath.Join(home, "snapshots", snapshot.ID)
			final := filepath.Join(home, "snapshots", id)
			d, _, err := readFCDescriptor(original)
			fcMust(t, err)
			d.BaseImageSHA256 = image.ID
			encoded, err := json.Marshal(d)
			fcMust(t, err)
			graph := fcCheckpointGraph(fcEvidence(encoded, "", checkpointstore.RuntimeIdentity{}), time.Unix(0, 0))
			fence, err := NewCheckpointImportFence(id, n.Identity(), home, strings.Repeat("a", 64), graph)
			fcMust(t, err)
			_, err = n.ReserveCache(ctx, "snapshot:"+id, DiskCacheSnapshot, home, 1<<20, 6)
			fcMust(t, err)
			switch boundary {
			case "pre-mkdir":
			case "pre-descriptor":
				fcMust(t, os.Mkdir(stage, 0700))
				fcMust(t, os.WriteFile(filepath.Join(stage, "rootfs.ext4"), []byte("partial"), 0600))
			case "torn-descriptor", "mismatched-descriptor":
				fcMust(t, os.Rename(original, stage))
				fcMust(t, os.Remove(filepath.Join(stage, "complete")))
				// The original valid descriptor lacks the reserved base image.
				if boundary == "torn-descriptor" {
					fcMust(t, os.Truncate(filepath.Join(stage, fcDescriptorName), 7))
				}
			default:
				fcMust(t, os.Rename(original, stage))
				fcMust(t, os.WriteFile(filepath.Join(stage, fcDescriptorName), encoded, 0600))
				if boundary != "pre-pin" {
					fcMust(t, f.pinSnapshotBase(image.ID, id))
				}
				if boundary == "post-rename" {
					fcMust(t, os.Rename(stage, final))
				}
			}
			// Reconstruct the engine with no in-memory operation or claim.
			f = &Firecracker{w: f.w, validatedTemplate: f.validatedTemplate, template: f.template, BaseStore: store}
			if boundary == "post-pin-pre-rename" {
				f.BaseStore = nil
				if f.SettleCheckpointImportStaging(ctx, id, fence, graph) == nil {
					t.Fatal("lost base store falsely settled the import")
				}
				got, _, err := readFCDescriptor(stage)
				fcMust(t, err)
				if got.BaseImageSHA256 != image.ID || n.Status().CommittedCacheBytes == 0 {
					t.Fatal("failed unpin lost its descriptor or reservation")
				}
				f.BaseStore = store
			}
			if boundary == "orphan" {
				active := f.importStaging("p-active")
				fcMust(t, os.Mkdir(active, 0700))
				fcMust(t, f.SweepOrphanedCheckpointImports(ctx, func(candidate string) (bool, error) { return candidate == "p-active", nil }))
				_, err = os.Lstat(active)
				fcMust(t, err)
			} else {
				fcMust(t, f.SettleCheckpointImportStaging(ctx, id, fence, graph))
			}
			fcMust(t, f.ProveCheckpointImportSettled(ctx, fence, graph))
			if boundary == "post-rename" {
				fcMust(t, f.ProveCheckpointGraph(ctx, id, graph))
				removed, err := store.GCUnreferencedBases(ctx)
				fcMust(t, err)
				if len(removed) != 0 || n.Status().CommittedCacheBytes == 0 {
					t.Fatal("settlement released a published graph's pin or charge")
				}
				fcMust(t, f.RemoveCheckpointGraph(ctx, id, graph))
			}
			fcMust(t, f.ProveCheckpointGraphAbsent(ctx, id))
			removed, err := store.GCUnreferencedBases(ctx)
			fcMust(t, err)
			if len(removed) != 1 || removed[0] != image.ID || n.Status().CommittedCacheBytes != 0 {
				t.Fatalf("unpublished import still owns base or quota: GC=%v bytes=%d", removed, n.Status().CommittedCacheBytes)
			}
		})
	}
}

func TestCheckpointArtifactOperationsExcludeOnlySameID(t *testing.T) {
	ctx := t.Context()
	f, snap := fcCheckpointFixture(t)
	evidence, archive := fcExport(t, f, snap)
	graph := fcCheckpointGraph(evidence, time.Unix(0, 0))
	sha, err := fileSHA256Hex(archive)
	fcMust(t, err)
	const id = "p-contended"
	fence, err := NewCheckpointImportFence(id, f.w.resources.Identity(), f.Config().Home, sha, graph)
	fcMust(t, err)
	other, err := NewCheckpointImportFence("p-independent", fence.PoolUUID, fence.NativeHome, sha, graph)
	fcMust(t, err)
	for _, op := range []string{"import", "settle", "remove"} {
		release, ok := f.tryAcquireArtifactOp(id, op)
		if !ok {
			t.Fatal("previous operation did not relinquish custody")
		}
		if !errors.Is(f.ImportCheckpoint(ctx, nil, id, graph, fence), errArtifactBusy) ||
			!errors.Is(f.SettleCheckpointImportStaging(ctx, id, fence, graph), errArtifactBusy) ||
			!errors.Is(f.RemoveCheckpointGraph(ctx, id, graph), errArtifactBusy) ||
			!errors.Is(f.ProveCheckpointImportSettled(ctx, fence, graph), errArtifactBusy) {
			t.Fatalf("overlapped a live %s operation", op)
		}
		fcMust(t, f.SettleCheckpointImportStaging(ctx, other.ArtifactID, other, graph))
		release()
	}
	stage := f.importStaging(id)
	fcMust(t, os.Mkdir(stage, 0700))
	sentinel := filepath.Join(stage, "rootfs.ext4")
	fcMust(t, os.WriteFile(sentinel, []byte("prior owner"), 0600))
	file, err := os.Open(archive)
	fcMust(t, err)
	defer file.Close()
	changed := graph
	changed.CapturedAt = time.Unix(1, 0)
	if f.ImportCheckpoint(ctx, file, id, graph, fence) == nil || f.SettleCheckpointImportStaging(ctx, id, other, graph) == nil ||
		f.SettleCheckpointImportStaging(ctx, id, fence, changed) == nil || f.SettleCheckpointImportStaging(ctx, id, CheckpointImportFence{}, graph) == nil {
		t.Fatal("preexisting staging was not fenced")
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "prior owner" {
		t.Fatalf("foreign staging changed: %q %v", got, err)
	}
	fcMust(t, os.Rename(stage, stage+"-saved"))
	fcMust(t, os.Symlink(stage+"-saved", stage))
	if f.SettleCheckpointImportStaging(ctx, id, fence, graph) == nil {
		t.Fatal("symlink treated as private staging")
	}
	_, err = os.Stat(sentinel)
	fcMust(t, err)
}
