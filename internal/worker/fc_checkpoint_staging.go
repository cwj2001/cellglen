package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"golang.org/x/sys/unix"
)

// SettleCheckpointImportStaging retires only an unpublished import matching
// the durable effect fence. A published graph and its charge belong to the
// separate graph proof/removal protocol, even if the import reply was lost.
func (f *Firecracker) SettleCheckpointImportStaging(ctx context.Context, snapshotID string, fence CheckpointImportFence, graph CheckpointGraph) error {
	if snapshotID != fence.ArtifactID {
		return errors.New("checkpoint import artifact changed")
	}
	if err := f.validateImportFence(fence, graph); err != nil {
		return err
	}
	parent, err := checkpointstore.OpenStagingRoot(filepath.Join(f.Config().Home, "snapshots"))
	if err != nil {
		return err
	}
	defer parent.Close()
	return f.settleImportStaging(ctx, parent, snapshotID, &graph.Members[0])
}

func (f *Firecracker) settleImportStaging(ctx context.Context, parent *os.File, id string, head *CheckpointMember) error {
	release, ok := f.tryAcquireArtifactOp(id, "settle")
	if !ok {
		return errArtifactBusy
	}
	defer release()
	if err := ctx.Err(); err != nil {
		return err
	}
	absent, err := f.discardImportStaging(parent, id, head)
	if err != nil {
		return errors.Join(err, f.w.resources.MarkCacheUnknown("snapshot:"+id, f.Config().Home, "checkpoint-import-unsettled"))
	}
	if absent {
		return f.w.resources.ConfirmCacheAbsent("snapshot:"+id, f.Config().Home)
	}
	return nil
}

// The caller holds artifact custody. A nil head is allowed only for the
// creator of the private directory or an exclusive startup orphan sweep.
func (f *Firecracker) discardImportStaging(parent *os.File, id string, head *CheckpointMember) (absent bool, err error) {
	var final unix.Stat_t
	statErr := unix.Fstatat(int(parent.Fd()), id, &final, unix.AT_SYMLINK_NOFOLLOW)
	if statErr == nil && final.Mode&unix.S_IFMT != unix.S_IFDIR || statErr != nil && !errors.Is(statErr, unix.ENOENT) {
		return false, errors.New("checkpoint publication custody unavailable")
	}
	stage, err := checkpointstore.OpenStagingDir(parent, ".import-"+id)
	if errors.Is(err, unix.ENOENT) {
		return statErr != nil, nil // includes a crash between reservation and mkdir
	}
	if err != nil {
		return false, err
	}
	defer stage.Close()
	if statErr == nil {
		return false, errors.New("both staging and published checkpoint exist")
	}
	// The complete marker is durable before pinning and removed only after
	// unpinning. Without it even a torn descriptor is unpublished scratch.
	if !checkpointstore.StagingEntryAbsent(stage, "complete") {
		d, encoded, err := readFCDescriptor(fmt.Sprintf("/proc/self/fd/%d", stage.Fd()))
		if err != nil {
			return false, err
		}
		if head != nil && head.Digest != "sha256:"+digestBytes(encoded) {
			return false, errors.New("staged checkpoint descriptor differs from the reserved graph")
		}
		if err := f.unpinSnapshotBase(d.BaseImageSHA256, id); err != nil {
			return false, err
		}
		if err := unix.Unlinkat(int(stage.Fd()), "complete", 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return false, err
		}
	}
	if err := checkpointstore.RemoveStagingDir(parent, stage); err != nil {
		return false, err
	}
	return checkpointstore.StagingEntryAbsent(parent, id), nil
}

// SweepOrphanedCheckpointImports runs only during exclusive node startup.
// Journal-owned imports (including remote suspensions) require their own fence.
func (f *Firecracker) SweepOrphanedCheckpointImports(ctx context.Context, active func(string) (bool, error)) error {
	parent, err := checkpointstore.OpenStagingRoot(filepath.Join(f.Config().Home, "snapshots"))
	if err != nil {
		return err
	}
	defer parent.Close()
	names, err := parent.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		id, ok := strings.CutPrefix(name, ".import-")
		if !ok || !identifier.MatchString(id) {
			continue
		}
		owned, err := active(id)
		if err != nil {
			return err
		}
		if !owned {
			if err := f.settleImportStaging(ctx, parent, id, nil); err != nil {
				return err
			}
		}
	}
	return nil
}
