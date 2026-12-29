package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sys/unix"
)

func (a *Agent) ownsCheckpointImport(record checkpointImport, id string) bool {
	return record.ID == id && record.Snapshot.ID == id && record.Snapshot.EngineRef == "platform-"+id+":capture" && record.Snapshot.Owner.Generation != 0 && record.Snapshot.Owner == a.owner(record.Snapshot.Owner.Generation) && a.acceptsID(record.TargetSID, false)
}

// Artifact deletion fences only an unfinished shared target, not an ordinary
// ready VM or an unrelated snapshot. This is the same cancellation authority
// consumed by restore admission and the existing cancellation worker.
func (a *Agent) fencePendingCheckpointTarget(tx *sql.Tx, artifactID string) error {
	var phase string
	var payload []byte
	err := tx.QueryRow("SELECT phase,payload FROM checkpoint_imports WHERE id=?", artifactID).Scan(&phase, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	var record checkpointImport
	if err != nil || json.Unmarshal(payload, &record) != nil || !a.ownsCheckpointImport(record, artifactID) {
		return errors.New("checkpoint cleanup ownership unavailable")
	}
	if phase == "verified" {
		return nil
	}
	if phase != "accepted" && phase != "effect" && phase != "cancelled" {
		return errors.New("checkpoint cleanup phase invalid")
	}
	var kind, targetPhase string
	err = tx.QueryRow("SELECT kind,phase FROM bindings WHERE id=?", record.TargetSID).Scan(&kind, &targetPhase)
	if errors.Is(err, sql.ErrNoRows) {
		err = putBinding(tx, record.TargetSID, "instance", instanceWire(core.Instance{ID: record.TargetSID, Owner: a.owner(1)}), nil, "cancelled")
	} else if err == nil {
		if kind != "instance" {
			return errors.New("checkpoint cleanup target identity invalid")
		}
		if !bindingTerminal(targetPhase) && targetPhase != "ready" {
			_, err = tx.Exec("UPDATE bindings SET phase='cancelling' WHERE id=? AND kind='instance'", record.TargetSID)
			if err == nil {
				_, err = tx.Exec("INSERT INTO cancellations VALUES(?,'instance') ON CONFLICT(id) DO NOTHING", record.TargetSID)
			}
		}
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO cancellations VALUES(?,'snapshot') ON CONFLICT(id) DO NOTHING", artifactID)
	return err
}

func (a *Agent) removeImportedCheckpointGraph(ctx context.Context, backend checkpointBackend, record checkpointImport) error {
	if record.volumesOnly() {
		return backend.ProveCheckpointGraphAbsent(ctx, record.ID)
	}
	return backend.RemoveCheckpointGraph(ctx, record.ID, record.Graph)
}

func (a *Agent) proveDownloadAbsent(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := checkpointstore.OpenStagingRoot(a.cfg.StateDir)
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := checkpointstore.OpenStagingDir(root, "checkpoint-downloads")
	if errors.Is(err, unix.ENOENT) {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	if !checkpointstore.StagingEntryAbsent(dir, name) {
		return errors.New("checkpoint download staging remains unproven")
	}
	return ctx.Err()
}

// Older engines only support proof. Never infer permission to reclaim their
// files, or a pre-effect or legacy import, from the absence of a fence.
func settleCheckpointImport(ctx context.Context, backend checkpointBackend, id string, fence worker.CheckpointImportFence, graph worker.CheckpointGraph) error {
	settler, ok := backend.(interface {
		SettleCheckpointImportStaging(context.Context, string, worker.CheckpointImportFence, worker.CheckpointGraph) error
	})
	if !ok || fence.Version == 0 || len(graph.Members) == 0 {
		return nil
	}
	return settler.SettleCheckpointImportStaging(ctx, id, fence, graph)
}

func (a *Agent) proveCheckpointImportCleanup(ctx context.Context, backend checkpointBackend, record checkpointImport, phase string, mutate bool) error {
	if !a.ownsCheckpointImport(record, record.ID) {
		return errors.New("checkpoint cleanup owner changed")
	}
	if err := a.proveDownloadAbsent(ctx, "dl-"+record.ID); err != nil {
		return err
	}
	if record.volumesOnly() && (phase == "accepted" || phase == "verified" || phase == "cancelled") {
		return backend.ProveCheckpointGraphAbsent(ctx, record.ID)
	}
	if mutate && !record.volumesOnly() && (phase == "effect" || phase == "verified" || phase == "cancelled") {
		if err := settleCheckpointImport(ctx, backend, record.ID, record.Fence, record.Graph); err != nil {
			return err
		}
	}
	switch phase {
	case "verified":
		return nil // Existing complete import path already waited for its CLI.
	case "accepted":
		// The authoritative effect fence has never been crossed. No publisher
		// may be inferred from missing refs; require physical/staging absence.
		return backend.ProveCheckpointGraphAbsent(ctx, record.ID)
	case "effect", "cancelled":
		if record.Fence.ArtifactID != record.ID {
			return errors.New("checkpoint publisher lease effect identity changed")
		}
		return backend.ProveCheckpointImportSettled(ctx, record.Fence, record.Graph)
	default:
		return errors.New("checkpoint cleanup phase invalid")
	}
}
