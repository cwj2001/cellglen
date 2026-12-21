package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"io"
	"os"

	"github.com/cwj2001/cellglen/internal/core"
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

func (a *Agent) proveCheckpointImportCleanup(ctx context.Context, backend checkpointBackend, record checkpointImport, phase string) error {
	if !a.ownsCheckpointImport(record, record.ID) {
		return errors.New("checkpoint cleanup owner changed")
	}
	if err := a.proveCheckpointDownloadsAbsent(ctx); err != nil {
		return err
	}
	if record.volumesOnly() && (phase == "accepted" || phase == "verified" || phase == "cancelled") {
		return backend.ProveCheckpointGraphAbsent(ctx, record.ID)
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

func (a *Agent) proveCheckpointDownloadsAbsent(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := unix.Open(a.cfg.StateDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return errors.New("checkpoint download custody unavailable")
	}
	defer unix.Close(root)
	var stat unix.Stat_t
	if unix.Fstat(root, &stat) != nil || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0777 != 0700 {
		return errors.New("checkpoint download parent custody invalid")
	}
	fd, err := unix.Openat(root, "checkpoint-downloads", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return errors.New("checkpoint download inventory unavailable")
	}
	file := os.NewFile(uintptr(fd), "checkpoint-download-custody")
	defer file.Close()
	if unix.Fstat(fd, &stat) != nil || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0777 != 0700 {
		return errors.New("checkpoint download custody invalid")
	}
	names, err := file.Readdirnames(1)
	if err != nil && !errors.Is(err, io.EOF) || len(names) != 0 {
		return errors.New("checkpoint download staging remains unproven")
	}
	return ctx.Err()
}
