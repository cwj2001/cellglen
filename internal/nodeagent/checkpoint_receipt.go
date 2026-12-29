package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
)

func (a *Agent) knownCheckpointReceipt(q command, record checkpointPublication) (checkpointstore.Receipt, bool) {
	witness, err := a.readCompletion(q.Key)
	if err != nil || witness.Operation != "checkpointPublish" || witness.CommandSHA256 != digest(q) || witness.Entity != record.SnapshotID || witness.Owner != record.Owner || witness.Result.Checkpoint == nil {
		return checkpointstore.Receipt{}, false
	}
	receipt := *witness.Result.Checkpoint
	return receipt, checkpointstore.ValidReceiptVersion(receipt.Version) && receipt.ID == record.ID && validCheckpointDigest(receipt.ManifestSHA256)
}

// Only a terminal refusal or an acknowledged receipt projection can retire
// the archive. An unacknowledged commit still owns its delivery bytes.
func (a *Agent) cleanupExportStaging(record checkpointPublication) {
	key := exportPrefix + record.ID
	name := filepath.Base(filepath.Dir(record.ArchivePath))
	root, err := checkpointstore.OpenStagingRoot(a.cfg.StateDir)
	if err == nil {
		defer root.Close()
		if record.ArchivePath == filepath.Join(a.cfg.StateDir, "checkpoint-exports", name, "archive.fc") {
			exports, err := checkpointstore.OpenStagingDir(root, "checkpoint-exports")
			if exports != nil {
				defer exports.Close()
			}
			if errors.Is(err, os.ErrNotExist) || err == nil && cleanExportDir(exports, name, true) {
				_ = a.resources.ConfirmCacheAbsent(key, a.cfg.Worker.Home)
				return
			}
		}
	}
	_ = a.resources.MarkCacheUnknown(key, a.cfg.Worker.Home, "checkpoint-export-dir-not-empty")
}

func (a *Agent) projectCheckpointReceipt(ctx context.Context, q command, record checkpointPublication) response {
	encoded, _ := json.Marshal(record)
	a.mu.Lock()
	result, err := a.journal.db.ExecContext(ctx, "UPDATE checkpoint_publications SET phase='done',payload=? WHERE key=? AND digest=?", encoded, q.Key, digest(q))
	a.mu.Unlock()
	acknowledged := false
	if err == nil {
		rows, _ := result.RowsAffected()
		acknowledged = rows == 1
	}
	if acknowledged {
		a.cleanupExportStaging(record)
	}
	// The confirmed S3 manifest is the shared durability authority. A local
	// projection failure retains delivery/receipt custody, never downgrades a
	// known commit, deletes shared data, or changes checkpoint identity.
	return response{Checkpoint: &record.Receipt}
}

func (a *Agent) reconcileCheckpointPublications(ctx context.Context, key string, report *ReconcileReport) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	rows, err := a.journal.db.QueryContext(ctx, "SELECT key,digest,phase,payload FROM checkpoint_publications WHERE (?='' AND phase!='done') OR key=? ORDER BY key", key, key)
	if err != nil {
		a.mu.Unlock()
		return errors.New("checkpoint publication authority unavailable")
	}
	type publication struct {
		key, digest, phase string
		record             checkpointPublication
	}
	var records []publication
	for rows.Next() {
		var item publication
		var encoded []byte
		if err = rows.Scan(&item.key, &item.digest, &item.phase, &encoded); err != nil {
			break
		}
		if err = json.Unmarshal(encoded, &item.record); err != nil {
			break
		}
		records = append(records, item)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	a.mu.Unlock()
	if err != nil {
		return errors.New("checkpoint publication authority invalid")
	}
	if key != "" && len(records) == 0 {
		report.Unknown = append(report.Unknown, ReconcileUnknown{Reason: "operation_not_accepted"})
		return nil
	}
	for _, item := range records {
		if err = ctx.Err(); err != nil {
			return err
		}
		q := command{Operation: "checkpointPublish", ID: item.record.SnapshotID, Key: item.key}
		if digest(q) != item.digest || item.record.Owner.Generation == 0 || item.record.Owner != a.owner(item.record.Owner.Generation) {
			report.Unknown = append(report.Unknown, ReconcileUnknown{item.record.SnapshotID, "publication_owner_conflict"})
			continue
		}
		if item.phase == "done" && checkpointstore.ValidReceiptVersion(item.record.Receipt.Version) && item.record.Receipt.ID == item.record.ID && validCheckpointDigest(item.record.Receipt.ManifestSHA256) {
			report.Completed++
			continue
		}
		if receipt, known := a.knownCheckpointReceipt(q, item.record); known {
			if err = ctx.Err(); err != nil {
				return err
			}
			item.record.Receipt = receipt
			a.projectCheckpointReceipt(ctx, q, item.record)
			report.Completed++
		} else {
			report.Unknown = append(report.Unknown, ReconcileUnknown{item.record.SnapshotID, "publication_receipt_unconfirmed_no_delivery_replay"})
		}
	}
	return nil
}
