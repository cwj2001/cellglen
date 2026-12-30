package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

type checkpointPublication struct {
	ID          string                     `json:"id"`
	SnapshotID  string                     `json:"snapshotID"`
	Owner       core.ExecutionOwner        `json:"owner"`
	ArchivePath string                     `json:"archivePath"`
	Archive     checkpointFile             `json:"archive"`
	Captured    capturedCheckpoint         `json:"captured"`
	Receipt     checkpointstore.Receipt    `json:"receipt"`
	Parent      *checkpointstore.ParentRef `json:"parent,omitempty"`
}

// A diff can reference only a committed full archive of the same runtime.
// The caller owns the snapshot's active slot; neither native nor S3 probes
// should hold the agent lock.
func (a *Agent) checkpointParent(ctx context.Context, inc incrementalExportBackend, snapshot core.Snapshot, captured capturedCheckpoint, retainBase bool) (*checkpointstore.ParentRef, *stagedTemplateBase, error) {
	baseID, diff, err := inc.DiffBaseSnapshotID(ctx, snapshot, captured.Evidence)
	if err != nil || !diff {
		return nil, nil, nil
	}
	var payload []byte
	a.mu.Lock()
	err = a.journal.db.QueryRowContext(ctx, `SELECT payload FROM checkpoint_publications
		WHERE phase='done' AND json_extract(CAST(payload AS TEXT),'$.snapshotID')=?
		AND json_extract(CAST(payload AS TEXT),'$.receipt.version')=1
		ORDER BY rowid DESC LIMIT 1`, baseID).Scan(&payload)
	a.mu.Unlock()
	if errors.Is(err, sql.ErrNoRows) && strings.HasPrefix(baseID, "template-") {
		if exporter, ok := inc.(templateBaseExportBackend); ok {
			return a.ensureTemplateBaseParent(ctx, exporter, baseID, captured, retainBase)
		}
	}
	var base checkpointPublication
	if err != nil || json.Unmarshal(payload, &base) != nil || base.ID != base.Receipt.ID || base.Captured.Spec.Runtime != captured.Spec.Runtime {
		return nil, nil, nil
	}
	d, err := a.checkpoints.Inspect(ctx, base.Receipt)
	if err != nil || d.Version > 1 || d.Runtime != captured.Spec.Runtime || d.ArchiveSHA256 != base.Archive.SHA256 || d.ArchiveBytes != base.Archive.Bytes {
		return nil, nil, nil
	}
	return &checkpointstore.ParentRef{CheckpointID: base.Receipt.ID, BaseArchiveSHA256: d.ArchiveSHA256, BaseArchiveBytes: d.ArchiveBytes}, nil, nil
}

type templateBasePublishLock struct {
	sync.Mutex
	refs int // holders and waiters, guarded by templateBasePublishLocks
}

var templateBasePublishLocks = struct {
	sync.Mutex
	byKey map[string]*templateBasePublishLock
}{byKey: make(map[string]*templateBasePublishLock)}

func lockTemplateBasePublish(key string) func() {
	templateBasePublishLocks.Lock()
	lock := templateBasePublishLocks.byKey[key]
	if lock == nil {
		lock = &templateBasePublishLock{}
		templateBasePublishLocks.byKey[key] = lock
	}
	lock.refs++
	templateBasePublishLocks.Unlock()

	lock.Lock()
	return func() {
		lock.Unlock()
		templateBasePublishLocks.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(templateBasePublishLocks.byKey, key)
		}
		templateBasePublishLocks.Unlock()
	}
}

func (a *Agent) ensureTemplateBaseParent(ctx context.Context, exporter templateBaseExportBackend, baseID string, captured capturedCheckpoint, retainBase bool) (*checkpointstore.ParentRef, *stagedTemplateBase, error) {
	parentRef := func(d checkpointstore.Descriptor) *checkpointstore.ParentRef {
		if d.Version != 1 || d.Runtime != captured.Spec.Runtime {
			return nil
		}
		return &checkpointstore.ParentRef{CheckpointID: baseID, BaseArchiveSHA256: d.ArchiveSHA256, BaseArchiveBytes: d.ArchiveBytes}
	}
	lookup := func() (parent *checkpointstore.ParentRef, missing bool) {
		_, d, err := a.checkpoints.LookupBase(ctx, baseID)
		if err != nil {
			return nil, errors.Is(err, checkpointstore.ErrNotFound)
		}
		return parentRef(d), false
	}
	if parent, missing := lookup(); !missing {
		return parent, nil, nil
	}
	unlock := lockTemplateBasePublish(a.cfg.ID + "\x00" + baseID)
	defer unlock()
	if parent, missing := lookup(); !missing {
		return parent, nil, nil
	}

	staged, err := a.stageTemplateBase(ctx, exporter, baseID, captured.Spec)
	if retainBase && errors.Is(err, worker.ErrResourceUnavailable) {
		return nil, nil, err
	}
	if err != nil {
		return nil, nil, nil
	}
	var retained bool
	defer func() {
		if !retained {
			staged.cleanup()
		}
	}()
	receipt, err := a.checkpoints.Publish(ctx, baseID, staged.path, checkpointstore.ForkSpec{
		SourceID:    baseID,
		Origin:      a.owner(1),
		AccessToken: "template-base-" + strings.TrimPrefix(baseID, "template-"),
		StorageMode: "none",
		TemplateID:  captured.Spec.TemplateID,
		Runtime:     captured.Spec.Runtime,
		Version:     0,
	})
	var parent *checkpointstore.ParentRef
	if errors.Is(err, checkpointstore.ErrConflict) {
		parent, _ = lookup()
	} else if err == nil {
		if d, err := a.checkpoints.Inspect(ctx, receipt); err == nil {
			parent = parentRef(d)
		}
	}
	if parent != nil && retainBase {
		retained = true
		return parent, staged, nil
	}
	return parent, nil, nil
}

type stagedTemplateBase struct {
	path    string
	cleanup func()
}

func (a *Agent) stageTemplateBase(ctx context.Context, exporter templateBaseExportBackend, baseID string, spec checkpointstore.ForkSpec) (*stagedTemplateBase, error) {
	maxBytes := a.cfg.CheckpointStore.MaxArchiveBytes
	tmpDir, claim, cleanup, err := a.newCheckpointScratch(ctx, templateBaseDirPrefix, templateBasePrefix, maxBytes, worker.DefaultStagingHostInodes)
	if err != nil {
		return nil, err
	}

	archivePath := filepath.Join(tmpDir, "archive.fc")
	if err := exporter.ExportTemplateBaseCheckpoint(ctx, baseID, spec.TemplateID, spec.Runtime, archivePath); err != nil {
		cleanup()
		return nil, err
	}
	stat, err := os.Lstat(archivePath)
	if err != nil || stat.Size() < 1 || stat.Size() > maxBytes {
		cleanup()
		return nil, checkpointstore.ErrInvalid
	}
	if claim != nil {
		_ = claim.Commit(worker.AllocatedFileBytes(archivePath), 2)
	}
	return &stagedTemplateBase{path: archivePath, cleanup: cleanup}, nil
}

func (a *Agent) saveCheckpointExport(key, digest, phase string, record *checkpointPublication) bool {
	payload, err := json.Marshal(record)
	if err != nil {
		return false
	}
	a.mu.Lock()
	result, err := a.journal.db.Exec("UPDATE checkpoint_publications SET phase=?,payload=? WHERE key=? AND digest=? AND phase='export'", phase, payload, key, digest)
	a.mu.Unlock()
	if err != nil {
		return false
	}
	changed, err := result.RowsAffected()
	return err == nil && changed == 1
}

func (a *Agent) retireFailedExport(key, digest string, record checkpointPublication) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	// Retire the journal first: a failed delete must not leave a replayable
	// row without its input archive. Startup sweeps unreferenced archives.
	result, err := a.journal.db.Exec("DELETE FROM checkpoint_publications WHERE key=? AND digest=? AND phase!='done'", key, digest)
	if err != nil {
		return false
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return false
	}
	a.cleanupExportStaging(record)
	return true
}

func (a *Agent) publishCheckpoint(ctx context.Context, q command, backend checkpointBackend) (out response) {
	key := q.Key
	operationDigest := digest(q)
	a.mu.Lock()
	var phase, savedDigest string
	var encoded []byte
	var record checkpointPublication
	err := a.journal.db.QueryRow("SELECT digest,phase,payload FROM checkpoint_publications WHERE key=?", key).Scan(&savedDigest, &phase, &encoded)
	fresh := errors.Is(err, sql.ErrNoRows)
	if err != nil && !fresh {
		a.mu.Unlock()
		return pending()
	}
	if !fresh {
		if operationDigest != savedDigest || json.Unmarshal(encoded, &record) != nil || record.SnapshotID != q.ID || record.Owner.Generation == 0 || record.Owner != a.owner(record.Owner.Generation) {
			a.mu.Unlock()
			return refused("operation_conflict")
		}
		if record.Captured.VolumeState == captureVolumesPending {
			a.mu.Unlock()
			return refused("checkpoint_not_finalized")
		}
		if phase == "done" {
			a.mu.Unlock()
			if !checkpointstore.ValidReceiptVersion(record.Receipt.Version) || record.Receipt.ID != record.ID || !validCheckpointDigest(record.Receipt.ManifestSHA256) {
				return pending()
			}
			a.releaseUnreferencedBackingsAfterExport(ctx, record.SnapshotID)
			return response{Checkpoint: &record.Receipt}
		}
	}
	if fresh && a.selfFenced.Load() {
		a.mu.Unlock()
		return refused(AdmissionFenceNodeFenced)
	}
	if a.closed || a.active[q.ID] {
		a.mu.Unlock()
		return pending()
	}
	var snapshot core.Snapshot
	var exportClaim *worker.DiskCacheClaim
	if fresh {
		var bindingPhase string
		snapshot, bindingPhase, err = a.journal.snapshot(q.ID)
		if err != nil || bindingPhase != "ready" {
			a.mu.Unlock()
			return refused("snapshot_not_ready")
		}
		var cancelled bool
		if a.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE id=?)", q.ID).Scan(&cancelled) != nil || cancelled {
			a.mu.Unlock()
			return refused("snapshot_not_ready")
		}
		captured, proofErr := a.capturedCheckpoint(q.ID)
		if proofErr != nil || captured.Evidence.Reference != snapshot.EngineRef || !checkpointSpecMatchesSnapshot(captured.Spec, snapshot) {
			a.mu.Unlock()
			return refused("checkpoint_runtime_unproven")
		}
		if captured.VolumeState == captureVolumesPending {
			a.mu.Unlock()
			return refused("checkpoint_not_finalized")
		}
		pubID := "c" + digestPayload([]byte(a.cfg.ID+"\x00"+a.Incarnation()+"\x00"+key))
		if a.resources.DiskQuotaEnabled() {
			var reserveErr error
			exportClaim, reserveErr = a.resources.ReserveCache(ctx, exportPrefix+pubID, worker.DiskCacheStaging, a.cfg.Worker.Home, a.cfg.CheckpointStore.MaxArchiveBytes, worker.DefaultStagingHostInodes)
			if reserveErr != nil {
				a.mu.Unlock()
				if errors.Is(reserveErr, worker.ErrResourceUnavailable) {
					return refused("node_capacity")
				}
				return pending()
			}
		}
		directory := filepath.Join(a.cfg.StateDir, "checkpoint-exports", digestPayload([]byte(key)))
		if protectedDir(directory) != nil {
			a.mu.Unlock()
			if exportClaim != nil {
				_ = exportClaim.Release()
			}
			return pending()
		}
		// A previously imported full capture may carry another archive's refs.
		captured.Spec.RangeRestore = nil
		record = checkpointPublication{ID: pubID, SnapshotID: q.ID, ArchivePath: filepath.Join(directory, "archive.fc"), Captured: captured}
		record.Owner = snapshot.Owner
		encoded, _ = json.Marshal(record)
		if _, err = a.journal.db.Exec("INSERT INTO checkpoint_publications VALUES(?,?,'export',?)", key, operationDigest, encoded); err != nil {
			a.mu.Unlock()
			if exportClaim != nil {
				_ = exportClaim.Release()
			}
			return pending()
		}
		phase = "export"
	}
	a.active[q.ID] = true
	a.mu.Unlock()
	// The accepted publication owns its delivery archive independently of the
	// local snapshot. Later local deletion never revokes an unknown S3 commit.
	defer func() {
		if out.Code != "" && !out.Pending && !a.retireFailedExport(key, operationDigest, record) {
			out = pending()
		}
		a.mu.Lock()
		delete(a.active, q.ID)
		a.mu.Unlock()
		if out.Checkpoint != nil {
			a.releaseUnreferencedBackingsAfterExport(ctx, record.SnapshotID)
		}
	}()
	if receipt, known := a.knownCheckpointReceipt(q, record); known {
		record.Receipt = receipt
		return a.projectCheckpointReceipt(context.Background(), q, record)
	}
	newRange := phase == "export" && a.cfg.EnableRangeUFFDRestore && a.checkpoints != nil
	var templateBase *stagedTemplateBase
	cleanupTemplate := func() {
		if templateBase != nil {
			templateBase.cleanup()
			templateBase = nil
		}
	}
	defer cleanupTemplate()
	if phase == "export" {
		// Export atomically installs this path only after the archive is complete.
		// An interrupted attempt leaves only .partial, so retry the same capture.
		if _, statErr := os.Lstat(record.ArchivePath); fresh || os.IsNotExist(statErr) {
			if !fresh {
				if protectedDir(filepath.Dir(record.ArchivePath)) != nil {
					return pending()
				}
				if a.resources.DiskQuotaEnabled() {
					var reserveErr error
					exportClaim, reserveErr = a.resources.EnsureStagingCache(ctx, exportPrefix+record.ID, a.cfg.Worker.Home, a.cfg.CheckpointStore.MaxArchiveBytes, worker.DefaultStagingHostInodes)
					if reserveErr != nil {
						if errors.Is(reserveErr, worker.ErrResourceUnavailable) {
							return refused("node_capacity")
						}
						return pending()
					}
				}
				var bindingPhase string
				snapshot, bindingPhase, err = a.journal.snapshot(record.SnapshotID)
				// An already accepted export can outlive the source's transfer
				// to a private backing. Fresh publications still require ready.
				if err != nil || bindingPhase != "ready" && bindingPhase != suspensionBackingPhase ||
					snapshot.Owner != record.Owner || snapshot.EngineRef != record.Captured.Evidence.Reference || !checkpointSpecMatchesSnapshot(record.Captured.Spec, snapshot) {
					a.cleanupExportStaging(record)
					return pending()
				}
			}
			inc, capable := backend.(incrementalExportBackend)
			if capable && record.Parent == nil {
				record.Parent, templateBase, err = a.checkpointParent(ctx, inc, snapshot, record.Captured, newRange)
				if err != nil {
					return refused("node_capacity")
				}
				// Journal the format before the atomic archive rename. A crash
				// after rename must never deliver a diff as a standalone export.
				if record.Parent != nil && !a.saveCheckpointExport(key, operationDigest, "export", &record) {
					return pending()
				}
			}
			if record.Parent != nil {
				if !capable {
					return pending()
				}
				err = inc.ExportDiffCheckpoint(ctx, snapshot, record.Captured.Evidence, record.ArchivePath)
			} else {
				err = backend.ExportCheckpoint(ctx, snapshot, record.Captured.Evidence, record.ArchivePath)
			}
			if err != nil {
				_ = a.resources.MarkCacheUnknown(exportPrefix+record.ID, a.cfg.Worker.Home, "checkpoint-export-failed")
				return pending()
			}
		}
		file, e := privateFile(record.ArchivePath)
		if e != nil {
			_ = a.resources.MarkCacheUnknown(exportPrefix+record.ID, a.cfg.Worker.Home, "checkpoint-export-unreadable")
			return pending()
		}
		initial, e := file.Stat()
		if e != nil || initial.Size() < 1 || initial.Size() > a.cfg.CheckpointStore.MaxArchiveBytes {
			file.Close()
			return refused("checkpoint_too_large")
		}
		// Preparation checks the descriptor/head without decoding members;
		// publication below binds the entire archive with SHA-256.
		var prepareErr error
		if perTemplate, ok := backend.(interface {
			PrepareTemplateCheckpointArchive(context.Context, string, *os.File, string, worker.CheckpointCapture, int64) error
		}); ok && record.Captured.Spec.TemplateID != "" {
			prepareErr = perTemplate.PrepareTemplateCheckpointArchive(ctx, record.Captured.Spec.TemplateID, file, record.ArchivePath, record.Captured.Evidence, a.cfg.CheckpointStore.MaxArchiveBytes)
		} else {
			prepareErr = backend.PrepareCheckpointArchive(ctx, file, record.ArchivePath, record.Captured.Evidence, a.cfg.CheckpointStore.MaxArchiveBytes)
		}
		file.Close()
		if prepareErr != nil {
			if errors.Is(prepareErr, worker.ErrCheckpointArchiveTooLarge) {
				return refused("checkpoint_too_large")
			}
			_ = a.resources.MarkCacheUnknown(exportPrefix+record.ID, a.cfg.Worker.Home, "checkpoint-prepare-failed")
			return pending()
		}
		file, e = privateFile(record.ArchivePath)
		if e != nil {
			_ = a.resources.MarkCacheUnknown(exportPrefix+record.ID, a.cfg.Worker.Home, "checkpoint-export-unreadable")
			return pending()
		}
		stat, e := file.Stat()
		file.Close()
		if e != nil || stat.Size() < 1 || stat.Size() > a.cfg.CheckpointStore.MaxArchiveBytes {
			return refused("checkpoint_too_large")
		}
		if exportClaim != nil {
			_ = exportClaim.Commit(worker.AllocatedFileBytes(record.ArchivePath), 2)
		}
		record.Archive, err = hashCheckpointFile(ctx, record.ArchivePath, nil)
		if err != nil {
			_ = a.resources.MarkCacheUnknown(exportPrefix+record.ID, a.cfg.Worker.Home, "checkpoint-hash-failed")
			return pending()
		}
	} else if phase == "delivery" {
		if _, err = hashCheckpointFile(ctx, record.ArchivePath, &record.Archive); err != nil {
			// v0.9.2 retired staging on a terminal refusal but left the
			// delivery row. Only a proven missing file permits remote recovery.
			if _, statErr := os.Lstat(record.ArchivePath); errors.Is(statErr, os.ErrNotExist) {
				receipt, resolveErr := a.checkpoints.ResolveDelivery(ctx, record.ID, record.Archive.SHA256, record.Archive.Bytes, record.Captured.Spec, record.Parent)
				if resolveErr == nil {
					return a.confirmCheckpointDelivery(q, record, receipt)
				}
				if errors.Is(resolveErr, checkpointstore.ErrConflict) {
					return checkpointFailure(resolveErr)
				}
			}
			_ = a.resources.MarkCacheUnknown(exportPrefix+record.ID, a.cfg.Worker.Home, "checkpoint-delivery-hash-failed")
			return pending()
		}
	} else {
		return pending()
	}
	regenerate := newRange
	if ref := record.Captured.Spec.RangeRestore; phase == "delivery" && ref != nil {
		err = a.checkpoints.VerifyRangeCompanions(ctx, record.Archive.SHA256, record.Parent, ref)
		if err != nil && !errors.Is(err, checkpointstore.ErrNotFound) {
			return pending()
		}
		regenerate = errors.Is(err, checkpointstore.ErrNotFound)
	}
	var companions *rangePublishCompanions
	if regenerate {
		companions, err = a.prepareRangeCompanions(ctx, backend, &record, templateBase)
		switch {
		case err == nil:
			if record.Captured.Spec.RangeRestore == nil {
				record.Captured.Spec.RangeRestore = &companions.ref
			}
		case phase == "delivery":
			// The manifest may already exist. Keep the archive and pins.
			return pending()
		case errors.Is(err, errRangeArchiveFormat):
			// A non-Firecracker exporter has no companion contract.
		case errors.Is(err, worker.ErrResourceUnavailable):
			return refused("node_capacity")
		case errors.Is(err, checkpointstore.ErrCorrupt), errors.Is(err, checkpointstore.ErrInvalid):
			return checkpointFailure(err)
		default:
			return pending()
		}
	}
	if phase == "export" && !a.saveCheckpointExport(key, operationDigest, "delivery", &record) {
		if companions != nil {
			companions.close()
		}
		_ = a.resources.MarkCacheUnknown(exportPrefix+record.ID, a.cfg.Worker.Home, "checkpoint-delivery-stage-failed")
		return pending()
	}
	if companions != nil {
		err = a.ensureRangeCompanions(ctx, &record, companions)
		companions.close()
		if err != nil {
			return pending()
		}
	}
	cleanupTemplate()
	// Store.Publish computes and Resolves the SAME manifest ID/hash from this
	// durable immutable archive+private spec before any conditional delivery.
	var receipt checkpointstore.Receipt
	if record.Parent != nil {
		receipt, err = a.checkpoints.PublishIncremental(ctx, record.ID, record.ArchivePath, record.Captured.Spec, *record.Parent)
	} else {
		receipt, err = a.checkpoints.Publish(ctx, record.ID, record.ArchivePath, record.Captured.Spec)
	}
	if err != nil {
		out := checkpointFailure(err)
		if out.Pending {
			_ = a.resources.MarkCacheUnknown(exportPrefix+record.ID, a.cfg.Worker.Home, "checkpoint-delivery-pending")
		}
		return out
	}
	if !checkpointstore.ValidReceiptVersion(receipt.Version) || receipt.ID != record.ID || !validCheckpointDigest(receipt.ManifestSHA256) {
		return pending()
	}
	return a.confirmCheckpointDelivery(q, record, receipt)
}

func (a *Agent) confirmCheckpointDelivery(q command, record checkpointPublication, receipt checkpointstore.Receipt) response {
	record.Receipt = receipt
	// Preserve confirmed receipt custody in the SAME private outcome-witness
	// mechanism before attempting the fallible local projection.
	_, _ = a.saveCompletion(q, record.SnapshotID, core.Instance{}, core.Snapshot{ID: record.SnapshotID, Owner: record.Owner}, response{Checkpoint: &receipt}, true)
	return a.projectCheckpointReceipt(context.Background(), q, record)
}
