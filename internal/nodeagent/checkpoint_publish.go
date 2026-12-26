package nodeagent

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"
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
func (a *Agent) checkpointParent(ctx context.Context, inc incrementalExportBackend, snapshot core.Snapshot, captured capturedCheckpoint) *checkpointstore.ParentRef {
	baseID, diff, err := inc.DiffBaseSnapshotID(ctx, snapshot, captured.Evidence)
	if err != nil || !diff {
		return nil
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
			return a.ensureTemplateBaseParent(ctx, exporter, baseID, captured)
		}
	}
	var base checkpointPublication
	if err != nil || json.Unmarshal(payload, &base) != nil || base.ID != base.Receipt.ID || base.Captured.Spec.Runtime != captured.Spec.Runtime {
		return nil
	}
	d, err := a.checkpoints.Inspect(ctx, base.Receipt)
	if err != nil || d.Version > 1 || d.Runtime != captured.Spec.Runtime || d.ArchiveSHA256 != base.Archive.SHA256 || d.ArchiveBytes != base.Archive.Bytes {
		return nil
	}
	return &checkpointstore.ParentRef{CheckpointID: base.Receipt.ID, BaseArchiveSHA256: d.ArchiveSHA256, BaseArchiveBytes: d.ArchiveBytes}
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

func (a *Agent) ensureTemplateBaseParent(ctx context.Context, exporter templateBaseExportBackend, baseID string, captured capturedCheckpoint) *checkpointstore.ParentRef {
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
		return parent
	}
	unlock := lockTemplateBasePublish(a.cfg.ID + "\x00" + baseID)
	defer unlock()
	if parent, missing := lookup(); !missing {
		return parent
	}

	exportsDir := filepath.Join(a.cfg.StateDir, "checkpoint-exports")
	if protectedDir(exportsDir) != nil {
		return nil
	}
	maxBytes := a.cfg.CheckpointStore.MaxArchiveBytes
	var claim *worker.DiskCacheClaim
	var err error
	if a.resources.DiskQuotaEnabled() {
		claim, err = a.resources.ReserveCache(ctx, "staging-template-base:"+baseID, worker.DiskCacheStaging, a.cfg.Worker.Home, maxBytes, worker.DefaultStagingHostInodes)
		if err != nil {
			return nil
		}
	}
	tmpDir, err := os.MkdirTemp(exportsDir, "tpl-base-*")
	if err != nil {
		if claim != nil {
			_ = claim.Release()
		}
		return nil
	}
	defer func() {
		removeErr := os.RemoveAll(tmpDir)
		if claim != nil {
			if removeErr == nil {
				_ = claim.Release()
			} else {
				_ = claim.MarkUnknown("template-base-export-cleanup-pending")
			}
		}
	}()

	archivePath := filepath.Join(tmpDir, "archive.fc")
	if err := exporter.ExportTemplateBaseCheckpoint(ctx, baseID, captured.Spec.TemplateID, captured.Spec.Runtime, archivePath); err != nil {
		return nil
	}
	stat, err := os.Lstat(archivePath)
	if err != nil || stat.Size() < 1 || stat.Size() > maxBytes {
		return nil
	}
	if claim != nil {
		_ = claim.Commit(worker.AllocatedFileBytes(archivePath), 2)
	}
	receipt, err := a.checkpoints.Publish(ctx, baseID, archivePath, checkpointstore.ForkSpec{
		SourceID:    baseID,
		Origin:      a.owner(1),
		AccessToken: "template-base-" + strings.TrimPrefix(baseID, "template-"),
		StorageMode: "none",
		TemplateID:  captured.Spec.TemplateID,
		Runtime:     captured.Spec.Runtime,
		Version:     0,
	})
	if errors.Is(err, checkpointstore.ErrConflict) {
		parent, _ := lookup()
		return parent
	}
	if err != nil {
		return nil
	}
	d, err := a.checkpoints.Inspect(ctx, receipt)
	if err != nil {
		return nil
	}
	return parentRef(d)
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
			exportClaim, reserveErr = a.resources.ReserveCache(ctx, "staging-export:"+pubID, worker.DiskCacheStaging, a.cfg.Worker.Home, a.cfg.CheckpointStore.MaxArchiveBytes, worker.DefaultStagingHostInodes)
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
	archiveVerified := false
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
					exportClaim, reserveErr = a.resources.EnsureStagingCache(ctx, "staging-export:"+record.ID, a.cfg.Worker.Home, a.cfg.CheckpointStore.MaxArchiveBytes, worker.DefaultStagingHostInodes)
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
				record.Parent = a.checkpointParent(ctx, inc, snapshot, record.Captured)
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
				_ = a.resources.MarkCacheUnknown("staging-export:"+record.ID, a.cfg.Worker.Home, "checkpoint-export-failed")
				return pending()
			}
		}
		file, e := privateFile(record.ArchivePath)
		if e != nil {
			_ = a.resources.MarkCacheUnknown("staging-export:"+record.ID, a.cfg.Worker.Home, "checkpoint-export-unreadable")
			return pending()
		}
		initial, e := file.Stat()
		if e != nil || initial.Size() < 1 || initial.Size() > a.cfg.CheckpointStore.MaxArchiveBytes {
			file.Close()
			a.cleanupExportStaging(record)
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
				a.cleanupExportStaging(record)
				return refused("checkpoint_too_large")
			}
			_ = a.resources.MarkCacheUnknown("staging-export:"+record.ID, a.cfg.Worker.Home, "checkpoint-prepare-failed")
			return pending()
		}
		file, e = privateFile(record.ArchivePath)
		if e != nil {
			_ = a.resources.MarkCacheUnknown("staging-export:"+record.ID, a.cfg.Worker.Home, "checkpoint-export-unreadable")
			return pending()
		}
		stat, e := file.Stat()
		file.Close()
		if e != nil || stat.Size() < 1 || stat.Size() > a.cfg.CheckpointStore.MaxArchiveBytes {
			a.cleanupExportStaging(record)
			return refused("checkpoint_too_large")
		}
		if exportClaim != nil {
			_ = exportClaim.Commit(worker.AllocatedFileBytes(record.ArchivePath), 2)
		}
		record.Archive, err = hashCheckpointFile(ctx, record.ArchivePath, nil)
		if err != nil {
			_ = a.resources.MarkCacheUnknown("staging-export:"+record.ID, a.cfg.Worker.Home, "checkpoint-hash-failed")
			return pending()
		}
		archiveVerified = true
		if !a.saveCheckpointExport(key, operationDigest, "delivery", &record) {
			_ = a.resources.MarkCacheUnknown("staging-export:"+record.ID, a.cfg.Worker.Home, "checkpoint-delivery-stage-failed")
			return pending()
		}
		phase = "delivery"
	}
	if phase != "delivery" {
		return pending()
	}
	if !archiveVerified {
		if _, err = hashCheckpointFile(ctx, record.ArchivePath, &record.Archive); err != nil {
			_ = a.resources.MarkCacheUnknown("staging-export:"+record.ID, a.cfg.Worker.Home, "checkpoint-delivery-hash-failed")
			return pending()
		}
	}
	// Store.Publish computes and Resolves the SAME manifest ID/hash from this
	// durable immutable archive+private spec before any conditional delivery.
	var receipt checkpointstore.Receipt
	if record.Parent != nil {
		a.maybePublishRangeChunkCompanion(ctx, backend, record)
		receipt, err = a.checkpoints.PublishIncremental(ctx, record.ID, record.ArchivePath, record.Captured.Spec, *record.Parent)
	} else {
		receipt, err = a.checkpoints.Publish(ctx, record.ID, record.ArchivePath, record.Captured.Spec)
	}
	if err != nil {
		out := checkpointFailure(err)
		if !out.Pending {
			a.cleanupExportStaging(record)
		} else {
			_ = a.resources.MarkCacheUnknown("staging-export:"+record.ID, a.cfg.Worker.Home, "checkpoint-delivery-pending")
		}
		return out
	}
	if !checkpointstore.ValidReceiptVersion(receipt.Version) || receipt.ID != record.ID || !validCheckpointDigest(receipt.ManifestSHA256) {
		return pending()
	}
	record.Receipt = receipt
	// Preserve confirmed receipt custody in the SAME private outcome-witness
	// mechanism before attempting the fallible local projection.
	_, _ = a.saveCompletion(q, record.SnapshotID, core.Instance{}, core.Snapshot{ID: record.SnapshotID, Owner: record.Owner}, response{Checkpoint: &receipt}, true)
	return a.projectCheckpointReceipt(context.Background(), q, record)
}

var rangeCompanionSem = make(chan struct{}, 2)

func createUnlinkedTempFile(dir, pattern string) (*os.File, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Publish before the manifest becomes visible. The archive remains sufficient
// for restore if any part of this optional RAM-only export fails.
func (a *Agent) maybePublishRangeChunkCompanion(ctx context.Context, backend checkpointBackend, record checkpointPublication) {
	if !a.cfg.EnableRangeUFFDRestore || a.checkpoints == nil || record.Parent == nil || !validCheckpointDigest(record.Archive.SHA256) {
		return
	}
	memBytes := int64(record.Captured.Spec.Runtime.MemoryMB) << 20
	if memBytes <= 0 {
		return
	}
	if key, err := a.checkpoints.RangeChunkKey(record.Archive.SHA256); err == nil {
		if size, _, err := a.checkpoints.RangeClient().HeadObject(ctx, key); err == nil && size >= checkpointstore.RangeChunkFooterSize {
			return
		}
	}
	select {
	case rangeCompanionSem <- struct{}{}:
		defer func() { <-rangeCompanionSem }()
	case <-ctx.Done():
		return
	}

	file, err := privateFile(record.ArchivePath)
	if err != nil {
		return
	}
	diff, err := checkpointstore.NewArchiveReader(file)
	file.Close()
	if err != nil {
		return
	}
	defer diff.Close()

	dir := filepath.Dir(record.ArchivePath)
	var memFile *os.File
	err = streamCheckpointMemory(ctx, diff, checkpointstore.ArchiveMagicDiff, memBytes, func(mode uint8) (*os.File, error) {
		mem, err := createUnlinkedTempFile(dir, "range-mem-*")
		if err != nil {
			return nil, err
		}
		memFile = mem
		if mode == checkpointstore.ArchiveMemberModeOverlay {
			// UFFD has no base: only omitted extents inherit the base's bytes.
			return mem, a.seedRangeMemory(ctx, backend, &record, mem, memBytes)
		}
		return mem, mem.Truncate(memBytes)
	})
	if memFile == nil {
		return
	}
	defer memFile.Close()
	if err != nil {
		return
	}
	outFile, err := createUnlinkedTempFile(dir, "range-uffd-*")
	if err != nil {
		return
	}
	defer outFile.Close()
	size, sha, err := worker.EncodeMemoryToRangeChunkFile(ctx, memFile, outFile, memBytes, 1<<20)
	if err == nil {
		_ = a.checkpoints.PutRangeChunkFile(ctx, record.Archive.SHA256, outFile, size, sha)
	}
}

func (a *Agent) seedRangeMemory(ctx context.Context, backend checkpointBackend, record *checkpointPublication, mem *os.File, memBytes int64) error {
	parent, spec := record.Parent, &record.Captured.Spec
	if local, ok := backend.(localBaseIncrementalImportBackend); ok {
		if dir, ok := local.LocalIncrementalBaseDir(ctx, parent.CheckpointID, spec.TemplateID, spec.Runtime); ok {
			base, err := os.OpenFile(filepath.Join(dir, "snapshot.mem"), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			defer base.Close()
			info, err := base.Stat()
			if err != nil || !info.Mode().IsRegular() || info.Size() != memBytes {
				return checkpointstore.ErrCorrupt
			}
			return checkpointstore.CloneFileCoW(ctx, base, mem, memBytes)
		}
	}

	// Materialize requires the manifest digest, which ParentRef doesn't carry.
	receipt, desc, err := a.checkpoints.LookupBase(ctx, parent.CheckpointID)
	if err != nil {
		return err
	}
	if desc.ArchiveSHA256 != parent.BaseArchiveSHA256 || desc.ArchiveBytes != parent.BaseArchiveBytes || desc.Runtime != spec.Runtime {
		return checkpointstore.ErrConflict
	}
	bundle, err := a.checkpoints.Materialize(ctx, receipt, filepath.Dir(record.ArchivePath))
	if err != nil {
		return err
	}
	defer bundle.Close()
	base, err := bundle.OpenReader(ctx)
	if err != nil {
		return err
	}
	defer base.Close()
	return streamCheckpointMemory(ctx, base, checkpointstore.ArchiveMagicFull, memBytes, func(uint8) (*os.File, error) {
		return mem, mem.Truncate(memBytes)
	})
}

// Mirror checkpointstore's single-frame member bounds, but never create or
// clone the disk and state members. Full archives have no member mode byte.
func streamCheckpointMemory(ctx context.Context, src checkpointstore.ArchiveReader, wantMagic string, memBytes int64, prepare func(uint8) (*os.File, error)) error {
	magic, _, offset, err := checkpointstore.ReadArchiveEnvelope(ctx, src)
	if err != nil || magic != wantMagic {
		return checkpointstore.ErrCorrupt
	}
	frame := &checkpointstore.SingleZstdFrameReader{Source: checkpointContextReader{ctx, io.NewSectionReader(src, offset, src.Size()-offset)}}
	decoder, err := zstd.NewReader(frame, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(64<<20), zstd.WithDecoderMaxWindow(64<<20))
	if err != nil {
		return err
	}
	defer decoder.Close()
	r := bufio.NewReaderSize(decoder, 128<<10)
	var word [8]byte
	readUint64 := func() (uint64, error) {
		_, err := io.ReadFull(r, word[:])
		return binary.LittleEndian.Uint64(word[:]), err
	}
	count, err := readUint64()
	if err != nil || count < 1 || count > 16 {
		return checkpointstore.ErrCorrupt
	}
	seen := make(map[string]bool, count)
	var rawName [64]byte
	for range count {
		n, err := readUint64()
		if err != nil || n < 1 || n > uint64(len(rawName)) {
			return checkpointstore.ErrCorrupt
		}
		if _, err := io.ReadFull(r, rawName[:n]); err != nil {
			return err
		}
		name := string(rawName[:n])
		if seen[name] || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
			return checkpointstore.ErrCorrupt
		}
		seen[name] = true
		size, err := readUint64()
		if err != nil || size < 1 || size > 1<<40 {
			return checkpointstore.ErrCorrupt
		}
		mode := checkpointstore.ArchiveMemberModeReplace
		if magic == checkpointstore.ArchiveMagicDiff {
			mode, err = r.ReadByte()
			if err != nil || mode > checkpointstore.ArchiveMemberModeOverlay {
				return checkpointstore.ErrCorrupt
			}
		}
		var out *os.File
		if name == "snapshot.mem" {
			if int64(size) != memBytes {
				return checkpointstore.ErrCorrupt
			}
			out, err = prepare(mode)
			if err != nil {
				return err
			}
		}
		if err := streamMemoryExtents(r, out, size); err != nil {
			return err
		}
	}
	end, err := readUint64()
	if err != nil || end != checkpointstore.ArchiveEnd {
		return checkpointstore.ErrCorrupt
	}
	if _, err := r.ReadByte(); err != io.EOF || !frame.Done() {
		return checkpointstore.ErrCorrupt
	}
	if !seen["snapshot.mem"] {
		return checkpointstore.ErrNotFound
	}
	return ctx.Err()
}

func streamMemoryExtents(r *bufio.Reader, out *os.File, size uint64) error {
	const page = checkpointstore.SparsePageSize
	var header [16]byte
	var end uint64
	for {
		if _, err := io.ReadFull(r, header[:]); err != nil {
			return err
		}
		offset, length := binary.LittleEndian.Uint64(header[:8]), binary.LittleEndian.Uint64(header[8:])
		if offset == checkpointstore.ExtentEnd && length == 0 {
			return nil
		}
		if length == 0 || offset < end || offset > size || length > size-offset ||
			offset%page != 0 || length%page != 0 && offset+length != size {
			return checkpointstore.ErrCorrupt
		}
		end = offset + length
		if out == nil {
			if _, err := io.CopyN(io.Discard, r, int64(length)); err != nil {
				return err
			}
			continue
		}
		for offset < end {
			data, err := r.Peek(int(min(end-offset, uint64(r.Size()))))
			if err != nil {
				return err
			}
			if _, err := out.WriteAt(data, int64(offset)); err != nil {
				return err
			}
			_, _ = r.Discard(len(data))
			offset += uint64(len(data))
		}
	}
}
