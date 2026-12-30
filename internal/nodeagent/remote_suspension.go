package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

func stableSuspensionPhase(phase string) bool {
	return phase == "ready" || phase == "paused" || phase == "hibernated" || phase == "remote-hibernated"
}

func hibernateSuspensionOperation(operation string) bool {
	return operation == "hibernate" || operation == "remoteHibernate"
}

func primitiveSuspensionIntent(q command, r suspensionRecord) worker.SuspensionIntent {
	origin := r.Origin
	if origin == "remote-hibernated" {
		// The verified remote artifact is materialized before this native
		// continuation is dispatched. Its execution origin is still ended RAM.
		origin = "hibernated"
	}
	return worker.SuspensionIntent{Origin: origin, OperationKey: q.Key, FreezeKey: r.FreezeKey}
}

// Caller holds a.mu and the sandbox operation reservation. Unrelated
// admissions never wait on the read-only native provenance probe.
func (a *Agent) proveRemoteAdmissionLocked(ctx context.Context, i core.Instance, phase string, r suspensionRecord, backend worker.RemoteSuspensionEngine) error {
	if backend == nil {
		return worker.ErrSuspensionPortableUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	intent := worker.SuspensionIntent{Origin: phase, OperationKey: r.Key, FreezeKey: r.FreezeKey}
	remaining := a.suspensionRemainingLocked(i)
	if remaining <= 0 {
		return errors.New("original frozen-source lifetime expired or changed")
	}
	a.mu.Unlock()
	probe, cancel := context.WithTimeout(ctx, remaining)
	err := backend.ProvePortableSuspension(probe, i, intent)
	if err == nil {
		err = probe.Err()
	}
	cancel()
	a.mu.Lock()
	current, currentPhase, readErr := a.journal.instanceContext(ctx, i.ID)
	if readErr != nil || currentPhase != phase || !sameInstanceIdentity(current, i) || !current.CreatedAt.Equal(i.CreatedAt) || !current.ExpiresAt.Equal(i.ExpiresAt) || a.instanceExpired(current) || ctx.Err() != nil {
		return errors.New("remote suspension preflight was cancelled or superseded")
	}
	return err
}

func (a *Agent) pauseWithPortableSource(ctx context.Context, i core.Instance, intent worker.SuspensionIntent, backend worker.SuspensionEngine) error {
	if a.checkpoints != nil {
		if portable, ok := backend.(worker.RemoteSuspensionEngine); ok {
			return portable.PauseResidentPortable(ctx, i, intent)
		}
	}
	return backend.PauseResident(ctx, i, intent)
}

func (a *Agent) retainSuspendedCapture(ctx context.Context, q command, i core.Instance, r suspensionRecord, backend worker.SuspensionEngine) error {
	portable, ok := backend.(worker.RemoteSuspensionEngine)
	if !ok {
		return worker.ErrSuspensionPortableUnavailable
	}
	snapshot, valid := a.suspensionSnapshot(r, i)
	if !valid {
		return errors.New("remote capture identity is unavailable")
	}
	evidence, err := portable.ProveSuspendedCheckpoint(ctx, i, snapshot, primitiveSuspensionIntent(q, r))
	if err != nil {
		return err
	}

	// The caller already reserved this SID in active before native proof.
	// Recheck custody after the volume snapshot, without nesting either lock.
	a.mu.Lock()
	current := a.suspendedCaptureCurrentLocked(ctx, q, i, r, snapshot)
	_, readErr := a.capturedCheckpointContext(ctx, snapshot.ID)
	manager := a.volumeMgr
	a.mu.Unlock()
	if !current {
		return errors.New("remote capture was cancelled or expired")
	}
	fresh := errors.Is(readErr, sql.ErrNoRows)
	if readErr != nil && !fresh {
		return readErr
	}
	var observed *checkpointstore.WorkspaceLeases
	var expected []ExpectedCaptureVolume
	var object bool
	if fresh {
		expected, object, err = a.suspendedCaptureInventory(ctx, i.ID, r.Origin)
		if err != nil {
			return err
		}
		leases := checkpointstore.WorkspaceLeased
		if len(expected) == 0 {
			leases = a.captureWorkspaceLeases(ctx, i.ID, manager)
		}
		observed = &leases
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.suspendedCaptureCurrentLocked(ctx, q, i, r, snapshot) {
		return errors.New("remote capture was cancelled or expired")
	}
	record, err := a.captureRecordWithLeases(ctx, snapshot, &evidence, observed)
	if err != nil {
		return err
	}
	if fresh {
		record.ExpectedVolumes = expected
		switch {
		case len(expected) == 0:
			record.VolumeState = captureVolumesFinal
		case r.Origin != "paused" && r.VolumesSynced && object && a.relocatableVolumesEnabled():
			record.VolumeState = captureVolumesPending
		default:
			record.VolumeState = captureVolumesLocal
		}
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = putCapturedCheckpoint(tx, snapshot.ID, record); err != nil {
		return err
	}
	if a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	return tx.Commit()
}

func (a *Agent) suspendedCaptureCurrentLocked(ctx context.Context, q command, i core.Instance, r suspensionRecord, snapshot core.Snapshot) bool {
	if a.closed || a.selfFenced.Load() || ctx.Err() != nil || !a.active[i.ID] {
		return false
	}
	current, phase, err := a.journal.instanceContext(ctx, i.ID)
	if err != nil || phase != "suspension-pending" || !sameInstanceIdentity(current, i) || !current.CreatedAt.Equal(i.CreatedAt) || !current.ExpiresAt.Equal(i.ExpiresAt) || a.instanceExpired(current) {
		return false
	}
	authority, err := a.suspensionContext(ctx, i.ID)
	if err != nil || authority.Key != q.Key || authority.Digest != digest(q) || authority.Origin != r.Origin ||
		authority.FreezeKey != r.FreezeKey || authority.SnapshotID != r.SnapshotID || authority.VolumesSynced != r.VolumesSynced {
		return false
	}
	actual, snapshotPhase, err := a.journal.snapshotContext(ctx, snapshot.ID)
	if err != nil || (snapshotPhase != "starting" && snapshotPhase != "ready") ||
		(actual.EngineRef != "" && actual.EngineRef != snapshot.EngineRef) {
		return false
	}
	actual.EngineRef = snapshot.EngineRef
	if !sameSnapshotIdentity(actual, snapshot) {
		return false
	}
	var cancelled bool
	return a.journal.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM cancellations WHERE id IN (?,?))", i.ID, snapshot.ID).Scan(&cancelled) == nil && !cancelled
}

func (a *Agent) remotePublication(i core.Instance, r suspensionRecord) (command, checkpointPublication, string, error) {
	var record checkpointPublication
	if r.Remote == nil || r.SnapshotID == "" {
		return command{}, record, "", errors.New("remote suspension source is unavailable")
	}
	q := command{Operation: "checkpointPublish", ID: r.SnapshotID, Key: r.Remote.PublicationKey}
	var raw []byte
	var savedDigest, phase string
	if err := a.journal.db.QueryRow("SELECT digest,phase,payload FROM checkpoint_publications WHERE key=?", q.Key).Scan(&savedDigest, &phase, &raw); err != nil {
		return q, record, phase, err
	}
	if digest(q) != savedDigest || json.Unmarshal(raw, &record) != nil || record.SnapshotID != r.SnapshotID || record.Owner != i.Owner || record.Owner.Generation == 0 || record.Owner != a.owner(record.Owner.Generation) || record.ID != "c"+digestPayload([]byte(a.cfg.ID+"\x00"+a.Incarnation()+"\x00"+q.Key)) {
		return q, record, phase, errors.New("remote publication authority differs from the accepted suspension")
	}
	snapshot, valid := a.suspensionSnapshotLocked(r, i)
	if !valid || record.Captured.VolumeState == captureVolumesPending || !checkpointSpecMatchesSnapshot(record.Captured.Spec, snapshot) {
		return q, record, phase, errors.New("remote publication source identity changed")
	}
	captured, err := a.capturedCheckpoint(r.SnapshotID)
	if err != nil {
		return q, record, phase, err
	}
	// Companion pins are derived during publication, after the capture witness
	// was sealed. Keep them on record for the expected receipt calculation.
	published := record.Captured
	published.Spec.RangeRestore = nil
	x, _ := json.Marshal(captured)
	y, _ := json.Marshal(published)
	if string(x) != string(y) {
		return q, record, phase, errors.New("remote capture provenance changed")
	}
	return q, record, phase, nil
}

// Bind the original manifest to the durable archive summary and capture.
// Missing companions leave delivery unconfirmed so the exporter can repair them.
func (a *Agent) resolveRemotePublication(ctx context.Context, i core.Instance, r suspensionRecord, remoteLookup bool) (checkpointstore.Receipt, error) {
	q, record, phase, err := a.remotePublication(i, r)
	if err != nil || a.checkpoints == nil {
		return checkpointstore.Receipt{}, errors.Join(err, errors.New("remote publication lookup unavailable"))
	}
	var expected checkpointstore.Receipt
	if record.Parent != nil {
		expected, err = a.checkpoints.ExpectedIncrementalReceipt(record.ID, record.Archive.SHA256, record.Archive.Bytes, record.Captured.Spec, *record.Parent)
	} else {
		expected, err = a.checkpoints.ExpectedReceipt(record.ID, record.Archive.SHA256, record.Archive.Bytes, record.Captured.Spec)
	}
	if err != nil {
		return checkpointstore.Receipt{}, err
	}
	if r.Remote.Receipt.Version != 0 && r.Remote.Receipt != expected {
		return checkpointstore.Receipt{}, errors.New("remote source receipt differs from the accepted manifest")
	}
	if phase == "done" && record.Receipt == expected {
		return expected, nil
	}
	if known, ok := a.knownCheckpointReceipt(q, record); ok {
		if known != expected {
			return checkpointstore.Receipt{}, errors.New("remote completion witness has a different manifest")
		}
		record.Receipt = known
		a.projectCheckpointReceipt(ctx, q, record)
		return known, nil
	}
	if !remoteLookup || phase != "delivery" {
		return checkpointstore.Receipt{}, errors.New("remote commit remains unconfirmed")
	}
	receipt, err := a.checkpoints.Resolve(ctx, expected.ID, expected.ManifestSHA256)
	if err != nil {
		return checkpointstore.Receipt{}, err
	}
	if receipt != expected {
		return checkpointstore.Receipt{}, errors.New("resolved remote manifest differs from accepted publication")
	}
	if ref := record.Captured.Spec.RangeRestore; ref != nil {
		if err := a.checkpoints.VerifyRangeCompanions(ctx, record.Archive.SHA256, record.Parent, ref); err != nil {
			return checkpointstore.Receipt{}, err
		}
	}
	record.Receipt = receipt
	_, _ = a.saveCompletion(q, record.SnapshotID, core.Instance{}, core.Snapshot{ID: record.SnapshotID, Owner: record.Owner}, response{Checkpoint: &receipt}, true)
	a.projectCheckpointReceipt(ctx, q, record)
	return receipt, nil
}

func (a *Agent) proveRemoteSuspension(ctx context.Context, i core.Instance, r suspensionRecord, backend worker.SuspensionEngine) bool {
	portable, ok := backend.(worker.RemoteSuspensionEngine)
	if !ok || r.Remote == nil || r.Remote.Receipt.Version == 0 {
		return false
	}
	receipt, err := a.resolveRemotePublication(ctx, i, r, false)
	return err == nil && receipt == r.Remote.Receipt && a.proveSuspensionAbsent(ctx, i) && portable.ProvePortableSuspension(ctx, i, worker.SuspensionIntent{Origin: "hibernated", OperationKey: r.Key, FreezeKey: r.FreezeKey}) == nil
}

func (a *Agent) advanceRemoteHibernate(ctx context.Context, q command, i core.Instance, r suspensionRecord, backend worker.SuspensionEngine, mutate bool) response {
	unknown := func() response { return suspensionResponse(i, "suspension-pending") }
	if r.Remote == nil || a.checkpoints == nil || !a.proveSuspensionAbsent(ctx, i) {
		return unknown()
	}
	if r.Remote.Receipt.Version == 0 {
		if !a.remoteCaptureRecorded(ctx, i, r) {
			if err := a.retainSuspendedCapture(ctx, q, i, r, backend); err != nil {
				return unknown()
			}
		}
		if err := a.finalizeSuspendedCaptureVolumes(ctx, i.ID, r.SnapshotID); err != nil {
			return unknown()
		}
		if r.Stage != "remote-publish-intent" {
			if !mutate || a.suspensionStage(ctx, q, i, &r, "remote-publish-intent") != nil {
				return unknown()
			}
		}
		receipt, err := a.resolveRemotePublication(ctx, i, r, true)
		if err != nil && mutate && ctx.Err() == nil {
			portable, capable := backend.(checkpointBackend)
			if !capable {
				return unknown()
			}
			publication := command{Operation: "checkpointPublish", ID: r.SnapshotID, Key: r.Remote.PublicationKey}
			bounded, cancel := a.suspensionBoundedContext(ctx, i)
			out := a.publishCheckpoint(bounded, publication, portable)
			cancel()
			if out.Checkpoint != nil {
				receipt, err = a.resolveRemotePublication(ctx, i, r, false)
			}
		}
		if err != nil || !checkpointstore.ValidReceiptVersion(receipt.Version) {
			return unknown()
		}
		r.Remote.Receipt = receipt
		if a.suspensionStage(ctx, q, i, &r, "remote-published") != nil {
			return unknown()
		}
	}
	if !a.proveRemoteSuspension(ctx, i, r, backend) {
		return unknown()
	}
	receipt := r.Remote.Receipt
	if mutate {
		if err := a.checkpoints.PutPin(ctx, checkpointstore.Pin{
			Version: 1, CheckpointID: receipt.ID, ManifestSHA256: receipt.ManifestSHA256,
			SandboxID: i.ID, NodeID: a.cfg.ID, PinnedAt: time.Now().UTC(),
		}); err != nil {
			return unknown()
		}
	} else if pinned, err := a.checkpoints.HasPin(ctx, receipt.ID, i.ID); err != nil || !pinned {
		return unknown()
	}
	if !r.Remote.LocalRetired {
		if a.retireRemoteLocalSource(ctx, i, &r, mutate) != nil {
			return unknown()
		}
	}
	if err := a.retireSuspensionBackings(ctx, i.ID, mutate); err != nil {
		return unknown()
	}
	a.mu.Lock()
	current, readErr := a.suspension(i.ID)
	a.mu.Unlock()
	if readErr != nil || current.Key != r.Key || current.Digest != r.Digest {
		return unknown()
	}
	r = current
	return a.finishSuspension(ctx, q, i, r, "remote-hibernated", false)
}

func (a *Agent) remoteCaptureRecorded(ctx context.Context, i core.Instance, r suspensionRecord) bool {
	snapshot, valid := a.suspensionSnapshot(r, i)
	if !valid {
		return false
	}
	record, err := a.capturedCheckpointContext(ctx, r.SnapshotID)
	return err == nil && record.Evidence.Reference == snapshot.EngineRef && checkpointSpecMatchesSnapshot(record.Spec, snapshot) &&
		a.authenticSuspensionCapture(ctx, snapshot, record)
}

// Retire only the local source. The committed remote archive is immutable and
// intentionally survives instance resume/deletion; it is never garbage-collected here.
func (a *Agent) retireRemoteLocalSource(ctx context.Context, i core.Instance, r *suspensionRecord, mutate bool) error {
	if r.Remote == nil || !checkpointstore.ValidReceiptVersion(r.Remote.Receipt.Version) {
		return errors.New("cannot retire the only confirmed recovery source")
	}
	snapshot, valid := a.suspensionSnapshot(*r, i)
	if !valid {
		return errors.New("remote local source identity changed")
	}
	publication, retained, publicationPhase, publicationErr := a.remotePublication(i, *r)
	if publicationErr != nil {
		return publicationErr
	}
	if _, statErr := os.Lstat(retained.ArchivePath); !errors.Is(statErr, os.ErrNotExist) {
		if statErr != nil || !mutate {
			return errors.New("remote delivery archive retirement remains unproven")
		}
		if _, err := hashCheckpointFile(ctx, retained.ArchivePath, &retained.Archive); err != nil {
			return err
		}
		retained.Receipt = r.Remote.Receipt
		a.projectCheckpointReceipt(ctx, publication, retained)
		if _, err := os.Lstat(retained.ArchivePath); !errors.Is(err, os.ErrNotExist) {
			return errors.New("remote delivery archive remains retained")
		}
	}
	proof, ok := a.remoteCheckpointBackend(i)
	if !ok {
		return errors.New("local recovery source absence unavailable")
	}
	if err := a.proveDownloadAbsent(ctx, "dl-remote-"+snapshot.ID); err != nil {
		return err
	}
	if imported := r.Remote.Import; imported != nil {
		if mutate {
			if err := settleCheckpointImport(ctx, proof, snapshot.ID, imported.Fence, imported.Graph); err != nil {
				return err
			}
		}
		if proof.ProveCheckpointImportSettled(ctx, imported.Fence, imported.Graph) != nil {
			return errors.New("remote import publisher custody is unsettled")
		}
		if proof.ProveCheckpointGraphAbsent(ctx, snapshot.ID) != nil {
			if !mutate || proof.RemoveCheckpointGraph(ctx, snapshot.ID, imported.Graph) != nil || proof.ProveCheckpointGraphAbsent(ctx, snapshot.ID) != nil {
				return errors.New("remote imported graph remains retained")
			}
		}
	} else if proof.ProveCheckpointGraphAbsent(ctx, snapshot.ID) != nil {
		if !mutate || a.engine.RemoveSnapshot(ctx, snapshot) != nil || proof.ProveCheckpointGraphAbsent(ctx, snapshot.ID) != nil {
			return errors.New("local Full source remains retained")
		}
	}
	if err := a.confirmSnapshotCacheAbsent(ctx, snapshot.ID); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	current, err := a.suspension(i.ID)
	expected := current
	if current.Remote != nil && current.Remote.Receipt.Version == 0 && publicationPhase == "done" && retained.Receipt == r.Remote.Receipt {
		// A durably completed original publication can supply its exact known
		// receipt; this never turns unresolved delivery into a completion.
		source := *current.Remote
		source.Receipt = retained.Receipt
		expected.Remote = &source
	}
	if err != nil || current.Key != r.Key || current.Digest != r.Digest || !sameRecoveredSuspensionAuthority(expected, *r, r.Stage) {
		return errors.New("remote source changed during retirement")
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE bindings SET phase='removed' WHERE id=? AND kind='snapshot'", snapshot.ID); err != nil {
		return err
	}
	next := *r
	source := *r.Remote
	source.LocalRetired = true
	// The original import has just been proven settled and its exact graph
	// absent. Retire only a verified marker, atomically with the local charge;
	// an unknown/effect marker never authorizes a later materialization.
	if source.Import != nil && source.Import.Phase == "verified" {
		source.Import = nil
	}
	next.Remote = &source
	if err = putSuspension(tx, i.ID, next); err != nil {
		return err
	}
	if a.fencedOps[i.ID] != nil && a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	*r = next
	a.releaseAdmission(snapshot.ID, "snapshot")
	return nil
}

func (a *Agent) remoteCheckpointBackend(i core.Instance) (checkpointBackend, bool) {
	selected, ok := a.suspensionBackend(i)
	if !ok {
		return nil, false
	}
	backend, ok := selected.(checkpointBackend)
	return backend, ok
}

func (a *Agent) reserveRemoteImport(ctx context.Context, q command, i core.Instance, r suspensionRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	current, phase, err := a.journal.instance(i.ID)
	if err != nil || phase != "suspension-pending" || !sameInstanceIdentity(current, i) || !current.CreatedAt.Equal(i.CreatedAt) || !current.ExpiresAt.Equal(i.ExpiresAt) || a.instanceExpired(current) || ctx.Err() != nil {
		return errors.New("remote import was cancelled or expired")
	}
	if a.reservedSnapshots[r.SnapshotID] {
		return nil
	}
	if a.snapshotCount >= a.policy.MaxSnapshots {
		return errors.New("remote import snapshot capacity unavailable")
	}
	if a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	changed, err := a.journal.db.ExecContext(ctx, "UPDATE bindings SET phase='starting' WHERE id=? AND kind='snapshot' AND phase='removed'", r.SnapshotID)
	if err != nil {
		return err
	}
	rows, err := changed.RowsAffected()
	if err != nil || rows != 1 {
		return errors.New("remote import source reservation changed")
	}
	a.snapshotCount++
	a.reservedSnapshots[r.SnapshotID] = true
	return nil
}

func (a *Agent) materializeRemoteSuspension(ctx context.Context, q command, i core.Instance, r *suspensionRecord, backend checkpointBackend, mutate bool) error {
	if r.Remote == nil || !checkpointstore.ValidReceiptVersion(r.Remote.Receipt.Version) {
		return errors.New("remote native materialization capability unavailable")
	}
	if imported := r.Remote.Import; imported != nil {
		if imported.Phase == "effect" && imported.OperationKey != q.Key {
			return errors.New("an unknown original import cannot be rebound to another resume")
		}
		if backend.ProveCheckpointImportSettled(ctx, imported.Fence, imported.Graph) != nil || backend.ProveCheckpointGraph(ctx, r.SnapshotID, imported.Graph) != nil {
			return errors.New("original remote import remains unknown; no replay")
		}
		if imported.Phase == "effect" {
			imported.Phase = "verified"
			if a.suspensionStage(ctx, q, i, r, "remote-imported") != nil {
				return errors.New("remote import completion projection unavailable")
			}
		}
		return nil
	}
	if !mutate {
		return errors.New("remote materialization needs the explicit accepted resume")
	}
	if err := a.reserveRemoteImport(ctx, q, i, *r); err != nil {
		return err
	}
	captured, err := a.capturedCheckpoint(r.SnapshotID)
	if err != nil {
		return err
	}
	descriptor, err := a.checkpoints.Inspect(ctx, r.Remote.Receipt)
	if err != nil || descriptor.Runtime != captured.Spec.Runtime || descriptor.TemplateID != i.TemplateID || a.checkpointCompatibleForTemplate(backend, i.TemplateID, descriptor.Runtime) != nil {
		return errors.New("remote checkpoint runtime is incompatible")
	}
	localBaseDir := resolveLocalIncrementalBase(ctx, backend, descriptor, i.TemplateID)
	parent := filepath.Join(a.cfg.StateDir, "checkpoint-downloads")
	if protectedDir(parent) != nil {
		return errors.New("remote materialization directory unavailable")
	}
	downloadDir := filepath.Join(parent, "dl-remote-"+r.SnapshotID)
	if protectedDir(downloadDir) != nil {
		return errors.New("remote materialization directory unavailable")
	}
	var downloadClaim *worker.DiskCacheClaim
	reserveBytes, downloadInodes := checkpointDownloadSizeFor(descriptor, localBaseDir != "")
	if reserveBytes < 1 {
		reserveBytes = a.cfg.CheckpointStore.MaxArchiveBytes
	}
	if a.resources.DiskQuotaEnabled() {
		var reserveErr error
		downloadClaim, reserveErr = a.resources.ReserveCache(ctx, remoteDownloadPrefix+r.SnapshotID, worker.DiskCacheStaging, a.cfg.Worker.Home, reserveBytes, worker.DefaultStagingHostInodes)
		if reserveErr != nil {
			_ = os.Remove(downloadDir)
			return reserveErr
		}
	}
	materialize := a.checkpoints.Materialize
	if localBaseDir != "" {
		materialize = a.checkpoints.MaterializeDiff
	}
	bundle, err := materialize(ctx, r.Remote.Receipt, downloadDir)
	if err != nil {
		_ = os.Remove(downloadDir)
		if downloadClaim != nil {
			if _, statErr := os.Lstat(downloadDir); os.IsNotExist(statErr) {
				_ = downloadClaim.Release()
			} else {
				_ = downloadClaim.MarkUnknown("remote-download-cleanup-pending")
			}
		}
		return err
	}
	if downloadClaim != nil {
		_ = downloadClaim.Commit(reserveBytes, downloadInodes)
	}
	defer func() {
		closeErr := bundle.Close()
		_ = os.Remove(downloadDir)
		if downloadClaim != nil {
			if _, statErr := os.Lstat(downloadDir); closeErr == nil && os.IsNotExist(statErr) {
				_ = downloadClaim.Release()
			} else {
				_ = downloadClaim.MarkUnknown("remote-download-close-failed")
			}
		}
	}()
	// A same-sandbox wake always imports the full archive. Compare everything
	// sealed at capture time, not the later publication's companion pins.
	source := bundle.Spec
	source.RangeRestore = nil
	expectedSpec, _ := json.Marshal(captured.Spec)
	actualSpec, _ := json.Marshal(source)
	if string(expectedSpec) != string(actualSpec) || !a.allowsGuestPorts(checkpointGuestPorts(bundle.Spec.Version, bundle.Spec.GuestPorts)) {
		return errors.New("remote checkpoint source binding differs")
	}
	reader, err := bundle.OpenReader(ctx)
	if err != nil {
		return err
	}
	// Materialize verified the archive digest. Inspect reads the descriptor
	// only; the import below performs the sole structural member decode.
	graph, inspectErr := a.inspectCheckpointArchiveForTemplate(ctx, backend, i.TemplateID, reader, captured.Spec.Runtime)
	closeErr := reader.Close()
	if inspectErr != nil || closeErr != nil {
		return errors.Join(inspectErr, closeErr)
	}
	fence, err := worker.NewCheckpointImportFence(r.SnapshotID, a.resources.Identity(), a.templateHome(i.TemplateID), descriptor.ArchiveSHA256, graph)
	if err != nil || backend.ProveCheckpointGraphAbsent(ctx, r.SnapshotID) != nil {
		return errors.New("remote native graph scope is not absent")
	}
	importArchive, err := prepareNativeImport(ctx, backend, bundle, localBaseDir, r.SnapshotID, graph, fence)
	if err != nil {
		return err
	}
	r.Remote.Import = &remoteSuspensionImport{OperationKey: q.Key, Phase: "effect", Graph: graph, Fence: fence}
	if a.suspensionStage(ctx, q, i, r, "remote-import-effect") != nil {
		return errors.New("remote import effect intent was not acknowledged")
	}
	if err = importArchive(); err != nil {
		return err
	}
	if backend.ProveCheckpointImportSettled(ctx, fence, graph) != nil || backend.ProveCheckpointGraph(ctx, r.SnapshotID, graph) != nil {
		return errors.New("remote import completion remains unproven")
	}
	r.Remote.Import.Phase = "verified"
	r.Remote.LocalRetired = false
	return a.suspensionStage(ctx, q, i, r, "remote-imported")
}

func (a *Agent) advanceRemoteResume(ctx context.Context, q command, i core.Instance, r suspensionRecord, backend worker.SuspensionEngine, mutate bool) response {
	unknown := func() response { return suspensionResponse(i, "suspension-pending") }
	portable, capable := backend.(worker.RemoteSuspensionEngine)
	checkpoint, compatible := backend.(checkpointBackend)
	storage, selected := a.selectedStorage(i.StorageMode, i.StorageBindingID)
	if !capable || !compatible || !selected || r.Remote == nil || !checkpointstore.ValidReceiptVersion(r.Remote.Receipt.Version) {
		return unknown()
	}
	bounded, cancel := a.suspensionBoundedContext(ctx, i)
	defer cancel()
	ctx = bounded
	if r.Stage == "remote-hibernated" {
		if !a.proveRemoteSuspension(ctx, i, r, backend) {
			return unknown()
		}
		return a.finishSuspension(ctx, q, i, r, "remote-hibernated", true)
	}
	intent := primitiveSuspensionIntent(q, r)
	var runningResult core.LifecycleResult
	proveRunning := func() bool {
		if !a.proveInstance(ctx, i) {
			return false
		}
		result, err := backend.ProveSuspensionRunning(ctx, i, storage, intent)
		if err != nil {
			return false
		}
		// Keep destination metadata local until the original source authority
		// and graph have transferred into charged runtime backings.
		runningResult = result
		return true
	}
	if r.Stage == "running" {
		if proveRunning() {
			return a.finishSuspension(ctx, q, i, r, "running", false)
		}
		return unknown()
	}
	if r.Stage == "accepted" || r.Stage == "remote-materialize-intent" || r.Stage == "remote-import-effect" || r.Stage == "remote-imported" {
		if a.checkEgressRestore(ctx, i.ID, i.Egress, i.StorageMode, storage) != nil {
			return unknown()
		}
		// An explicit wake can re-pull the retained generation before any
		// local reservation or restore effect. Keep it pinned until native
		// restore owns an origin, or a failure retains remote custody.
		if mutate {
			_, release, err := a.ensureTemplateResidentAndPin(ctx, i.TemplateID, nil)
			if err != nil {
				if r.Stage == "accepted" {
					return a.finishSuspension(ctx, q, i, r, "remote-hibernated", true)
				}
				return unknown()
			}
			defer release()
		}
		if r.Stage == "accepted" {
			if !mutate || a.suspensionStage(ctx, q, i, &r, "remote-materialize-intent") != nil {
				return unknown()
			}
		}
		if err := a.materializeRemoteSuspension(ctx, q, i, &r, checkpoint, mutate); err != nil {
			return unknown()
		}
		if !mutate {
			return unknown()
		}
		// Only the publication carries the range pins. An authenticated wake
		// already has local RAM and must not query S3 again for a legacy reader.
		a.mu.Lock()
		snapshot, valid := a.suspensionSnapshotLocked(r, i)
		_, publication, _, err := a.remotePublication(i, r)
		a.mu.Unlock()
		if !valid || err != nil || !a.proveCheckpointArtifact(ctx, snapshot) ||
			a.suspensionStage(ctx, q, i, &r, "restore-intent") != nil {
			return unknown()
		}
		spec := publication.Captured.Spec
		restore := ctx
		var reader *worker.RemoteRangeReaderHolder
		if spec.RangeRestore == nil {
			restore, reader, err = a.tryOpenRemoteRangeReader(ctx, r.Remote.Receipt)
			if err != nil {
				return a.finishSuspension(ctx, q, i, r, "remote-hibernated", true)
			}
		}
		restore, err = a.resumeVolumes(restore, i.ID)
		if err != nil {
			a.finishRangeRestore(i.ID, reader, err)
			return a.finishSuspension(ctx, q, i, r, "remote-hibernated", true)
		}
		if err = a.restoreSuspensionBrokerSession(i, r.SealedDynamicRoutes); err != nil {
			a.finishRangeRestore(i.ID, reader, err)
			if a.releaseSandboxVolumes(ctx, i.ID, true, true) != nil {
				return unknown()
			}
			return a.finishSuspension(ctx, q, i, r, "remote-hibernated", true)
		}
		if restore.Err() != nil || a.selfFenced.Load() {
			a.finishRangeRestore(i.ID, reader, context.Canceled)
			return unknown()
		}
		err = portable.RestoreSuspendedCheckpoint(a.withLaunchQoS(restore, i), i, storage, snapshot, spec.Runtime, intent)
		a.finishRangeRestore(i.ID, reader, err)
		if worker.IsIndeterminateCustody(err) {
			return a.fenceInPlaceRestore(i)
		}
		if a.selfFenced.Load() {
			return unknown()
		}
		if err != nil {
			var cleanup interface{ CleanupComplete() bool }
			if errors.As(err, &cleanup) && cleanup.CleanupComplete() && a.proveSuspensionAbsent(ctx, i) && a.releaseSandboxVolumes(ctx, i.ID, true, true) == nil {
				a.retireSandboxBrokerSession(i.ID)
				return a.finishSuspensionResult(ctx, q, i, r, "remote-hibernated", true, err)
			}
			return unknown()
		}
	}
	if r.Stage == "restore-intent" {
		if !proveRunning() || a.suspensionStage(ctx, q, i, &r, "restored") != nil {
			return unknown()
		}
	}
	if r.Stage == "restored" {
		if !proveRunning() || a.clearResumedVolumePins(ctx, i.ID) != nil {
			return unknown()
		}
		// The backing transfer clears Remote, so retain it for a failed unpin.
		if a.checkpoints != nil && a.checkpoints.DeletePin(ctx, r.Remote.Receipt.ID, i.ID) != nil {
			return unknown()
		}
		if a.pinSuspensionBacking(ctx, q, i, &r) != nil {
			return unknown()
		}
		r.EnvdObservation = core.EnvdObservation{}
		if core.ValidEnvdVersion(runningResult.EnvdVersion) {
			r.EnvdObservation = core.EnvdObservation{Version: runningResult.EnvdVersion, Origin: core.EnvdObservationOrigin{Owner: i.Owner, SandboxID: i.ID, OperationKey: q.Key}}
		}
		return a.finishSuspension(ctx, q, i, r, "running", false)
	}
	return unknown()
}

func remoteSuspensionStage(stage string) bool {
	return strings.HasPrefix(stage, "remote-")
}

func (a *Agent) retireRemoteSuspensionArtifact(ctx context.Context, i core.Instance, r suspensionRecord, mutate bool) error {
	if r.Remote == nil {
		return errors.New("remote artifact responsibility missing")
	}
	if r.Remote.Receipt.Version == 0 {
		_, _, phase, err := a.remotePublication(i, r)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			if phase == "export" || phase == "delivery" {
				if r.Remote.Import != nil || !a.terminalRemoteSourceDisposal(ctx, i, r) {
					return errors.New("original remote publication responsibility remains unsettled")
				}
				// Local terminal retirement is independent of unresolved export
				// or S3 delivery. Preserve the exact publication and transport
				// for its original operation's later lookup; never re-export.
			} else {
				receipt, lookupErr := a.resolveRemotePublication(ctx, i, r, true)
				if lookupErr != nil {
					return lookupErr
				}
				r.Remote.Receipt = receipt
			}
		}
	}
	if checkpointstore.ValidReceiptVersion(r.Remote.Receipt.Version) {
		if err := a.retireRemoteLocalSource(ctx, i, &r, mutate); err != nil {
			return err
		}
		if a.checkpoints != nil {
			if mutate {
				if err := a.checkpoints.DeletePin(ctx, r.Remote.Receipt.ID, i.ID); err != nil {
					return err
				}
			} else if pinned, err := a.checkpoints.HasPin(ctx, r.Remote.Receipt.ID, i.ID); err != nil || pinned {
				return errors.New("remote checkpoint pin remains retained")
			}
		}
	} else {
		// No committed source is invented. Either publication was never
		// accepted, or terminal disposal retained its independent uncertain
		// export/delivery. Never touch transport bytes or the publication row.
		snapshot, valid := a.suspensionSnapshot(r, i)
		proof, ok := a.remoteCheckpointBackend(i)
		if !valid || !ok {
			return errors.New("unpublished remote local-source identity unavailable")
		}
		if proof.ProveCheckpointGraphAbsent(ctx, snapshot.ID) != nil {
			selected, selectedOK := a.suspensionBackend(i)
			ownership, owned := selected.(worker.SuspensionBackingEngine)
			captured, captureErr := a.capturedCheckpoint(snapshot.ID)
			if mutate && errors.Is(captureErr, sql.ErrNoRows) {
				captured, captureErr = a.retainTerminalRemoteCaptureOwnership(ctx, i, r, snapshot)
			}
			if !mutate || !selectedOK || !owned || captureErr != nil || !checkpointSpecMatchesSnapshot(captured.Spec, snapshot) || ctx.Err() != nil {
				return errors.New("unpublished local source ownership is unconfirmed")
			}
			member := worker.CheckpointMember{ID: captured.Evidence.NativeID, Name: "capture", Scope: "full", Digest: captured.Evidence.NativeDigest}
			if ownership.ProveSuspensionBackingSubset(ctx, snapshot, member) != nil || a.engine.RemoveSnapshot(ctx, snapshot) != nil || proof.ProveCheckpointGraphAbsent(ctx, snapshot.ID) != nil {
				return errors.New("unpublished local source remains retained")
			}
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	current, err := a.suspension(i.ID)
	if err != nil || current.Key != r.Key || current.Digest != r.Digest || !sameRecoveredSuspensionAuthority(current, r, r.Stage) {
		return errors.New("remote artifact authority changed during cleanup")
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE bindings SET phase='removed' WHERE id=? AND kind='snapshot'", r.SnapshotID); err != nil {
		return err
	}
	snapshotID := r.SnapshotID
	if len(r.Backings) == 0 {
		r.SnapshotID, r.Remote = "", nil
	}
	setSuspensionAuthorityFormat(&r)
	if err = putSuspension(tx, i.ID, r); err != nil {
		return err
	}
	if a.fencedOps[i.ID] != nil && a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	a.releaseAdmission(snapshotID, "snapshot")
	return nil
}

func (a *Agent) terminalRemoteSourceDisposal(ctx context.Context, i core.Instance, r suspensionRecord) bool {
	a.mu.Lock()
	current, phase, err := a.journal.instance(i.ID)
	authority, authorityErr := a.suspension(i.ID)
	activeExport := a.active[r.SnapshotID]
	terminal := phase == "removing" || phase == "cancelling" || phase == "removed" || phase == "cancelled" || a.instanceExpired(i)
	valid := err == nil && authorityErr == nil && terminal && !activeExport && ctx.Err() == nil && sameInstanceIdentity(current, i) && current.CreatedAt.Equal(i.CreatedAt) && current.ExpiresAt.Equal(i.ExpiresAt) && authority.Key == r.Key && authority.Digest == r.Digest && sameRecoveredSuspensionAuthority(authority, r, r.Stage)
	a.mu.Unlock()
	return valid && a.proveSuspensionAbsent(ctx, i)
}

// A failed capture acknowledgement is not a failed physical artifact. Only
// terminal disposal may derive its original Full ownership, and only while the
// exact accepted capture-intent and private source still own that artifact.
// This retains cleanup evidence, never a capture completion or runnable source.
func (a *Agent) retainTerminalRemoteCaptureOwnership(ctx context.Context, i core.Instance, r suspensionRecord, snapshot core.Snapshot) (capturedCheckpoint, error) {
	bad := func() (capturedCheckpoint, error) {
		return capturedCheckpoint{}, errors.New("terminal original capture ownership unavailable or changed")
	}
	if r.Stage != "capture-intent" || r.Remote == nil || snapshot.ID != r.SnapshotID || r.Remote.Receipt.Version != 0 || r.Remote.Import != nil ||
		(r.Origin != "ready" && r.Origin != "paused" && r.Origin != "hibernated") || !a.terminalRemoteSourceDisposal(ctx, i, r) {
		return bad()
	}
	selected, supported := a.suspensionBackend(i)
	terminal, capable := selected.(interface {
		ProveTerminalSuspendedCheckpoint(context.Context, core.Instance, core.Snapshot, worker.SuspensionIntent) (worker.CheckpointCapture, error)
	})
	if !supported || !capable {
		return bad()
	}
	type custody struct {
		binding, authority, intent, result, snapshot, fork []byte
		bindingPhase, snapshotPhase                        string
	}
	// Both reads run under a.mu. Raw accepted codecs remain comparison
	// authority; neither a current-codec projection nor native evidence may
	// replace changed command, source, lifecycle, allocation or lifetime bytes.
	readLocked := func() (custody, command, error) {
		var facts custody
		var q command
		deny := func() (custody, command, error) {
			return custody{}, command{}, errors.New("terminal capture custody changed")
		}
		var sid, dg, operationPhase string
		if ctx.Err() != nil || a.closed || a.active[r.SnapshotID] ||
			i.Owner.Generation == 0 || i.Owner != a.owner(i.Owner.Generation) ||
			a.journal.db.QueryRow("SELECT payload,phase FROM bindings WHERE id=? AND kind='instance'", i.ID).Scan(&facts.binding, &facts.bindingPhase) != nil {
			return deny()
		}
		var current instanceDTO
		if json.Unmarshal(facts.binding, &current) != nil || !sameObservationBinding(current.core(), i) ||
			(facts.bindingPhase != "removing" && facts.bindingPhase != "cancelling" && facts.bindingPhase != "removed" && facts.bindingPhase != "cancelled" && !a.instanceExpired(i)) ||
			a.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", "suspension:"+i.ID).Scan(&facts.authority) != nil {
			return deny()
		}
		authority, err := decodeSuspensionAuthority(facts.authority)
		if err != nil || !sameRecoveredSuspensionAuthority(authority, r, r.Stage) ||
			a.journal.db.QueryRow("SELECT o.sid,o.digest,o.phase,o.result,t.payload FROM operations o JOIN intents t ON t.key=o.key WHERE o.key=?", r.Key).Scan(&sid, &dg, &operationPhase, &facts.result, &facts.intent) != nil ||
			sid != i.ID || dg != r.Digest || operationPhase != "pending" || digestPayload(facts.intent) != dg ||
			json.Unmarshal(facts.intent, &q) != nil || !validCommand(q) || digest(q) != dg ||
			q.Operation != "remoteHibernate" || q.Key != r.Key || q.ID != i.ID || !validSuspensionFreezeKey(r.FreezeKey, i.ID) ||
			r.Origin == "ready" && r.FreezeKey != q.Key {
			return deny()
		}
		var outcome response
		if json.Unmarshal(facts.result, &outcome) != nil || !outcome.Pending || outcome.CleanupConfirmed ||
			outcome.Checkpoint != nil || outcome.CaptureEvidence != nil || outcome.Snapshot != nil {
			return deny()
		}
		var expires int64
		ports, err := readBindingPorts(a.journal.db, i.ID)
		if err != nil || !a.matchesPortReservationLocked(i.ID, i.Ports, ports) ||
			a.journal.db.QueryRow("SELECT expires FROM deadlines WHERE id=?", i.ID).Scan(&expires) != nil || expires != i.ExpiresAt.UnixNano() {
			return deny()
		}
		if a.journal.db.QueryRow("SELECT payload,phase FROM bindings WHERE id=? AND kind='snapshot'", snapshot.ID).Scan(&facts.snapshot, &facts.snapshotPhase) != nil ||
			(facts.snapshotPhase != "starting" && facts.snapshotPhase != "cancelling" && facts.snapshotPhase != "removing") ||
			a.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", snapshot.ID).Scan(&facts.fork) != nil {
			return deny()
		}
		var retained snapshotDTO
		var fork forkDTO
		if json.Unmarshal(facts.snapshot, &retained) != nil || json.Unmarshal(facts.fork, &fork) != nil ||
			!slices.Equal(fork.GuestPorts, i.GuestPorts()) {
			return deny()
		}
		actual := retained.core()
		if actual.EngineRef != "" && actual.EngineRef != "platform-"+actual.ID+":capture" {
			return deny()
		}
		actual.EngineRef = "platform-" + actual.ID + ":capture"
		source := fork.core()
		source.Ports = i.Ports
		if !sameSnapshotIdentity(actual, snapshot) || !sameObservationBinding(source, i) {
			return deny()
		}
		if _, err = a.capturedCheckpoint(snapshot.ID); !errors.Is(err, sql.ErrNoRows) {
			return deny()
		}
		return facts, q, nil
	}
	a.mu.Lock()
	before, q, err := readLocked()
	a.mu.Unlock()
	if err != nil {
		return bad()
	}
	// The selected original backend proves ended-run/Full/frozen-binary
	// custody outside a.mu. It neither acknowledges nor replays capture.
	evidence, err := terminal.ProveTerminalSuspendedCheckpoint(ctx, i, snapshot, primitiveSuspensionIntent(q, r))
	if err != nil || !suspensionCapturedNativeID.MatchString(evidence.NativeID) ||
		!strings.HasPrefix(evidence.NativeDigest, "sha256:") || !validCheckpointDigest(strings.TrimPrefix(evidence.NativeDigest, "sha256:")) {
		return bad()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	after, _, err := readLocked()
	if err != nil || !bytes.Equal(before.binding, after.binding) || !bytes.Equal(before.authority, after.authority) ||
		!bytes.Equal(before.intent, after.intent) || !bytes.Equal(before.result, after.result) ||
		!bytes.Equal(before.snapshot, after.snapshot) || !bytes.Equal(before.fork, after.fork) ||
		before.bindingPhase != after.bindingPhase || before.snapshotPhase != after.snapshotPhase {
		return bad()
	}
	captured, err := a.captureRecord(snapshot, &evidence)
	if err != nil {
		return bad()
	}
	raw, err := json.Marshal(captured)
	if err != nil {
		return bad()
	}
	tx, err := a.journal.db.Begin()
	if err != nil {
		return bad()
	}
	defer tx.Rollback()
	// An existing row, even an equal one, is never overwritten by this path.
	// Snapshot state, suspension stage, operation and publication stay intact.
	if _, err = tx.Exec("INSERT INTO checkpoint_captures(id,payload) VALUES(?,?)", snapshot.ID, raw); err != nil {
		return bad()
	}
	if err = tx.Commit(); err != nil {
		return bad()
	}
	return captured, nil
}
