package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/worker"
)

type checkpointImport struct {
	ID             string                       `json:"id"`
	TargetSID      string                       `json:"targetSID"`
	OperationKey   string                       `json:"operationKey"`
	RestoreRequest CreateRequest                `json:"restoreRequest"`
	Receipt        checkpointstore.Receipt      `json:"receipt"`
	Spec           checkpointstore.ForkSpec     `json:"spec"`
	Graph          worker.CheckpointGraph       `json:"graph"`
	Snapshot       snapshotDTO                  `json:"snapshot"`
	Fence          worker.CheckpointImportFence `json:"fence"`
}

func checkpointDownloadSize(d checkpointstore.Descriptor) (bytes, inodes int64) {
	inodes = 2 // stage directory and archive
	if d.BaseArchiveBytes != 0 {
		inodes++
	}
	return d.ArchiveBytes + d.BaseArchiveBytes, inodes
}

func resolveLocalIncrementalBase(ctx context.Context, backend checkpointBackend, d checkpointstore.Descriptor, templateID string) string {
	if d.Version != 2 || d.ParentCheckpointID == "" {
		return ""
	}
	inc, ok := backend.(localBaseIncrementalImportBackend)
	if !ok {
		return ""
	}
	dir, ok := inc.LocalIncrementalBaseDir(ctx, d.ParentCheckpointID, templateID, d.Runtime)
	if !ok {
		return ""
	}
	return dir
}

func checkpointDownloadSizeFor(d checkpointstore.Descriptor, localBase bool) (bytes, inodes int64) {
	if localBase {
		return d.ArchiveBytes, 2
	}
	return checkpointDownloadSize(d)
}

// Borrow the staged files and resolve backend capability before recording an effect.
// Only the returned action may cross the native import fence.
func prepareNativeImport(ctx context.Context, backend checkpointBackend, bundle *checkpointstore.Bundle, localBaseDir, id string, graph worker.CheckpointGraph, fence worker.CheckpointImportFence) (func() error, error) {
	archive, err := bundle.NativeArchive()
	if err != nil {
		return nil, err
	}
	if !bundle.IsIncremental() {
		return func() error { return backend.ImportCheckpoint(ctx, archive, id, graph, fence) }, nil
	}
	if localBaseDir != "" {
		inc, ok := backend.(localBaseIncrementalImportBackend)
		if !ok {
			return nil, errors.ErrUnsupported
		}
		return func() error {
			return inc.ImportIncrementalCheckpointFromBaseDir(ctx, localBaseDir, archive, id, graph, fence)
		}, nil
	}
	inc, ok := backend.(incrementalImportBackend)
	if !ok {
		return nil, errors.ErrUnsupported
	}
	base, err := bundle.BaseArchive()
	if err != nil {
		return nil, err
	}
	return func() error { return inc.ImportIncrementalCheckpoint(ctx, base, archive, id, graph, fence) }, nil
}

func (a *Agent) checkpointImport(id string) (checkpointImport, string, error) {
	var record checkpointImport
	var phase string
	var encoded []byte
	err := a.journal.db.QueryRow("SELECT phase,payload FROM checkpoint_imports WHERE id=?", id).Scan(&phase, &encoded)
	if err == nil && json.Unmarshal(encoded, &record) != nil {
		err = errors.New("invalid imported checkpoint ownership")
	}
	return record, phase, err
}
func pendingCheckpointTarget(a *Agent, id string) response {
	out := pending()
	out.Instance = &instanceDTO{ID: id, Owner: a.owner(1)}
	return out
}
func (a *Agent) restoreCheckpointOperation(ctx context.Context, q command, backend checkpointBackend) (out response) {
	request := q.Create
	if request == nil || !a.acceptsID(request.ID, false) || request.TimeoutSeconds < 1 || request.TimeoutSeconds > 86400 || request.OperationID == "" {
		return refused("invalid_request")
	}
	// Admission and pin adoption apply to the checkpoint RPC. The import's
	// identity and its inner restore command do not depend on either.
	admission, adoptPin := request.CheckpointAdmission, request.AdoptCheckpointPin
	if admission != "" || adoptPin {
		original := *request
		original.CheckpointAdmission = ""
		original.AdoptCheckpointPin = false
		request = &original
		q.Create = request
	}
	if request.StorageMode != "" && core.ValidateStorageMode(request.StorageMode, request.StorageBindingID) != nil {
		return refused("invalid_request")
	}
	restoreGrantRoutes, routeErr := validateRestoreEgressRequest(request.Egress)
	if routeErr != nil {
		return refused("invalid_request")
	}
	if !a.hasBrokerRoutes(restoreGrantRoutes) {
		return refused("egress_not_permitted")
	}
	artifactID, err := core.ExecutionIDForOperation(a.routeTag, true, "checkpoint-import:"+request.OperationID)
	if err != nil {
		return refused("invalid_request")
	}
	runImportedRestore := func() response {
		res := a.execute(ctx, command{Operation: "restore", ID: artifactID, Key: "restore:" + request.OperationID, Create: request})
		if res.Code != "" && !res.Pending && res.CleanupConfirmed {
			var queued bool
			a.mu.Lock()
			queuedErr := a.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE id=? AND kind='snapshot')", artifactID).Scan(&queued)
			a.mu.Unlock()
			if queuedErr == nil && queued {
				// executor.go durably queued (artifactID, 'snapshot') into
				// cancellations inside the same atomic transaction as retiring target.
				// Attempt immediate cleanup so disk_cache and snapshot slot are freed
				// before returning; the cancellation worker remains the crash-safe fallback.
				_ = a.execute(ctx, command{Operation: "removeSnapshot", ID: artifactID, Key: "removeSnapshot:" + artifactID})
			}
		}
		return res
	}
	operationDigest := digest(q)
	a.mu.Lock()
	if a.closed || a.active[request.ID] || a.active[artifactID] {
		a.mu.Unlock()
		return pendingCheckpointTarget(a, request.ID)
	}
	_, targetPhase, targetErr := a.journal.instance(request.ID)
	if targetErr != nil && !errors.Is(targetErr, sql.ErrNoRows) {
		a.mu.Unlock()
		return pendingCheckpointTarget(a, request.ID)
	}
	if targetErr == nil && bindingTerminal(targetPhase) {
		a.mu.Unlock()
		return refused("instance_cancelled")
	}
	record, phase, lookupErr := a.checkpointImport(artifactID)
	if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
		a.mu.Unlock()
		return pendingCheckpointTarget(a, request.ID)
	}
	if errors.Is(lookupErr, sql.ErrNoRows) && a.ambiguousAdmissions[artifactID] {
		a.mu.Unlock()
		return pendingCheckpointTarget(a, request.ID)
	}
	if errors.Is(lookupErr, sql.ErrNoRows) && targetErr == nil {
		a.mu.Unlock()
		return refused("instance_conflict")
	}
	if errors.Is(lookupErr, sql.ErrNoRows) {
		var reserved string
		reservedErr := a.journal.db.QueryRow("SELECT id FROM checkpoint_imports WHERE target_sid=?", request.ID).Scan(&reserved)
		if reservedErr == nil && reserved != artifactID {
			a.mu.Unlock()
			return refused("operation_conflict")
		}
		if reservedErr != nil && !errors.Is(reservedErr, sql.ErrNoRows) {
			a.mu.Unlock()
			return pendingCheckpointTarget(a, request.ID)
		}
		// Absence and the decision to admit share the same lock. Never
		// inspect the store, download, or reserve a slot for replay alone.
		if admission == CheckpointReplayOnly {
			a.mu.Unlock()
			return refused("not_accepted")
		}
		if admission == CheckpointStaticOnly && request.TemplateID != "" && !a.staticTemplates[request.TemplateID] {
			a.mu.Unlock()
			return refused("template_manifest_mismatch")
		}
	}
	if lookupErr == nil {
		var savedDigest string
		if a.journal.db.QueryRow("SELECT digest FROM checkpoint_imports WHERE id=?", artifactID).Scan(&savedDigest) != nil || record.TargetSID != request.ID || record.Receipt != *q.Checkpoint {
			a.mu.Unlock()
			return refused("operation_conflict")
		}
		if operationDigest != savedDigest {
			a.mu.Unlock()
			return refused("operation_conflict")
		}
		if !a.allowsGuestPorts(checkpointGuestPorts(record.Spec.Version, record.Spec.GuestPorts)) {
			a.mu.Unlock()
			return refused("checkpoint_incompatible")
		}
		if phase == "cancelled" {
			a.mu.Unlock()
			return refused("instance_cancelled")
		}
		// An exact replay can adopt the controller's replacement pin even
		// when this import was originally admitted without pin custody.
		if adoptPin && retainCheckpointPin(a.journal.db, record.TargetSID, record.Receipt) != nil {
			a.mu.Unlock()
			return pendingCheckpointTarget(a, request.ID)
		}
		if phase == "verified" {
			a.mu.Unlock()
			return runImportedRestore()
		}
	}
	if request.TemplateID != "" && !a.templateReady(request.TemplateID) {
		a.mu.Unlock()
		return refused("invalid_request")
	}
	if lookupErr != nil && a.egressAdmissionFence != "" {
		reason := a.egressAdmissionFence
		a.mu.Unlock()
		return refused(reason)
	}
	if lookupErr != nil && a.checkEgressAuditPersistence(ctx) != nil {
		a.mu.Unlock()
		return refused("egress_audit_persistence_unavailable")
	}
	if lookupErr != nil && (a.policy.Draining || a.snapshotCount >= a.policy.MaxSnapshots || a.instanceCount >= a.policy.MaxInstances || !a.canAllocatePortsLocked(1)) {
		a.mu.Unlock()
		return refused("node_capacity")
	}
	a.active[request.ID], a.active[artifactID] = true, true
	a.foregroundCreates.Add(1)
	a.mu.Unlock()
	importActive := true
	releaseImport := func() {
		if importActive {
			a.mu.Lock()
			delete(a.active, request.ID)
			delete(a.active, artifactID)
			a.foregroundCreates.Add(-1)
			a.mu.Unlock()
			importActive = false
		}
	}
	defer releaseImport()
	if lookupErr == nil && phase == "effect" {
		// An unknown import is only queried. Never re-import again.
		if backend.ProveCheckpointGraph(ctx, artifactID, record.Graph) != nil || a.finishCheckpointImport(ctx, record) != nil {
			return pendingCheckpointTarget(a, request.ID)
		}
		releaseImport()
		return runImportedRestore()
	}
	descriptor, err := a.checkpoints.Inspect(ctx, *q.Checkpoint)
	if err != nil {
		return checkpointFailure(err)
	}
	if !a.allowsGuestPorts(descriptor.GuestPorts) {
		return refused("checkpoint_incompatible")
	}
	selectedTemplate := request.TemplateID
	if selectedTemplate == "" {
		selectedTemplate = descriptor.TemplateID
		if lookupErr != nil && admission == CheckpointStaticOnly && !a.staticTemplates[selectedTemplate] {
			return refused("template_manifest_mismatch")
		}
	}
	if a.checkpointCompatibleForTemplate(backend, selectedTemplate, descriptor.Runtime) != nil {
		return refused("checkpoint_incompatible")
	}
	localBaseDir := resolveLocalIncrementalBase(ctx, backend, descriptor, selectedTemplate)
	parent := filepath.Join(a.cfg.StateDir, "checkpoint-downloads")
	if protectedDir(parent) != nil {
		return pendingCheckpointTarget(a, request.ID)
	}
	downloadDir := filepath.Join(parent, "dl-"+artifactID)
	if protectedDir(downloadDir) != nil {
		return pendingCheckpointTarget(a, request.ID)
	}
	var downloadClaim *worker.DiskCacheClaim
	reserveBytes, downloadInodes := checkpointDownloadSizeFor(descriptor, localBaseDir != "")
	if reserveBytes < 1 {
		reserveBytes = a.cfg.CheckpointStore.MaxArchiveBytes
	}
	if a.resources.DiskQuotaEnabled() {
		var reserveErr error
		downloadClaim, reserveErr = a.resources.ReserveCache(ctx, "staging-download:"+artifactID, worker.DiskCacheStaging, a.cfg.Worker.Home, reserveBytes, worker.DefaultStagingHostInodes)
		if reserveErr != nil {
			_ = os.Remove(downloadDir)
			if errors.Is(reserveErr, worker.ErrResourceUnavailable) {
				return refused("node_capacity")
			}
			return pendingCheckpointTarget(a, request.ID)
		}
	}
	materialize := a.checkpoints.Materialize
	if localBaseDir != "" {
		materialize = a.checkpoints.MaterializeDiff
	}
	bundle, err := materialize(ctx, *q.Checkpoint, downloadDir)
	if err != nil {
		_ = os.Remove(downloadDir)
		if downloadClaim != nil {
			if _, statErr := os.Lstat(downloadDir); os.IsNotExist(statErr) {
				_ = downloadClaim.Release()
			} else {
				_ = downloadClaim.MarkUnknown("checkpoint-download-cleanup-pending")
			}
		}
		return checkpointFailure(err)
	}
	if downloadClaim != nil {
		_ = downloadClaim.Commit(reserveBytes, downloadInodes)
	}
	downloadReleased := false
	releaseDownload := func() {
		if downloadReleased {
			return
		}
		downloadReleased = true
		closeErr := bundle.Close()
		_ = os.Remove(downloadDir)
		if downloadClaim != nil {
			if _, statErr := os.Lstat(downloadDir); closeErr == nil && os.IsNotExist(statErr) {
				_ = downloadClaim.Release()
			} else {
				_ = downloadClaim.MarkUnknown("checkpoint-download-close-failed")
			}
		}
	}
	defer releaseDownload()
	if !a.allowsGuestPorts(checkpointGuestPorts(bundle.Spec.Version, bundle.Spec.GuestPorts)) {
		return refused("checkpoint_incompatible")
	}
	binding, ok := a.selectedStorage(bundle.Spec.StorageMode, bundle.Spec.StorageBindingID)
	tpl, ready := a.templateInfo(selectedTemplate)
	if request.TemplateManifestSHA256 != "" && tpl.ManifestSHA256 != request.TemplateManifestSHA256 {
		return refused("template_manifest_mismatch")
	}
	if !ready || !tpl.Ready {
		return refused("template_unavailable")
	}
	if tpl.Profile.CPUCount != bundle.Spec.Runtime.CPUCount || tpl.Profile.MemoryMB != bundle.Spec.Runtime.MemoryMB || tpl.Profile.DiskSizeMB != bundle.Spec.Runtime.DiskSizeMB || a.checkpointCompatibleForTemplate(backend, selectedTemplate, bundle.Spec.Runtime) != nil {
		return refused("checkpoint_incompatible")
	}
	if !ok || binding.Endpoint != bundle.Spec.Endpoint || binding.Bucket != bundle.Spec.Bucket || bundle.Spec.Runtime != descriptor.Runtime || bundle.Spec.TemplateID != selectedTemplate || (request.StorageMode != "" && request.StorageMode != bundle.Spec.StorageMode) || (request.StorageBindingID != "" && request.StorageBindingID != bundle.Spec.StorageBindingID) {
		return refused("snapshot_binding_mismatch")
	}
	var captured egress.Captured
	if bundle.Spec.Version < 4 {
		// Interpretation v1: historical archives carry trusted storage only,
		// never an implicit Internet grant. The original specification bytes stay
		// unchanged; the destination binding records this explicit deny capture.
		captured, err = a.resolveEgress(ctx, request.ID, egress.Request{}, bundle.Spec.StorageMode, binding)
	} else {
		// Fork/restore NEVER implicitly inherits parent credential route grants.
		captured, err = egress.StripCredentialRoutes(*bundle.Spec.Egress)
		if err == nil {
			err = a.checkEgressRestore(ctx, request.ID, captured, bundle.Spec.StorageMode, binding)
		}
	}
	if err != nil {
		return refused("egress_restore_incompatible")
	}
	if len(restoreGrantRoutes) > 0 {
		candidate, grantErr := egress.WithCredentialRoutes(captured, restoreGrantRoutes)
		if grantErr != nil {
			return refused("invalid_request")
		}
		if a.checkEgressRestore(ctx, request.ID, candidate, bundle.Spec.StorageMode, binding) != nil {
			return refused("egress_not_permitted")
		}
	}
	if lookupErr != nil {
		a.mu.Lock()
		custodyErr := a.loadEgressCustody(ctx)
		reason := a.egressAdmissionFence
		a.mu.Unlock()
		if custodyErr != nil {
			return refused("egress_ceiling_unavailable")
		}
		if reason != "" {
			return refused(reason)
		}
	}
	reader, err := bundle.OpenReader(ctx)
	if err != nil {
		out := checkpointFailure(err)
		return out
	}
	// The verified store digest binds the bytes. Inspect reads only the
	// descriptor; ImportCheckpoint validates sparse members in its one decode.
	graph, inspectErr := a.inspectCheckpointArchiveForTemplate(ctx, backend, selectedTemplate, reader, bundle.Spec.Runtime)
	readerCloseErr := reader.Close()
	if readerCloseErr != nil {
		out := pendingCheckpointTarget(a, request.ID)
		return out
	}
	if inspectErr != nil {
		return refused("checkpoint_incompatible")
	}
	fence, fenceErr := worker.NewCheckpointImportFence(artifactID, a.resources.Identity(), a.templateHome(selectedTemplate), descriptor.ArchiveSHA256, graph)
	if fenceErr != nil {
		return refused("checkpoint_incompatible")
	}
	importArchive, err := prepareNativeImport(ctx, backend, bundle, localBaseDir, artifactID, graph, fence)
	if errors.Is(err, errors.ErrUnsupported) {
		return refused("checkpoint_incompatible")
	}
	if err != nil {
		return checkpointFailure(err)
	}
	if lookupErr == nil && record.Fence.Version != 0 && record.Fence != fence {
		return refused("checkpoint_conflict")
	}
	if lookupErr == nil {
		x, _ := json.Marshal(record.Graph)
		y, _ := json.Marshal(graph)
		sx, _ := json.Marshal(record.Spec)
		sy, _ := json.Marshal(bundle.Spec)
		if string(x) != string(y) || string(sx) != string(sy) {
			return refused("checkpoint_conflict")
		}
	} else {
		record = checkpointImport{ID: artifactID, TargetSID: request.ID, Receipt: *q.Checkpoint, Spec: bundle.Spec, Graph: graph, Snapshot: snapshotWire(core.Snapshot{ID: artifactID, SourceID: bundle.Spec.SourceID, EngineRef: "platform-" + artifactID + ":capture", AccessToken: bundle.Spec.AccessToken, StorageBindingID: bundle.Spec.StorageBindingID, StorageMode: bundle.Spec.StorageMode, Endpoint: bundle.Spec.Endpoint, Bucket: bundle.Spec.Bucket, Owner: a.owner(1), CreatedAt: graph.CapturedAt, State: "starting"})}
		record.Snapshot.Egress = captured
		record.Fence = fence
		record.OperationKey = q.Key
		record.RestoreRequest = *request
		if record.Snapshot.CreatedAt.IsZero() {
			return refused("checkpoint_corrupt")
		}
		if a.acceptCheckpointImport(record, operationDigest, tpl, adoptPin) != nil {
			return pendingCheckpointTarget(a, request.ID)
		}
	}
	if record.Fence.Version == 0 {
		// An accepted record has not crossed its native effect fence. Bind
		// the current invocation protocol before allowing its first dispatch;
		// an already-effectful legacy record never takes this path.
		record.Fence = fence
		encoded, encodeErr := json.Marshal(record)
		if encodeErr != nil {
			return pendingCheckpointTarget(a, request.ID)
		}
		updated, updateErr := a.journal.db.Exec("UPDATE checkpoint_imports SET payload=? WHERE id=? AND digest=? AND phase='accepted'", encoded, artifactID, operationDigest)
		if updateErr != nil {
			return pendingCheckpointTarget(a, request.ID)
		}
		if changed, _ := updated.RowsAffected(); changed != 1 {
			return pendingCheckpointTarget(a, request.ID)
		}
	}
	if ctx.Err() != nil {
		return pendingCheckpointTarget(a, request.ID)
	}
	if backend.ProveCheckpointGraphAbsent(ctx, artifactID) != nil {
		return pendingCheckpointTarget(a, request.ID)
	}
	a.mu.Lock()
	var currentTargetPhase string
	targetReadErr := a.journal.db.QueryRow("SELECT phase FROM bindings WHERE id=?", request.ID).Scan(&currentTargetPhase)
	if targetReadErr != nil && !errors.Is(targetReadErr, sql.ErrNoRows) {
		a.mu.Unlock()
		return pendingCheckpointTarget(a, request.ID)
	}
	var currentArtifactPhase string
	if a.journal.db.QueryRow("SELECT phase FROM bindings WHERE id=? AND kind='snapshot'", artifactID).Scan(&currentArtifactPhase) != nil {
		a.mu.Unlock()
		return pendingCheckpointTarget(a, request.ID)
	}
	cancelled := targetReadErr == nil && (bindingTerminal(currentTargetPhase) || currentTargetPhase == "cancelling" || currentTargetPhase == "removing")
	cancelled = cancelled || bindingTerminal(currentArtifactPhase) || currentArtifactPhase == "cancelling" || currentArtifactPhase == "removing"
	if cancelled {
		a.mu.Unlock()
		a.queueCheckpointImportCleanup(record)
		return refused("instance_cancelled")
	}
	result, e := a.journal.db.Exec("UPDATE checkpoint_imports SET phase='effect' WHERE id=? AND digest=? AND phase='accepted'", artifactID, operationDigest)
	if e != nil {
		a.mu.Unlock()
		return pendingCheckpointTarget(a, request.ID)
	}
	changed, _ := result.RowsAffected()
	a.mu.Unlock()
	if changed != 1 {
		return pendingCheckpointTarget(a, request.ID)
	}
	// This durable effect fence is BEFORE the first native artifact mutation.
	if importArchive() != nil {
		return pendingCheckpointTarget(a, request.ID)
	}
	if a.finishCheckpointImport(ctx, record) != nil {
		return pendingCheckpointTarget(a, request.ID)
	}
	releaseDownload()
	releaseImport()
	return runImportedRestore()
}
func (a *Agent) acceptCheckpointImport(record checkpointImport, digest string, selected TemplateInfo, adoptPin bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if current, ok := a.templateInfo(record.Spec.TemplateID); !ok || !current.Equal(selected) {
		return errors.New("checkpoint template changed during download")
	}
	if a.closed || a.egressAdmissionFence != "" || a.snapshotCount >= a.policy.MaxSnapshots {
		return errors.New("checkpoint admission unavailable")
	}
	if _, _, e := a.journal.instance(record.TargetSID); e == nil {
		return errors.New("checkpoint target already bound")
	} else if !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	tx, err := a.journal.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = putBinding(tx, record.ID, "snapshot", record.Snapshot, nil, "starting"); err != nil {
		return err
	}
	source := forkFromCheckpoint(record.Spec)
	source.Egress = record.Snapshot.Egress
	fork, _ := json.Marshal(forkWire(source, checkpointGuestPorts(record.Spec.Version, record.Spec.GuestPorts)))
	if _, err = tx.Exec("INSERT INTO forks VALUES(?,?)", record.ID, fork); err != nil {
		return err
	}
	encoded, _ := json.Marshal(record)
	if _, err = tx.Exec("INSERT INTO checkpoint_imports VALUES(?,?,?,'accepted',?)", record.ID, record.TargetSID, digest, encoded); err != nil {
		return err
	}
	if adoptPin {
		if err = retainCheckpointPin(tx, record.TargetSID, record.Receipt); err != nil {
			return err
		}
	}
	// Reserve in memory before commit acknowledgement; uncertainty retains it.
	a.snapshotCount++
	a.reservedSnapshots[record.ID] = true
	err = tx.Commit()
	if err != nil {
		a.ambiguousAdmissions[record.ID] = true
	}
	return err
}
func (a *Agent) finishCheckpointImport(ctx context.Context, record checkpointImport) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var phase string
	if tx.QueryRow("SELECT phase FROM bindings WHERE id=?", record.ID).Scan(&phase) != nil || bindingTerminal(phase) {
		return errors.New("import artifact cancelled or terminal")
	}
	record.Snapshot.State = "ready"
	encoded, _ := json.Marshal(record.Snapshot)
	publishPhase := "ready"
	if phase == "cancelling" {
		publishPhase = "cancelling"
	}
	if _, err = tx.Exec("UPDATE bindings SET payload=?,phase=? WHERE id=?", encoded, publishPhase, record.ID); err != nil {
		return err
	}
	changed, updateErr := tx.Exec("UPDATE checkpoint_imports SET phase='verified' WHERE id=? AND phase IN ('effect','verified')", record.ID)
	if updateErr != nil {
		return updateErr
	}
	rows, _ := changed.RowsAffected()
	if rows != 1 {
		return errors.New("checkpoint import effect fence missing")
	}
	head, ok := record.Graph.Head()
	if !ok {
		return errors.New("checkpoint graph head missing")
	}
	capture := capturedCheckpoint{Evidence: worker.CheckpointCapture{Reference: record.Snapshot.EngineRef, NativeID: head.ID, NativeDigest: head.Digest, Runtime: record.Spec.Runtime}, Spec: record.Spec}
	if err = putCapturedCheckpoint(tx, record.ID, capture); err != nil {
		return err
	}
	return tx.Commit()
}
func (a *Agent) queueCheckpointImportCleanup(record checkpointImport) {
	a.mu.Lock()
	defer a.mu.Unlock()
	tx, err := a.journal.db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	if !a.ownsCheckpointImport(record, record.ID) {
		return
	}
	if _, err = tx.Exec("UPDATE bindings SET phase='cancelling' WHERE id=? AND phase NOT IN ('removed','cancelled')", record.ID); err != nil {
		return
	}
	if _, err = tx.Exec("INSERT INTO cancellations VALUES(?,'snapshot') ON CONFLICT(id) DO NOTHING", record.ID); err != nil {
		return
	}
	tx.Commit()
}
func (a *Agent) ownsCheckpointNativeRef(ref string) bool {
	group, member, ok := strings.Cut(ref, ":")
	if !ok || !strings.HasPrefix(group, "platform-") {
		return false
	}
	id := strings.TrimPrefix(group, "platform-")
	record, _, err := a.checkpointImport(id)
	if err != nil {
		return false
	}
	_, bindingPhase, bindingErr := a.journal.snapshot(id)
	if bindingErr != nil || bindingTerminal(bindingPhase) {
		return false
	}
	for _, expected := range record.Graph.Members {
		if expected.Name == member {
			return true
		}
	}
	return false
}
