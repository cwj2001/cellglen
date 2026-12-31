package nodeagent

import (
	"cmp"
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
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/worker"
)

type checkpointImport struct {
	ID               string                            `json:"id"`
	TargetSID        string                            `json:"targetSID"`
	OperationKey     string                            `json:"operationKey"`
	RestoreRequest   CreateRequest                     `json:"restoreRequest"`
	Receipt          checkpointstore.Receipt           `json:"receipt"`
	Spec             checkpointstore.ForkSpec          `json:"spec"`
	Graph            worker.CheckpointGraph            `json:"graph"`
	Snapshot         snapshotDTO                       `json:"snapshot"`
	Fence            worker.CheckpointImportFence      `json:"fence"`
	DowngradeReasons []checkpointstore.DowngradeReason `json:"downgradeReasons,omitempty"`
	// Target authority only. The reusable imported snapshot remains stripped.
	RouteGrants []egress.CredentialRouteGrant `json:"credentialRouteGrants,omitempty"`
}

func (record *checkpointImport) isRemoteUFFD() bool {
	head, ok := record.Graph.Head()
	return ok && head.Scope == worker.CheckpointScopeRemoteUFFD
}

type remoteUFFDCheckpointBackend interface {
	UsesUFFDMemoryBackend() bool
	InspectRemoteUFFDCheckpointArchive(context.Context, string, string, checkpointstore.ArchiveReader, checkpointstore.RuntimeIdentity) (worker.CheckpointGraph, error)
	InspectRemoteUFFDBaseArchive(context.Context, checkpointstore.ArchiveReader, checkpointstore.RuntimeIdentity) error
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

type coldCheckpointBackend interface {
	CheckpointRestoreABI(templateID string) (checkpointstore.RuntimeABI, error)
	InspectRootfsCheckpointArchive(context.Context, string, string, checkpointstore.ArchiveReader, checkpointstore.RuntimeIdentity) (worker.CheckpointGraph, error)
	ImportRootfsCheckpoint(context.Context, *os.File, *os.File, string, worker.CheckpointGraph, worker.CheckpointImportFence, checkpointstore.RuntimeIdentity) error
	RestoreCheckpointCold(context.Context, core.Instance, core.Storage, core.Snapshot, worker.CheckpointGraph, checkpointstore.RestoreFidelity) (core.LifecycleResult, error)
}

func (record checkpointImport) targetTemplate() string {
	return cmp.Or(record.RestoreRequest.TemplateID, record.Spec.TemplateID)
}

func (record checkpointImport) forkSource() core.Instance {
	source := forkFromCheckpoint(record.Spec)
	source.TemplateID = record.targetTemplate()
	source.Egress = record.Snapshot.Egress
	return source
}

// Adoption belongs to the immutable import, never to an ordinary restore
// wire request. Keep the grant in the outer digest and the import journal.
func (record checkpointImport) restoreCommand() command {
	inner := record.RestoreRequest
	inner.AdoptVolumeLeases = false
	return command{Operation: "restore", ID: record.ID, Key: "restore:" + inner.OperationID, Create: &inner}
}

func (record checkpointImport) volumesOnly() bool {
	return record.RestoreRequest.RestoreFidelity == checkpointstore.FidelityVolumesOnly
}

func (a *Agent) restoreColdCheckpoint(ctx context.Context, i core.Instance, storage core.Storage, snapshot core.Snapshot, record checkpointImport) (core.LifecycleResult, error) {
	backend, ok := a.engine.(coldCheckpointBackend)
	if !ok {
		return core.LifecycleResult{}, errors.ErrUnsupported
	}
	return backend.RestoreCheckpointCold(a.withLaunchQoS(ctx, i), i, storage, snapshot, record.Graph, record.RestoreRequest.RestoreFidelity)
}

func (a *Agent) planCheckpointRestore(ctx context.Context, backend checkpointBackend, receipt checkpointstore.Receipt, descriptor checkpointstore.Descriptor, tpl TemplateInfo, dryRun bool) (checkpointstore.RestorePlan, response) {
	r := descriptor.Runtime
	compatible := tpl.TemplateID == descriptor.TemplateID && tpl.Profile.CPUCount == r.CPUCount && tpl.Profile.MemoryMB == r.MemoryMB &&
		tpl.Profile.DiskSizeMB == r.DiskSizeMB && a.checkpointCompatibleForTemplate(backend, tpl.TemplateID, r) == nil
	memory := checkpointstore.RestorePlan{Fidelity: checkpointstore.FidelityMemory}
	cold, ok := backend.(coldCheckpointBackend)
	if compatible && (!dryRun || !ok) {
		return memory, response{} // Do not require cold-boot support or a second store read for exact restores.
	}
	if !ok {
		return checkpointstore.RestorePlan{}, refused("checkpoint_incompatible")
	}
	abi, err := cold.CheckpointRestoreABI(tpl.TemplateID)
	if err != nil {
		if compatible {
			return memory, response{}
		}
		return checkpointstore.RestorePlan{}, refused("checkpoint_incompatible")
	}
	if descriptor.BaseArchiveSHA256 != "" {
		// Inspect verified the receipt's base object; rootfs import downloads
		// it independently of any template or memory compatibility.
		abi.AvailableRootfsBases = append(abi.AvailableRootfsBases, descriptor.BaseArchiveSHA256)
	}
	plan, err := a.checkpoints.PlanRestoreFidelity(ctx, receipt, abi)
	if err != nil {
		return checkpointstore.RestorePlan{}, checkpointFailure(err)
	}
	// Metadata hints cannot override native compatibility proof in either direction.
	if compatible {
		return memory, response{}
	}
	if !plan.Downgraded() {
		return checkpointstore.RestorePlan{}, refused("checkpoint_incompatible")
	}
	plan.Volumes = nil // The public plan is about ABI, not captured user metadata.
	return plan, response{}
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
func checkpointTemplatePinRefusal(err error) response {
	var remote *Error
	if errors.As(err, &remote) && remote != nil && remote.Code != "" {
		return refused(remote.Code)
	}
	return refused("template_unavailable")
}

func (a *Agent) restoreCheckpointOperation(ctx context.Context, q command, backend checkpointBackend) (out response) {
	request := q.Create
	if request == nil || !a.acceptsID(request.ID, false) || request.TimeoutSeconds < 1 || request.TimeoutSeconds > 86400 || request.OperationID == "" {
		return refused("invalid_request")
	}
	// Admission and pin adoption apply to the checkpoint RPC. The import's
	// identity and its inner restore command do not depend on either.
	admission, adoptPin, lazy := request.CheckpointAdmission, request.AdoptCheckpointPin, request.LazyTemplateSync
	if admission != "" || adoptPin || lazy != nil {
		original := *request
		original.CheckpointAdmission = ""
		original.AdoptCheckpointPin = false
		original.LazyTemplateSync = nil
		request = &original
		q.Create = request
	}
	if lazy != nil && (!lazy.valid() || lazy.TemplateID != request.TemplateID ||
		request.TemplateManifestSHA256 != "" && lazy.ManifestSHA256 != request.TemplateManifestSHA256) {
		return refused("invalid_request")
	}
	switch request.RestoreFidelity {
	case "", checkpointstore.FidelityMemory, checkpointstore.FidelityRootfs, checkpointstore.FidelityVolumesOnly:
	default:
		return refused("invalid_request")
	}
	if request.StorageMode != "" && core.ValidateStorageMode(request.StorageMode, request.StorageBindingID) != nil {
		return refused("invalid_request")
	}
	restoreGrantRoutes, routeErr := validateRestoreEgressRequest(request.Egress)
	if routeErr != nil {
		return refused("invalid_request")
	}
	var brokerAdmission *egressbroker.RouteAdmission
	artifactID, err := core.ExecutionIDForOperation(a.routeTag, true, "checkpoint-import:"+request.OperationID)
	if err != nil {
		return refused("invalid_request")
	}
	var reservation *volumeAdoptionReservation
	var releaseVolumes func()
	defer func() {
		if releaseVolumes != nil {
			releaseVolumes()
		}
	}()
	reserveVolumes := func(spec checkpointstore.ForkSpec, template string, fidelity checkpointstore.RestoreFidelity) response {
		if !request.AdoptVolumeLeases {
			if len(spec.WorkspaceVolumes) != 0 || fidelity == "" && spec.WorkspaceLeases == checkpointstore.WorkspaceLeased {
				return refused("checkpoint_incompatible")
			}
			return response{}
		}
		if len(spec.WorkspaceVolumes) == 0 {
			return refused("invalid_request")
		}
		if fidelity != "" || request.RestoreFidelity != "" || request.MinFidelity != "" {
			return refused("checkpoint_incompatible")
		}
		var failure response
		reservation, releaseVolumes, failure = a.reserveAdoption(ctx, request.ID, template, spec.WorkspaceVolumes)
		return failure
	}
	runImportedRestore := func(record checkpointImport) response {
		run := ctx
		if reservation != nil {
			run = context.WithValue(run, volumeAdoptionKey{}, reservation)
		}
		inner := record.restoreCommand()
		inner.brokerAdmission = brokerAdmission
		res := a.execute(run, inner)
		if res.Code == "" && !res.Pending {
			// Use the admitted tier on replay, never re-plan an accepted import.
			res.CheckpointPlan = &checkpointstore.RestorePlan{
				Fidelity: cmp.Or(record.RestoreRequest.RestoreFidelity, checkpointstore.FidelityMemory),
				Reasons:  record.DowngradeReasons,
			}
		}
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
	// The hint is delivery-only. A replay without it names the same
	// operation, and replay-only recovery cannot pull an unadmitted build.
	var pinnedTemplate TemplateInfo
	if admission == "" && request.TemplateID != "" {
		tpl, release, pinErr := a.ensureTemplateResidentAndPin(ctx, request.TemplateID, lazy)
		if pinErr != nil {
			if lazy != nil {
				return checkpointTemplatePinRefusal(pinErr)
			}
			// A legacy replay can succeed without an installed template
			// when it only reports a settled result.
		} else {
			pinnedTemplate = tpl
			defer release()
		}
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
		if adoptPin && !record.RestoreRequest.AdoptVolumeLeases && retainCheckpointPin(a.journal.db, record.TargetSID, record.Receipt) != nil {
			a.mu.Unlock()
			return pendingCheckpointTarget(a, request.ID)
		}
		if phase == "verified" {
			a.mu.Unlock()
			// Completed restores only report their existing journal outcome.
			// An interrupted pre-dispatch start must reacquire its reservations.
			if targetErr != nil || targetPhase == "starting" {
				if failure := reserveVolumes(record.Spec, record.targetTemplate(), record.RestoreRequest.RestoreFidelity); failure.Code != "" {
					return failure
				}
			}
			return runImportedRestore(record)
		}
	}
	if request.TemplateID != "" && !a.templateReady(request.TemplateID) {
		a.mu.Unlock()
		return refused("invalid_request")
	}
	if pinnedTemplate.Ready && !pinnedTemplate.Equal(a.templates[request.TemplateID]) {
		a.mu.Unlock()
		return refused("template_manifest_mismatch")
	}
	if reason := a.effectiveAdmissionFenceLocked(); lookupErr != nil && reason != "" {
		a.mu.Unlock()
		return refused(reason)
	}
	if lookupErr != nil && a.checkEgressAuditPersistence(ctx) != nil {
		a.mu.Unlock()
		return refused("egress_audit_persistence_unavailable")
	}
	if lookupErr != nil && (a.policy.Draining || a.snapshotCount >= a.policy.MaxSnapshots || a.instanceCount >= a.maxInstancesLocked() || !a.canAllocatePortsLocked(1)) {
		a.mu.Unlock()
		return refused("node_capacity")
	}
	a.active[request.ID], a.active[artifactID] = true, true
	a.addForegroundCreateLocked(1)
	a.mu.Unlock()
	importActive := true
	releaseImport := func() {
		if importActive {
			a.mu.Lock()
			delete(a.active, request.ID)
			delete(a.active, artifactID)
			a.addForegroundCreateLocked(-1)
			a.mu.Unlock()
			importActive = false
		}
	}
	defer releaseImport()
	if lookupErr == nil && phase == "effect" {
		// An unknown import is only queried. Never re-import again.
		if failure := reserveVolumes(record.Spec, record.targetTemplate(), record.RestoreRequest.RestoreFidelity); failure.Code != "" {
			return failure
		}
		if backend.ProveCheckpointGraph(ctx, artifactID, record.Graph) != nil || a.finishCheckpointImport(ctx, record) != nil {
			return pendingCheckpointTarget(a, request.ID)
		}
		releaseImport()
		return runImportedRestore(record)
	}
	inspect := a.checkpoints.InspectFork
	if lookupErr == nil {
		inspect = a.checkpoints.InspectAdmittedFork
	}
	descriptor, spec, err := inspect(ctx, *q.Checkpoint)
	if err != nil {
		if lookupErr == nil {
			return pendingCheckpointTarget(a, request.ID)
		}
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
	binding, ok := a.selectedStorage(spec.StorageMode, spec.StorageBindingID)
	tpl, ready := a.templateInfo(selectedTemplate)
	if admission == "" && !pinnedTemplate.Ready && selectedTemplate != "" {
		info, release, err := a.ensureTemplateResidentAndPin(ctx, selectedTemplate, nil)
		if err != nil {
			return checkpointTemplatePinRefusal(err)
		}
		defer release()
		tpl, ready = info, true
	} else if pinnedTemplate.Ready && !pinnedTemplate.Equal(tpl) {
		return refused("template_manifest_mismatch")
	}
	if request.TemplateManifestSHA256 != "" && tpl.ManifestSHA256 != request.TemplateManifestSHA256 {
		return refused("template_manifest_mismatch")
	}
	if !ready || !tpl.Ready {
		return refused("template_unavailable")
	}
	plan, failure := a.planCheckpointRestore(ctx, backend, *q.Checkpoint, descriptor, tpl, false)
	if failure.Code != "" || failure.Pending {
		return failure
	}
	// The original private RestoreFidelity grants exactly one cold tier.
	// The opt-in HTTP floor permits that tier or a better one, never worse.
	var fidelity checkpointstore.RestoreFidelity // empty is the legacy inner memory command
	if plan.Downgraded() {
		if request.RestoreFidelity != plan.Fidelity && request.MinFidelity != plan.Fidelity && request.MinFidelity != checkpointstore.FidelityVolumesOnly {
			return refused("checkpoint_incompatible")
		}
		fidelity = plan.Fidelity
	}
	if lookupErr == nil {
		if record.RestoreRequest.RestoreFidelity != fidelity {
			return refused("checkpoint_conflict")
		}
		if pinned := record.RestoreRequest.TemplateManifestSHA256; pinned != "" && pinned != tpl.ManifestSHA256 {
			return refused("template_manifest_mismatch")
		}
	}
	if !ok || lookupErr != nil && !a.storageAdmissionAllowed(spec.StorageBindingID) || binding.Endpoint != spec.Endpoint || binding.Bucket != spec.Bucket || (request.StorageMode != "" && request.StorageMode != spec.StorageMode) || (request.StorageBindingID != "" && request.StorageBindingID != spec.StorageBindingID) {
		return refused("snapshot_binding_mismatch")
	}
	var captured egress.Captured
	if spec.Version < 4 {
		// Historical archives never carry an implicit Internet grant.
		captured, err = a.resolveEgress(ctx, request.ID, egress.Request{}, spec.StorageMode, binding)
	} else {
		// Fork/restore NEVER implicitly inherits parent credential route grants.
		captured, err = egress.StripCredentialRoutes(*spec.Egress)
		if err == nil {
			err = a.checkEgressRestore(ctx, request.ID, captured, spec.StorageMode, binding)
		}
	}
	if err != nil {
		return refused("egress_restore_incompatible")
	}
	restorePolicy := captured
	if len(restoreGrantRoutes) > 0 {
		var grantErr error
		restorePolicy, grantErr = egress.WithCredentialRoutes(captured, restoreGrantRoutes)
		if grantErr != nil {
			return refused("invalid_request")
		}
		restorePolicy, brokerAdmission, grantErr = a.admitBrokerRoutes(restorePolicy, nil)
		if grantErr != nil || lookupErr == nil && !slices.Equal(record.RouteGrants, restorePolicy.CredentialRouteGrants) ||
			a.checkEgressRestore(ctx, request.ID, restorePolicy, spec.StorageMode, binding) != nil {
			return refused("egress_not_permitted")
		}
	}
	var ceilingGen uint64
	if lookupErr != nil {
		a.mu.Lock()
		custodyErr := a.loadEgressCustody(ctx)
		ceilingGen = a.egressCeilingGen
		reason := a.effectiveAdmissionFenceLocked()
		a.mu.Unlock()
		if reason != "" {
			return refused(reason)
		}
		if custodyErr != nil {
			return refused("egress_ceiling_unavailable")
		}
	}
	if failure := reserveVolumes(spec, selectedTemplate, fidelity); failure.Code != "" {
		return failure
	}
	var prepared preparedCheckpointImport
	if fidelity != checkpointstore.FidelityVolumesOnly {
		var pinnedScope string
		if lookupErr == nil {
			head, ok := record.Graph.Head()
			if !ok || head.Scope == "" {
				return pendingCheckpointTarget(a, request.ID)
			}
			pinnedScope = head.Scope
		}
		prepared, failure = a.stageCheckpointImport(ctx, backend, descriptor, spec, *q.Checkpoint, selectedTemplate, artifactID, request.ID, fidelity, pinnedScope)
		if failure.Code != "" || failure.Pending {
			return failure
		}
		defer prepared.release()
	}
	graph, fence := prepared.graph, prepared.fence
	if lookupErr == nil && record.Fence.Version != 0 && record.Fence != fence {
		return refused("checkpoint_conflict")
	}
	if lookupErr == nil {
		x, _ := json.Marshal(record.Graph)
		y, _ := json.Marshal(graph)
		sx, _ := json.Marshal(record.Spec)
		sy, _ := json.Marshal(spec)
		if string(x) != string(y) || string(sx) != string(sy) {
			return refused("checkpoint_conflict")
		}
	} else {
		created := graph.CapturedAt
		if fidelity == checkpointstore.FidelityVolumesOnly {
			created = time.Now().UTC()
		}
		if created.IsZero() {
			return refused("checkpoint_corrupt")
		}
		snapshot := snapshotWire(core.Snapshot{ID: artifactID, SourceID: spec.SourceID, EngineRef: "platform-" + artifactID + ":capture", AccessToken: spec.AccessToken, StorageBindingID: spec.StorageBindingID, StorageMode: spec.StorageMode, Endpoint: spec.Endpoint, Bucket: spec.Bucket, Owner: a.owner(1), CreatedAt: created, State: "starting"})
		snapshot.Egress = captured
		inner := *request
		inner.MinFidelity = ""
		inner.RestoreFidelity = fidelity
		if fidelity != "" {
			inner.TemplateManifestSHA256 = tpl.ManifestSHA256
		}
		record = checkpointImport{ID: artifactID, TargetSID: request.ID, Receipt: *q.Checkpoint, Spec: spec, Graph: graph, Snapshot: snapshot, Fence: fence, OperationKey: q.Key, RestoreRequest: inner}
		record.DowngradeReasons = plan.Reasons
		if brokerAdmission != nil {
			record.RouteGrants = brokerAdmission.Grants
		}
		// An external policy-apply need not touch the agent's generation.
		// Check the actual restore grant, then independently resolve the live
		// destination ceiling: a compatible capture can come from another host.
		if a.checkEgressRestore(ctx, request.ID, restorePolicy, spec.StorageMode, binding) != nil {
			return refused("egress_restore_incompatible")
		}
		current, err := a.resolveEgress(ctx, "egress-custody", egress.Request{}, "none", core.Storage{})
		if err != nil {
			return refused("egress_ceiling_unavailable")
		}
		if err = a.acceptCheckpointImport(ctx, record, operationDigest, tpl, adoptPin, ceilingGen, current.CeilingDigest); err != nil {
			if errors.Is(err, errCheckpointCeilingChanged) {
				return refused("egress_ceiling_unavailable")
			}
			return pendingCheckpointTarget(a, request.ID)
		}
	}
	if ctx.Err() != nil || backend.ProveCheckpointGraphAbsent(ctx, artifactID) != nil {
		return pendingCheckpointTarget(a, request.ID)
	}
	if !record.volumesOnly() && record.Fence.Version == 0 {
		// Only an accepted (not yet effectful) legacy import may bind a fence.
		record.Fence = fence
		encoded, encodeErr := json.Marshal(record)
		if encodeErr != nil {
			return pendingCheckpointTarget(a, request.ID)
		}
		a.journal.latchCheckpointImports()
		updated, updateErr := a.journal.db.Exec("UPDATE checkpoint_imports SET payload=? WHERE id=? AND digest=? AND phase='accepted'", encoded, artifactID, operationDigest)
		if updateErr != nil {
			return pendingCheckpointTarget(a, request.ID)
		}
		if changed, _ := updated.RowsAffected(); changed != 1 {
			return pendingCheckpointTarget(a, request.ID)
		}
	}
	a.mu.Lock()
	if a.selfFenced.Load() {
		a.mu.Unlock()
		return pendingCheckpointTarget(a, request.ID)
	}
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
	if record.volumesOnly() {
		a.mu.Unlock()
		// No native mutation is dispatched. The verified fork remains in the
		// normal restore/cleanup journal until explicitly retired.
		if a.finishCheckpointImport(ctx, record) != nil {
			return pendingCheckpointTarget(a, request.ID)
		}
		releaseImport()
		return runImportedRestore(record)
	}
	a.journal.latchCheckpointImports()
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
	if prepared.apply() != nil {
		return pendingCheckpointTarget(a, request.ID)
	}
	if a.finishCheckpointImport(ctx, record) != nil {
		return pendingCheckpointTarget(a, request.ID)
	}
	prepared.release()
	releaseImport()
	return runImportedRestore(record)
}

type preparedCheckpointImport struct {
	graph   worker.CheckpointGraph
	fence   worker.CheckpointImportFence
	apply   func() error
	release func() error
}

// Each attempt owns exactly one claim. Before a full fallback, prove the
// smaller download absent and release its claim, including on a failed GET.
func (a *Agent) downloadCheckpoint(ctx context.Context, artifactID string, receipt checkpointstore.Receipt, descriptor checkpointstore.Descriptor, localBase, fresh bool, meta *checkpointstore.RangeRestoreRef) (*checkpointstore.Bundle, func() error, error) {
	parent := filepath.Join(a.cfg.StateDir, "checkpoint-downloads")
	dir := filepath.Join(parent, "dl-"+artifactID)
	if protectedDir(parent) != nil || protectedDir(dir) != nil {
		return nil, nil, checkpointstore.ErrUnavailable
	}
	bytes, inodes := checkpointDownloadSizeFor(descriptor, localBase)
	if meta != nil {
		bytes = meta.MetaArchive.Bytes
		if !localBase && meta.BaseMetaArchive != nil {
			bytes += meta.BaseMetaArchive.Bytes
		}
	}
	var claim *worker.DiskCacheClaim
	var err error
	if a.resources.DiskQuotaEnabled() {
		claim, err = a.resources.ReserveCache(ctx, downloadPrefix+artifactID, worker.DiskCacheStaging, a.cfg.Worker.Home, bytes, worker.DefaultStagingHostInodes)
		if err != nil {
			_ = os.Remove(dir)
			return nil, nil, err
		}
	}
	var bundle *checkpointstore.Bundle
	switch {
	case meta != nil:
		bundle, err = a.checkpoints.MaterializeRangeMeta(ctx, receipt, dir, !localBase, fresh)
	case localBase:
		bundle, err = a.checkpoints.MaterializeDiff(ctx, receipt, dir)
	default:
		bundle, err = a.checkpoints.Materialize(ctx, receipt, dir)
	}
	released := false
	release := func() error {
		if released {
			return nil
		}
		released = true
		var closeErr error
		if bundle != nil {
			closeErr = bundle.Close()
		}
		_ = os.Remove(dir)
		if _, statErr := os.Lstat(dir); closeErr != nil || !os.IsNotExist(statErr) {
			_ = claim.MarkUnknown("checkpoint-download-cleanup-pending")
			return checkpointstore.ErrUnavailable
		}
		return claim.Release()
	}
	if err == nil {
		err = claim.Commit(bytes, inodes)
	}
	if err != nil {
		if release() != nil {
			return nil, nil, checkpointstore.ErrUnavailable
		}
		return nil, nil, err
	}
	return bundle, release, nil
}

func missingRangeCompanion(err error) bool {
	return errors.Is(err, checkpointstore.ErrNotFound) || errors.Is(err, checkpointstore.ErrCorrupt)
}

func (a *Agent) stageCheckpointImport(ctx context.Context, backend checkpointBackend, descriptor checkpointstore.Descriptor, spec checkpointstore.ForkSpec, receipt checkpointstore.Receipt, selectedTemplate, artifactID, targetID string, fidelity checkpointstore.RestoreFidelity, pinnedScope string) (prepared preparedCheckpointImport, out response) {
	var localBaseDir string
	if fidelity == "" {
		localBaseDir = resolveLocalIncrementalBase(ctx, backend, descriptor, selectedTemplate)
	}
	fresh := pinnedScope == ""
	remote, _ := backend.(remoteUFFDCheckpointBackend)
	var meta *checkpointstore.RangeRestoreRef
	if pinnedScope == worker.CheckpointScopeRemoteUFFD || fresh && a.cfg.EnableRangeUFFDRestore {
		if fidelity == "" && spec.RangeRestore != nil && remote != nil && remote.UsesUFFDMemoryBackend() {
			meta = spec.RangeRestore
		} else if !fresh {
			return prepared, pendingCheckpointTarget(a, targetID)
		}
	}
	if meta != nil {
		probe, err := a.checkpoints.OpenRangeChunkV2ForReceipt(ctx, receipt, meta, fresh)
		switch {
		case err == nil:
			probe.Close()
		case !fresh:
			return prepared, pendingCheckpointTarget(a, targetID)
		case errors.Is(err, checkpointstore.ErrRangeCompanion):
			meta = nil
		default:
			return prepared, checkpointFailure(err)
		}
	}

	cold, _ := backend.(coldCheckpointBackend)
	var bundle *checkpointstore.Bundle
	var releaseDownload func() error
	var graph worker.CheckpointGraph
	for {
		var err error
		bundle, releaseDownload, err = a.downloadCheckpoint(ctx, artifactID, receipt, descriptor, localBaseDir != "", fresh, meta)
		if err == nil {
			// Inspect only the descriptor. Native import validates all sparse members.
			reader, openErr := bundle.OpenReader(ctx)
			if openErr != nil {
				releaseDownload()
				return prepared, checkpointFailure(openErr)
			}
			switch {
			case meta != nil:
				graph, err = remote.InspectRemoteUFFDCheckpointArchive(ctx, spec.SourceID, selectedTemplate, reader, spec.Runtime)
			case fidelity == checkpointstore.FidelityRootfs:
				graph, err = cold.InspectRootfsCheckpointArchive(ctx, spec.SourceID, spec.TemplateID, reader, spec.Runtime)
			default:
				graph, err = a.inspectCheckpointArchiveForTemplate(ctx, backend, selectedTemplate, reader, spec.Runtime)
			}
			if reader.Close() != nil {
				releaseDownload()
				return prepared, pendingCheckpointTarget(a, targetID)
			}
			if err == nil && meta != nil && bundle.IsIncremental() && localBaseDir == "" {
				// The child authenticates a base archive, not its parent's
				// current catalog entry or the spelling of its template alias.
				base, openErr := bundle.OpenBaseReader(ctx)
				if openErr != nil {
					releaseDownload()
					return prepared, pendingCheckpointTarget(a, targetID)
				}
				err = remote.InspectRemoteUFFDBaseArchive(ctx, base, spec.Runtime)
				if base.Close() != nil {
					releaseDownload()
					return prepared, pendingCheckpointTarget(a, targetID)
				}
			}
			if err == nil {
				break
			}
			if releaseDownload() != nil {
				return prepared, pendingCheckpointTarget(a, targetID)
			}
		}
		if !fresh || ctx.Err() != nil {
			return prepared, pendingCheckpointTarget(a, targetID)
		}
		if meta != nil && (errors.Is(err, checkpointstore.ErrRangeCompanion) || bundle != nil && missingRangeCompanion(err)) {
			meta = nil
			continue
		}
		if errors.Is(err, worker.ErrResourceUnavailable) {
			return prepared, refused("node_capacity")
		}
		if bundle != nil {
			return prepared, refused("checkpoint_incompatible")
		}
		return prepared, checkpointFailure(err)
	}
	defer func() {
		if prepared.release == nil {
			releaseDownload()
		}
	}()
	head, ok := graph.Head()
	if !ok || (head.Scope == worker.CheckpointScopeRemoteUFFD) != (meta != nil) || !a.allowsGuestPorts(checkpointGuestPorts(bundle.Spec.Version, bundle.Spec.GuestPorts)) {
		return prepared, refused("checkpoint_incompatible")
	}
	fence, err := worker.NewCheckpointImportFence(artifactID, a.resources.Identity(), a.templateHome(selectedTemplate), descriptor.ArchiveSHA256, graph)
	if err != nil {
		return prepared, refused("checkpoint_incompatible")
	}
	var apply func() error
	if fidelity == checkpointstore.FidelityRootfs {
		archive, err := bundle.NativeArchive()
		if err != nil {
			return prepared, checkpointFailure(err)
		}
		var base *os.File
		if bundle.IsIncremental() {
			base, err = bundle.BaseArchive()
			if err != nil {
				return prepared, checkpointFailure(err)
			}
		}
		apply = func() error {
			return cold.ImportRootfsCheckpoint(ctx, base, archive, artifactID, graph, fence, spec.Runtime)
		}
	} else {
		apply, err = prepareNativeImport(ctx, backend, bundle, localBaseDir, artifactID, graph, fence)
		if errors.Is(err, errors.ErrUnsupported) {
			return prepared, refused("checkpoint_incompatible")
		}
		if err != nil {
			return prepared, checkpointFailure(err)
		}
	}
	return preparedCheckpointImport{graph, fence, apply, releaseDownload}, response{}
}

var errCheckpointCeilingChanged = errors.New("checkpoint egress ceiling changed during download")

func (a *Agent) acceptCheckpointImport(ctx context.Context, record checkpointImport, digest string, selected TemplateInfo, adoptPin bool, ceilingGen uint64, ceilingDigest string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if current, ok := a.templateInfo(record.targetTemplate()); !ok || !current.Equal(selected) {
		return errors.New("checkpoint template changed during download")
	}
	if a.closed || a.effectiveAdmissionFenceLocked() != "" || a.egressCeilingGen != ceilingGen || a.snapshotCount >= a.policy.MaxSnapshots ||
		!a.storageAdmissionAllowed(record.Snapshot.StorageBindingID) {
		return errors.New("checkpoint admission unavailable")
	}
	saved, err := readEgressCustody(ctx, a.journal.db)
	if err != nil {
		return err
	}
	if !saved.matches(ceilingDigest) {
		return errCheckpointCeilingChanged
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
	source := record.forkSource()
	fork, _ := json.Marshal(forkWire(source, checkpointGuestPorts(record.Spec.Version, record.Spec.GuestPorts)))
	if _, err = tx.Exec("INSERT INTO forks VALUES(?,?)", record.ID, fork); err != nil {
		return err
	}
	encoded, _ := json.Marshal(record)
	a.journal.latchCheckpointImports()
	if _, err = tx.Exec("INSERT INTO checkpoint_imports VALUES(?,?,?,'accepted',?)", record.ID, record.TargetSID, digest, encoded); err != nil {
		return err
	}
	if adoptPin && !record.RestoreRequest.AdoptVolumeLeases {
		if err = retainCheckpointPin(tx, record.TargetSID, record.Receipt); err != nil {
			return err
		}
	}
	if a.selfFenced.Load() {
		return ErrClosed
	}
	// Reserve in memory before commit acknowledgement; uncertainty retains it.
	a.egressCustodyGen++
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
	if record.volumesOnly() {
		var targetPhase string
		targetErr := tx.QueryRow("SELECT phase FROM bindings WHERE id=?", record.TargetSID).Scan(&targetPhase)
		if phase != "starting" || !errors.Is(targetErr, sql.ErrNoRows) {
			return errors.New("volumes-only import or target no longer awaiting admission")
		}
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
	prior := "effect"
	if record.volumesOnly() {
		prior = "accepted"
	}
	a.journal.latchCheckpointImports()
	changed, updateErr := tx.Exec("UPDATE checkpoint_imports SET phase='verified' WHERE id=? AND phase IN (?,'verified')", record.ID, prior)
	if updateErr != nil {
		return updateErr
	}
	rows, _ := changed.RowsAffected()
	if rows != 1 {
		return errors.New("checkpoint import effect fence missing")
	}
	if a.selfFenced.Load() {
		return ErrClosed
	}
	if record.RestoreRequest.RestoreFidelity != "" || record.isRemoteUFFD() {
		return tx.Commit() // Only self-contained memory captures can be republished.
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
