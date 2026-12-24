package nodeagent

import (
	"context"
	"errors"
	"os"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

type checkpointBackend interface {
	CaptureCheckpoint(context.Context, core.Instance, string) (worker.CheckpointCapture, error)
	ExportCheckpoint(context.Context, core.Snapshot, worker.CheckpointCapture, string) error
	PrepareCheckpointArchive(context.Context, *os.File, string, worker.CheckpointCapture, int64) error
	CheckpointCompatible(checkpointstore.RuntimeIdentity) error
	InspectCheckpointArchive(context.Context, checkpointstore.ArchiveReader, checkpointstore.RuntimeIdentity) (worker.CheckpointGraph, error)
	ImportCheckpoint(context.Context, *os.File, string, worker.CheckpointGraph, worker.CheckpointImportFence) error
	ProveCheckpointImportSettled(context.Context, worker.CheckpointImportFence, worker.CheckpointGraph) error
	ProveCheckpointGraph(context.Context, string, worker.CheckpointGraph) error
	ProveCheckpointCapture(context.Context, core.Snapshot, worker.CheckpointCapture) error
	RemoveCheckpointGraph(context.Context, string, worker.CheckpointGraph) error
	ProveCheckpointGraphSubset(context.Context, string, worker.CheckpointGraph) error
	ProveCheckpointGraphAbsent(context.Context, string) error
	RestoreCheckpoint(context.Context, core.Instance, core.Storage, core.Snapshot, checkpointstore.RuntimeIdentity) (core.LifecycleResult, error)
}

type incrementalExportBackend interface {
	DiffBaseSnapshotID(context.Context, core.Snapshot, worker.CheckpointCapture) (string, bool, error)
	ExportDiffCheckpoint(context.Context, core.Snapshot, worker.CheckpointCapture, string) error
}

type templateBaseExportBackend interface {
	ExportTemplateBaseCheckpoint(ctx context.Context, baseID, templateID string, runtime checkpointstore.RuntimeIdentity, archivePath string) error
}

type incrementalImportBackend interface {
	ImportIncrementalCheckpoint(context.Context, *os.File, *os.File, string, worker.CheckpointGraph, worker.CheckpointImportFence) error
}

type localBaseIncrementalImportBackend interface {
	LocalIncrementalBaseDir(ctx context.Context, baseID, templateID string, runtime checkpointstore.RuntimeIdentity) (string, bool)
	ImportIncrementalCheckpointFromBaseDir(context.Context, string, *os.File, string, worker.CheckpointGraph, worker.CheckpointImportFence) error
}

func (s *serviceMethods) PublishCheckpoint(ctx context.Context, snapshotID, operationID string) (checkpointstore.Receipt, error) {
	if operationID == "" {
		operationID = snapshotID
	}
	out, err := s.invoke(ctx, command{Operation: "checkpointPublish", ID: snapshotID, Key: "publish:" + operationID})
	if err != nil {
		return checkpointstore.Receipt{}, err
	}
	if out.Checkpoint == nil {
		return checkpointstore.Receipt{}, remoteError(pending())
	}
	return *out.Checkpoint, nil
}
func (s *serviceMethods) CheckpointInfo(ctx context.Context, receipt checkpointstore.Receipt) (checkpointstore.Descriptor, error) {
	out, err := s.invoke(ctx, command{Operation: "checkpointInfo", Checkpoint: &receipt})
	if err != nil {
		return checkpointstore.Descriptor{}, err
	}
	if out.CheckpointInfo == nil {
		return checkpointstore.Descriptor{}, remoteError(pending())
	}
	return *out.CheckpointInfo, nil
}

// CheckpointPlanTarget pins the template observed by the controller. The
// receiver supplies the ABI; a caller can never assert host compatibility.
type CheckpointPlanTarget struct {
	TemplateID             string `json:"templateID,omitempty"`
	TemplateManifestSHA256 string `json:"templateManifestSHA256,omitempty"`
	StaticOnly             bool   `json:"staticOnly,omitempty"`
}

type CheckpointFidelityService interface {
	PlanCheckpointRestore(context.Context, checkpointstore.Receipt, CheckpointPlanTarget) (checkpointstore.RestorePlan, error)
	RestoreCheckpointWithPlan(context.Context, checkpointstore.Receipt, CreateRequest) (core.Instance, checkpointstore.RestorePlan, error)
}

func (s *serviceMethods) PlanCheckpointRestore(ctx context.Context, receipt checkpointstore.Receipt, target CheckpointPlanTarget) (checkpointstore.RestorePlan, error) {
	out, err := s.invoke(ctx, command{Operation: "checkpointPlan", Checkpoint: &receipt, PlanTarget: &target})
	if err != nil {
		return checkpointstore.RestorePlan{}, err
	}
	if out.CheckpointPlan == nil {
		return checkpointstore.RestorePlan{}, remoteError(refused("checkpoint_unsupported"))
	}
	return *out.CheckpointPlan, nil
}

func (s *serviceMethods) RestoreCheckpoint(ctx context.Context, receipt checkpointstore.Receipt, request CreateRequest) (core.Instance, error) {
	instance, _, err := s.RestoreCheckpointWithPlan(ctx, receipt, request)
	return instance, err
}

func (s *serviceMethods) RestoreCheckpointWithPlan(ctx context.Context, receipt checkpointstore.Receipt, request CreateRequest) (core.Instance, checkpointstore.RestorePlan, error) {
	request, err := s.prepare(request)
	if err != nil {
		return core.Instance{}, checkpointstore.RestorePlan{}, err
	}
	out, err := s.invoke(ctx, command{Operation: "checkpointRestore", Key: "checkpointRestore:" + request.OperationID, Checkpoint: &receipt, Create: &request})
	instance, err := instanceResult(out, err)
	if instance.ID == "" {
		instance.ID = request.ID
	}
	if err != nil {
		return instance, checkpointstore.RestorePlan{}, err
	}
	if out.CheckpointPlan == nil {
		// Older receivers can only satisfy a strict request with memory.
		if request.MinFidelity != "" || request.RestoreFidelity != "" && request.RestoreFidelity != checkpointstore.FidelityMemory {
			return instance, checkpointstore.RestorePlan{}, remoteError(pending())
		}
		return instance, checkpointstore.RestorePlan{Fidelity: checkpointstore.FidelityMemory}, nil
	}
	return instance, *out.CheckpointPlan, nil
}

func (a *Agent) checkpointCompatibleForTemplate(backend checkpointBackend, templateID string, identity checkpointstore.RuntimeIdentity) error {
	if perTemplate, ok := backend.(interface {
		TemplateCheckpointCompatible(string, checkpointstore.RuntimeIdentity) error
	}); ok && templateID != "" {
		return perTemplate.TemplateCheckpointCompatible(templateID, identity)
	}
	return backend.CheckpointCompatible(identity)
}

func (a *Agent) inspectCheckpointArchiveForTemplate(ctx context.Context, backend checkpointBackend, templateID string, reader checkpointstore.ArchiveReader, identity checkpointstore.RuntimeIdentity) (worker.CheckpointGraph, error) {
	if perTemplate, ok := backend.(interface {
		InspectTemplateCheckpointArchive(context.Context, string, checkpointstore.ArchiveReader, checkpointstore.RuntimeIdentity) (worker.CheckpointGraph, error)
	}); ok && templateID != "" {
		return perTemplate.InspectTemplateCheckpointArchive(ctx, templateID, reader, identity)
	}
	return backend.InspectCheckpointArchive(ctx, reader, identity)
}

func (a *Agent) checkpointCommand(ctx context.Context, q command) response {
	if a.checkpoints == nil {
		return refused("checkpoint_unsupported")
	}
	backend, ok := a.engine.(checkpointBackend)
	if !ok {
		return refused("checkpoint_unsupported")
	}
	switch q.Operation {
	case "checkpointPublish":
		return a.publishCheckpoint(ctx, q, backend)
	case "checkpointInfo":
		descriptor, err := a.checkpoints.Inspect(ctx, *q.Checkpoint)
		if err != nil {
			return checkpointFailure(err)
		}
		return response{CheckpointInfo: &descriptor}
	case "checkpointPlan":
		descriptor, err := a.checkpoints.Inspect(ctx, *q.Checkpoint)
		if err != nil {
			return checkpointFailure(err)
		}
		target := q.PlanTarget
		template := target.TemplateID
		if template == "" {
			template = descriptor.TemplateID
		}
		tpl, ok := a.templateInfo(template)
		if !ok || !tpl.Ready || !a.allowsGuestPorts(descriptor.GuestPorts) {
			return refused("checkpoint_incompatible")
		}
		if target.TemplateManifestSHA256 != "" && tpl.ManifestSHA256 != target.TemplateManifestSHA256 ||
			target.StaticOnly && !a.staticTemplates[template] {
			return refused("template_manifest_mismatch")
		}
		plan, failure := a.planCheckpointRestore(ctx, backend, *q.Checkpoint, descriptor, tpl, true)
		if failure.Code != "" || failure.Pending {
			return failure
		}
		return response{CheckpointPlan: &plan}
	case "checkpointRestore":
		return a.restoreCheckpoint(ctx, q, backend)
	}
	return refused("invalid_request")
}
func checkpointFailure(err error) response {
	switch {
	case errors.Is(err, checkpointstore.ErrConflict):
		return refused("checkpoint_conflict")
	case errors.Is(err, checkpointstore.ErrInvalid):
		return refused("checkpoint_invalid")
	case errors.Is(err, checkpointstore.ErrNotFound):
		return refused("checkpoint_not_found")
	case errors.Is(err, checkpointstore.ErrCorrupt), errors.Is(err, checkpointstore.ErrPrivatePath):
		return refused("checkpoint_corrupt")
	default:
		return response{Code: "checkpoint_unavailable", Pending: true, NativeStarted: true}
	}
}
