package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
)

var ErrRewindVolumesAttached = errors.New("step checkpoints and rewind are not supported while writable volumes are attached")

type agentRewindBackend struct{ *Agent }

func rewindIdentity(i core.Instance) SandboxIdentity {
	port, ok := i.HostPort(core.EnvdPort)
	if !ok || port == 0 {
		port = core.EnvdPort
	}
	return SandboxIdentity{SandboxID: i.ID, AccessToken: i.AccessToken, TemplateID: i.TemplateID, EnvdPort: port, LeaseDeadline: i.ExpiresAt}
}

// LocalRewind holds the embedded agent open for one authorized request.
func (a *Agent) LocalRewind(ctx context.Context, i core.Instance, list bool) (*RewindManager, func(), error) {
	a.mu.Lock()
	if !a.local || a.closed {
		a.mu.Unlock()
		return nil, nil, ErrRewindBackendUnavailable
	}
	a.wg.Add(1)
	a.mu.Unlock()
	if list {
		if err := a.rewind.backend.VerifySandboxState(ctx, rewindIdentity(i)); err != nil {
			a.wg.Done()
			return nil, nil, err
		}
	}
	return a.rewind, a.wg.Done, nil
}

func (a *Agent) SharedChunkCache() *worker.SharedChunkCache { return a.chunkCache }
func (a *Agent) StepForker() *StepForker                    { return a.stepForker }

// LocalStepForker holds the same verified lifetime guard as LocalRewind.
func (a *Agent) LocalStepForker(ctx context.Context, i core.Instance) (*StepForker, func(), error) {
	if a.stepForker == nil {
		return nil, nil, ErrRewindBackendUnavailable
	}
	_, done, err := a.LocalRewind(ctx, i, true)
	if err != nil {
		return nil, nil, err
	}
	return a.stepForker, done, nil
}

func (a *Agent) rewindInstanceLocked(id string, restore bool) (core.Instance, error) {
	if a.closed {
		return core.Instance{}, ErrClosed
	}
	if a.selfFenced.Load() {
		return core.Instance{}, ErrRewindBackendUnavailable
	}
	i, phase, err := a.journal.instance(id)
	if a.active[id] {
		return i, ErrRewindInProgress
	}
	if a.egressIntegrityFencedLocked(id) {
		return i, ErrRewindBackendUnavailable
	}
	if restore && phase == "rewind-pending" {
		i.State = phase
	} else if phase != "ready" && err == nil {
		return i, ErrSandboxNotFound
	}
	if errors.Is(err, sql.ErrNoRows) || err == nil && a.instanceExpired(i) {
		return i, ErrSandboxNotFound
	}
	return i, err
}

func (b agentRewindBackend) VerifySandboxState(ctx context.Context, id SandboxIdentity) error {
	b.mu.Lock()
	i, err := b.rewindInstanceLocked(id.SandboxID, false)
	b.mu.Unlock()
	if err != nil {
		return err
	}
	if !rewindIdentity(i).rewindSameSandbox(id) {
		return ErrRewindIdentityMismatch
	}
	running, err := b.engine.IsRunning(ctx, i)
	if err == nil && !running {
		return ErrSandboxNotFound
	}
	return err
}

func (b agentRewindBackend) beginLocked(id SandboxIdentity, restore bool) (core.Instance, error) {
	i, err := b.rewindInstanceLocked(id.SandboxID, restore)
	if err != nil {
		return i, err
	}
	if !rewindIdentity(i).Equal(id) {
		return i, ErrRewindIdentityMismatch
	}
	b.active[i.ID] = true
	return i, nil
}

func (b agentRewindBackend) end(id string) {
	b.mu.Lock()
	delete(b.active, id)
	b.mu.Unlock()
}

// Native inventory must recognize a capture intent even before its name is
// committed. Rewind and fork instead require the exact source's completed claim.
func (a *Agent) ownsStepSnapshot(ref string) bool {
	id := strings.TrimSuffix(strings.TrimPrefix(ref, "platform-"), ":capture")
	if !a.acceptsID(id, true) || ref != stepEngineRef(id) {
		return false
	}
	var count int
	return a.journal.reader().QueryRow("SELECT COUNT(*) FROM authority WHERE key GLOB ? AND value IN ('',?)", "step:*:"+id, ref).Scan(&count) == nil && count == 1
}

func (b agentRewindBackend) ownsCapturedStep(ctx context.Context, sid, snapshotID, ref string) bool {
	if !b.acceptsID(snapshotID, true) || ref != stepEngineRef(snapshotID) {
		return false
	}
	var owned bool
	return b.journal.reader().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM authority WHERE key=? AND value=?)`,
		stepOwnershipKey(sid, snapshotID), ref).Scan(&owned) == nil && owned
}

// A step restores the guest page cache, not the underlying volume images.
func (b agentRewindBackend) rewindVolumes(id string) ([]worker.FCVolumeDrive, error) {
	defer b.sandboxLocks.RLock(id)()
	set := b.shard(id).volumes[id]
	if set == nil {
		return nil, nil
	}
	if set.hasAttached(true) {
		return nil, ErrRewindVolumesAttached
	}
	return set.drives(), nil
}

func (b agentRewindBackend) CaptureStep(ctx context.Context, id SandboxIdentity, step string) (StepArtifact, error) {
	b.mu.Lock()
	i, err := b.beginLocked(id, false)
	b.mu.Unlock()
	if err != nil {
		return StepArtifact{}, err
	}
	defer b.end(i.ID)
	if b.hasWritableVolumesAttached(i.ID) {
		return StepArtifact{}, ErrRewindVolumesAttached
	}
	// The active reservation excludes UpdateNetwork for this capture. Store
	// the immutable, non-secret projection, never the dynamic credentials.
	if err := egress.ValidateCaptured(i.Egress); err != nil {
		return StepArtifact{}, err
	}
	policy, err := json.Marshal(i.Egress)
	if err != nil {
		return StepArtifact{}, err
	}
	snapID, err := b.newID(true)
	if err != nil {
		return StepArtifact{}, err
	}
	// An empty value reserves the native name before any file can appear.
	if _, err = b.journal.db.ExecContext(ctx, "INSERT INTO authority VALUES(?, '')", stepOwnershipKey(i.ID, snapID)); err != nil {
		return StepArtifact{}, err
	}
	var ref string
	var size int64
	if sr, ok := b.engine.(worker.StepRewindEngine); ok {
		ref, size, err = sr.CaptureStepInPlace(ctx, i, snapID)
	} else {
		ref, err = b.engine.Capture(ctx, i, snapID)
	}
	if err == nil && (ref != stepEngineRef(snapID) || size < 0) {
		err = ErrRewindBackendUnavailable
	}
	if err != nil {
		return StepArtifact{}, errors.Join(err, b.removeStep(context.WithoutCancel(ctx), i.ID, snapID))
	}
	meta := map[string]string{"snapshotID": snapID, "engineRef": ref, "egress": string(policy)}
	// Detaching later cannot remove cached volume pages from this step.
	if b.hasVolumesAttached(i.ID) {
		meta["volumesAttached"] = "true"
	}
	return StepArtifact{Ref: "step-" + snapID, SizeBytes: size, Meta: meta}, nil
}

// Only the in-process forker can supply a pinned step instead of a catalog
// snapshot. Neither the native reference nor the child's token is an RPC input.
type stepRestore struct {
	source      core.Instance
	engineRef   string
	accessToken string
}

func (b agentRewindBackend) SpawnFromStep(ctx context.Context, spec ForkSpawnSpec) (SandboxIdentity, error) {
	start := time.Now()
	if spec.Artifact.Meta["volumesAttached"] == "true" || b.hasVolumesAttached(spec.Source.SandboxID) {
		return SandboxIdentity{}, ErrRewindVolumesAttached
	}
	// The manager pins the step across all siblings. Do not take the source's
	// exclusive active bit: each restore reserves only its own child.
	b.mu.Lock()
	src, err := b.rewindInstanceLocked(spec.Source.SandboxID, false)
	b.mu.Unlock()
	if err != nil {
		return SandboxIdentity{}, err
	}
	if !rewindIdentity(src).rewindSameSandbox(spec.Source) {
		return SandboxIdentity{}, ErrRewindIdentityMismatch
	}
	snapID, ref := spec.Artifact.Meta["snapshotID"], spec.Artifact.Meta["engineRef"]
	if !b.ownsCapturedStep(ctx, src.ID, snapID, ref) {
		return SandboxIdentity{}, ErrStepNotFound
	}

	ttl := int(time.Until(src.ExpiresAt).Round(time.Second) / time.Second)
	req := CreateRequest{
		ID: spec.SandboxID, OperationID: "stepfork:" + spec.SandboxID, TemplateID: src.TemplateID,
		StorageMode: src.StorageMode, StorageBindingID: src.StorageBindingID,
		TimeoutSeconds: min(86400, max(1, ttl, src.AutoPauseTimeoutSeconds)), AutoPause: src.AutoPause,
		DisableAutoResume: src.DisableAutoResume,
		EnvVars:           src.EnvVars, Metadata: src.Metadata, Deterministic: spec.Deterministic,
	}
	q := command{Operation: "restore", Key: "restore:" + req.OperationID, ID: snapID, Create: req.withRollout(&spec.Branch)}
	out := b.executeWithStep(ctx, q, &stepRestore{source: src, engineRef: ref, accessToken: spec.AccessToken})
	b.observeOperation(observability.OpCreate, start, &out)
	if err := remoteError(out); err != nil {
		// A failed branch has no caller-visible ID to retry. Retain custody
		// until the ordinary cancellation worker can confirm native cleanup.
		if out.Pending && out.Instance != nil && out.Instance.AccessToken == spec.AccessToken {
			b.mu.Lock()
			b.queueCancellation(spec.SandboxID, "instance")
			b.mu.Unlock()
		}
		return SandboxIdentity{}, err
	}
	return rewindIdentity(out.Instance.core()), nil
}

func (b agentRewindBackend) DestroyFork(ctx context.Context, id SandboxIdentity) error {
	out := b.execute(ctx, command{Operation: "remove", ID: id.SandboxID, Key: "remove:" + id.SandboxID})
	return remoteError(out)
}

func (b agentRewindBackend) RestoreInPlace(ctx context.Context, id SandboxIdentity, artifact StepArtifact) (SandboxIdentity, error) {
	b.mu.Lock()
	i, err := b.beginLocked(id, true)
	if err != nil {
		b.mu.Unlock()
		return SandboxIdentity{}, err
	}
	ctx = b.withPublishedTCPRangesLocked(ctx)
	b.mu.Unlock()
	defer b.end(i.ID)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(b.lifeCtx, cancel)
	defer stop()
	stopOnFence := context.AfterFunc(b.volumePublishCtx, cancel)
	defer stopOnFence()
	drives, err := b.rewindVolumes(i.ID)
	if err != nil {
		return SandboxIdentity{}, err
	}
	// Require the exact validated grant, including broker hosts, before
	// revoking streams or writing rewind-pending.
	captured, err := egress.DecodeCaptured([]byte(artifact.Meta["egress"]))
	if err != nil || captured.Digest != i.Egress.Digest || egress.ValidateCaptured(i.Egress) != nil {
		return SandboxIdentity{}, errRewindNetworkMismatch
	}
	snapshotID, ref := artifact.Meta["snapshotID"], artifact.Meta["engineRef"]
	if !b.ownsCapturedStep(ctx, i.ID, snapshotID, ref) {
		return SandboxIdentity{}, ErrStepNotFound
	}
	if i.State != "rewind-pending" {
		running, err := b.engine.IsRunning(ctx, i)
		if err != nil {
			return SandboxIdentity{}, err
		}
		if !running {
			return SandboxIdentity{}, ErrSandboxNotFound
		}
	}
	storage, ok := b.selectedStorage(i.StorageMode, i.StorageBindingID)
	if !ok {
		return SandboxIdentity{}, ErrRewindBackendUnavailable
	}
	snap := core.Snapshot{ID: snapshotID, SourceID: i.ID, EngineRef: ref,
		AccessToken: i.AccessToken, StorageMode: i.StorageMode, StorageBindingID: i.StorageBindingID,
		Endpoint: storage.Endpoint, Bucket: storage.Bucket, Owner: i.Owner, Egress: captured, State: "ready"}
	if drives != nil {
		ctx = worker.WithVolumeDrives(ctx, drives)
	}
	sr, native := b.engine.(worker.StepRewindEngine)
	if !native && !b.proveCheckpointArtifact(ctx, snap) {
		return SandboxIdentity{}, ErrStepNotFound
	}
	// The manager holds this sandbox's writer reservation through completion.
	b.rewind.mu.Lock()
	catalog := b.rewind.sandboxes[i.ID]
	var target StepCheckpoint
	var generation uint64
	if catalog != nil {
		generation = catalog.generation
		for _, step := range catalog.steps {
			if step.Artifact.Ref == artifact.Ref && step.Artifact.Meta["engineRef"] == ref {
				target = step
				break
			}
		}
	}
	b.rewind.mu.Unlock()
	if target.Sequence == 0 {
		return SandboxIdentity{}, ErrStepNotFound
	}
	// The active reservation blocks new streams across both commits. Existing
	// streams are revoked only after the intent commits, before native restore.
	if err := b.recordRewind(ctx, i, target, generation, false); err != nil {
		return SandboxIdentity{}, err
	}
	b.mu.Lock()
	b.invalidateDataStreamsLocked(i.ID)
	available := !b.closed && b.rewindAvailable(i)
	b.mu.Unlock()
	if !available {
		return SandboxIdentity{}, ErrRewindBackendUnavailable
	}
	if err := ctx.Err(); err != nil {
		return SandboxIdentity{}, err
	}
	i.State = "running"
	if native {
		err = sr.RestoreStepInPlace(ctx, i, storage, snap)
	} else if err = b.engine.Remove(ctx, i); err == nil {
		// Generic fork restores require a new token; preserve the journal identity.
		_, err = b.engine.Provision(ctx, i, storage)
	}
	b.guestTransport.Evict(i.ID)
	if err != nil {
		return SandboxIdentity{}, err
	}
	b.closeRemoteRangeReader(i.ID)
	b.deflateForWake(ctx, i.ID)
	// Keep the sandbox reserved and non-serving until its VM and catalog
	// are verified. A crash before this commit can only leave a pending retry.
	running, err := b.engine.IsRunning(ctx, i)
	if err != nil {
		return SandboxIdentity{}, err
	}
	if !running {
		return SandboxIdentity{}, ErrSandboxNotFound
	}
	if err := b.recordRewind(ctx, i, target, generation, true); err != nil {
		return SandboxIdentity{}, err
	}
	// After the durable transition the manager must advance its generation.
	// Close, fencing and expiry still gate data access independently of phase.
	return id, nil
}

func (b agentRewindBackend) DeleteStep(ctx context.Context, sandboxID string, artifact StepArtifact) error {
	return b.removeStep(ctx, sandboxID, artifact.Meta["snapshotID"])
}

func (b agentRewindBackend) checkStepRemoval(ctx context.Context, key, snapID string) error {
	// Check the optional tables and the ownership fences in one WAL snapshot.
	// Different sandboxes can publish their first step during this read.
	tx, err := b.journal.reader().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	installed, err := stepCatalogInstalled(ctx, tx)
	if err != nil {
		return err
	}
	const otherClaims = `
		EXISTS(SELECT 1 FROM bindings WHERE id=?1 AND phase NOT IN ('removed','cancelled')) OR
		EXISTS(SELECT 1 FROM authority WHERE key GLOB ?2 AND key!=?3)
		FROM authority WHERE key=?3`
	query := "SELECT value, " + otherClaims
	if installed {
		query = "SELECT value, EXISTS(SELECT 1 FROM step_checkpoints WHERE snapshot_id=?1) OR " + otherClaims
	}
	var ref string
	var retained bool
	if err := tx.QueryRowContext(ctx, query, snapID, "step:*:"+snapID, key).Scan(&ref, &retained); err != nil {
		return err
	}
	if _, err := b.parseOwnedStep(key, ref); err != nil || retained {
		return errInvalidStepCatalog
	}
	return nil
}

func (b agentRewindBackend) removeStep(ctx context.Context, sandboxID, snapID string) error {
	key := stepOwnershipKey(sandboxID, snapID)
	if err := b.checkStepRemoval(ctx, key, snapID); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	snap := core.Snapshot{ID: snapID, SourceID: sandboxID, EngineRef: stepEngineRef(snapID)}
	if err := b.engine.RemoveSnapshot(ctx, snap); err != nil {
		return err
	}
	_, err := b.journal.db.Exec("DELETE FROM authority WHERE key=?", key)
	return err
}

func (a *Agent) purgeSteps(ctx context.Context, id string) error {
	return a.rewind.PurgeSandbox(ctx, id)
}
