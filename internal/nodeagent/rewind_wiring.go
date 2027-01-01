package nodeagent

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

var (
	ErrRewindVolumesAttached = errors.New("step checkpoints and rewind are not supported while writable volumes are attached")
	ErrRewindVolumeMismatch  = errors.New("step volume identity does not match or cannot be verified")
)

const rewindVolumeFingerprintKey = "volumeFingerprint"

var emptyRewindVolumeFingerprint = rewindVolumeDigest([]byte("[]"))

func rewindVolumeDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validRewindDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validRewindVolumeFingerprint(fingerprint string, attached bool) bool {
	return validRewindDigest(fingerprint) && attached == (fingerprint != emptyRewindVolumeFingerprint)
}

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

func (a *Agent) rewindInstanceLocked(ctx context.Context, id string, restore bool) (core.Instance, error) {
	if a.closed {
		return core.Instance{}, ErrClosed
	}
	if a.selfFenced.Load() {
		return core.Instance{}, errControllerNodeFenced
	}
	i, phase, payload, err := a.journal.instanceWithPayload(ctx, id)
	if err == nil {
		code, failed, err := a.terminalFailureRefusalCode(ctx, a.journal.reader(), id, phase, i, payload)
		if err != nil {
			return i, remoteError(pending())
		}
		if failed {
			return i, remoteError(refused(code))
		}
	}
	if a.active[id] {
		return i, ErrRewindInProgress
	}
	if a.hasUnknownCustodyLocked(id) {
		return i, remoteError(custodyPending())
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
	i, err := b.rewindInstanceLocked(ctx, id.SandboxID, false)
	b.mu.Unlock()
	if (err == nil || errors.Is(err, ErrFailed)) && !rewindIdentity(i).rewindSameSandbox(id) {
		return ErrRewindIdentityMismatch
	}
	if err != nil {
		return err
	}
	running, err := b.engine.IsRunning(ctx, i)
	if err == nil && !running {
		return ErrSandboxNotFound
	}
	return err
}

func (b agentRewindBackend) begin(ctx context.Context, id SandboxIdentity, restore bool) (core.Instance, context.Context, *fencedOp, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	i, err := b.rewindInstanceLocked(ctx, id.SandboxID, restore)
	if (err == nil || errors.Is(err, ErrFailed)) && !rewindIdentity(i).Equal(id) {
		return i, ctx, nil, ErrRewindIdentityMismatch
	}
	if err != nil {
		return i, ctx, nil, err
	}
	ctx, op := b.beginFencedOpLocked(ctx, i.ID)
	if op == nil {
		return i, ctx, nil, errControllerNodeFenced
	}
	if restore {
		ctx = b.withPublishedTCPRangesLocked(ctx)
	}
	return i, ctx, op, nil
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

// This encoding is persisted as the hash of the slot-ordered JSON array. Do
// not include host paths or lease tokens: they are not guest image identity.
type rewindVolumeIdentity struct {
	Slot        int    `json:"slot"`
	VolumeID    string `json:"volumeID"`
	MountPath   string `json:"mountPath"`
	ReadOnly    bool   `json:"readOnly"`
	Generation  uint64 `json:"generation"`
	ImageSHA256 string `json:"imageSHA256"`
	SizeBytes   int64  `json:"sizeBytes"`
}

// A step restores the guest page cache, not the underlying volume images.
// Call under the per-sandbox volume lock, held through native capture/restore.
func (b agentRewindBackend) rewindVolumeFingerprint(ctx context.Context, id string, set *sandboxVolumes) (string, error) {
	if set.summary().writable {
		return "", ErrRewindVolumesAttached
	}
	var slots [volumes.MaxVolumesPerSandbox]rewindVolumeIdentity
	if len(set.bindings) > len(slots) {
		return "", ErrRewindVolumeMismatch
	}
	now := b.wallTime()
	for n := range set.bindings {
		binding := &set.bindings[n]
		staged := binding.staged
		if binding.detached || binding.abort || binding.renewal.fenced || binding.State != volumes.AttachmentStateAttached ||
			binding.SandboxID != id || binding.NodeID != b.cfg.ID || binding.FenceToken == 0 || !binding.LeaseExpiresAt.After(now) ||
			binding.slot < 0 || binding.slot >= len(slots) || slots[binding.slot].VolumeID != "" ||
			volumes.ValidateVolumeID(binding.VolumeID) != nil || volumes.ValidateMountPath(binding.MountPath) != nil ||
			staged == nil || !staged.ReadOnly || staged.VolumeID != binding.VolumeID || staged.FenceToken != binding.FenceToken ||
			!filepath.IsAbs(staged.HostPath) || filepath.Clean(staged.HostPath) != staged.HostPath || staged.HostPath == "/" ||
			strings.ContainsRune(staged.HostPath, 0) || staged.SizeBytes <= 0 || staged.Generation == 0 || !validRewindDigest(staged.ImageSHA256) {
			return "", ErrRewindVolumeMismatch
		}
		for _, prior := range slots {
			if prior.VolumeID != "" && (prior.VolumeID == binding.VolumeID || liveVolumePathsOverlap(prior.MountPath, binding.MountPath)) {
				return "", ErrRewindVolumeMismatch
			}
		}
		slots[binding.slot] = rewindVolumeIdentity{
			Slot: binding.slot, VolumeID: binding.VolumeID, MountPath: binding.MountPath, ReadOnly: binding.ReadOnly,
			Generation: staged.Generation, ImageSHA256: staged.ImageSHA256, SizeBytes: staged.SizeBytes,
		}
	}
	if err := b.verifyRewindVolumeSlots(ctx, id, set); err != nil {
		return "", err
	}
	if len(set.bindings) == 0 {
		return emptyRewindVolumeFingerprint, nil
	}
	ordered := slices.DeleteFunc(slots[:], func(slot rewindVolumeIdentity) bool { return slot.VolumeID == "" })
	encoded, err := json.Marshal(ordered)
	if err != nil {
		return "", err
	}
	return rewindVolumeDigest(encoded), nil
}

// Older boot attachments may not have a slot record, but a retained record
// must agree with every current binding. Otherwise recovery may have lost a
// catalog lease while the guest still has state for its drive.
func (b agentRewindBackend) verifyRewindVolumeSlots(ctx context.Context, id string, set *sandboxVolumes) error {
	var raw []byte
	err := b.journal.reader().QueryRowContext(ctx, `SELECT value FROM authority WHERE key=?`, "volume-slots:"+id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	var positions map[string]volumePosition
	if err != nil || json.Unmarshal(raw, &positions) != nil || len(positions) != len(set.bindings) {
		return ErrRewindVolumeMismatch
	}
	for _, binding := range set.bindings {
		position := positions[binding.VolumeID]
		if position.FenceToken != binding.FenceToken || position.Slot != binding.slot || position.Detached || position.Abort {
			return ErrRewindVolumeMismatch
		}
	}
	return nil
}

func verifyRewindVolumeFingerprint(meta map[string]string, current string) error {
	captured, recorded := meta[rewindVolumeFingerprintKey]
	attached := meta["volumesAttached"] == "true"
	if !recorded {
		// Legacy steps recorded only whether they had volumes. A detached
		// volume can still have cached pages in the captured guest RAM.
		if !attached && current == emptyRewindVolumeFingerprint {
			return nil
		}
	} else if validRewindVolumeFingerprint(captured, attached) && captured == current {
		return nil
	}
	return ErrRewindVolumeMismatch
}

func (b agentRewindBackend) CaptureStep(ctx context.Context, id SandboxIdentity, step string) (StepArtifact, error) {
	i, ctx, op, err := b.begin(ctx, id, false)
	if err != nil {
		return StepArtifact{}, err
	}
	defer b.finishFencedOp(i.ID, op)
	set, unlock := b.lockVolumes(i.ID)
	defer unlock()
	fingerprint, err := b.rewindVolumeFingerprint(ctx, i.ID, set)
	if err != nil {
		return StepArtifact{}, err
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
	b.mu.Lock()
	if b.selfFenced.Load() {
		b.mu.Unlock()
		return StepArtifact{}, errControllerNodeFenced
	}
	_, err = b.journal.db.ExecContext(ctx, "INSERT INTO authority VALUES(?, '')", stepOwnershipKey(i.ID, snapID))
	b.mu.Unlock()
	if err != nil {
		return StepArtifact{}, err
	}
	var ref string
	var size int64
	if sr, ok := b.engine.(worker.StepRewindEngine); ok {
		ref, size, err = sr.CaptureStepInPlace(ctx, i, snapID)
	} else {
		ref, err = b.engine.Capture(ctx, i, snapID)
	}
	if b.selfFenced.Load() {
		err = remoteError(pending())
	}
	if err == nil && (ref != stepEngineRef(snapID) || size < 0) {
		err = ErrRewindBackendUnavailable
	}
	if err != nil {
		return StepArtifact{}, errors.Join(err, b.removeStep(context.WithoutCancel(ctx), i.ID, snapID))
	}
	meta := map[string]string{"snapshotID": snapID, "engineRef": ref, "egress": string(policy), rewindVolumeFingerprintKey: fingerprint}
	// Detaching later cannot remove cached volume pages from this step.
	if fingerprint != emptyRewindVolumeFingerprint {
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
	src, err := b.rewindInstanceLocked(ctx, spec.Source.SandboxID, false)
	b.mu.Unlock()
	if (err == nil || errors.Is(err, ErrFailed)) && !rewindIdentity(src).rewindSameSandbox(spec.Source) {
		return SandboxIdentity{}, ErrRewindIdentityMismatch
	}
	if err != nil {
		return SandboxIdentity{}, err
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
	out := b.executeWithOptions(ctx, q, executionOptions{step: &stepRestore{source: src, engineRef: ref, accessToken: spec.AccessToken}})
	b.observeOperation(observability.OpCreate, start, &out)
	if err := remoteError(out); err != nil {
		// A failed branch has no caller-visible ID to retry. Retain custody
		// until the ordinary cancellation worker can confirm native cleanup.
		if out.Pending && !out.CustodyUnknown && out.Instance != nil && out.Instance.AccessToken == spec.AccessToken {
			b.queueCancellation(spec.SandboxID, "instance")
		}
		return SandboxIdentity{}, err
	}
	return rewindIdentity(out.Instance.core()), nil
}

func (b agentRewindBackend) DestroyFork(ctx context.Context, id SandboxIdentity) error {
	out := b.execute(ctx, command{Operation: "remove", ID: id.SandboxID, Key: "remove:" + id.SandboxID})
	return remoteError(out)
}

func (b agentRewindBackend) checkStepRestore(snapshotID string) error {
	if checker, ok := b.engine.(interface{ CheckMemoryRestore(string) error }); ok {
		return checker.CheckMemoryRestore(snapshotID)
	}
	return nil
}

func (b agentRewindBackend) RestoreInPlace(ctx context.Context, id SandboxIdentity, artifact StepArtifact) (SandboxIdentity, error) {
	i, ctx, op, err := b.begin(ctx, id, true)
	if err != nil {
		return SandboxIdentity{}, err
	}
	defer b.finishFencedOp(i.ID, op)
	stop := context.AfterFunc(b.lifeCtx, op.cancel)
	defer stop()
	set, unlock := b.lockVolumes(i.ID)
	defer unlock()
	fingerprint, err := b.rewindVolumeFingerprint(ctx, i.ID, set)
	if err != nil {
		return SandboxIdentity{}, err
	}
	if err := verifyRewindVolumeFingerprint(artifact.Meta, fingerprint); err != nil {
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
	drives := set.drives()
	slices.SortFunc(drives, func(a, b worker.FCVolumeDrive) int { return a.Slot - b.Slot })
	ctx = worker.WithVolumeDrives(ctx, drives)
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
	closed := b.closed
	b.mu.Unlock()
	if closed {
		return SandboxIdentity{}, ErrRewindBackendUnavailable
	}
	if err := b.checkRewindAvailable(i); err != nil {
		return SandboxIdentity{}, err
	}
	if err := ctx.Err(); err != nil {
		return SandboxIdentity{}, err
	}
	i.State = "running"
	if native {
		err = sr.RestoreStepInPlace(b.withLaunchQoS(ctx, i), i, storage, snap)
	} else if err = b.engine.Remove(ctx, i); err == nil {
		err = ctx.Err()
		if err == nil && !b.selfFenced.Load() {
			// Generic fork restores require a new token; preserve the journal identity.
			_, err = b.engine.Provision(b.withLaunchQoS(ctx, i), i, storage)
		}
	}
	b.guestTransport.Evict(i.ID)
	if worker.IsIndeterminateCustody(err) {
		return SandboxIdentity{}, remoteError(b.fenceInPlaceRestore(i))
	}
	if b.selfFenced.Load() {
		return SandboxIdentity{}, remoteError(pending())
	}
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
	if b.selfFenced.Load() {
		return SandboxIdentity{}, remoteError(pending())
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
