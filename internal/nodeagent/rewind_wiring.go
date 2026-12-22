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

func (b agentRewindBackend) begin(id SandboxIdentity, restore bool) (core.Instance, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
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

// The step catalog is session-local, but the owned set lives in the private
// journal so a restart can still identify and retire native step artifacts.
func (a *Agent) ownsStepSnapshot(ref string) bool {
	id := strings.TrimSuffix(strings.TrimPrefix(ref, "platform-"), ":capture")
	if !a.acceptsID(id, true) || ref != "platform-"+id+":capture" {
		return false
	}
	var owned bool
	return a.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM authority WHERE key GLOB ? AND value IN ('',?))", "step:*:"+id, ref).Scan(&owned) == nil && owned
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
	i, err := b.begin(id, false)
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
	key := "step:" + i.ID + ":" + snapID
	if _, err = b.journal.db.ExecContext(ctx, "INSERT INTO authority VALUES(?, '')", key); err != nil {
		return StepArtifact{}, err
	}
	var ref string
	var size int64
	if sr, ok := b.engine.(worker.StepRewindEngine); ok {
		ref, size, err = sr.CaptureStepInPlace(ctx, i, snapID)
	} else {
		ref, err = b.engine.Capture(ctx, i, snapID)
	}
	if err == nil && ref != "platform-"+snapID+":capture" {
		err = ErrRewindBackendUnavailable
	}
	if err == nil {
		_, err = b.journal.db.Exec("UPDATE authority SET value=? WHERE key=?", ref, key)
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
	if ref != "platform-"+snapID+":capture" || !b.ownsStepSnapshot(ref) {
		return SandboxIdentity{}, ErrStepNotFound
	}

	ttl := int(time.Until(src.ExpiresAt).Round(time.Second) / time.Second)
	req := CreateRequest{
		ID: spec.SandboxID, OperationID: "stepfork:" + spec.SandboxID, TemplateID: src.TemplateID,
		StorageMode: src.StorageMode, StorageBindingID: src.StorageBindingID,
		TimeoutSeconds: min(86400, max(1, ttl, src.AutoPauseTimeoutSeconds)), AutoPause: src.AutoPause,
		EnvVars: src.EnvVars, Metadata: src.Metadata, Deterministic: spec.Deterministic,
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
	i, err := b.begin(id, true)
	if err != nil {
		return SandboxIdentity{}, err
	}
	defer b.end(i.ID)
	drives, err := b.rewindVolumes(i.ID)
	if err != nil {
		return SandboxIdentity{}, err
	}
	// Older pending targets have no policy. For recorded steps require the
	// exact validated grant, including broker hosts, before revoking streams
	// or writing rewind-pending. SameBasePolicy is only sufficient for forks.
	captured := i.Egress
	if raw, recorded := artifact.Meta["egress"]; recorded {
		captured, err = egress.DecodeCaptured([]byte(raw))
		if err != nil || captured.Digest != i.Egress.Digest || egress.ValidateCaptured(i.Egress) != nil {
			return SandboxIdentity{}, errRewindNetworkMismatch
		}
	}
	b.mu.Lock()
	b.invalidateDataStreamsLocked(i.ID)
	b.mu.Unlock()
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
	snap := core.Snapshot{ID: artifact.Meta["snapshotID"], SourceID: i.ID, EngineRef: artifact.Meta["engineRef"],
		AccessToken: i.AccessToken, StorageMode: i.StorageMode, StorageBindingID: i.StorageBindingID,
		Endpoint: storage.Endpoint, Bucket: storage.Bucket, Owner: i.Owner, Egress: captured, State: "ready"}
	if drives != nil {
		ctx = worker.WithVolumeDrives(ctx, drives)
	}
	sr, native := b.engine.(worker.StepRewindEngine)
	if !native && !b.proveCheckpointArtifact(ctx, snap) {
		return SandboxIdentity{}, ErrStepNotFound
	}
	if err := b.recordRewind(ctx, i.ID, artifact.Ref); err != nil {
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
	if err := b.recordRewind(ctx, i.ID, ""); err != nil {
		return SandboxIdentity{}, err
	}
	return id, nil
}

// Only a replacement in progress needs its target beyond this agent session.
// Keep it and the non-serving binding phase on the same journal commit.
type rewindTarget struct {
	Step       StepCheckpoint
	Generation uint64
}

func (b agentRewindBackend) recordRewind(ctx context.Context, id, ref string) error {
	var raw []byte
	phase := "ready"
	if ref != "" {
		phase = "rewind-pending"
		// Rewind holds the sandbox's writer reservation for this call.
		b.rewind.mu.Lock()
		s := b.rewind.sandboxes[id]
		b.rewind.mu.Unlock()
		for _, step := range s.steps {
			if step.Artifact.Ref == ref {
				var err error
				raw, err = json.Marshal(rewindTarget{step, s.generation})
				if err != nil {
					return err
				}
				break
			}
		}
		if raw == nil {
			return ErrStepNotFound
		}
	}
	tx, err := b.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec("UPDATE bindings SET phase=? WHERE id=? AND phase IN ('ready','rewind-pending')", phase, id)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrSandboxNotFound
	}
	if raw != nil {
		_, err = tx.Exec("INSERT OR REPLACE INTO authority VALUES(?,?)", "rewind:"+id, raw)
	} else {
		_, err = tx.Exec("DELETE FROM authority WHERE key=?", "rewind:"+id)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (a *Agent) recoverSteps(ctx context.Context) error {
	rows, err := a.journal.reader().QueryContext(ctx, `SELECT key,value FROM authority
		WHERE (key GLOB 'step:*' AND value='') OR key GLOB 'rewind:*'`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var raw []byte
		if err := rows.Scan(&key, &raw); err != nil {
			return err
		}
		kind, id, _ := strings.Cut(key, ":")
		if kind == "step" {
			sid, snapID, ok := strings.Cut(id, ":")
			if !ok || !a.acceptsID(sid, false) || !a.acceptsID(snapID, true) {
				return errors.New("invalid step capture ownership")
			}
			if err := (agentRewindBackend{a}).removeStep(ctx, sid, snapID); err != nil {
				return err
			}
			continue
		}
		i, phase, err := a.journal.instance(id)
		if err != nil {
			return err
		}
		if phase != "rewind-pending" {
			continue // A concurrent removal took over cleanup.
		}
		var target rewindTarget
		if json.Unmarshal(raw, &target) != nil || target.Step.SandboxID != id || !a.ownsStepSnapshot(target.Step.Artifact.Meta["engineRef"]) {
			return errors.New("invalid pending rewind target")
		}
		a.rewind.sandboxes[id] = &rewindSandbox{identity: rewindIdentity(i), steps: []StepCheckpoint{target.Step},
			sequence: target.Step.Sequence, generation: target.Generation}
	}
	return rows.Err()
}

func (b agentRewindBackend) DeleteStep(ctx context.Context, sandboxID string, artifact StepArtifact) error {
	return b.removeStep(ctx, sandboxID, artifact.Meta["snapshotID"])
}

func (b agentRewindBackend) removeStep(ctx context.Context, sandboxID, snapID string) error {
	snap := core.Snapshot{ID: snapID, SourceID: sandboxID, EngineRef: "platform-" + snapID + ":capture"}
	if err := b.engine.RemoveSnapshot(ctx, snap); err != nil {
		return err
	}
	_, err := b.journal.db.Exec("DELETE FROM authority WHERE key=?", "step:"+sandboxID+":"+snap.ID)
	return err
}

func (a *Agent) purgeSteps(ctx context.Context, id string) error {
	if err := a.rewind.PurgeSandbox(ctx, id); err != nil {
		return err
	}
	// Recover custody after restart or an earlier failed eviction.
	prefix := "step:" + id + ":"
	rows, err := a.journal.reader().QueryContext(ctx, "SELECT key FROM authority WHERE key GLOB ?", prefix+"*")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return err
		}
		if err := (agentRewindBackend{a}).removeStep(ctx, id, strings.TrimPrefix(key, prefix)); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = a.journal.db.Exec("DELETE FROM authority WHERE key=?", "rewind:"+id)
	return err
}
