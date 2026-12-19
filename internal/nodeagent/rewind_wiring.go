package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

type agentRewindBackend struct{ *Agent }

func rewindIdentity(i core.Instance) SandboxIdentity {
	port, ok := i.HostPort(core.EnvdPort)
	if !ok || port == 0 {
		port = core.EnvdPort
	}
	return SandboxIdentity{SandboxID: i.ID, AccessToken: i.AccessToken, TemplateID: i.TemplateID, EnvdPort: port, LeaseDeadline: i.ExpiresAt}
}

func (a *Agent) rewindInstanceLocked(id string) (core.Instance, error) {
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
	if errors.Is(err, sql.ErrNoRows) || err == nil && (phase != "ready" || a.instanceExpired(i)) {
		return i, ErrSandboxNotFound
	}
	return i, err
}

func (b agentRewindBackend) VerifySandboxState(ctx context.Context, id SandboxIdentity) error {
	b.mu.Lock()
	i, err := b.rewindInstanceLocked(id.SandboxID)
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
	i, err := b.rewindInstanceLocked(id.SandboxID)
	if err != nil {
		return i, err
	}
	if !rewindIdentity(i).Equal(id) {
		return i, ErrRewindIdentityMismatch
	}
	b.active[i.ID] = true
	if restore {
		b.invalidateDataStreamsLocked(i.ID)
	}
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
	return a.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM authority WHERE key GLOB ? AND value=?)", "step:*:"+id, ref).Scan(&owned) == nil && owned
}

func (b agentRewindBackend) CaptureStep(ctx context.Context, id SandboxIdentity, step string) (StepArtifact, error) {
	snapID, err := b.newID(true)
	if err != nil {
		return StepArtifact{}, err
	}
	i, err := b.begin(id, false)
	if err != nil {
		return StepArtifact{}, err
	}
	defer b.end(i.ID)
	var ref string
	var size int64
	if sr, ok := b.engine.(worker.StepRewindEngine); ok {
		ref, size, err = sr.CaptureStepInPlace(ctx, i, snapID)
	} else {
		ref, err = b.engine.Capture(ctx, i, snapID)
	}
	if err != nil {
		return StepArtifact{}, err
	}
	if ref == "" {
		return StepArtifact{}, ErrRewindBackendUnavailable
	}
	if _, err = b.journal.db.Exec("INSERT INTO authority(key,value) VALUES(?,?)", "step:"+i.ID+":"+snapID, ref); err != nil {
		cleanup := b.engine.RemoveSnapshot(context.WithoutCancel(ctx), core.Snapshot{ID: snapID, SourceID: i.ID, EngineRef: ref})
		return StepArtifact{}, errors.Join(err, cleanup)
	}
	return StepArtifact{Ref: "step-" + snapID, SizeBytes: size, Meta: map[string]string{"snapshotID": snapID, "engineRef": ref}}, nil
}

func (b agentRewindBackend) RestoreInPlace(ctx context.Context, id SandboxIdentity, artifact StepArtifact) (SandboxIdentity, error) {
	i, err := b.begin(id, true)
	if err != nil {
		return SandboxIdentity{}, err
	}
	defer b.end(i.ID)
	storage, ok := b.selectedStorage(i.StorageMode, i.StorageBindingID)
	if !ok {
		return SandboxIdentity{}, ErrRewindBackendUnavailable
	}
	snap := core.Snapshot{ID: artifact.Meta["snapshotID"], SourceID: i.ID, EngineRef: artifact.Meta["engineRef"],
		AccessToken: i.AccessToken, StorageMode: i.StorageMode, StorageBindingID: i.StorageBindingID,
		Endpoint: storage.Endpoint, Bucket: storage.Bucket, Owner: i.Owner, Egress: i.Egress, State: "ready"}
	unlock := b.sandboxLocks.RLock(i.ID)
	if set := b.shard(i.ID).volumes[i.ID]; set != nil {
		ctx = worker.WithVolumeDrives(ctx, set.drives())
	}
	unlock()
	if sr, ok := b.engine.(worker.StepRewindEngine); ok {
		err = sr.RestoreStepInPlace(ctx, i, storage, snap)
	} else {
		// Generic fork restores require a new token. Prove the artifact before
		// stopping the current guest, then provision its exact journal identity.
		if !b.proveCheckpointArtifact(ctx, snap) {
			return SandboxIdentity{}, ErrStepNotFound
		}
		if err = b.engine.Remove(ctx, i); err == nil {
			_, err = b.engine.Provision(ctx, i, storage)
		}
	}
	b.guestTransport.Evict(i.ID)
	if err != nil {
		return SandboxIdentity{}, err
	}
	b.closeRemoteRangeReader(i.ID)
	b.deflateForWake(ctx, i.ID)
	return id, nil
}

func (b agentRewindBackend) DeleteStep(ctx context.Context, sandboxID string, artifact StepArtifact) error {
	snap := core.Snapshot{ID: artifact.Meta["snapshotID"], SourceID: sandboxID, EngineRef: artifact.Meta["engineRef"]}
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
	rows, err := a.journal.reader().QueryContext(ctx, "SELECT key,value FROM authority WHERE key GLOB ?", prefix+"*")
	if err != nil {
		return err
	}
	defer rows.Close()
	var remaining []StepArtifact
	for rows.Next() {
		var key, ref string
		if err := rows.Scan(&key, &ref); err != nil {
			return err
		}
		remaining = append(remaining, StepArtifact{Meta: map[string]string{"snapshotID": strings.TrimPrefix(key, prefix), "engineRef": ref}})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, artifact := range remaining {
		if err := (agentRewindBackend{a}).DeleteStep(ctx, id, artifact); err != nil {
			return err
		}
	}
	return nil
}
