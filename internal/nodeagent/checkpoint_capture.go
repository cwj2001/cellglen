package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

const (
	captureVolumesPending = "pending_commit"
	captureVolumesFinal   = "final"
	captureVolumesLocal   = "non_relocatable"
)

type ExpectedCaptureVolume struct {
	Slot       int    `json:"slot"`
	VolumeID   string `json:"volumeID"`
	MountPath  string `json:"mountPath"`
	ReadOnly   bool   `json:"readOnly,omitempty"`
	FenceToken uint64 `json:"fenceToken"`
	SizeBytes  int64  `json:"sizeBytes"`
}

type capturedCheckpoint struct {
	Evidence        worker.CheckpointCapture `json:"evidence"`
	Spec            checkpointstore.ForkSpec `json:"spec"`
	VolumeState     string                   `json:"volumeState,omitempty"`
	ExpectedVolumes []ExpectedCaptureVolume  `json:"expectedVolumes,omitempty"`
}

func (record *capturedCheckpoint) UnmarshalJSON(data []byte) error {
	type fields capturedCheckpoint
	var encoded struct {
		fields
		VolumeState     json.RawMessage `json:"volumeState"`
		ExpectedVolumes json.RawMessage `json:"expectedVolumes"`
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) || strictPersisted(data, &encoded, "spec") != nil {
		return errors.New("invalid captured checkpoint")
	}
	if b := encoded.VolumeState; len(b) != 0 && (bytes.Equal(bytes.TrimSpace(b), []byte("null")) || json.Unmarshal(b, &encoded.fields.VolumeState) != nil) {
		return errors.New("invalid capture volume state")
	}
	if b := encoded.ExpectedVolumes; len(b) != 0 {
		if err := json.Unmarshal(b, &encoded.fields.ExpectedVolumes); err != nil || len(encoded.fields.ExpectedVolumes) == 0 {
			return errors.New("invalid expected capture volumes")
		}
		canonical, err := json.Marshal(encoded.fields.ExpectedVolumes)
		if err != nil || !bytes.Equal(canonical, b) {
			return errors.New("noncanonical expected capture volumes")
		}
	}
	next := capturedCheckpoint(encoded.fields)
	if !validCaptureVolumeInventory(next) {
		return errors.New("capture volume inventory does not match its state")
	}
	*record = next
	return nil
}

func (v ExpectedCaptureVolume) matchesRef(ref checkpointstore.WorkspaceVolumeRef) bool {
	return v.Slot == ref.Slot && v.VolumeID == ref.VolumeID && v.MountPath == ref.MountPath && v.ReadOnly == ref.ReadOnly && v.SizeBytes == ref.SizeBytes
}

func validCaptureVolumeInventory(record capturedCheckpoint) bool {
	expected, refs := record.ExpectedVolumes, record.Spec.WorkspaceVolumes
	switch record.VolumeState {
	case "":
		// Legacy captures and imported checkpoints have no local inventory.
		// An imported v3 spec carries pins, not the source's fence tokens.
		return len(expected) == 0
	case captureVolumesPending, captureVolumesLocal:
		if len(expected) == 0 || len(refs) != 0 {
			return false
		}
	case captureVolumesFinal:
		if len(expected) != len(refs) {
			return false
		}
	default:
		return false
	}
	if len(expected) == 0 {
		return true
	}
	if record.Spec.WorkspaceLeases != checkpointstore.WorkspaceLeased || len(expected) > volumes.MaxVolumesPerSandbox {
		return false
	}
	var mounts [volumes.MaxVolumesPerSandbox]volumes.VolumeMountSpec
	priorSlot := -1
	for n, v := range expected {
		if v.Slot <= priorSlot || v.Slot >= volumes.MaxVolumesPerSandbox || v.MountPath == "" || v.FenceToken == 0 ||
			v.SizeBytes%(1<<20) != 0 || volumes.ValidateSizeMiB(v.SizeBytes>>20) != nil {
			return false
		}
		if len(refs) != 0 && !v.matchesRef(refs[n]) {
			return false
		}
		priorSlot = v.Slot
		mounts[n] = volumes.VolumeMountSpec{VolumeID: v.VolumeID, MountPath: v.MountPath, ReadOnly: v.ReadOnly}
	}
	_, err := volumes.ValidateVolumeMounts(mounts[:len(expected)])
	return err == nil
}

func (a *Agent) captureRecord(snapshot core.Snapshot, evidence *worker.CheckpointCapture) (capturedCheckpoint, error) {
	return a.captureRecordContext(context.Background(), snapshot, evidence)
}

func (a *Agent) captureRecordContext(ctx context.Context, snapshot core.Snapshot, evidence *worker.CheckpointCapture) (capturedCheckpoint, error) {
	return a.captureRecordWithLeases(ctx, snapshot, evidence, nil)
}

func (a *Agent) captureRecordWithLeases(ctx context.Context, snapshot core.Snapshot, evidence *worker.CheckpointCapture, observed *checkpointstore.WorkspaceLeases) (capturedCheckpoint, error) {
	var record capturedCheckpoint
	if evidence == nil || evidence.Reference != snapshot.EngineRef || evidence.NativeID == "" || evidence.NativeDigest == "" || !validCheckpointDigest(evidence.Runtime.EnvdSHA256) {
		return record, errors.New("capture-time runtime proof unavailable")
	}
	var raw, retained []byte
	var source forkDTO
	// Reproof may run under a.mu, after a resume, live attach/detach or source
	// removal. Validate finalized pins against the immutable capture inventory,
	// never against a later binding set, and preserve historical absence.
	err := a.journal.db.QueryRowContext(ctx, `SELECT f.payload,c.payload
		FROM forks f LEFT JOIN checkpoint_captures c ON c.id=f.id WHERE f.id=?`, snapshot.ID).Scan(&raw, &retained)
	if err != nil || json.Unmarshal(raw, &source) != nil || source.ID != snapshot.SourceID || source.AccessToken != snapshot.AccessToken || source.StorageBindingID != snapshot.StorageBindingID || source.StorageMode != snapshot.StorageMode {
		return record, errors.New("captured private fork identity unavailable")
	}
	if !a.allowsGuestPorts(source.GuestPorts) {
		return record, errors.New("captured declarations differ from node policy")
	}
	if evidence.Runtime.CPUCount != source.CPUCount || evidence.Runtime.MemoryMB != source.MemoryMB || evidence.Runtime.DiskSizeMB != source.DiskSizeMB || evidence.Runtime.RAMBytes < 1 || evidence.Runtime.Architecture == "" || evidence.Runtime.Format == "" || !validCheckpointDigest(evidence.Runtime.EngineSHA256) || !validCheckpointDigest(evidence.Runtime.FirmwareSHA256) {
		return record, errors.New("captured runtime differs from accepted private fork")
	}
	var leases checkpointstore.WorkspaceLeases
	switch {
	case retained != nil:
		record, err = a.decodeCapturedCheckpoint(ctx, snapshot.ID, retained)
		if err != nil {
			return record, err
		}
		leases = record.Spec.WorkspaceLeases
	case observed != nil:
		leases = *observed
	case a.sandboxLocks == nil:
		return record, errors.New("read-only reproof lacks original capture")
	default:
		leases = a.captureWorkspaceLeases(ctx, source.ID, a.volumeMgr)
	}
	workspaceVolumes := record.Spec.WorkspaceVolumes
	record.Evidence = *evidence
	record.Spec = checkpointstore.ForkSpec{
		Version: 4, SourceID: source.ID, Origin: source.Owner, AccessToken: source.AccessToken,
		StorageBindingID: source.StorageBindingID, StorageMode: source.StorageMode, Endpoint: snapshot.Endpoint, Bucket: snapshot.Bucket,
		TemplateID: source.TemplateID, Metadata: source.Metadata, EnvVars: source.EnvVars, Runtime: evidence.Runtime,
		GuestPorts: source.GuestPorts, EnvdObservation: source.EnvdObservation, Egress: &source.Egress, WorkspaceLeases: leases,
		RequiredLabels: source.Placement.Labels, RequiredExpressions: source.Placement.Expressions, WorkspaceVolumes: workspaceVolumes,
	}
	return record, nil
}

// The caller reserves the SID against live volume changes. The index also
// covers a prior lease manager and pending detach cleanup. A failed catalog
// read must not prevent hibernation or certify an empty set.
func (a *Agent) captureWorkspaceLeases(ctx context.Context, id string, manager *volumes.Manager) checkpointstore.WorkspaceLeases {
	if a.volumeSummary(id).bound {
		return checkpointstore.WorkspaceLeased
	}
	if manager == nil {
		// A disabled agent cannot grant a new lease. A configured but
		// missing manager or retained slots from an earlier run are unknown.
		var slots bool
		if a.cfg.Volumes != nil || a.journal.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM authority WHERE key=?)", "volume-slots:"+id).Scan(&slots) != nil || slots {
			return ""
		}
		return checkpointstore.WorkspaceFree
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	attachments, err := manager.ListNodeAttachments(ctx, a.cfg.ID)
	if err != nil {
		return ""
	}
	for _, attachment := range attachments {
		if attachment.SandboxID == id {
			return checkpointstore.WorkspaceLeased
		}
	}
	return checkpointstore.WorkspaceFree
}

// The suspension operation reserves this SID while the volume lock is taken.
// Resolve the size of already-suspended legacy leases after releasing the lock.
func (a *Agent) suspendedCaptureInventory(ctx context.Context, id, origin string) ([]ExpectedCaptureVolume, bool, error) {
	set, unlock := a.lockVolumes(id)
	manager := set.manager
	object := manager != nil && manager.IsObjectStore()
	var expected []ExpectedCaptureVolume
	for _, b := range set.bindings {
		if b.detached {
			continue
		}
		size := b.committed.SizeBytes
		if b.staged != nil {
			size = b.staged.SizeBytes
		}
		if b.abort || (origin == "hibernated" && b.State != volumes.AttachmentStateSuspendedBound) ||
			(origin != "hibernated" && (b.staged == nil || b.State != volumes.AttachmentStateAttached)) {
			object = false
		}
		expected = append(expected, ExpectedCaptureVolume{
			Slot: b.slot, VolumeID: b.VolumeID, MountPath: b.MountPath, ReadOnly: b.ReadOnly,
			FenceToken: b.FenceToken, SizeBytes: size,
		})
	}
	unlock()
	for n := range expected {
		v := &expected[n]
		if v.SizeBytes == 0 {
			catalog, err := manager.Get(ctx, v.VolumeID)
			if err != nil {
				return nil, false, err
			}
			v.SizeBytes = catalog.SizeMiB << 20
		}
	}
	slices.SortFunc(expected, func(a, b ExpectedCaptureVolume) int { return a.Slot - b.Slot })
	return expected, object, nil
}

func (a *Agent) finalizeSuspendedCaptureVolumes(ctx context.Context, id, snapshotID string) error {
	a.mu.Lock()
	var previous []byte
	err := a.journal.db.QueryRowContext(ctx, "SELECT payload FROM checkpoint_captures WHERE id=?", snapshotID).Scan(&previous)
	a.mu.Unlock()
	if errors.Is(err, sql.ErrNoRows) {
		// A legacy local hibernate need not have portable capture evidence.
		return nil
	}
	if err != nil {
		return err
	}
	var record capturedCheckpoint
	if err = json.Unmarshal(previous, &record); err != nil {
		return err
	}
	if record.VolumeState != captureVolumesPending {
		return nil
	}

	set, unlock := a.lockVolumes(id)
	refs, err := set.finalizeCaptureInventory(id, a.cfg.ID, record.ExpectedVolumes)
	unlock()
	if err != nil {
		return err
	}
	record.Spec.WorkspaceVolumes = refs
	record.VolumeState = captureVolumesFinal
	payload, err := json.Marshal(record)
	if err != nil {
		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current []byte
	if err = tx.QueryRowContext(ctx, "SELECT payload FROM checkpoint_captures WHERE id=?", snapshotID).Scan(&current); err != nil {
		return err
	}
	if bytes.Equal(current, payload) {
		return nil // Another delivery committed the exact same pins.
	}
	if !bytes.Equal(current, previous) {
		return errors.New("suspended capture authority changed")
	}
	result, err := tx.ExecContext(ctx, `UPDATE checkpoint_captures SET payload=? WHERE id=?
		AND NOT EXISTS (SELECT 1 FROM cancellations WHERE id IN (?,?))
		AND NOT EXISTS (SELECT 1 FROM checkpoint_publications WHERE json_extract(CAST(payload AS TEXT),'$.snapshotID')=?)`,
		payload, snapshotID, id, snapshotID, snapshotID)
	if err != nil {
		return err
	}
	if rows, err := result.RowsAffected(); err != nil || rows != 1 {
		return errors.New("suspended capture was cancelled or already admitted for publication")
	}
	if a.selfFenced.Load() {
		return errControllerNodeFenced
	}
	return tx.Commit()
}

func (set *sandboxVolumes) finalizeCaptureInventory(id, node string, expected []ExpectedCaptureVolume) ([]checkpointstore.WorkspaceVolumeRef, error) {
	if len(set.bindings) != len(expected) {
		return nil, errors.New("suspended capture volume count changed")
	}
	refs := make([]checkpointstore.WorkspaceVolumeRef, len(expected))
	for _, b := range set.bindings {
		index, found := slices.BinarySearchFunc(expected, b.slot, func(v ExpectedCaptureVolume, slot int) int { return v.Slot - slot })
		pin := b.committed
		if !found || refs[index].VolumeID != "" || b.detached || b.abort || b.staged != nil || b.SandboxID != id || b.NodeID != node ||
			b.State != volumes.AttachmentStateSuspendedBound || b.pending.ManifestKey != "" || pin.ManifestKey == "" ||
			!validCheckpointDigest(pin.ManifestSHA256) || !validCheckpointDigest(pin.ImageSHA256) {
			return nil, errors.New("suspended capture binding or committed pin unavailable")
		}
		ref := checkpointstore.WorkspaceVolumeRef{
			Slot: b.slot, VolumeID: b.VolumeID, MountPath: b.MountPath, ReadOnly: b.ReadOnly,
			ManifestKey: pin.ManifestKey, ManifestSHA256: pin.ManifestSHA256, ImageSHA256: pin.ImageSHA256, SizeBytes: pin.SizeBytes,
		}
		if !expected[index].matchesRef(ref) || expected[index].FenceToken != b.FenceToken {
			return nil, errors.New("suspended binding differs from capture inventory")
		}
		refs[index] = ref
	}
	return refs, nil
}

func putCapturedCheckpoint(tx *sql.Tx, id string, record capturedCheckpoint) error {
	if !validCaptureVolumeInventory(record) {
		return errors.New("captured checkpoint volume inventory invalid")
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return errors.New("captured checkpoint proof invalid")
	}
	result, err := tx.Exec("INSERT INTO checkpoint_captures(id,payload) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload WHERE payload=excluded.payload", id, encoded)
	if err != nil {
		return err
	}
	changed, _ := result.RowsAffected()
	if changed != 1 {
		return errors.New("captured checkpoint immutable identity conflict")
	}
	return nil
}
func (a *Agent) capturedCheckpoint(id string) (capturedCheckpoint, error) {
	return a.capturedCheckpointContext(context.Background(), id)
}

func (a *Agent) capturedCheckpointContext(ctx context.Context, id string) (capturedCheckpoint, error) {
	var record capturedCheckpoint
	var encoded []byte
	if err := a.journal.db.QueryRowContext(ctx, "SELECT payload FROM checkpoint_captures WHERE id=?", id).Scan(&encoded); err != nil {
		return record, err
	}
	return a.decodeCapturedCheckpoint(ctx, id, encoded)
}

func (a *Agent) decodeCapturedCheckpoint(ctx context.Context, id string, encoded []byte) (capturedCheckpoint, error) {
	var record capturedCheckpoint
	if json.Unmarshal(encoded, &record) != nil {
		return record, errors.New("captured runtime record invalid")
	}
	if record.VolumeState == "" && len(record.Spec.WorkspaceVolumes) != 0 {
		// Only an imported v3 capture legitimately lacks the source's
		// private inventory and fence tokens. Authenticate that exception
		// against its originally accepted, verified import.
		var imported checkpointImport
		var raw []byte
		if err := a.journal.db.QueryRowContext(ctx, "SELECT payload FROM checkpoint_imports WHERE id=? AND phase='verified'", id).Scan(&raw); err != nil ||
			json.Unmarshal(raw, &imported) != nil || imported.ID != id || imported.Spec.WorkspaceLeases != record.Spec.WorkspaceLeases ||
			!slices.Equal(imported.Spec.WorkspaceVolumes, record.Spec.WorkspaceVolumes) {
			return record, errors.New("capture volume pins lack an original inventory or verified import")
		}
	}
	return record, nil
}

func forkFromCheckpoint(spec checkpointstore.ForkSpec) core.Instance {
	value := core.Instance{EnvdObservation: spec.EnvdObservation, ID: spec.SourceID, Owner: spec.Origin, AccessToken: spec.AccessToken, StorageBindingID: spec.StorageBindingID, StorageMode: spec.StorageMode, TemplateID: spec.TemplateID, CPUCount: spec.Runtime.CPUCount, MemoryMB: spec.Runtime.MemoryMB, DiskSizeMB: spec.Runtime.DiskSizeMB, Metadata: spec.Metadata, EnvVars: spec.EnvVars}
	value.Placement = spec.Placement()
	if spec.Egress != nil {
		value.Egress = *spec.Egress
	}
	return value
}

func checkpointSpecMatchesSnapshot(spec checkpointstore.ForkSpec, snapshot core.Snapshot) bool {
	return checkpointEgressMatches(spec, snapshot.Egress) && spec.SourceID == snapshot.SourceID && spec.AccessToken == snapshot.AccessToken &&
		spec.StorageMode == snapshot.StorageMode && spec.StorageBindingID == snapshot.StorageBindingID &&
		spec.Endpoint == snapshot.Endpoint && spec.Bucket == snapshot.Bucket
}
func restoreSourceMatchesSnapshot(snapshot core.Snapshot, source core.Instance) bool {
	return source.Egress.Digest == snapshot.Egress.Digest && source.ID == snapshot.SourceID && source.AccessToken == snapshot.AccessToken &&
		source.StorageBindingID == snapshot.StorageBindingID && source.StorageMode == snapshot.StorageMode
}

func (a *Agent) validRestoreSource(snapshot core.Snapshot, source core.Instance) bool {
	if !restoreSourceMatchesSnapshot(snapshot, source) {
		return false
	}
	if a.validInstanceMetadata(source) {
		return true
	}
	phase, owned := a.checkpointOriginFork(snapshot, source)
	return owned && phase == "verified"
}

func (a *Agent) checkpointOriginFork(snapshot core.Snapshot, source core.Instance) (string, bool) {
	if !restoreSourceMatchesSnapshot(snapshot, source) {
		return "", false
	}
	var encoded []byte
	var imported checkpointImport
	var phase string
	if a.journal.db.QueryRow("SELECT phase,payload FROM checkpoint_imports WHERE id=?", snapshot.ID).Scan(&phase, &encoded) != nil || phase == "cancelled" || json.Unmarshal(encoded, &imported) != nil {
		return "", false
	}
	// Foreign Origin is audit data in this exact authenticated graph custody,
	// never a grant to execute the original SID or another node's generation.
	expected := instanceWire(imported.forkSource())
	actual := instanceWire(source)
	x, _ := json.Marshal(expected)
	y, _ := json.Marshal(actual)
	binding, ok := a.selectedStorage(snapshot.StorageMode, snapshot.StorageBindingID)
	return phase, ok && binding.Endpoint == snapshot.Endpoint && binding.Bucket == snapshot.Bucket && imported.Spec.Endpoint == snapshot.Endpoint && imported.Spec.Bucket == snapshot.Bucket && string(x) == string(y)
}

func checkpointEgressMatches(spec checkpointstore.ForkSpec, captured egress.Captured) bool {
	if egress.ValidateCaptured(captured) != nil {
		return false
	}
	if spec.Version >= 4 {
		if spec.Egress == nil {
			return false
		}
		if spec.Egress.Digest == captured.Digest {
			return true
		}
		if !captured.HasCredentialRoutes() {
			stripped, err := egress.StripCredentialRoutes(*spec.Egress)
			return err == nil && stripped.Digest == captured.Digest
		}
		return false
	}
	// Historical interpretation v1 grants only selected trusted storage.
	request := captured.Request
	return request.Internet == nil && request.Native == nil && !request.NetworkPresent &&
		len(request.AllowOut) == 0 && len(request.DenyOut) == 0 &&
		len(captured.Effective) == 0 && len(captured.DNS) == 0
}
