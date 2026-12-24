package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/worker"
)

type capturedCheckpoint struct {
	Evidence worker.CheckpointCapture `json:"evidence"`
	Spec     checkpointstore.ForkSpec `json:"spec"`
}

func (a *Agent) captureRecord(snapshot core.Snapshot, evidence *worker.CheckpointCapture) (capturedCheckpoint, error) {
	return a.captureRecordContext(context.Background(), snapshot, evidence)
}

func (a *Agent) captureRecordContext(ctx context.Context, snapshot core.Snapshot, evidence *worker.CheckpointCapture) (capturedCheckpoint, error) {
	var record capturedCheckpoint
	if evidence == nil || evidence.Reference != snapshot.EngineRef || evidence.NativeID == "" || evidence.NativeDigest == "" || !validCheckpointDigest(evidence.Runtime.EnvdSHA256) {
		return record, errors.New("capture-time runtime proof unavailable")
	}
	var raw []byte
	var source forkDTO
	// Reproof may run after a resume, live attach/detach or source removal.
	// Preserve the original observation (including historical absence of one).
	var retained bool
	var leases checkpointstore.WorkspaceLeases
	err := a.journal.db.QueryRowContext(ctx, `SELECT f.payload, c.id IS NOT NULL,
		COALESCE(json_extract(CAST(c.payload AS TEXT), '$.spec.workspaceLeases'), '')
		FROM forks f LEFT JOIN checkpoint_captures c ON c.id=f.id WHERE f.id=?`, snapshot.ID).Scan(&raw, &retained, &leases)
	if err != nil || json.Unmarshal(raw, &source) != nil || source.ID != snapshot.SourceID || source.AccessToken != snapshot.AccessToken || source.StorageBindingID != snapshot.StorageBindingID || source.StorageMode != snapshot.StorageMode {
		return record, errors.New("captured private fork identity unavailable")
	}
	if !a.allowsGuestPorts(source.GuestPorts) {
		return record, errors.New("captured declarations differ from node policy")
	}
	if evidence.Runtime.CPUCount != source.CPUCount || evidence.Runtime.MemoryMB != source.MemoryMB || evidence.Runtime.DiskSizeMB != source.DiskSizeMB || evidence.Runtime.RAMBytes < 1 || evidence.Runtime.Architecture == "" || evidence.Runtime.Format == "" || !validCheckpointDigest(evidence.Runtime.EngineSHA256) || !validCheckpointDigest(evidence.Runtime.FirmwareSHA256) {
		return record, errors.New("captured runtime differs from accepted private fork")
	}
	if !retained {
		if a.sandboxLocks == nil {
			return record, errors.New("read-only reproof lacks original capture")
		}
		leases = a.captureWorkspaceLeases(ctx, source.ID)
	}
	record.Evidence = *evidence
	record.Spec = checkpointstore.ForkSpec{
		Version: 4, SourceID: source.ID, Origin: source.Owner, AccessToken: source.AccessToken,
		StorageBindingID: source.StorageBindingID, StorageMode: source.StorageMode, Endpoint: snapshot.Endpoint, Bucket: snapshot.Bucket,
		TemplateID: source.TemplateID, Metadata: source.Metadata, EnvVars: source.EnvVars, Runtime: evidence.Runtime,
		GuestPorts: source.GuestPorts, EnvdObservation: source.EnvdObservation, Egress: &source.Egress, WorkspaceLeases: leases,
		RequiredLabels: source.Placement.Labels, RequiredExpressions: source.Placement.Expressions,
	}
	return record, nil
}

// First capture holds a.mu and reserves this SID against live volume changes.
// The shard also covers a prior lease manager and pending detach cleanup. A
// failed catalog read must not prevent hibernation or certify an empty set.
func (a *Agent) captureWorkspaceLeases(ctx context.Context, id string) checkpointstore.WorkspaceLeases {
	unlock := a.sandboxLocks.RLock(id)
	set := a.shard(id).volumes[id]
	bound := set != nil && len(set.bindings) != 0
	unlock()
	if bound {
		return checkpointstore.WorkspaceLeased
	}
	if a.volumeMgr == nil {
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
	attachments, err := a.volumeMgr.ListNodeAttachments(ctx, a.cfg.ID)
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

func putCapturedCheckpoint(tx *sql.Tx, id string, record capturedCheckpoint) error {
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
	if json.Unmarshal(encoded, &record) != nil {
		return record, errors.New("captured runtime record invalid")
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
