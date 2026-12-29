package worker

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// All callers supply fixed stages/reasons; identities and budget metadata are
// computed only after an existing operation or proof has failed.
func logSuspensionFailure(ctx context.Context, i core.Instance, key, stage, reason string, err error, code int) {
	contextState, errorClass, lease := "unknown", "none", "unknown"
	deadlineKnown, remaining := false, int64(0)
	if ctx != nil {
		contextState = "active"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			contextState = "deadline"
		} else if errors.Is(ctx.Err(), context.Canceled) {
			contextState = "cancelled"
		}
		if deadline, ok := ctx.Deadline(); ok {
			deadlineKnown, remaining = true, time.Until(deadline).Milliseconds()
		}
	}
	if err != nil {
		errorClass = "other"
		if errors.Is(err, context.DeadlineExceeded) {
			errorClass = "deadline"
		} else if errors.Is(err, context.Canceled) {
			errorClass = "cancelled"
		}
	}
	if !i.ExpiresAt.IsZero() {
		lease = "live"
		if !time.Now().Before(i.ExpiresAt) {
			lease = "expired"
		}
	}
	sidHash := sha256.Sum256([]byte(i.ID))
	var operationHash [sha256.Size]byte
	if key != "" {
		operationHash = sha256.Sum256([]byte(key))
	}
	log.Printf("suspension_failure layer=worker stage=%s reason=%s sid_sha256=%x operation_known=%t operation_sha256=%x context_state=%s error_class=%s lease=%s deadline_known=%t remaining_operation_ms=%d code=%d", stage, reason, sidHash, key != "", operationHash, contextState, errorClass, lease, deadlineKnown, remaining, code)
}

// suspensionWitness is execution evidence, not lifecycle authority. The node
// owns the per-cycle operation ID and serializes all calls. In particular, an
// inspect observation cannot replace a missing native transition ACK. Keeping
// the envd freeze ACK here permits pause redelivery without contacting a paused
// guest, and prevents adoption of an externally paused execution.
type suspensionWitness struct {
	Version          int                              `json:"version"`
	Identity         string                           `json:"identity"`
	Run              RunIdentity                      `json:"run"`
	Cycle            uint64                           `json:"cycle"`
	Phase            string                           `json:"phase"`
	SnapshotID       string                           `json:"snapshotId,omitempty"`
	FreezeKey        string                           `json:"freezeKey"`
	OperationKey     string                           `json:"operationKey"`
	FrozenEnvdSHA256 string                           `json:"frozenEnvdSHA256,omitempty"`
	VolumesSynced    bool                             `json:"volumesSynced,omitempty"`
	SharedDirs       []firecracker.SharedDirMountSpec `json:"sharedDirs,omitempty"`
	SharedFSSlot     int                              `json:"sharedFSSlot,omitempty"`
}

func suspensionIdentity(i core.Instance) string {
	// The node can extend a lease or replace retention with a fresh active
	// window without changing the execution that owns the freeze.
	return suspensionIdentityDigest(i, time.Time{})
}

func suspensionIdentityLegacyWithExpiry(i core.Instance) string {
	return suspensionIdentityDigest(i, i.ExpiresAt.UTC())
}

func suspensionIdentityDigest(i core.Instance, expiry time.Time) string {
	identity := struct {
		Owner                              core.ExecutionOwner
		ID, Binding, Mode, Template, Token string
		Ports                              []core.PortMapping
		CPU, Memory, Disk                  int
		Created                            time.Time
		Expires                            time.Time        `json:",omitzero"`
		QoS                                *qos.WorkloadQoS `json:"qos,omitempty"`
	}{i.Owner, i.ID, i.StorageBindingID, i.StorageMode, i.TemplateID, i.AccessToken, i.Ports, i.CPUCount, i.MemoryMB, i.DiskSizeMB, i.CreatedAt.UTC(), expiry, i.QoS}
	b, _ := json.Marshal(identity)
	return digestBytes(b)
}

// Authenticate the original scalar witness before promoting an explicit write.
// An envd-only identity can never authorize a larger current allocation.
func suspensionIdentityV1(i core.Instance) (string, bool) {
	if i.QoS != nil || len(i.Ports) != 1 || i.Ports[0].GuestPort != core.EnvdPort || i.Ports[0].HostPort == 0 {
		return "", false
	}
	identity := struct {
		Owner                        core.ExecutionOwner
		ID, Binding, Template, Token string
		Port, CPU, Memory, Disk      int
		Created, Expires             time.Time
	}{i.Owner, i.ID, i.StorageBindingID, i.TemplateID, i.AccessToken, i.Ports[0].HostPort, i.CPUCount, i.MemoryMB, i.DiskSizeMB, i.CreatedAt.UTC(), i.ExpiresAt.UTC()}
	b, _ := json.Marshal(identity)
	return digestBytes(b), true
}

func validSuspensionWitnessIdentity(i core.Instance, record *suspensionWitness) bool {
	if len(record.SharedDirs) == 0 {
		if record.SharedFSSlot != 0 {
			return false
		}
	} else if record.Version == 1 || firecracker.ValidateSharedDirMounts(record.SharedDirs) != nil {
		return false
	} else if _, err := firecracker.SlotGuestCID(record.SharedFSSlot); err != nil {
		return false
	}
	if record.Version == 1 {
		if record.FrozenEnvdSHA256 != "" {
			return false
		}
		identity, ok := suspensionIdentityV1(i)
		return ok && record.Identity == identity
	}
	if record.Identity != suspensionIdentity(i) && record.Identity != suspensionIdentityLegacyWithExpiry(i) {
		return false
	}
	if record.Version == 3 {
		return validSHA256(record.FrozenEnvdSHA256)
	}
	return record.Version == 2 && record.FrozenEnvdSHA256 == ""
}

func (w *Worker) suspensionPath(i core.Instance) string {
	return filepath.Join(w.config.Home, "worker-private", "suspension-"+i.ID+".json")
}

// ForgetSuspension deletes the instance's private suspension witness once the
// node has removed the instance and retired its suspension artifacts. It is the
// final step of deletion only: hibernation also removes the VM but still needs
// the witness for restore. Absence is success.
func (w *Worker) ForgetSuspension(ctx context.Context, i core.Instance) error {
	if !identifier.MatchString(i.ID) {
		return errors.New("invalid instance ID")
	}
	path := w.suspensionPath(i)
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (w *Worker) readSuspension(i core.Instance) (*suspensionWitness, error) {
	if !identifier.MatchString(i.ID) || core.ValidateGuestPortMappings(i.Ports) != nil {
		return nil, errors.New("invalid suspension identifier")
	}
	path := w.suspensionPath(i)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	f, err := privateFile(path, 0600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var record suspensionWitness
	stat, err := f.Stat()
	if err != nil || stat.Size() > maxSharedFSMetadataBytes {
		return nil, errors.New("invalid suspension execution evidence size")
	}
	d := json.NewDecoder(io.LimitReader(f, maxSharedFSMetadataBytes))
	d.DisallowUnknownFields()
	if d.Decode(&record) != nil || record.Cycle == 0 || !validSuspensionWitnessIdentity(i, &record) || record.Run.PID <= 1 || record.Run.StartTicks == 0 || record.FreezeKey == "" || record.OperationKey == "" {
		return nil, errors.New("suspension execution evidence mismatch")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errors.New("invalid suspension execution evidence")
	}
	return &record, nil
}

func (w *Worker) writeSuspension(i core.Instance, record *suspensionWitness) error {
	if core.ValidateGuestPortMappings(i.Ports) != nil || !validSuspensionWitnessIdentity(i, record) {
		return errors.New("invalid suspension witness identity")
	}
	next := *record
	next.Version, next.Identity = 2, suspensionIdentity(i)
	if next.FrozenEnvdSHA256 != "" {
		next.Version = 3
	}
	dir := filepath.Dir(w.suspensionPath(i))
	if err := existingPrivateDir(dir); err != nil {
		return err
	}
	data, err := json.Marshal(&next)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".suspension-")
	if err != nil {
		return errors.New("cannot persist suspension execution evidence")
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), w.suspensionPath(i)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return err
	}
	*record = next
	return nil
}

func validateSuspensionIntent(intent SuspensionIntent, origins ...string) error {
	if intent.OperationKey == "" || intent.FreezeKey == "" || len(intent.OperationKey) > 2048 || len(intent.FreezeKey) > 2048 {
		return errors.New("accepted suspension operation keys are required")
	}
	for _, origin := range origins {
		if intent.Origin == origin {
			return nil
		}
	}
	return errors.New("accepted suspension origin is invalid for this operation")
}

func (w *Worker) suspensionOperation(ctx context.Context, i core.Instance) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(time.Duration(w.config.OperationTimeoutSeconds) * time.Second)
	if i.ExpiresAt.Before(deadline) {
		deadline = i.ExpiresAt
	}
	return context.WithDeadline(ctx, deadline)
}
