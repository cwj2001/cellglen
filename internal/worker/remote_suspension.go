package worker

import (
	"context"
	"errors"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
)

// ErrSuspensionPortableUnavailable refuses promotion when the original paused
// cycle has no capture-time executable proof. Observation cannot recreate it.
var ErrSuspensionPortableUnavailable = errors.New("suspension has no portable capture-time runtime proof")

// RemoteSuspensionEngine adds portable evidence to the original same-instance
// suspension contract. Remote storage and lifecycle authority remain node-owned.
type RemoteSuspensionEngine interface {
	SuspensionEngine
	PauseResidentPortable(context.Context, core.Instance, SuspensionIntent) error
	ProvePortableSuspension(context.Context, core.Instance, SuspensionIntent) error
	ProveSuspendedCheckpoint(context.Context, core.Instance, core.Snapshot, SuspensionIntent) (CheckpointCapture, error)
	RestoreSuspendedCheckpoint(context.Context, core.Instance, core.Storage, core.Snapshot, checkpointstore.RuntimeIdentity, SuspensionIntent) error
}

func (w *Worker) readPortableSuspension(i core.Instance, intent SuspensionIntent) (*suspensionWitness, error) {
	record, err := w.readSuspension(i)
	if err != nil {
		return nil, err
	}
	if record == nil || record.Version != 3 || !validSHA256(record.FrozenEnvdSHA256) {
		return nil, ErrSuspensionPortableUnavailable
	}
	if record.FreezeKey != intent.FreezeKey {
		return nil, errors.New("portable suspension freeze provenance changed")
	}
	return record, nil
}

func validateSuspendedCheckpointCapture(i core.Instance, snapshot core.Snapshot, record *suspensionWitness) error {
	if snapshot.SourceID != i.ID || snapshot.AccessToken != i.AccessToken || snapshot.Owner != i.Owner || snapshot.StorageBindingID != i.StorageBindingID || snapshot.StorageMode != i.StorageMode || !identifier.MatchString(snapshot.ID) || snapshot.EngineRef != "platform-"+snapshot.ID+":capture" {
		return errors.New("portable checkpoint source, token, owner, storage or reference mismatch")
	}
	if (record.Phase != "capture-intent" && record.Phase != "captured") || record.SnapshotID != snapshot.ID {
		return errors.New("portable checkpoint does not belong to the original captured cycle")
	}
	return nil
}
