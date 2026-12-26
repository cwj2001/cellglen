package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Compare retained capture custody against its current private fork before use.
func (a *Agent) authenticSuspensionCapture(ctx context.Context, snapshot core.Snapshot, captured capturedCheckpoint) bool {
	expected, err := a.captureRecordContext(ctx, snapshot, &captured.Evidence)
	if err != nil {
		return false
	}
	x, xerr := json.Marshal(expected)
	y, yerr := json.Marshal(captured)
	return xerr == nil && yerr == nil && string(x) == string(y)
}

func (a *Agent) ownsSuspensionBackingNativeRef(ref string) bool {
	group, member, ok := strings.Cut(ref, ":")
	if !ok || !strings.HasPrefix(group, "platform-") {
		return false
	}
	id := strings.TrimPrefix(group, "platform-")
	if !identifier.MatchString(id) {
		return false
	}
	var raw []byte
	if a.journal.db.QueryRow("SELECT a.value FROM authority a WHERE a.key GLOB 'suspension:*' AND "+suspensionBackingMatch, id).Scan(&raw) != nil {
		return false
	}
	r, err := decodeSuspensionAuthority(raw)
	if err != nil {
		return false
	}
	for _, backing := range r.Backings {
		if backing.SnapshotID != id {
			continue
		}
		if backing.Kind == "captured" {
			return member == "capture"
		}
		if backing.Graph != nil {
			for _, expected := range backing.Graph.Members {
				if member == expected.Name {
					return true
				}
			}
		}
	}
	return false
}

func (a *Agent) proveSuspensionBacking(ctx context.Context, i core.Instance, backing suspensionBacking) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.proveSuspensionBackingLocked(ctx, i, backing)
}

// Caller holds a.mu, including execute's stopped-import authority transaction.
func (a *Agent) proveSuspensionBackingLocked(ctx context.Context, i core.Instance, backing suspensionBacking) error {
	snapshot, phase, err := a.journal.snapshot(backing.SnapshotID)
	if err != nil || phase != suspensionBackingPhase || snapshot.SourceID != i.ID || snapshot.Owner != i.Owner || snapshot.AccessToken != i.AccessToken || snapshot.StorageMode != i.StorageMode || snapshot.StorageBindingID != i.StorageBindingID {
		return errors.New("native backing is not bound to the original instance")
	}
	captured, captureErr := a.capturedCheckpoint(backing.SnapshotID)
	if captureErr == nil {
		if captured.VolumeState == captureVolumesPending || !a.authenticSuspensionCapture(ctx, snapshot, captured) ||
			!checkpointSpecMatchesSnapshot(captured.Spec, snapshot) || captured.Spec.TemplateID != i.TemplateID || !slices.Equal(checkpointGuestPorts(captured.Spec.Version, captured.Spec.GuestPorts), i.GuestPorts()) {
			return errors.New("native backing captured port or template identity changed")
		}
	} else if backing.Kind == "imported" || !errors.Is(captureErr, sql.ErrNoRows) {
		return errors.New("native backing lacks its original portable capture evidence")
	}
	cleanup := false
	if backing.Retiring {
		authority, readErr := a.suspension(i.ID)
		if readErr != nil || !a.backingEntryRetirementEligibleLocked(ctx, i.ID, authority, backing) {
			return errors.New("native backing retirement lacks its original disposal fence")
		}
		cleanup = true
	}
	if backing.Kind == "captured" {
		selected, ok := a.suspensionBackend(i)
		if !ok || backing.Captured == nil {
			return errors.New("captured backing original native identity missing")
		}
		proof, ok := selected.(worker.SuspensionBackingEngine)
		if !ok {
			return errors.New("captured backing ownership proof unavailable")
		}
		if cleanup {
			return proof.ProveSuspensionBackingSubset(ctx, snapshot, *backing.Captured)
		}
		actual, err := proof.InspectSuspensionBacking(ctx, i, snapshot)
		if err != nil || actual != *backing.Captured {
			return errors.New("captured native backing is not proven")
		}
		return nil
	}
	backend, ok := a.remoteCheckpointBackend(i)
	if !ok || backing.Graph == nil || backing.Fence == nil || backend.ProveCheckpointImportSettled(ctx, *backing.Fence, *backing.Graph) != nil {
		return errors.New("imported native backing publisher is unconfirmed")
	}
	if cleanup {
		return backend.ProveCheckpointGraphSubset(ctx, backing.SnapshotID, *backing.Graph)
	}
	if backend.ProveCheckpointGraph(ctx, backing.SnapshotID, *backing.Graph) != nil {
		return errors.New("imported native backing is not proven")
	}
	return nil
}

func (a *Agent) validateSuspensionBackingOwnership(ctx context.Context) error {
	rows, err := a.journal.db.QueryContext(ctx, "SELECT key,value FROM authority WHERE key GLOB 'suspension:*' AND json_array_length(json_extract(CAST(value AS TEXT),'$.backings'))>0 ORDER BY key")
	if err != nil {
		return err
	}
	type entry struct {
		id string
		r  suspensionRecord
	}
	var records []entry
	for rows.Next() {
		var key string
		var raw []byte
		if err = rows.Scan(&key, &raw); err != nil {
			break
		}
		r, decodeErr := decodeSuspensionAuthority(raw)
		id := strings.TrimPrefix(key, "suspension:")
		if decodeErr != nil || !identifier.MatchString(id) || len(r.Backings) == 0 {
			err = errors.New("native backing authority invalid")
			break
		}
		records = append(records, entry{id: id, r: r})
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return err
	}
	for _, record := range records {
		i, _, err := a.journal.instance(record.id)
		if err != nil || i.Owner.Generation == 0 || i.Owner != a.owner(i.Owner.Generation) {
			return errors.New("native backing execution owner changed")
		}
		for _, backing := range record.r.Backings {
			if err := a.proveSuspensionBacking(ctx, i, backing); err != nil {
				return err
			}
		}
	}
	return nil
}
