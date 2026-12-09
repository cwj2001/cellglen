package nodeagent

import (
	"context"
	"errors"
	"strings"
)

func (a *Agent) ownsRemoteCheckpointNativeRef(ref string) bool {
	group, member, ok := strings.Cut(ref, ":")
	if !ok || !strings.HasPrefix(group, "platform-") {
		return false
	}
	snapshotID := strings.TrimPrefix(group, "platform-")
	if !identifier.MatchString(snapshotID) {
		return false
	}
	var raw []byte
	if a.journal.db.QueryRow("SELECT value FROM authority WHERE key GLOB 'suspension:*' AND json_extract(CAST(value AS TEXT),'$.snapshotID')=?", snapshotID).Scan(&raw) != nil {
		return false
	}
	r, err := decodeSuspensionAuthority(raw)
	if err != nil || r.Remote == nil || r.Remote.Import == nil {
		return false
	}
	for _, expected := range r.Remote.Import.Graph.Members {
		if expected.Name == member {
			return true
		}
	}
	return false
}

// Accepted remote imports are independently checked before native inventory is
// adopted on startup. An expected name alone never authorizes changed members.
func (a *Agent) validateRemoteImportOwnership(ctx context.Context) error {
	rows, err := a.journal.db.QueryContext(ctx, "SELECT value FROM authority WHERE key GLOB 'suspension:*' AND json_extract(CAST(value AS TEXT),'$.remote.import') IS NOT NULL ORDER BY key")
	if err != nil {
		return err
	}
	var records []suspensionRecord
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			break
		}
		var r suspensionRecord
		r, err = decodeSuspensionAuthority(raw)
		if err != nil || r.Remote == nil || r.Remote.Import == nil {
			err = errors.New("remote native import authority is invalid")
			break
		}
		records = append(records, r)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	if err != nil {
		return err
	}
	for _, r := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		snapshot, _, err := a.journal.snapshot(r.SnapshotID)
		if err != nil {
			return errors.New("remote native import source missing")
		}
		instance, _, err := a.journal.instance(snapshot.SourceID)
		if err != nil || instance.Owner != a.owner(instance.Owner.Generation) || instance.Owner != snapshot.Owner {
			return errors.New("remote native import owner changed")
		}
		if _, _, _, err := a.remotePublication(instance, r); err != nil {
			return err
		}
		backend, ok := a.remoteCheckpointBackend(instance)
		if !ok || backend.ProveCheckpointGraphSubset(ctx, r.SnapshotID, r.Remote.Import.Graph) != nil {
			return errors.New("remote native import graph contains unowned members")
		}
	}
	return nil
}
