package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
)

func (a *Agent) checkpointImports() ([]checkpointImport, map[string]string, error) {
	rows, err := a.journal.db.Query("SELECT i.phase,i.payload FROM checkpoint_imports i JOIN bindings b ON b.id=i.id WHERE b.phase NOT IN ('removed','cancelled') ORDER BY i.id")
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var records []checkpointImport
	phases := make(map[string]string)
	for rows.Next() {
		var phase string
		var raw []byte
		var record checkpointImport
		if rows.Scan(&phase, &raw) != nil || json.Unmarshal(raw, &record) != nil {
			return nil, nil, errors.New("checkpoint import ownership invalid")
		}
		records = append(records, record)
		phases[record.ID] = phase
	}
	return records, phases, rows.Err()
}
func (a *Agent) validateCheckpointImportOwnership(ctx context.Context) error {
	records, phases, err := a.checkpointImports()
	if err != nil {
		return errors.New("checkpoint import authority unavailable")
	}
	if len(records) == 0 {
		return nil
	}
	backend, ok := a.engine.(checkpointBackend)
	if !ok {
		return errors.New("checkpoint native graph proof unsupported")
	}
	for _, record := range records {
		if err = ctx.Err(); err != nil {
			return err
		}
		if record.ID != record.Snapshot.ID || record.Snapshot.Owner != a.owner(record.Snapshot.Owner.Generation) || record.Snapshot.Owner.Generation == 0 || !checkpointSpecMatchesSnapshot(record.Spec, record.Snapshot.core()) {
			return errors.New("checkpoint graph owner changed")
		}
		if !a.allowsGuestPorts(checkpointGuestPorts(record.Spec.Version, record.Spec.GuestPorts)) {
			return errors.New("checkpoint declarations differ from node policy")
		}
		if phases[record.ID] == "accepted" || record.volumesOnly() {
			if backend.ProveCheckpointGraphAbsent(ctx, record.ID) != nil {
				return errors.New("unexpected native artifact before import effect fence")
			}
		} else if backend.ProveCheckpointGraphSubset(ctx, record.ID, record.Graph) != nil {
			return errors.New("imported graph contains foreign or unproven native state")
		}
	}
	return nil
}
func (a *Agent) proveCheckpointArtifact(ctx context.Context, snapshot core.Snapshot) bool {
	prove := a.prepareCheckpointProof(snapshot)
	return prove != nil && prove(ctx)
}

// Resolve journal custody on the caller. Only the returned native proof may
// run on a recovery worker; nil means the artifact cannot be proven.
func (a *Agent) prepareCheckpointProof(snapshot core.Snapshot) func(context.Context) bool {
	record, phase, err := a.checkpointImport(snapshot.ID)
	if err == nil {
		backend, ok := a.engine.(checkpointBackend)
		if !ok || phase != "verified" || !checkpointSpecMatchesSnapshot(record.Spec, snapshot) {
			return nil
		}
		id, graph := snapshot.ID, record.Graph
		if record.volumesOnly() {
			return func(ctx context.Context) bool { return backend.ProveCheckpointGraphAbsent(ctx, id) == nil }
		}
		return func(ctx context.Context) bool { return backend.ProveCheckpointGraph(ctx, id, graph) == nil }
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	captured, captureErr := a.capturedCheckpoint(snapshot.ID)
	if captureErr == nil {
		backend, ok := a.engine.(checkpointBackend)
		if !ok || !checkpointSpecMatchesSnapshot(captured.Spec, snapshot) {
			return nil
		}
		evidence := captured.Evidence
		return func(ctx context.Context) bool { return backend.ProveCheckpointCapture(ctx, snapshot, evidence) == nil }
	}
	if !errors.Is(captureErr, sql.ErrNoRows) {
		return nil
	}
	proof, ok := a.engine.(interface {
		ProveSnapshot(context.Context, core.Snapshot) error
	})
	if !ok {
		return nil
	}
	return func(ctx context.Context) bool { return proof.ProveSnapshot(ctx, snapshot) == nil }
}

func (a *Agent) reconcileCheckpointImports(ctx context.Context, key string, report *ReconcileReport) error {
	a.mu.Lock()
	records, phases, err := a.checkpointImports()
	a.mu.Unlock()
	if err != nil {
		return errors.New("checkpoint import journal unavailable")
	}
	backend, ok := a.engine.(checkpointBackend)
	for _, record := range records {
		if key != "" && record.OperationKey != key {
			continue
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if phases[record.ID] == "verified" {
			continue
		}
		if !ok || phases[record.ID] != "effect" {
			report.Unknown = append(report.Unknown, ReconcileUnknown{record.TargetSID, "import_not_started_no_replay"})
			continue
		}
		a.mu.Lock()
		busy := a.active[record.ID] || a.active[record.TargetSID]
		if !busy {
			a.active[record.ID], a.active[record.TargetSID] = true, true
		}
		a.mu.Unlock()
		if busy {
			report.Unknown = append(report.Unknown, ReconcileUnknown{record.TargetSID, "import_active"})
			continue
		}
		proved := backend.ProveCheckpointGraph(ctx, record.ID, record.Graph) == nil
		if proved && ctx.Err() == nil {
			proved = a.finishCheckpointImport(ctx, record) == nil
		}
		a.mu.Lock()
		delete(a.active, record.ID)
		delete(a.active, record.TargetSID)
		a.mu.Unlock()
		if proved {
			report.Artifacts++
		} else {
			report.Unknown = append(report.Unknown, ReconcileUnknown{record.TargetSID, "import_native_graph_unproven"})
		}
	}
	return nil
}
func checkpointRestoreOperation(key string) string {
	return "restore:" + strings.TrimPrefix(key, "checkpointRestore:")
}
