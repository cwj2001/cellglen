package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// Keep operation results and binding tombstones beyond the controller's
	// bound idempotency window, including lost replies.
	defaultTerminalRetention      = 65 * time.Minute
	defaultAbandonedStartingGrace = 2 * time.Minute
	terminalPruneInterval         = 10 * time.Second
	terminalPruneScanLimit        = 4096
	terminalPruneBatchLimit       = 512
	abandonedStartingScanLimit    = 256
	abandonedStartingBatchLimit   = 16
)

var suspensionWitnessStages = []string{
	"captured",
	"restored",
	"paused",
	"hibernated",
	"running",
	"remote-published",
	"remote-hibernated",
	"remote-imported",
}

func (a *Agent) terminalRetentionWindow() time.Duration {
	if a.terminalRetention > 0 {
		return a.terminalRetention
	}
	return max(defaultTerminalRetention, 2*time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second+5*time.Minute)
}

func (a *Agent) abandonedStartingGraceWindow() time.Duration {
	if a.abandonedStartingGrace > 0 {
		return a.abandonedStartingGrace
	}
	return defaultAbandonedStartingGrace
}

func (a *Agent) maybePruneTerminalEntities(ctx context.Context) {
	a.mu.Lock()
	now := a.wallTime()
	if a.closed || (!a.lastPruneAt.IsZero() && now.Sub(a.lastPruneAt) < terminalPruneInterval) {
		a.mu.Unlock()
		return
	}
	a.lastPruneAt = now
	a.mu.Unlock()
	_ = a.retryPendingCustody(ctx)
	a.reapAbandonedStarting(ctx)
	a.pruneTerminalEntities()
}

type startingCandidate struct {
	id      string
	kind    string
	payload []byte
}

// reapAbandonedStarting reclaims idle, unwitnessed phase='starting' instances
// and snapshots left behind by an abrupt crash (e.g. SIGKILL) or failed boot
// whose caller never deleted them. Bindings with any completion witness on
// disk, active in-memory work, suspension custody, or checkpoint import/publish
// ownership are skipped so witness-based reconciliation remains intact.
func (a *Agent) reapAbandonedStarting(ctx context.Context) int {
	if ctx.Err() != nil {
		return 0
	}
	a.mu.Lock()
	now := a.wallTime()
	grace := a.abandonedStartingGraceWindow()
	if a.closed || a.journal == nil || a.journal.db == nil {
		a.mu.Unlock()
		return 0
	}
	if a.startingAbandonedSeen == nil {
		a.startingAbandonedSeen = make(map[string]time.Time)
	}

	cursor := a.startingCursor
	rows, err := a.journal.db.Query(
		"SELECT id,kind,payload FROM bindings WHERE kind IN ('instance','snapshot') AND phase='starting' AND id>? ORDER BY id LIMIT ?",
		cursor, abandonedStartingScanLimit,
	)
	if err != nil {
		a.mu.Unlock()
		return 0
	}
	var scanned []startingCandidate
	present := make(map[string]bool)
	for rows.Next() {
		var c startingCandidate
		if rows.Scan(&c.id, &c.kind, &c.payload) == nil {
			scanned = append(scanned, c)
			present[c.id] = true
		}
	}
	rows.Close()

	if len(scanned) < abandonedStartingScanLimit {
		a.startingCursor = ""
		if cursor == "" {
			for id := range a.startingAbandonedSeen {
				if !present[id] {
					delete(a.startingAbandonedSeen, id)
				}
			}
		}
	} else {
		a.startingCursor = scanned[len(scanned)-1].id
	}

	var eligible []startingCandidate
	for _, c := range scanned {
		if !a.isAbandonedStartingEligibleLocked(c) {
			delete(a.startingAbandonedSeen, c.id)
			continue
		}
		seen, ok := a.startingAbandonedSeen[c.id]
		if !ok {
			a.startingAbandonedSeen[c.id] = now
			seen = now
		}
		if now.Sub(seen) >= grace {
			eligible = append(eligible, c)
			if len(eligible) >= abandonedStartingBatchLimit {
				break
			}
		}
	}
	a.mu.Unlock()

	// Before auto-removing any starting snapshot, verify via native engine
	// inspection that it has not already published a complete native artifact
	// (e.g. crash in the microsecond gap between native completion and witness write).
	var completedNativeRefs map[string]bool
	needSnapRefCheck := false
	for _, c := range eligible {
		if c.kind == "snapshot" {
			needSnapRefCheck = true
			break
		}
	}
	if needSnapRefCheck {
		if lister, ok := a.engine.(interface {
			SnapshotRefs(context.Context) ([]string, error)
		}); ok {
			refs, refErr := lister.SnapshotRefs(ctx)
			if refErr != nil {
				// Fail closed on snapshot auto-reap if native state is unprovable.
				completedNativeRefs = nil
			} else {
				completedNativeRefs = make(map[string]bool, len(refs))
				for _, ref := range refs {
					completedNativeRefs[ref] = true
				}
			}
		} else {
			completedNativeRefs = map[string]bool{}
		}
	}

	reaped := 0
	for _, c := range eligible {
		if ctx.Err() != nil {
			break
		}
		if c.kind == "snapshot" {
			if completedNativeRefs == nil || completedNativeRefs["platform-"+c.id+":capture"] {
				continue
			}
		}
		op := "remove"
		if c.kind == "snapshot" {
			op = "removeSnapshot"
		}
		out := a.execute(ctx, command{Operation: op, ID: c.id, Key: op + ":" + c.id, abandonedStart: c.kind == "instance"})
		if out.Code == "" && !out.Pending {
			reaped++
			a.mu.Lock()
			delete(a.startingAbandonedSeen, c.id)
			a.mu.Unlock()
			slog.Warn("reaped abandoned starting binding", "id", c.id, "kind", c.kind)
		}
	}
	return reaped
}

func (a *Agent) hasNativeBinding(sid string) bool {
	engine, ok := a.engine.(interface{ HasNativeBinding(string) bool })
	return ok && engine.HasNativeBinding(sid)
}

func (a *Agent) isAbandonedStartingEligibleLocked(c startingCandidate) bool {
	if a.active[c.id] || a.restoreRefs[c.id] > 0 || a.ambiguousAdmissions[c.id] || a.custodyUnknown[c.id] {
		return false
	}
	if a.dataStreams != nil && a.dataStreams[c.id] != nil {
		return false
	}
	switch c.kind {
	case "snapshot":
		var dto snapshotDTO
		if json.Unmarshal(c.payload, &dto) != nil {
			return false
		}
		if dto.SourceID != "" && a.active[dto.SourceID] {
			return false
		}
		if a.suspensionReferences(c.id) {
			return false
		}
		if _, _, importErr := a.checkpointImport(c.id); !errors.Is(importErr, sql.ErrNoRows) {
			return false
		}
		var published bool
		if err := a.journal.db.QueryRow(
			"SELECT EXISTS(SELECT 1 FROM checkpoint_publications WHERE json_extract(CAST(payload AS TEXT),'$.snapshotID')=?)",
			c.id,
		).Scan(&published); err != nil || published {
			return false
		}
	case "instance":
		var dto instanceDTO
		if a.hasNativeBinding(c.id) || json.Unmarshal(c.payload, &dto) != nil {
			return false
		}
		var protected bool
		if err := a.journal.db.QueryRow(`SELECT (
			EXISTS(SELECT 1 FROM authority WHERE key=?) OR
			EXISTS(SELECT 1 FROM checkpoint_imports WHERE target_sid=? AND phase NOT IN ('verified','cancelled'))
		)`, "suspension:"+c.id, c.id).Scan(&protected); err != nil || protected {
			return false
		}
	default:
		return false
	}

	hasWitness, err := a.hasPendingCompletionWitnessLocked(c)
	if err != nil || hasWitness {
		return false
	}
	return true
}

func (a *Agent) hasPendingCompletionWitnessLocked(c startingCandidate) (bool, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if c.kind == "snapshot" {
		rows, err = a.journal.db.Query(
			"SELECT key FROM operations WHERE phase='pending' AND (sid=? OR key=? OR json_extract(CAST(result AS TEXT),'$.snapshot.id')=?)",
			c.id, "capture:"+c.id, c.id,
		)
	} else {
		rows, err = a.journal.db.Query(
			"SELECT key FROM operations WHERE phase='pending' AND sid=?",
			c.id,
		)
	}
	if err != nil {
		return false, err
	}
	defer rows.Close()
	outcomesDir := filepath.Join(a.cfg.StateDir, "outcomes")
	for rows.Next() {
		var key string
		if scanErr := rows.Scan(&key); scanErr != nil {
			return false, scanErr
		}
		path := filepath.Join(outcomesDir, digestPayload([]byte(key))+".json")
		if _, statErr := os.Stat(path); statErr == nil {
			return true, nil
		} else if !os.IsNotExist(statErr) {
			return false, statErr
		}
	}
	return false, rows.Err()
}

type terminalCandidate struct {
	id   string
	kind string
}

// pruneTerminalEntities reclaims settled terminal bindings, their journal rows,
// and their on-disk completion/suspension witnesses once past the retention
// window. It never touches active, unsettled, or suspension-referenced rows,
// keeping agent.sqlite and stateDir/outcomes bounded under continuous churn.
func (a *Agent) pruneTerminalEntities() int {
	var prunedKeys []string
	prunedCount := 0

	a.mu.Lock()
	now := a.wallTime()
	retention := a.terminalRetentionWindow()
	if a.closed || a.journal == nil || a.journal.db == nil {
		a.mu.Unlock()
		return 0
	}
	if a.terminalSeen == nil {
		a.terminalSeen = make(map[string]time.Time)
	}

	cursor := a.terminalCursor
	rows, err := a.journal.db.Query(
		"SELECT id,kind FROM bindings WHERE kind IN ('instance','snapshot') AND phase IN ('removed','cancelled') AND id>? ORDER BY id LIMIT ?",
		cursor, terminalPruneScanLimit,
	)
	if err != nil {
		a.mu.Unlock()
		return 0
	}
	var scanned []terminalCandidate
	present := make(map[string]bool)
	for rows.Next() {
		var c terminalCandidate
		if rows.Scan(&c.id, &c.kind) == nil {
			scanned = append(scanned, c)
			present[c.id] = true
		}
	}
	rows.Close()

	// Rotate cursor so protected rows can never starve later candidates.
	if len(scanned) < terminalPruneScanLimit {
		a.terminalCursor = ""
		if cursor == "" {
			for id := range a.terminalSeen {
				if !present[id] {
					delete(a.terminalSeen, id)
				}
			}
		}
	} else {
		a.terminalCursor = scanned[len(scanned)-1].id
	}

	var eligible []terminalCandidate
	for _, c := range scanned {
		if a.isEntityBusyLocked(c.id) {
			delete(a.terminalSeen, c.id)
			continue
		}
		seen, ok := a.terminalSeen[c.id]
		if !ok {
			a.terminalSeen[c.id] = now
			seen = now
		}
		if now.Sub(seen) >= retention {
			eligible = append(eligible, c)
		}
	}

	if len(eligible) > 0 {
		tx, txErr := a.journal.db.Begin()
		if txErr == nil {
			var committedIDs []string
			for _, c := range eligible {
				keys, ok, stepErr := a.pruneOneTerminalTx(tx, c)
				if stepErr != nil {
					tx.Rollback()
					prunedKeys = nil
					committedIDs = nil
					break
				}
				if ok {
					prunedKeys = append(prunedKeys, keys...)
					committedIDs = append(committedIDs, c.id)
					if len(committedIDs) >= terminalPruneBatchLimit {
						break
					}
				}
			}
			if len(committedIDs) > 0 {
				if tx.Commit() == nil {
					prunedCount = len(committedIDs)
					for _, id := range committedIDs {
						delete(a.terminalSeen, id)
						delete(a.observationProofs, id)
					}
					_, _ = a.journal.db.Exec("PRAGMA wal_checkpoint(PASSIVE)")
				} else {
					prunedKeys = nil
				}
			} else {
				tx.Rollback()
			}
		}
	}
	a.mu.Unlock()

	// Sweep once per scan cycle, including when no terminal bindings remain.
	// A delayed writer independently checks the same predicate at insertion.
	if cursor == "" {
		_, err = a.journal.db.Exec(`DELETE FROM authority WHERE (key GLOB 'exitSummary:*' OR key GLOB 'terminalFailure:*')
			AND NOT EXISTS (SELECT 1 FROM bindings WHERE id=substr(authority.key, instr(authority.key, ':')+1)
				AND kind='instance' AND phase IN ('removed','cancelled'))`)
		if err != nil {
			slog.Warn("could not prune orphaned exit evidence", "err", err)
		}
	}
	if len(prunedKeys) > 0 {
		a.removeWitnessFiles(prunedKeys)
	}
	return prunedCount
}

func (a *Agent) isEntityBusyLocked(id string) bool {
	if a.active[id] || a.restoreRefs[id] > 0 || a.ambiguousAdmissions[id] || a.reservedSnapshots[id] {
		return true
	}
	if len(a.reservedPorts[id]) > 0 {
		return true
	}
	if a.dataStreams != nil && a.dataStreams[id] != nil {
		return true
	}
	return false
}

func (a *Agent) pruneOneTerminalTx(tx *sql.Tx, c terminalCandidate) ([]string, bool, error) {
	var phase string
	err := tx.QueryRow("SELECT phase FROM bindings WHERE id=? AND kind=?", c.id, c.kind).Scan(&phase)
	if err == sql.ErrNoRows || (err == nil && phase != "removed" && phase != "cancelled") {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}

	// Refuse pruning if any active reference or unsettled work still exists.
	// Once an idle binding is already terminal ('removed'/'cancelled') with no
	// live deadlines, cancellations, ports, fences, or suspension backings, an
	// earlier superseded lifecycle/suspension operation row left in 'pending'
	// after failure or remove-race cannot starve pruning.
	var blocked bool
	err = tx.QueryRow(`SELECT (
		EXISTS(SELECT 1 FROM operations WHERE sid=? AND phase!='done' AND key NOT GLOB 'create:*' AND key NOT GLOB 'restore:*' AND key NOT GLOB 'capture:*' AND key NOT GLOB 'pause:*' AND key NOT GLOB 'hibernate:*' AND key NOT GLOB 'remoteHibernate:*' AND key NOT GLOB 'suspend:*' AND key NOT GLOB 'resume:*') OR
		EXISTS(SELECT 1 FROM deadlines WHERE id=?) OR
		EXISTS(SELECT 1 FROM cancellations WHERE id=?) OR
		EXISTS(SELECT 1 FROM integrity_fences WHERE id=?) OR
		EXISTS(SELECT 1 FROM binding_ports WHERE id=?) OR
		EXISTS(SELECT 1 FROM checkpoint_imports WHERE (id=? OR target_sid=?) AND phase!='cancelled') OR
		EXISTS(SELECT 1 FROM checkpoint_publications WHERE phase!='done' AND json_extract(CAST(payload AS TEXT),'$.snapshotID')=?)
	)`, c.id, c.id, c.id, c.id, c.id, c.id, c.id, c.id).Scan(&blocked)
	if err != nil || blocked {
		return nil, false, err
	}

	if c.kind == "snapshot" {
		var retained bool
		err = tx.QueryRow(`SELECT EXISTS(
			SELECT 1 FROM authority a
			WHERE a.key GLOB 'suspension:*' AND (
				json_extract(CAST(a.value AS TEXT),'$.snapshotID')=? OR
				EXISTS(SELECT 1 FROM json_each(json_extract(CAST(a.value AS TEXT),'$.backings')) b
					WHERE json_extract(b.value,'$.snapshotID')=?)
			)
		)`, c.id, c.id).Scan(&retained)
		if err != nil || retained {
			return nil, false, err
		}
	} else if c.kind == "instance" {
		var suspBlocked bool
		err = tx.QueryRow(`SELECT (
			EXISTS(
				SELECT 1 FROM authority a
				WHERE a.key=? AND (
					COALESCE(json_array_length(json_extract(CAST(a.value AS TEXT),'$.backings')), 0) > 0 OR
					EXISTS(SELECT 1 FROM bindings b
						WHERE b.id=json_extract(CAST(a.value AS TEXT),'$.snapshotID')
						AND b.phase NOT IN ('removed','cancelled'))
				)
			) OR
			EXISTS(
				SELECT 1 FROM operations o
				JOIN bindings b ON b.id = json_extract(CAST(o.result AS TEXT),'$.snapshot.id')
				WHERE o.sid=? AND o.key GLOB 'capture:*' AND b.kind='snapshot' AND b.phase NOT IN ('removed','cancelled')
			)
		)`, "suspension:"+c.id, c.id).Scan(&suspBlocked)
		if err != nil || suspBlocked {
			return nil, false, err
		}
	}

	opRows, err := tx.Query("SELECT key FROM operations WHERE sid=?", c.id)
	if err != nil {
		return nil, false, err
	}
	var keys []string
	for opRows.Next() {
		var k string
		if scanErr := opRows.Scan(&k); scanErr != nil {
			opRows.Close()
			return nil, false, scanErr
		}
		keys = append(keys, k)
	}
	opRows.Close()

	if c.kind == "snapshot" {
		pubRows, pubErr := tx.Query("SELECT key FROM checkpoint_publications WHERE phase='done' AND json_extract(CAST(payload AS TEXT),'$.snapshotID')=?", c.id)
		if pubErr != nil {
			return nil, false, pubErr
		}
		for pubRows.Next() {
			var k string
			if scanErr := pubRows.Scan(&k); scanErr != nil {
				pubRows.Close()
				return nil, false, scanErr
			}
			keys = append(keys, k)
		}
		pubRows.Close()
	}

	if _, err = tx.Exec("DELETE FROM intents WHERE key IN (SELECT key FROM operations WHERE sid=?)", c.id); err != nil {
		return nil, false, err
	}
	if _, err = tx.Exec("DELETE FROM operations WHERE sid=?", c.id); err != nil {
		return nil, false, err
	}
	if _, err = tx.Exec("DELETE FROM forks WHERE id=?", c.id); err != nil {
		return nil, false, err
	}
	if _, err = tx.Exec("DELETE FROM checkpoint_captures WHERE id=?", c.id); err != nil {
		return nil, false, err
	}
	if _, err = tx.Exec("DELETE FROM checkpoint_imports WHERE id=? AND phase='cancelled'", c.id); err != nil {
		return nil, false, err
	}
	if c.kind == "snapshot" {
		if _, err = tx.Exec("DELETE FROM checkpoint_publications WHERE phase='done' AND json_extract(CAST(payload AS TEXT),'$.snapshotID')=?", c.id); err != nil {
			return nil, false, err
		}
	}
	if c.kind == "instance" {
		if _, err = tx.Exec("DELETE FROM authority WHERE key IN (?,?,?,?)", "suspension:"+c.id, unexpectedExitKey+c.id, exitSummaryKey+c.id, terminalFailureKey+c.id); err != nil {
			return nil, false, err
		}
	}
	if _, err = tx.Exec("DELETE FROM bindings WHERE id=? AND phase IN ('removed','cancelled')", c.id); err != nil {
		return nil, false, err
	}
	return keys, true, nil
}

func (a *Agent) removeWitnessFiles(keys []string) {
	outcomesDir := filepath.Join(a.cfg.StateDir, "outcomes")
	for _, key := range keys {
		_ = os.Remove(filepath.Join(outcomesDir, digestPayload([]byte(key))+".json"))
		if strings.HasPrefix(key, "pause:") || strings.HasPrefix(key, "hibernate:") ||
			strings.HasPrefix(key, "remoteHibernate:") ||
			strings.HasPrefix(key, "suspend:") || strings.HasPrefix(key, "resume:") {
			for _, stage := range suspensionWitnessStages {
				_ = os.Remove(filepath.Join(outcomesDir, digestPayload([]byte(key+":"+stage))+".suspension.json"))
			}
		}
	}
}
