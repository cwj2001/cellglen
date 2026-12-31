package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
)

// Catalog rows confer name visibility, not native ownership. An authority row
// remains until native deletion is proved, including after catalog retirement.
var stepAgentSchema = map[string]string{
	"step_catalogs": `CREATE TABLE step_catalogs(
		sandbox_id TEXT PRIMARY KEY NOT NULL REFERENCES bindings(id),
		sequence INTEGER NOT NULL CHECK(sequence>0),
		generation INTEGER NOT NULL CHECK(generation>=0),
		active_sequence INTEGER NOT NULL CHECK(active_sequence BETWEEN 1 AND sequence),
		pending_sequence INTEGER CHECK(pending_sequence BETWEEN 1 AND sequence))`,
	"step_checkpoints": stepCheckpointsSchemaV2,
}

const (
	stepCatalogFormatKey     = "step-catalog-format"
	stepCatalogCurrentFormat = "2"
	stepCheckpointsColumns   = `CREATE TABLE step_checkpoints(
		sandbox_id TEXT NOT NULL REFERENCES step_catalogs(sandbox_id) ON DELETE CASCADE,
		sequence INTEGER NOT NULL CHECK(sequence>0), name TEXT NOT NULL,
		snapshot_id TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL,
		size_bytes INTEGER NOT NULL CHECK(size_bytes>=0), egress BLOB NOT NULL,
		volumes_attached INTEGER NOT NULL CHECK(volumes_attached IN (0,1)),`
	stepCheckpointsConstraints = `PRIMARY KEY(sandbox_id,sequence), UNIQUE(sandbox_id,name))`
	stepCheckpointsSchemaV1    = stepCheckpointsColumns + stepCheckpointsConstraints
	stepCheckpointsSchemaV2    = stepCheckpointsColumns +
		`volume_fingerprint TEXT CHECK(volume_fingerprint IS NULL OR
			(length(volume_fingerprint)=64 AND volume_fingerprint NOT GLOB '*[^0-9a-f]*')),` + stepCheckpointsConstraints
)

func validLegacyStepSchema(name, statement string) bool {
	return name == "step_checkpoints" && normalizedSchema(statement) == normalizedSchema(stepCheckpointsSchemaV1)
}

var errInvalidStepCatalog = errors.New("invalid journal step catalog authority")

func stepCatalogInstalled(ctx context.Context, reader agentSchemaReader) (bool, error) {
	format, err := stepCatalogFormat(ctx, reader)
	return format != "", err
}

func stepCatalogFormat(ctx context.Context, reader agentSchemaReader) (string, error) {
	var tables int
	var format, schema sql.NullString
	if err := reader.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('step_catalogs','step_checkpoints')),
		(SELECT COALESCE(value,'') FROM authority WHERE key=?),
		(SELECT sql FROM sqlite_master WHERE type='table' AND name='step_checkpoints')`, stepCatalogFormatKey).Scan(&tables, &format, &schema); err != nil {
		return "", err
	}
	if tables == 0 && !format.Valid {
		return "", nil
	}
	if tables != len(stepAgentSchema) || !format.Valid || !schema.Valid {
		return "", errInvalidStepCatalog
	}
	var expected string
	switch format.String {
	case "1":
		expected = stepCheckpointsSchemaV1
	case stepCatalogCurrentFormat:
		expected = stepCheckpointsSchemaV2
	default:
		return "", errInvalidStepCatalog
	}
	if normalizedSchema(schema.String) != normalizedSchema(expected) {
		return "", errInvalidStepCatalog
	}
	return format.String, nil
}

// Only called in an IMMEDIATE transaction that will publish a named step.
// Checking and installing under the same writer reservation avoids competing
// first installs, and a failed publication rolls back the format as well.
func installStepCatalog(ctx context.Context, tx *sql.Tx) error {
	installed, err := stepCatalogInstalled(ctx, tx)
	if err != nil || installed {
		return err
	}
	for _, name := range []string{"step_catalogs", "step_checkpoints"} {
		if _, err := tx.Exec(stepAgentSchema[name]); err != nil {
			return err
		}
	}
	_, err = tx.Exec("INSERT INTO authority VALUES(?,?)", stepCatalogFormatKey, stepCatalogCurrentFormat)
	return err
}

// Keep missing identities missing. A migration cannot prove what was in the
// guest's page cache, even if the original volume is no longer attached.
func (a *Agent) upgradeStepCatalog(ctx context.Context) error {
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	format, err := stepCatalogFormat(ctx, tx)
	if err != nil || format != "1" {
		return err
	}
	const legacyColumns = "sandbox_id,sequence,name,snapshot_id,created_at,size_bytes,egress,volumes_attached"
	for _, statement := range []string{
		"ALTER TABLE step_checkpoints RENAME TO old_step_checkpoints",
		stepCheckpointsSchemaV2,
		"INSERT INTO step_checkpoints (" + legacyColumns + ") SELECT " + legacyColumns + " FROM old_step_checkpoints",
		"DROP TABLE old_step_checkpoints",
	} {
		if _, err := tx.Exec(statement); err != nil {
			return err
		}
	}
	if err := expectStepRow(tx.Exec("UPDATE authority SET value=? WHERE key=? AND value='1'", stepCatalogCurrentFormat, stepCatalogFormatKey)); err != nil {
		return err
	}
	return tx.Commit()
}

func stepOwnershipKey(sid, snapshotID string) string { return "step:" + sid + ":" + snapshotID }

func insertStepCheckpoint(tx *sql.Tx, step StepCheckpoint) error {
	meta := step.Artifact.Meta
	attached := meta["volumesAttached"] == "true"
	value, recorded := meta[rewindVolumeFingerprintKey]
	if recorded && !validRewindVolumeFingerprint(value, attached) {
		return errInvalidStepCatalog
	}
	_, err := tx.Exec(`INSERT INTO step_checkpoints
		(sandbox_id,sequence,name,snapshot_id,created_at,size_bytes,egress,volumes_attached,volume_fingerprint) VALUES(?,?,?,?,?,?,?,?,?)`,
		step.SandboxID, step.Sequence, step.Name, meta["snapshotID"], step.CreatedAt.UTC().Format(time.RFC3339Nano),
		step.Artifact.SizeBytes, []byte(meta["egress"]), attached, sql.NullString{String: value, Valid: recorded})
	return err
}

func expectStepRow(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errInvalidStepCatalog
	}
	return nil
}

func (b agentRewindBackend) commitStep(ctx context.Context, step, removed StepCheckpoint) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.selfFenced.Load() {
		return errControllerNodeFenced
	}
	if _, recorded := step.Artifact.Meta[rewindVolumeFingerprintKey]; !recorded {
		return errInvalidStepCatalog
	}
	ctx, cancel := b.withFenceCancellation(ctx)
	defer cancel()
	tx, err := b.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	sid := step.SandboxID
	if step.Sequence == 1 {
		if err := installStepCatalog(ctx, tx); err != nil {
			return err
		}
		err = expectStepRow(tx.Exec(`INSERT INTO step_catalogs(sandbox_id,sequence,generation,active_sequence)
			SELECT id,1,0,1 FROM bindings WHERE id=? AND kind='instance' AND phase='ready'`, sid))
	} else {
		err = expectStepRow(tx.Exec(`UPDATE step_catalogs SET sequence=?,active_sequence=?
			WHERE sandbox_id=? AND sequence=? AND pending_sequence IS NULL
			AND EXISTS(SELECT 1 FROM bindings WHERE id=? AND kind='instance' AND phase='ready')`,
			step.Sequence, step.Sequence, sid, step.Sequence-1, sid))
	}
	if err != nil {
		return err
	}
	if removed.Sequence != 0 {
		if err := expectStepRow(tx.Exec(`DELETE FROM step_checkpoints WHERE sandbox_id=? AND sequence=? AND snapshot_id=?`,
			sid, removed.Sequence, removed.Artifact.Meta["snapshotID"])); err != nil {
			return err
		}
	}
	if err := expectStepRow(tx.Exec("UPDATE authority SET value=? WHERE key=? AND value=''",
		step.Artifact.Meta["engineRef"], stepOwnershipKey(sid, step.Artifact.Meta["snapshotID"]))); err != nil {
		return err
	}
	if err := insertStepCheckpoint(tx, step); err != nil {
		return err
	}
	if b.selfFenced.Load() {
		return errControllerNodeFenced
	}
	return tx.Commit()
}

func (b agentRewindBackend) checkRewindAvailable(i core.Instance) error {
	if b.selfFenced.Load() {
		return errControllerNodeFenced
	}
	if b.lifeCtx.Err() != nil || b.egressAudit.fenced(i.ID) || b.instanceExpired(i) {
		return ErrRewindBackendUnavailable
	}
	if b.resources.NativeCustodyUnknown(i.ID) {
		return remoteError(custodyPending())
	}
	return nil
}

// Both rewind transitions atomically update the binding phase and its target.
// The manager and active reservation serialize the sandbox, not the SQLite
// writer. Never acquire Agent.mu while waiting for or holding this transaction.
func (b agentRewindBackend) recordRewind(ctx context.Context, i core.Instance, step StepCheckpoint, generation uint64, complete bool) error {
	if err := b.checkRewindAvailable(i); err != nil {
		return err
	}
	tx, err := b.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	sid := step.SandboxID
	// The IMMEDIATE transaction keeps this authority check and either
	// transition (including a retry of the pending target) indivisible.
	var fenced bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM authority WHERE key=?)`, custodyUnknownKey+sid).Scan(&fenced); err != nil {
		return err
	}
	if fenced {
		return remoteError(custodyPending())
	}
	phase, next := "ready", "rewind-pending"
	if complete {
		phase, next = next, phase
		err = expectStepRow(tx.ExecContext(ctx, `UPDATE step_catalogs SET generation=?,active_sequence=?,pending_sequence=NULL
			WHERE sandbox_id=? AND generation=? AND pending_sequence=?`, generation+1, step.Sequence, sid, generation, step.Sequence))
	} else {
		var pending sql.NullInt64
		if err = tx.QueryRowContext(ctx, "SELECT pending_sequence FROM step_catalogs WHERE sandbox_id=?", sid).Scan(&pending); err != nil {
			return err
		}
		if pending.Valid {
			if pending.Int64 != int64(step.Sequence) {
				return ErrRewindInProgress
			}
			phase = "rewind-pending"
		}
		err = expectStepRow(tx.ExecContext(ctx, `UPDATE step_catalogs SET pending_sequence=? WHERE sandbox_id=? AND generation=?`,
			step.Sequence, sid, generation))
	}
	if err != nil {
		return err
	}
	if err := expectStepRow(tx.ExecContext(ctx, "UPDATE bindings SET phase=? WHERE id=? AND kind='instance' AND phase=?", next, sid, phase)); err != nil {
		return err
	}
	// The worker can latch custody loss before its notification reaches
	// SQLite. Recheck before publishing without acquiring Agent.mu.
	if err := b.checkRewindAvailable(i); err != nil {
		return err
	}
	return tx.Commit()
}

func (b agentRewindBackend) forgetSteps(ctx context.Context, sid string, guarded bool) error {
	tx, err := b.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var pending bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM bindings WHERE id=? AND phase='rewind-pending')`, sid).Scan(&pending); err != nil {
		return err
	}
	if pending {
		if !guarded {
			return ErrRewindInProgress
		}
		// Native absence ended the retryable rewind, not the custody
		// fence. Retire the target and its phase together, leaving the
		// fence in authority until all cleanup is durably settled.
		if err := expectStepRow(tx.ExecContext(ctx, `UPDATE bindings SET phase='unknown'
			WHERE id=? AND kind='instance' AND phase='rewind-pending'`, sid)); err != nil {
			return err
		}
		if err := settleUnknownCustody(tx, sid); err != nil {
			return err
		}
	}
	installed, err := stepCatalogInstalled(ctx, tx)
	if err != nil {
		return err
	}
	if installed {
		if _, err := tx.Exec("DELETE FROM step_catalogs WHERE sandbox_id=?", sid); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("DELETE FROM authority WHERE key=?", "rewind:"+sid); err != nil {
		return err
	}
	return tx.Commit()
}

type ownedStep struct{ sandboxID, snapshotID, ref string }

func (a *Agent) parseOwnedStep(key, ref string) (ownedStep, error) {
	sid, snapshotID, ok := strings.Cut(strings.TrimPrefix(key, "step:"), ":")
	if !ok || !a.acceptsID(sid, false) || !a.acceptsID(snapshotID, true) || ref != "" && ref != stepEngineRef(snapshotID) {
		return ownedStep{}, errInvalidStepCatalog
	}
	return ownedStep{sid, snapshotID, ref}, nil
}

func stepEngineRef(snapshotID string) string { return "platform-" + snapshotID + ":capture" }

func (b agentRewindBackend) reapSandboxSteps(ctx context.Context, sid string) error {
	rows, err := b.journal.reader().QueryContext(ctx, "SELECT key,value FROM authority WHERE key GLOB ? ORDER BY key", "step:"+sid+":*")
	if err != nil {
		return err
	}
	defer rows.Close()
	var steps []ownedStep
	for rows.Next() {
		var key, ref string
		if err := rows.Scan(&key, &ref); err != nil {
			return err
		}
		step, err := b.parseOwnedStep(key, ref)
		if err != nil {
			return err
		}
		steps = append(steps, step)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	var failures []error
	for _, step := range steps {
		if err := b.removeStep(ctx, sid, step.snapshotID); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// The v0.7 journal saved only the pending target, not the other step names.
// Recover that one reachable step and never infer names from ownership keys.
type rewindTarget struct {
	Step       StepCheckpoint
	Generation uint64
}

func (a *Agent) migrateRewindTarget(ctx context.Context, sid, raw string, owned map[string]ownedStep) error {
	i, phase, err := a.stepCatalogInstance(ctx, sid)
	if err != nil {
		return err
	}
	if phase == "removing" || phase == "cancelling" || bindingTerminal(phase) {
		_, err := a.journal.db.ExecContext(ctx, "DELETE FROM authority WHERE key=?", "rewind:"+sid)
		return err
	}
	if phase != "rewind-pending" {
		return errInvalidStepCatalog
	}
	target, err := decodeLegacyRewindTarget(i, raw)
	if err != nil {
		return err
	}
	step := target.Step
	snapshotID := step.Artifact.Meta["snapshotID"]
	owner := owned[snapshotID]
	if owner.sandboxID != sid || owner.ref != stepEngineRef(snapshotID) {
		return errInvalidStepCatalog
	}
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := installStepCatalog(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO step_catalogs(sandbox_id,sequence,generation,active_sequence,pending_sequence) VALUES(?,?,?,?,?)`,
		sid, step.Sequence, target.Generation, step.Sequence, step.Sequence); err != nil {
		return err
	}
	if err := insertStepCheckpoint(tx, step); err != nil {
		return err
	}
	if err := expectStepRow(tx.Exec("DELETE FROM authority WHERE key=?", "rewind:"+sid)); err != nil {
		return err
	}
	return tx.Commit()
}

func decodeLegacyRewindTarget(i core.Instance, raw string) (rewindTarget, error) {
	var target rewindTarget
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&target) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return rewindTarget{}, errInvalidStepCatalog
	}
	step := target.Step
	meta := step.Artifact.Meta
	snapshotID := meta["snapshotID"]
	if step.SandboxID != i.ID || !ValidRewindStepName(step.Name) || step.Sequence == 0 || step.CreatedAt.IsZero() ||
		step.Artifact.SizeBytes < 0 || step.Artifact.Digest != "" || step.Artifact.Ref != "step-"+snapshotID ||
		meta["engineRef"] != stepEngineRef(snapshotID) {
		return rewindTarget{}, errInvalidStepCatalog
	}
	for key, value := range meta {
		switch key {
		case "snapshotID", "engineRef", "egress":
		case "volumesAttached":
			if value != "true" {
				return rewindTarget{}, errInvalidStepCatalog
			}
		default:
			return rewindTarget{}, errInvalidStepCatalog
		}
	}
	if rawPolicy, recorded := meta["egress"]; recorded {
		if _, err := egress.DecodeCaptured([]byte(rawPolicy)); err != nil {
			return rewindTarget{}, errInvalidStepCatalog
		}
	} else {
		// The old retry used the unchanged binding's policy for this case.
		if egress.ValidateCaptured(i.Egress) != nil {
			return rewindTarget{}, errInvalidStepCatalog
		}
		policy, err := json.Marshal(i.Egress)
		if err != nil {
			return rewindTarget{}, err
		}
		meta["egress"] = string(policy)
	}
	return target, nil
}

func (a *Agent) ownsStepCatalog(sid, id string, owner core.ExecutionOwner) bool {
	return a.acceptsID(sid, false) && id == sid && owner.Generation != 0 && owner == a.owner(owner.Generation)
}

func (a *Agent) stepCatalogInstance(ctx context.Context, sid string) (core.Instance, string, error) {
	i, phase, err := a.journal.instanceContext(ctx, sid)
	if err != nil || !a.ownsStepCatalog(sid, i.ID, i.Owner) {
		return core.Instance{}, "", errInvalidStepCatalog
	}
	return i, phase, nil
}

// A completed native retirement can remove the last worker alias before
// reboot. Authenticate the agent's own pending intent before volume or boot
// recovery may treat the sandbox as abandoned. Legacy migration remains part
// of ordinary step recovery.
func (a *Agent) protectPendingRewinds(ctx context.Context, protected map[string]bool) (map[string]bool, error) {
	tx, err := a.journal.reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT b.id,b.kind,b.payload,l.value FROM bindings b
		LEFT JOIN authority l ON l.key='rewind:'||b.id WHERE b.phase='rewind-pending'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var checked, installed bool
	for rows.Next() {
		var sid, kind string
		var raw []byte
		var legacy sql.NullString
		if err := rows.Scan(&sid, &kind, &raw, &legacy); err != nil {
			return nil, err
		}
		var i instanceDTO
		if kind != "instance" || json.Unmarshal(raw, &i) != nil || !a.ownsStepCatalog(sid, i.ID, i.Owner) {
			return nil, errInvalidStepCatalog
		}
		if !checked {
			installed, err = stepCatalogInstalled(ctx, tx)
			if err != nil {
				return nil, err
			}
			checked = true
		}
		snapshotID, err := pendingRewindSnapshot(ctx, tx, installed, i, legacy)
		if err != nil {
			return nil, err
		}
		if !a.acceptsID(snapshotID, true) {
			return nil, errInvalidStepCatalog
		}
		var owned bool
		if err := tx.QueryRowContext(ctx, `SELECT
			EXISTS(SELECT 1 FROM authority WHERE key=?1 AND value=?2)
			AND NOT EXISTS(SELECT 1 FROM authority WHERE key GLOB ?3 AND key!=?1)
			AND NOT EXISTS(SELECT 1 FROM bindings WHERE id=?4 AND phase NOT IN ('removed','cancelled'))`,
			stepOwnershipKey(sid, snapshotID), stepEngineRef(snapshotID), "step:*:"+snapshotID, snapshotID).Scan(&owned); err != nil {
			return nil, err
		}
		if !owned {
			return nil, errInvalidStepCatalog
		}
		if protected == nil {
			protected = make(map[string]bool)
		}
		protected[sid] = true
	}
	return protected, rows.Err()
}

func pendingRewindSnapshot(ctx context.Context, tx *sql.Tx, installed bool, i instanceDTO, legacy sql.NullString) (string, error) {
	if installed {
		var snapshot sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT s.snapshot_id FROM step_catalogs c
			LEFT JOIN step_checkpoints s ON s.sandbox_id=c.sandbox_id AND s.sequence=c.pending_sequence WHERE c.sandbox_id=?`,
			i.ID).Scan(&snapshot)
		if err == nil {
			if !snapshot.Valid || legacy.Valid {
				return "", errInvalidStepCatalog
			}
			return snapshot.String, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
	}
	if !legacy.Valid {
		return "", errInvalidStepCatalog
	}
	target, err := decodeLegacyRewindTarget(i.core(), legacy.String)
	if err != nil {
		return "", err
	}
	return target.Step.Artifact.Meta["snapshotID"], nil
}

func (a *Agent) recoverSteps(ctx context.Context) error {
	if err := a.upgradeStepCatalog(ctx); err != nil {
		return err
	}
	rows, err := a.journal.reader().QueryContext(ctx, "SELECT key,value FROM authority WHERE key GLOB 'step:*' OR key GLOB 'rewind:*' ORDER BY key")
	if err != nil {
		return err
	}
	defer rows.Close()
	owned := make(map[string]ownedStep)
	legacy := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return err
		}
		if sid, ok := strings.CutPrefix(key, "rewind:"); ok {
			legacy[sid] = value
			continue
		}
		step, err := a.parseOwnedStep(key, value)
		if err != nil || owned[step.snapshotID].sandboxID != "" {
			return errInvalidStepCatalog
		}
		owned[step.snapshotID] = step
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for sid, raw := range legacy {
		if err := a.migrateRewindTarget(ctx, sid, raw, owned); err != nil {
			return err
		}
	}
	catalogs, retained, err := a.readStepCatalogs(ctx, owned)
	if err != nil {
		return err
	}
	if inventory, ok := a.engine.(interface {
		SnapshotRefs(context.Context) ([]string, error)
	}); ok && len(catalogs) != 0 {
		refs, err := inventory.SnapshotRefs(ctx)
		if err != nil {
			return errors.New("native step snapshot inventory unavailable")
		}
		found := make(map[string]bool, len(refs))
		for _, ref := range refs {
			found[ref] = true
		}
		for _, catalog := range catalogs {
			for _, step := range catalog.steps {
				if !found[step.Artifact.Meta["engineRef"]] {
					return errors.New("committed native step snapshot unavailable")
				}
			}
		}
	}
	b := agentRewindBackend{a}
	for id, step := range owned {
		if retained[id] {
			continue
		}
		if _, _, err := a.stepCatalogInstance(ctx, step.sandboxID); err != nil {
			return err
		}
		// This was an interrupted capture/cleanup, not an acknowledged name.
		// A failure leaves its authority for the next restart or source purge.
		cleanup, cancel := context.WithTimeout(ctx, a.rewind.cfg.DeleteTimeout)
		err := b.removeStep(cleanup, step.sandboxID, id)
		cancel()
		if err != nil && (step.ref == "" || errors.Is(err, errInvalidStepCatalog) || ctx.Err() != nil) {
			return err // Preserve the incomplete native capture startup fence.
		}
	}
	a.rewind.sandboxes = catalogs
	return nil
}

func (a *Agent) readStepCatalogs(ctx context.Context, owned map[string]ownedStep) (map[string]*rewindSandbox, map[string]bool, error) {
	// Startup is the only reader of persisted catalogs. All legacy targets
	// have already been migrated, so no pending binding can lack a catalog.
	db := a.journal.db
	installed, err := stepCatalogInstalled(ctx, db)
	if err != nil {
		return nil, nil, err
	}
	if !installed {
		var pending bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM bindings WHERE phase='rewind-pending')`).Scan(&pending); err != nil || pending {
			return nil, nil, errInvalidStepCatalog
		}
		return make(map[string]*rewindSandbox), nil, nil
	}
	// Reattached DNS and audit handlers can take mu before the sole writer.
	// Never acquire mu while the catalog cursor holds that connection.
	a.mu.Lock()
	custodyUnknown := maps.Clone(a.custodyUnknown)
	a.mu.Unlock()
	rows, err := db.QueryContext(ctx, `SELECT c.sandbox_id,c.sequence,c.generation,c.active_sequence,c.pending_sequence,
		s.sequence,s.name,s.snapshot_id,s.created_at,s.size_bytes,s.egress,s.volumes_attached,s.volume_fingerprint,
		EXISTS(SELECT 1 FROM bindings AS b WHERE b.id=s.snapshot_id AND b.phase NOT IN ('removed','cancelled'))
		FROM step_catalogs AS c LEFT JOIN step_checkpoints AS s USING(sandbox_id) ORDER BY c.sandbox_id,s.sequence`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	catalogs := make(map[string]*rewindSandbox)
	retained := make(map[string]bool)
	var current *rewindSandbox
	var active uint64
	var pending sql.NullInt64
	var pendingFound bool
	complete := func() bool {
		return current == nil || current.active != "" && (!pending.Valid || pendingFound) && current.steps[len(current.steps)-1].Sequence == current.sequence
	}
	for rows.Next() {
		var sid, snapshotID, created, policy string
		var volumes, conflictingBinding bool
		var fingerprint sql.NullString
		var sequence, generation, activeSequence uint64
		var pendingSequence sql.NullInt64
		var step StepCheckpoint
		if err := rows.Scan(&sid, &sequence, &generation, &activeSequence, &pendingSequence, &step.Sequence, &step.Name,
			&snapshotID, &created, &step.Artifact.SizeBytes, &policy, &volumes, &fingerprint, &conflictingBinding); err != nil {
			return nil, nil, errInvalidStepCatalog
		}
		if current == nil || current.identity.SandboxID != sid {
			if !complete() {
				return nil, nil, errInvalidStepCatalog
			}
			i, phase, err := a.stepCatalogInstance(ctx, sid)
			if err != nil || bindingTerminal(phase) || phase == "queued" || phase == "starting" {
				return nil, nil, errInvalidStepCatalog
			}
			current = &rewindSandbox{identity: rewindIdentity(i), sequence: sequence, generation: generation}
			active, pending, pendingFound = activeSequence, pendingSequence, false
			// An independent fence can leave a stale cancelling phase
			// without retiring the target or its named snapshots.
			fenced := custodyUnknown[sid]
			if fenced || phase != "removing" && phase != "cancelling" {
				if !fenced && (phase == "rewind-pending") != pending.Valid &&
					!(phase == egressIntegrityUnknownPhase && a.egressAudit.fenced(sid)) {
					return nil, nil, errInvalidStepCatalog
				}
				catalogs[sid] = current
			}
		}
		owner := owned[snapshotID]
		at, err := time.Parse(time.RFC3339Nano, created)
		if err != nil || at.IsZero() || !ValidRewindStepName(step.Name) || step.Sequence == 0 || step.Sequence > sequence ||
			step.Artifact.SizeBytes < 0 || conflictingBinding || owner.sandboxID != sid || owner.ref != stepEngineRef(snapshotID) ||
			len(current.steps) >= a.rewind.cfg.MaxStepsPerSandbox {
			return nil, nil, errInvalidStepCatalog
		}
		if _, err := egress.DecodeCaptured([]byte(policy)); err != nil {
			return nil, nil, errInvalidStepCatalog
		}
		step.SandboxID, step.CreatedAt = sid, at
		step.Artifact.Ref = "step-" + snapshotID
		step.Artifact.Meta = map[string]string{"snapshotID": snapshotID, "engineRef": owner.ref, "egress": policy}
		if volumes {
			step.Artifact.Meta["volumesAttached"] = "true"
		}
		if fingerprint.Valid {
			if !validRewindVolumeFingerprint(fingerprint.String, volumes) {
				return nil, nil, errInvalidStepCatalog
			}
			step.Artifact.Meta[rewindVolumeFingerprintKey] = fingerprint.String
		}
		if step.Sequence == active {
			current.active = step.Name
		}
		pendingFound = pendingFound || pending.Valid && int64(step.Sequence) == pending.Int64
		current.steps = append(current.steps, step)
		retained[snapshotID] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, nil, err
	}
	if !complete() {
		return nil, nil, errInvalidStepCatalog
	}
	var missing bool
	if err := db.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM bindings b LEFT JOIN step_catalogs c ON c.sandbox_id=b.id
			WHERE b.phase='rewind-pending' AND (b.kind!='instance' OR c.pending_sequence IS NULL)) OR
		EXISTS(SELECT 1 FROM step_checkpoints s LEFT JOIN step_catalogs c USING(sandbox_id) WHERE c.sandbox_id IS NULL)`).Scan(&missing); err != nil || missing {
		return nil, nil, errInvalidStepCatalog
	}
	return catalogs, retained, nil
}
