package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"reflect"
)

// Witnesses supplement the SQLite stage, but never replace native/business
// proof or authorize an effect. They are scoped to this exact accepted cycle.
func (a *Agent) recoverSuspensionStage(q command, r suspensionRecord) suspensionRecord {
	next := ""
	switch r.Stage {
	case "resident-paused":
		next = "paused"
	case "capture-intent":
		next = "captured"
	case "remove-intent":
		next = "hibernated"
	case "resume-intent", "restore-intent":
		next = "restored"
	case "restored":
		next = "running"
	case "remote-publish-intent":
		next = "remote-published"
	case "remote-remove-intent":
		next = "remote-hibernated"
	case "remote-import-effect":
		next = "remote-imported"
	}
	if next == "" {
		return r
	}
	witness, err := a.readSuspensionStage(q.Key, next)
	if err != nil || witness.Key != q.Key || witness.Digest != digest(q) || witness.Stage != next || !sameRecoveredSuspensionAuthority(r, witness, next) {
		return r
	}
	return witness
}

// Read the existing immutable stage authority; observations add no new witness
// or recovery protocol.
func (a *Agent) readSuspensionStage(key, stage string) (suspensionRecord, error) {
	f, err := privateFile(filepath.Join(a.cfg.StateDir, "outcomes", digestPayload([]byte(key+":"+stage))+".suspension.json"))
	if err != nil {
		return suspensionRecord{}, err
	}
	defer f.Close()
	var envelope witnessEnvelope
	var extra any
	d := json.NewDecoder(io.LimitReader(f, (2<<20)+1))
	d.DisallowUnknownFields()
	if d.Decode(&envelope) != nil || d.Decode(&extra) != io.EOF || envelope.SHA256 != digestPayload(envelope.Payload) {
		return suspensionRecord{}, errors.New("invalid suspension stage witness")
	}
	witness, decodeErr := decodeSuspensionAuthority(envelope.Payload)
	if decodeErr != nil {
		return suspensionRecord{}, errors.New("invalid suspension stage record")
	}
	canonical, err := json.Marshal(witness)
	if err != nil || !bytes.Equal(canonical, envelope.Payload) {
		return suspensionRecord{}, errors.New("noncanonical suspension stage record")
	}
	return witness, nil
}

// Recovery may advance only the exact accepted custody. The destination and
// publication/import completion fields are the sole stage-specific additions;
// none may rewrite the original lifetime plan, history, source, or backings.
func sameRecoveredSuspensionAuthority(accepted, witness suspensionRecord, next string) bool {
	expected := accepted
	expected.Stage = next
	// The first running witness adds only the accepted cycle's optional
	// destination sample. Recovery never restamps an already-running cycle.
	if next == "running" && accepted.Stage == "restored" && accepted.EnvdObservation.IsZero() {
		expected.EnvdObservation = witness.EnvdObservation
	}
	if accepted.Remote != nil && witness.Remote != nil {
		source := *accepted.Remote
		switch next {
		case "remote-published":
			if source.Receipt.Version == 0 {
				source.Receipt = witness.Remote.Receipt
			}
		case "remote-imported":
			if source.Import != nil && source.Import.Phase == "effect" {
				imported := *source.Import
				imported.Phase = "verified"
				source.Import = &imported
				source.LocalRetired = false
			}
		}
		expected.Remote = &source
	}
	return reflect.DeepEqual(expected, witness)
}

func (a *Agent) reconcileSuspension(ctx context.Context, q command) bool {
	a.mu.Lock()
	i, phase, err := a.journal.instance(q.ID)
	r, recordErr := a.suspension(q.ID)
	if err != nil || recordErr != nil || r.Key != q.Key || r.Digest != digest(q) || a.active[q.ID] || a.custodyUnknown[q.ID] || phase == "removed" || phase == "cancelled" || phase == "cancelling" || phase == "removing" || a.instanceExpired(i) || a.egressIntegrityFencedLocked(q.ID) {
		a.mu.Unlock()
		return false
	}
	backend, supported := a.suspensionBackend(i)
	if !supported {
		a.mu.Unlock()
		return false
	}
	ctx, op := a.beginFencedOpLocked(ctx, q.ID)
	a.mu.Unlock()
	if op == nil {
		return false
	}
	defer a.finishFencedOp(q.ID, op)
	r = a.recoverSuspensionStage(q, r)
	var out response
	if r.Remote != nil && r.Origin == "remote-hibernated" && q.Operation == "resume" {
		out = a.advanceRemoteResume(ctx, q, i, r, backend, false)
	} else {
		out = a.advanceSuspension(ctx, q, i, r, backend, false)
	}
	return !a.selfFenced.Load() && !out.Pending && out.Code == ""
}

func (a *Agent) recoverSuspended(ctx context.Context) error {
	cursor := ""
	for {
		rows, err := a.journal.db.Query("SELECT id,payload,phase FROM bindings WHERE kind='instance' AND phase IN ('paused','hibernated','remote-hibernated') AND id>? ORDER BY id LIMIT 64", cursor)
		if err != nil {
			return err
		}
		type entry struct {
			id, phase string
			raw       []byte
		}
		var entries []entry
		for rows.Next() {
			var e entry
			if err = rows.Scan(&e.id, &e.raw, &e.phase); err != nil {
				break
			}
			entries = append(entries, e)
		}
		err = errors.Join(err, rows.Err(), rows.Close())
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			return nil
		}
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			cursor = e.id
			if a.hasUnknownCustody(e.id) {
				continue
			}
			var dto instanceDTO
			r, err := a.suspension(e.id)
			proved := err == nil && r.Stage == e.phase && json.Unmarshal(e.raw, &dto) == nil && a.validInstance(dto.core())
			backend, supported := a.suspensionBackend(dto.core())
			proved = proved && supported
			if proved && e.phase == "paused" {
				proved = backend.ProveResidentPaused(ctx, dto.core()) == nil
				if !proved {
					if err := a.recoverUnexpectedExit(ctx, dto.core()); err != nil {
						return err
					}
				}
			}
			if proved && e.phase == "hibernated" {
				s, ok := a.suspensionSnapshot(r, dto.core())
				proved = ok && a.proveCheckpointArtifact(ctx, s) && a.proveSuspensionAbsent(ctx, dto.core())
			}
			if proved && e.phase == "remote-hibernated" {
				proved = a.proveRemoteSuspension(ctx, dto.core(), r, backend)
			}
			if !proved {
				a.mu.Lock()
				if a.active[e.id] || a.custodyUnknown[e.id] {
					a.mu.Unlock()
					continue
				}
				if a.selfFenced.Load() {
					a.mu.Unlock()
					return errControllerNodeFenced
				}
				_, err = a.journal.db.ExecContext(ctx, "UPDATE bindings SET phase='suspension-unknown' WHERE id=? AND phase=?", e.id, e.phase)
				a.mu.Unlock()
				if err != nil {
					return err
				}
			}
		}
	}
}

func (a *Agent) reproveSuspensionUnknown(ctx context.Context, key string, report *ReconcileReport) error {
	a.mu.Lock()
	rows, err := a.journal.db.Query("SELECT o.key,i.payload,o.digest FROM bindings b JOIN authority a ON a.key='suspension:'||b.id JOIN operations o ON o.key=json_extract(CAST(a.value AS TEXT),'$.key') JOIN intents i ON i.key=o.key WHERE b.phase='suspension-unknown' AND o.phase='done' AND (?='' OR o.key=?) ORDER BY b.id", key, key)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	var commands []command
	for rows.Next() {
		var operationKey, expectedDigest string
		var raw []byte
		var q command
		if err = rows.Scan(&operationKey, &raw, &expectedDigest); err != nil {
			break
		}
		if json.Unmarshal(raw, &q) != nil || q.Key != operationKey || digestPayload(raw) != expectedDigest || digest(q) != expectedDigest {
			err = errors.New("invalid suspension intent")
			break
		}
		commands = append(commands, q)
	}
	err = errors.Join(err, rows.Err(), rows.Close())
	a.mu.Unlock()
	if err != nil {
		return err
	}
	for _, q := range commands {
		if err := ctx.Err(); err != nil {
			return err
		}
		if a.reconcileSuspension(ctx, q) {
			report.Reproved++
		} else {
			report.Unknown = append(report.Unknown, ReconcileUnknown{q.ID, "suspension_readiness_unproven"})
		}
	}
	return nil
}
