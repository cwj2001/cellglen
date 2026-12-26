package nodeagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"reflect"
	"strings"
	"time"
)

// applicableObservation authenticates the accepted command and completion.
// A transfer retains its audit observation but cannot advertise it as current.
func (a *Agent) applicableObservation(i instanceDTO) bool {
	return a.applicableObservationAt(context.Background(), i, a.wallTime())
}

func (a *Agent) applicableObservationAt(ctx context.Context, i instanceDTO, now time.Time) bool {
	binding, phase, err := a.journal.binding(ctx, i.ID, "instance")
	var current instanceDTO
	if err != nil || json.Unmarshal(binding, &current) != nil {
		return false
	}
	return a.applicableObservationFromBindingAt(ctx, i, current, binding, phase, now)
}

// The caller holds a.mu and supplies the current binding read under that same
// lock. Catalog pages can reuse their selected records without another SQL read
// and full metadata decode; the unprojected binding and its original bytes must
// come from that same record and still match DONE.
func (a *Agent) applicableObservationFromBinding(i, current instanceDTO, binding []byte, bindingPhase string) bool {
	return a.applicableObservationFromBindingAt(context.Background(), i, current, binding, bindingPhase, a.wallTime())
}

func (a *Agent) applicableObservationFromBindingAt(ctx context.Context, i, current instanceDTO, binding []byte, bindingPhase string, now time.Time) bool {
	if bindingPhase != "ready" || current.CreatedAt.IsZero() || current.ExpiresAt.IsZero() ||
		a.instanceExpiredAt(current.core(), now) {
		return false
	}
	o := i.EnvdObservation
	if !o.Valid() || o.Origin.Owner != i.Owner || o.Origin.SandboxID != i.ID ||
		!sameObservationBinding(i.core(), current.core()) {
		return false
	}
	ports, err := a.journal.cachedBindingPorts(ctx, i.ID)
	if err != nil || !a.matchesPortReservationLocked(i.ID, current.Ports, ports) {
		return false
	}
	auth, err := a.journal.cachedObservationAuthority(ctx, o.Origin.OperationKey)
	sid, recordedDigest, phase := auth.sid, auth.digest, auth.phase
	original, result := auth.intentPayload, auth.result
	if err != nil || sid != i.ID || phase != "done" || digestPayload(original) != recordedDigest {
		return false
	}
	if strings.HasPrefix(o.Origin.OperationKey, "resume:") {
		var q command
		if json.Unmarshal(original, &q) != nil || digest(q) != recordedDigest || q.Key != o.Origin.OperationKey || q.Operation != "resume" {
			return false
		}
		return a.applicableResumeObservationAt(ctx, i, current, binding, q, recordedDigest, result, now)
	}
	// Once suspension has established another execution cycle, an original
	// create/restore DONE cannot make its older process sample current again.
	// A pre-capture hibernate refusal that unwound directly back to running
	// (Stage=="running", Origin=="ready", PreviousKey=="") never started a new
	// cycle, so the original create/restore witness remains authoritative.
	if auth.hasSuspension {
		// As for resume below, serialize the final proof with pending
		// suspension commits; a WAL snapshot may still show the old cycle.
		r, rErr := readSuspension(ctx, a.journal.db, i.ID)
		if rErr != nil || r.Stage != "running" || r.Origin != "ready" || r.PreviousKey != "" {
			return false
		}
	}
	witness, err := a.readCompletionData(o.Origin.OperationKey)
	if err != nil {
		return false
	}
	fingerprint := a.observationProofFingerprint(sid, recordedDigest, phase, bindingPhase, binding, original, result, witness)
	if verified, present := a.observationProofs[sid]; present && verified == fingerprint {
		return true
	}
	var q command
	if json.Unmarshal(original, &q) != nil || digest(q) != recordedDigest || q.Key != o.Origin.OperationKey ||
		(q.Operation != "create" && q.Operation != "restore") || q.Create == nil || q.Create.ID != i.ID {
		return false
	}
	w, err := a.decodeCompletion(q.Key, witness)
	if err != nil || w.CommandSHA256 != recordedDigest || w.Operation != q.Operation || w.Entity != i.ID || w.Owner != i.Owner ||
		w.Result.Code != "" || w.Result.Pending || w.Result.Instance == nil ||
		!w.ReadyAt.Equal(w.Result.Instance.CreatedAt) || !w.ExpiresAt.Equal(w.Result.Instance.ExpiresAt) {
		return false
	}
	// Canonical result equality authenticates every nested completion field.
	witnessResult, err := json.Marshal(w.Result)
	if err != nil || !bytes.Equal(witnessResult, result) {
		return false
	}
	canonical := w.Result.Instance.core()
	if canonical.CreatedAt.IsZero() || canonical.ExpiresAt.IsZero() ||
		!a.sameObservationLifetimeBinding(current.core(), canonical) {
		return false
	}
	if limit := a.maxInstancesLocked(); limit > 0 {
		if a.observationProofs == nil {
			a.observationProofs = make(map[string][32]byte)
		}
		if _, present := a.observationProofs[sid]; !present && len(a.observationProofs) >= limit {
			for id := range a.observationProofs {
				delete(a.observationProofs, id)
				break
			}
		}
		a.observationProofs[sid] = fingerprint
	}
	return true
}

// Resume metadata uses the existing current-cycle stage witness and DONE. It
// deliberately does not enter the create/restore proof memo or call the runtime.
func (a *Agent) applicableResumeObservationAt(ctx context.Context, i, current instanceDTO, binding []byte, q command, recordedDigest string, result []byte, now time.Time) bool {
	if q.ID != i.ID || !validCommand(q) || i.Owner.Generation == 0 || i.Owner != a.owner(i.Owner.Generation) ||
		a.instanceExpiredAt(current.core(), now) {
		return false
	}
	currentJSON, err := json.Marshal(current)
	if err != nil || !bytes.Equal(currentJSON, binding) {
		return false
	}
	var recordRaw []byte
	if a.journal.db.QueryRowContext(ctx, "SELECT value FROM authority WHERE key=?", "suspension:"+i.ID).Scan(&recordRaw) != nil {
		return false
	}
	r, err := decodeSuspensionAuthority(recordRaw)
	if err != nil {
		return false
	}
	if r.Stage == "running" && r.Origin == "ready" && r.PreviousKey == q.Key {
		// A pre-capture hibernate refusal unwound back to the prior resumed
		// cycle without starting a new one; verify the prior resume witness.
		priorWitness, wErr := a.readSuspensionStage(q.Key, "running")
		if wErr != nil || priorWitness.Key != q.Key || priorWitness.Digest != recordedDigest ||
			priorWitness.Stage != "running" || (priorWitness.Origin != "paused" && !hibernatedSuspensionOrigin(priorWitness.Origin)) ||
			priorWitness.FreezeKey == "" || priorWitness.SnapshotID != "" || priorWitness.Remote != nil ||
			priorWitness.EnvdObservation != i.EnvdObservation {
			return false
		}
		r = priorWitness
	} else {
		if r.Key != q.Key || r.Digest != recordedDigest || r.Stage != "running" ||
			(r.Origin != "paused" && !hibernatedSuspensionOrigin(r.Origin)) || r.FreezeKey == "" || r.SnapshotID != "" || r.Remote != nil ||
			r.EnvdObservation != i.EnvdObservation {
			return false
		}
		recordJSON, err := json.Marshal(r)
		if err != nil || !bytes.Equal(recordJSON, recordRaw) {
			return false
		}
		witness, err := a.readSuspensionStage(q.Key, "running")
		if err != nil || !matchesRunningObservationWitness(witness, r) {
			return false
		}
	}
	var expires int64
	if a.journal.db.QueryRowContext(ctx, "SELECT expires FROM deadlines WHERE id=?", i.ID).Scan(&expires) != nil || expires != current.ExpiresAt.UnixNano() {
		return false
	}
	// Original capture facts stay audit-only. Authenticate the transferred
	// current-cycle source independently of its different destination sample.
	currentRemoteBacking := false
	for _, backing := range r.Backings {
		snapshot, phase, readErr := a.journal.snapshotContext(ctx, backing.SnapshotID)
		if readErr != nil || phase != suspensionBackingPhase || snapshot.Owner != i.Owner || snapshot.SourceID != i.ID ||
			snapshot.AccessToken != i.AccessToken || snapshot.StorageMode != i.StorageMode || snapshot.StorageBindingID != i.StorageBindingID {
			return false
		}
		captured, captureErr := a.capturedCheckpointContext(ctx, backing.SnapshotID)
		if captureErr == nil {
			if captured.VolumeState == captureVolumesPending || !a.authenticSuspensionCapture(ctx, snapshot, captured) {
				return false
			}
		} else if backing.Kind == "imported" || !errors.Is(captureErr, sql.ErrNoRows) {
			return false
		}
		if backing.Kind == "imported" && backing.OperationKey == q.Key && backing.FreezeKey == r.FreezeKey {
			currentRemoteBacking = true
		}
	}
	if r.Origin == "remote-hibernated" && !currentRemoteBacking {
		return false
	}
	var done response
	if json.Unmarshal(result, &done) != nil || done.Code != "" || done.Pending || done.Instance == nil {
		return false
	}
	canonicalResult, err := json.Marshal(suspensionResponse(done.Instance.core(), "ready"))
	if err != nil || !bytes.Equal(canonicalResult, result) ||
		!a.sameObservationLifetimeBinding(current.core(), done.Instance.core()) {
		return false
	}
	return true
}

// A completed export may have retired captured entries since the immutable
// running witness. Imported graphs and every surviving entry must still match
// in order; no other authority field may change.
func matchesRunningObservationWitness(witness, r suspensionRecord) bool {
	remaining := r.Backings
	for _, b := range witness.Backings {
		if len(remaining) > 0 && reflect.DeepEqual(b, remaining[0]) {
			remaining = remaining[1:]
		} else if b.Kind != "captured" {
			return false
		}
	}
	if len(remaining) != 0 {
		return false
	}
	witness.Backings = r.Backings
	setSuspensionAuthorityFormat(&witness)
	return reflect.DeepEqual(witness, r)
}

// Length-delimit all freshly read proof facts and current identity context.
// A digest match cannot substitute for reading authority or private custody.
func (a *Agent) observationProofFingerprint(sid, digest, phase, bindingPhase string, binding, intent, result, witness []byte) [32]byte {
	h := sha256.New()
	var length [8]byte
	add := func(value []byte) {
		binary.BigEndian.PutUint64(length[:], uint64(len(value)))
		h.Write(length[:])
		h.Write(value)
	}
	for _, value := range [][]byte{binding, intent, result, witness} {
		add(value)
	}
	for _, value := range []string{sid, digest, phase, bindingPhase, a.cfg.ID, a.Incarnation(), a.cfg.ClusterID, a.cfg.ControllerIdentity, a.routeTag, a.resources.Identity(), a.nativeHomeIdentity, a.entityHomeIdentity(sid), a.cfg.Worker.Home} {
		add([]byte(value))
	}
	var fingerprint [32]byte
	h.Sum(fingerprint[:0])
	return fingerprint
}

func sameObservationBinding(current, canonical core.Instance) bool {
	return sameInstanceIdentity(current, canonical) && current.State == canonical.State &&
		current.CreatedAt.Equal(canonical.CreatedAt) && current.ExpiresAt.Equal(canonical.ExpiresAt) &&
		sameCreateMap(current.Metadata, canonical.Metadata) &&
		(current.Metadata == nil) == (canonical.Metadata == nil) &&
		(current.EnvVars == nil) == (canonical.EnvVars == nil)
}

// Journal lease extensions and live runtime egress updates may change ExpiresAt
// or Egress without changing the guest execution sample. The current binding is
// authoritative for both fields.
func (a *Agent) sameObservationLifetimeBinding(current, canonical core.Instance) bool {
	if current.ExpiresAt.Before(canonical.ExpiresAt) {
		return false
	}
	if egress.ValidateCaptured(current.Egress) != nil {
		return false
	}
	current.ExpiresAt = canonical.ExpiresAt
	current.Egress = canonical.Egress
	return sameObservationBinding(current, canonical)
}

func (a *Agent) descriptorInstance(i core.Instance) instanceDTO {
	return a.descriptorInstanceAt(context.Background(), i, a.wallTime())
}

func (a *Agent) descriptorInstanceAt(ctx context.Context, i core.Instance, now time.Time) instanceDTO {
	d := instanceWire(i)
	if !d.EnvdObservation.IsZero() && !a.applicableObservationAt(ctx, d, now) {
		d.EnvdObservation = core.EnvdObservation{}
	}
	return d
}

// Reject foreign/future codecs throughout retained authority before readiness,
// including terminal/history-only rows.
func (a *Agent) validatePrivateVersionFormats(ctx context.Context) error {
	rows, err := a.journal.db.QueryContext(ctx, `SELECT 'instance',payload FROM bindings WHERE kind='instance'
		UNION ALL SELECT 'fork',payload FROM forks
		UNION ALL SELECT 'result',result FROM operations WHERE result IS NOT NULL
		UNION ALL SELECT 'capture',payload FROM checkpoint_captures
		UNION ALL SELECT 'import',payload FROM checkpoint_imports`)
	if err != nil {
		return errors.New("private execution metadata unavailable")
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var raw []byte
		if rows.Scan(&kind, &raw) != nil {
			return errors.New("private execution metadata unavailable")
		}
		switch kind {
		case "instance":
			var value instanceDTO
			err = json.Unmarshal(raw, &value)
		case "fork":
			var value forkDTO
			err = json.Unmarshal(raw, &value)
		case "result":
			var value response
			err = json.Unmarshal(raw, &value)
		case "capture":
			var value capturedCheckpoint
			err = json.Unmarshal(raw, &value)
		case "import":
			var value checkpointImport
			err = json.Unmarshal(raw, &value)
		}
		if err != nil {
			return errors.New("unsupported or malformed private execution metadata")
		}
	}
	return rows.Err()
}

func deliveryResponse(r response) response {
	if r.Code != "" || r.Pending {
		if r.Instance != nil {
			value := *r.Instance
			value.EnvdObservation = core.EnvdObservation{}
			r.Instance = &value
		}
		for n := range r.Instances {
			r.Instances[n].EnvdObservation = core.EnvdObservation{}
		}
	}
	if r.CreateResult != nil && r.CreateResult.Instance != nil &&
		(r.Code != "" || r.Pending || r.CreateResult.State != "ready") {
		result := *r.CreateResult
		value := *result.Instance
		value.EnvdObservation = core.EnvdObservation{}
		result.Instance = &value
		r.CreateResult = &result
	}
	return r
}
