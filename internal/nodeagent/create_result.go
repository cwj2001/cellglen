package nodeagent

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"io"
	"reflect"
	"time"
)

// These read indexes are installed only when opening the journal. The partial
// predicates keep JSON extraction away from corrupt records and give each
// locator branch an indexed subject lookup, independent of unrelated history.
const createResultIntentCreateSubjectIndex = "create_result_intent_create_subject ON intents(json_extract(CAST(payload AS TEXT),'$.create.id'),key) WHERE json_valid(CAST(payload AS TEXT))"
const createResultIntentIDSubjectIndex = "create_result_intent_id_subject ON intents(json_extract(CAST(payload AS TEXT),'$.id'),key) WHERE json_valid(CAST(payload AS TEXT))"
const createResultInvalidIntentIndex = "create_result_invalid_intent ON intents(key) WHERE NOT json_valid(CAST(payload AS TEXT))"

const createResultIntentSubjects = `
SELECT key FROM intents
WHERE json_valid(CAST(payload AS TEXT)) AND json_extract(CAST(payload AS TEXT),'$.create.id')=?
UNION ALL
SELECT key FROM intents
WHERE json_valid(CAST(payload AS TEXT)) AND json_extract(CAST(payload AS TEXT),'$.id')=?
UNION ALL
SELECT key FROM intents WHERE NOT json_valid(CAST(payload AS TEXT))`

const createResultAssociatedIntentQuery = "SELECT EXISTS(SELECT 1 FROM (" + createResultIntentSubjects + ") i WHERE i.key<>?)"
const createResultUnsettledIntentQuery = "SELECT EXISTS(SELECT 1 FROM (" + createResultIntentSubjects + ") i LEFT JOIN operations o ON o.key=i.key WHERE i.key<>? AND (o.key IS NULL OR o.phase<>'done'))"

func createResultResponse(acceptance, state, code string) response {
	return response{CreateResult: &createResultDTO{Acceptance: acceptance, State: state, Code: code}}
}

func canonicalCreateOperation(operation string) bool {
	if len(operation) != 68 || operation[:4] != "ci1-" {
		return false
	}
	return canonicalCommandDigest(operation[4:])
}

func canonicalCommandDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func decodeCreateIntent(raw []byte, key, id, operation string) (command, bool) {
	var q command
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(&q) != nil || d.Decode(&extra) != io.EOF || !validCommand(q) || q.Operation != "create" || q.Key != key || q.Create == nil || q.Create.ID != id || q.Create.OperationID != operation {
		return command{}, false
	}
	return q, true
}

// createResultLocked observes the sole acceptance authority without entering
// replay/admission, adopting completion evidence, or changing any lifetime.
// All queries finish before the next query: the journal has one connection.
func (a *Agent) createResultLocked(q CreateResultRequest) response {
	id, idErr := core.ExecutionIDForOperation(a.routeTag, false, q.OperationID)
	if !canonicalCreateOperation(q.OperationID) || idErr != nil || q.ID != id || q.Expected != nil && (q.Expected.ID != q.ID || q.Expected.OperationID != q.OperationID) {
		return refused("invalid_request")
	}
	key := "create:" + q.OperationID
	expectedDigest := ""
	if q.Expected != nil {
		expected := q.Expected.withoutLazyTemplateSync()
		raw, err := json.Marshal(command{Operation: "create", Key: key, Create: expected})
		if err != nil || len(raw) > 1<<20 {
			return refused("invalid_request")
		}
		expectedDigest = digestPayload(raw)
	}
	acceptance := "unknown"
	unavailable := func() response { return createResultResponse(acceptance, "unknown", "journal_unavailable") }
	unknown := func() response { return createResultResponse(acceptance, "unknown", "evidence_inconsistent") }

	var sid, storedDigest, operationPhase string
	var storedResult []byte
	err := a.journal.db.QueryRow("SELECT sid,digest,phase,result FROM operations WHERE key=?", key).Scan(&sid, &storedDigest, &operationPhase, &storedResult)
	hasOperation := err == nil
	if hasOperation {
		acceptance = "accepted"
	} else if !errors.Is(err, sql.ErrNoRows) {
		return unavailable()
	}
	var original []byte
	err = a.journal.db.QueryRow("SELECT payload FROM intents WHERE key=?", key).Scan(&original)
	hasIntent := err == nil
	if hasIntent {
		acceptance = "accepted"
	} else if !errors.Is(err, sql.ErrNoRows) {
		return unavailable()
	}
	var originalCommand command
	if hasIntent {
		var valid bool
		originalCommand, valid = decodeCreateIntent(original, key, q.ID, q.OperationID)
		if !valid {
			return unavailable()
		}
		// Authenticate the exact accepted canonical bytes before comparison.
		originalDigest := digestPayload(original)
		if digest(originalCommand) != originalDigest || hasOperation && (!canonicalCommandDigest(storedDigest) || storedDigest != originalDigest) {
			return unknown()
		}
		if expectedDigest != "" {
			comparable := originalCommand
			comparable.AcceptedEgress = nil
			// An unpinned client intent did not choose the generation. Keep
			// explicit pins binding, including on direct Create replays.
			client := *comparable.Create
			client.Async = q.Expected.Async
			if q.Expected.TemplateManifestSHA256 == "" {
				client.TemplateManifestSHA256 = ""
			}
			comparable.Create = &client
			if digest(comparable) != expectedDigest {
				return refused("operation_conflict")
			}
		}
	}

	// A live process cannot answer absence from a replaced, corrupt, or missing
	// journal identity, even when its cached incarnation still looks plausible.
	var incarnation string
	var custody []byte
	if a.journal.db.QueryRow("SELECT incarnation,config FROM identity WHERE id=1").Scan(&incarnation, &custody) != nil {
		return unavailable()
	}
	var identity journalCustody
	if incarnation != a.Incarnation() || !decodeJournalCustody(custody, &identity) {
		return unavailable()
	}
	if pending := a.journal.pendingPortCustody; pending != "" {
		// openJournal checked compatibility but has not yet authorized a
		// port-pool change. Only the exact original row is still pinned.
		if string(custody) != pending {
			return unavailable()
		}
	} else if !reflect.DeepEqual(identity, journalCustodyFor(a.cfg, a.resources.Identity())) {
		return unavailable()
	}

	var kind, bindingPhase string
	var bindingRaw []byte
	err = a.journal.db.QueryRow("SELECT kind,payload,phase FROM bindings WHERE id=?", q.ID).Scan(&kind, &bindingRaw, &bindingPhase)
	hasBinding := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return unavailable()
	}
	bindingPorts, err := readBindingPorts(a.journal.db, q.ID)
	if err != nil {
		return unavailable()
	}
	var cancelled, associatedOperation, pendingMutation, associatedIntent, unsettledIntent, checkpointTarget bool
	if a.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE id=?)", q.ID).Scan(&cancelled) != nil ||
		a.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM checkpoint_imports WHERE target_sid=?)", q.ID).Scan(&checkpointTarget) != nil ||
		a.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM operations WHERE sid=? AND key<>?), EXISTS(SELECT 1 FROM operations WHERE sid=? AND key<>? AND phase<>'done')", q.ID, key, q.ID, key).Scan(&associatedOperation, &pendingMutation) != nil ||
		a.journal.db.QueryRow(createResultAssociatedIntentQuery, q.ID, q.ID, key).Scan(&associatedIntent) != nil ||
		a.journal.db.QueryRow(createResultUnsettledIntentQuery, q.ID, q.ID, key).Scan(&unsettledIntent) != nil {
		return unavailable()
	}
	var deadline int64
	err = a.journal.db.QueryRow("SELECT expires FROM deadlines WHERE id=?", q.ID).Scan(&deadline)
	hasDeadline := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return unavailable()
	}
	pendingMutation = pendingMutation || unsettledIntent || checkpointTarget
	if !hasOperation && !hasIntent {
		if hasBinding || len(bindingPorts) != 0 || cancelled || hasDeadline || associatedOperation || associatedIntent || checkpointTarget || a.active[q.ID] || a.ambiguousAdmissions[q.ID] || len(a.reservedPorts[q.ID]) != 0 {
			return createResultResponse("unknown", "unknown", "admission_unknown")
		}
		return createResultResponse("unaccepted", "not_accepted", "")
	}
	if !hasOperation || !hasIntent || sid != q.ID || kind != "instance" || !hasBinding {
		return unknown()
	}
	var current instanceDTO
	if json.Unmarshal(bindingRaw, &current) != nil {
		return unavailable()
	}
	var historical response
	if json.Unmarshal(storedResult, &historical) != nil {
		return unavailable()
	}
	// Authenticate canonical binding and outcome bytes before comparison.
	currentJSON, currentErr := json.Marshal(current)
	historicalJSON, historicalErr := json.Marshal(historical)
	if currentErr != nil || historicalErr != nil || !bytes.Equal(bindingRaw, currentJSON) || !bytes.Equal(storedResult, historicalJSON) {
		return unknown()
	}
	if current.ID != q.ID || current.Owner != a.owner(1) || historical.Instance == nil || historical.Instance.ID != q.ID || historical.Instance.Owner != a.owner(1) {
		return unknown()
	}
	if originalCommand.AcceptedEgress == nil || historical.Instance.Egress.Digest != originalCommand.AcceptedEgress.Digest || egress.ValidateCaptured(current.Egress) != nil ||
		!sameQoSOverride(originalCommand.Create.QoS, current.QoS) || !sameQoSOverride(originalCommand.Create.QoS, historical.Instance.QoS) {
		return unknown()
	}

	// Cancellation and canonical expiration deny disclosure even if cleanup or
	// the original completion is still uncertain. Admission-time TTL is not a
	// canonical deadline and must not turn an uncertain start into Gone.
	expired := false
	if hasDeadline && deadline > 0 {
		expired = !a.wallTime().Before(time.Unix(0, deadline))
	}
	if bindingPhase == "cancelled" && historical.Code == "instance_cancelled" {
		return createResultResponse("accepted", "gone", historical.Code)
	}
	if cancelled || bindingPhase == "cancelled" || bindingPhase == "cancelling" || expired {
		return createResultResponse("accepted", "gone", "")
	}
	if operationPhase == "done" && historical.Code != "" && !historical.Pending && historical.CleanupConfirmed && bindingPhase == "removed" && len(bindingPorts) == 0 && !hasDeadline && !a.active[q.ID] && !a.ambiguousAdmissions[q.ID] && len(a.reservedPorts[q.ID]) == 0 && !pendingMutation {
		return createResultResponse("accepted", "failed", historical.Code)
	}
	if bindingPhase == "removed" {
		if operationPhase == "done" && historical.Code == "" && !historical.Pending {
			return createResultResponse("accepted", "gone", "")
		}
		return unknown()
	}
	if operationPhase != "done" {
		starting := operationPhase == "pending" && bindingPhase == "starting"
		queued := operationPhase == "queued" && bindingPhase == "queued" && originalCommand.Create.Async && !historical.NativeStarted
		if (starting || queued) && a.active[q.ID] && !a.ambiguousAdmissions[q.ID] && !pendingMutation && historical.Pending && historical.Code == "operation_pending" {
			return createResultResponse("accepted", "pending", "")
		}
		return createResultResponse("accepted", "unknown", "operation_pending")
	}
	if historical.Code != "" || historical.Pending || a.active[q.ID] || a.ambiguousAdmissions[q.ID] || pendingMutation || bindingPhase != "ready" {
		return unknown()
	}
	originalRequest := originalCommand.Create
	originalExpiry := boundedLease(current.CreatedAt, originalRequest.TimeoutSeconds, originalRequest.ExpiresNoLaterThan)
	validExpiry := !current.ExpiresAt.Before(originalExpiry)
	if !historical.Instance.ExpiresAt.Equal(originalExpiry) {
		return unknown()
	}
	if !hasDeadline || deadline <= 0 || current.CreatedAt.IsZero() || current.ExpiresAt.IsZero() || current.ExpiresAt.UnixNano() != deadline || !validExpiry ||
		originalRequest.TimeoutSeconds < 1 || originalRequest.TimeoutSeconds > 86400 || a.instanceExpired(current.core()) ||
		!a.matchesPortReservationLocked(q.ID, current.Ports, bindingPorts) ||
		len(current.AccessToken) < 32 || !guestproxy.MatchToken(current.AccessToken, historical.Instance.AccessToken) || current.State != "running" ||
		current.TemplateID != originalRequest.TemplateID || current.StorageBindingID != originalRequest.StorageBindingID || current.StorageMode != originalRequest.StorageMode {
		return unknown()
	}
	if !sameCreateMap(current.Metadata, originalRequest.Metadata) {
		return unknown()
	}
	for name, value := range originalRequest.EnvVars {
		if actual, ok := current.EnvVars[name]; !ok || actual != value {
			return unknown()
		}
	}
	// Authenticate original bytes before comparing current semantics. Only the
	// verified effective expiry and separately authenticated execution sample
	// may differ from the original create Ready.
	currentProjection := instanceWire(current.core())
	historicalProjection := instanceWire(historical.Instance.core())
	currentProjection.ExpiresAt = historicalProjection.ExpiresAt
	currentProjection.EnvdObservation = core.EnvdObservation{}
	historicalProjection.EnvdObservation = core.EnvdObservation{}
	if !reflect.DeepEqual(currentProjection, historicalProjection) {
		return unknown()
	}
	published := a.descriptorInstance(current.core())
	result := &createResultDTO{Acceptance: "accepted", State: "ready", Instance: &published}
	return response{CreateResult: result}
}

func sameCreateMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if other, ok := b[key]; !ok || other != value {
			return false
		}
	}
	return true
}

func validCreateResult(d createResultDTO, q CreateResultRequest) bool {
	if d.State != "ready" && d.Instance != nil {
		return false
	}
	switch d.Acceptance {
	case "unaccepted":
		return d.State == "not_accepted" && d.Instance == nil
	case "unknown":
		return d.State == "unknown" && d.Instance == nil
	case "accepted":
		switch d.State {
		case "pending", "unknown", "failed", "gone":
			return d.Instance == nil
		case "ready":
			i := d.Instance
			return d.Code == "" && i != nil && i.ID == q.ID && i.Owner.NodeID != "" && i.Owner.Incarnation != "" && i.Owner.Generation == 1 && len(i.AccessToken) >= 32 && core.ValidateGuestPortMappings(i.Ports) == nil && !i.CreatedAt.IsZero() && !i.ExpiresAt.IsZero() && i.ExpiresAt.After(i.CreatedAt) && i.State == "running"
		}
	}
	return false
}
