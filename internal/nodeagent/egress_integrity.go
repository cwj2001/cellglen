package nodeagent

import (
	"errors"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

const egressIntegrityUnknownPhase = "egress-integrity-unknown"

// Called before observer registration/recovery. Independent custody survives
// settlement writers changing binding phase, payload or completion witnesses.
func (a *Agent) loadEgressIntegrityFences() error {
	rows, err := a.journal.db.Query("SELECT id FROM integrity_fences")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		a.egressAudit.integrity[id] = true
	}
	return rows.Err()
}

func (a *Agent) egressIntegrityFenced(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.egressIntegrityFencedLocked(id)
}

// a.mu is held by callers that check fencing alongside other agent state.
func (a *Agent) egressIntegrityFencedLocked(id string) bool {
	return a.egressAudit.fenced(id)
}

func (r *egressAuditRuntime) fenced(id string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	fenced := r.integrity[id]
	r.mu.Unlock()
	return fenced
}

// Fence publication is transactional and independent of lifecycle phase. The
// memory fence still fails closed if the durable journal write is unavailable.
func (a *Agent) fenceEgressIntegrityLocked(id string) error {
	_, phase, err := a.journal.instance(id)
	if err != nil || bindingTerminal(phase) {
		return err
	}
	a.egressAudit.mu.Lock()
	a.egressAudit.integrity[id] = true
	a.egressAudit.mu.Unlock()
	a.invalidateDataStreamsLocked(id)
	a.retireEgressBrokerBindingLocked(id)
	a.retireEgressDNSBindingLocked(id)
	tx, err := a.journal.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("INSERT INTO integrity_fences(id,reason_code) VALUES(?,'egress_integrity_unproven') ON CONFLICT(id) DO NOTHING", id); err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE bindings SET phase=? WHERE kind='instance' AND id=? AND phase NOT IN ('removed','cancelled')", egressIntegrityUnknownPhase, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (a *Agent) recordAuditAttachmentFailure(id string, slot int, birth string, failure error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, phase, err := a.journal.instance(id)
	if err != nil || bindingTerminal(phase) {
		return
	}
	a.egressAudit.mu.Lock()
	a.egressAudit.degraded[id] = egressAuditProblem{slot: slot, birth: birth}
	a.egressAudit.mu.Unlock()
	if errors.Is(failure, firecracker.ErrNetworkIntegrity) {
		_ = a.fenceEgressIntegrityLocked(id)
	}
}

// A memory fence also protects the interval before/without a successful UNKNOWN
// journal write. Read-only management and exact-ID deletion are not blocked.
func (a *Agent) integrityExecutionFence(q command) (response, bool) {
	id := ""
	switch q.Operation {
	case "create", "restore", "checkpointRestore":
		if q.Create != nil {
			id = q.Create.ID
		}
	case "capture", "refresh", "pause", "resume", "lifetimeSet", "updateNetwork":
		id = q.ID
	default:
		if hibernateSuspensionOperation(q.Operation) {
			id = q.ID
		}
	}
	if id == "" {
		return response{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.egressIntegrityFencedLocked(id) {
		return response{}, false
	}
	out := pending()
	out.Code = "egress_integrity_unproven"
	if instance, _, err := a.journal.instance(id); err == nil {
		instance.State = "unknown"
		instance.EnvdObservation = core.EnvdObservation{}
		dto := instanceWire(instance)
		out.Instance = &dto
	}
	return out, true
}

// Called with a.mu held once binding retirement is durable. Do not retain a
// separate retired-ID cache: stream completion checks live journal ownership.
func (a *Agent) retireEgressAuditBindingLocked(id string) {
	a.retireEgressBrokerBindingLocked(id)
	a.retireEgressDNSBindingLocked(id)
	if a.egressAudit == nil {
		return
	}
	r := a.egressAudit
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.degraded, id)
	delete(r.integrity, id)
	for birth, stream := range r.streams {
		if stream.id == id {
			stream.stopping = true
			stream.cancel()
			delete(r.streams, birth)
		}
	}
}

func (a *Agent) finishEgressAuditStream(stream *egressAuditStream, failure error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.egressAudit
	r.mu.Lock()
	if r.streams[stream.birth] != stream {
		r.mu.Unlock()
		return
	}
	delete(r.streams, stream.birth)
	_, phase, err := a.journal.instance(stream.id)
	live := err == nil && !bindingTerminal(phase)
	if stream.stopping || stream.life.Err() != nil || a.closed || !live {
		if !live {
			delete(r.degraded, stream.id)
			delete(r.integrity, stream.id)
		}
		r.mu.Unlock()
		return
	}
	r.degraded[stream.id] = egressAuditProblem{slot: stream.slot, birth: stream.birth}
	r.mu.Unlock()
	if errors.Is(failure, firecracker.ErrNetworkIntegrity) {
		_ = a.fenceEgressIntegrityLocked(stream.id)
	}
}
