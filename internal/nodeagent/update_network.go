package nodeagent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
)

type networkUpdateEngine interface {
	UpdateNetwork(context.Context, core.Instance, egress.Captured, worker.BrokerInitData) (int, firecracker.NetworkReceipt, error)
}

func validUpdateNetworkRequest(q UpdateNetworkRequest) bool {
	if !identifier.MatchString(q.ID) || len(q.OperationID) == 0 || len(q.OperationID) > 200 {
		return false
	}
	for _, c := range q.OperationID {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_.:-", c)) {
			return false
		}
	}
	if len(q.Egress.Infrastructure) > 0 || len(q.DynamicCredentials) > egressbroker.MaxDynamicRoutes {
		return false
	}
	return true
}

// executeUpdateNetwork stages the replacement before any native egress change.
// After a native change, the existing integrity path handles uncertain failures.
// DynamicCredentials stay out of SQLite intents, operations, bindings, and
// logs, and are wiped from RAM on exit/retirement.
func (a *Agent) executeUpdateNetwork(ctx context.Context, q command) (result response) {
	if q.UpdateNetwork == nil {
		return refused("invalid_request")
	}
	var op *fencedOp
	defer func() {
		if op != nil {
			a.finishFencedOp(q.ID, op)
		}
	}()
	rawCreds := q.UpdateNetwork.DynamicCredentials
	defer egressbroker.ClearDynamicRoutes(rawCreds)

	validatedDyn, err := egressbroker.ValidateDynamicRoutes(rawCreds)
	if err != nil {
		return refused("invalid_request")
	}
	defer egressbroker.ClearDynamicRoutes(validatedDyn)

	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return refused("closed")
	}
	i, phase, payload, err := a.journal.instanceWithPayload(ctx, q.ID)
	if err != nil {
		a.mu.Unlock()
		if errors.Is(err, sql.ErrNoRows) {
			return refused("not_found")
		}
		return pending()
	}
	if i.Owner.Generation == 0 || i.Owner != a.owner(i.Owner.Generation) {
		a.mu.Unlock()
		return refused("owner_mismatch")
	}
	if bindingTerminal(phase) || phase == "removing" || phase == "cancelling" {
		code, failed, err := a.terminalFailureRefusalCode(ctx, a.journal.reader(), i.ID, phase, i, payload)
		a.mu.Unlock()
		if err != nil {
			return pending()
		}
		if failed {
			return refused(code)
		}
		return refused("not_found")
	}
	if a.instanceExpired(i) {
		a.mu.Unlock()
		return refused("expired")
	}
	if a.custodyUnknown[i.ID] || a.egressIntegrityFencedLocked(i.ID) {
		a.mu.Unlock()
		return refused("egress_not_permitted")
	}
	if a.active[i.ID] {
		a.mu.Unlock()
		return pending()
	}
	if phase != "ready" {
		a.mu.Unlock()
		return refused("invalid_state")
	}
	engine, ok := a.engine.(networkUpdateEngine)
	if !ok {
		a.mu.Unlock()
		return refused("network_update_unsupported")
	}
	ctx, op = a.beginFencedOpLocked(ctx, i.ID)
	if op == nil {
		a.mu.Unlock()
		return refused(AdmissionFenceNodeFenced)
	}
	storage := a.storageBindings[i.StorageBindingID]
	helper := a.cfg.Worker.Helper
	hadBrokerBefore := i.Egress.HasBroker()
	a.mu.Unlock()

	captured, policyErr := a.resolveEgress(ctx, i.ID, q.UpdateNetwork.Egress, i.StorageMode, storage)
	if policyErr != nil {
		return refused("egress_not_permitted")
	}
	if len(validatedDyn) > 0 {
		var hostErr error
		captured, hostErr = egress.WithBrokerHosts(captured, egressbroker.DynamicRouteHosts(validatedDyn))
		if hostErr != nil {
			return refused("egress_not_permitted")
		}
		if a.checkEgressRestore(ctx, i.ID, captured, i.StorageMode, storage) != nil {
			return refused("egress_not_permitted")
		}
	}
	captured, admission, policyErr := a.admitBrokerRoutes(captured, nil)
	if policyErr != nil {
		return refused("egress_not_permitted")
	}
	if _, err := admissionBrokerSessionProjection(captured.CredentialRouteGrants, admission, validatedDyn); err != nil {
		return refused("egress_not_permitted")
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	if err := a.waitBrokerCAPush(runCtx, i.ID); err != nil {
		return refused("execution_failed")
	}

	// Stage any replacement broker session WITHOUT mutating or closing the
	// currently active session so failures never destroy live static CAs or
	// per-sandbox cg_ph_ placeholders.
	var staged *sandboxBrokerSession
	var brokerInit worker.BrokerInitData
	if captured.HasBroker() {
		var sessErr error
		staged, sessErr = a.stageSandboxBrokerSession(i.ID, captured, admission, validatedDyn)
		if sessErr != nil {
			return refused("egress_not_permitted")
		}
		defer func() { a.abortSandboxBrokerSession(i.ID, staged) }()
		brokerInit = worker.BrokerInitData{CAPEM: staged.ca.CertPEMString(), EnvVars: maps.Clone(staged.envVars)}
	}

	if runCtx.Err() != nil || a.selfFenced.Load() {
		return refused("execution_failed")
	}
	slot, receipt, err := engine.UpdateNetwork(runCtx, i, captured, brokerInit)
	defer func() {
		// A fence can also cross a late helper or listener return. Never
		// report confirmed cleanup for an operation which reached native I/O.
		if a.selfFenced.Load() {
			if receipt.Birth != "" {
				a.DetachEgressAudit(slot, receipt.Birth)
			}
			a.retireSandboxBrokerSession(i.ID)
			result = pending()
		}
	}()
	if err != nil {
		integrityFailure := errors.Is(err, firecracker.ErrNetworkIntegrity)
		var immutable *worker.ImmutableNetworkModeError
		if !integrityFailure && errors.As(err, &immutable) {
			return refused("immutable_network_mode")
		}
		slog.Warn("update_network engine failed", "sandbox_id", i.ID, "error", err)
		out := response{Code: "execution_failed", Pending: true, NativeStarted: true}
		if integrityFailure {
			a.mu.Lock()
			_ = a.fenceEgressIntegrityLocked(i.ID)
			a.mu.Unlock()
			return out
		}
		var cleanup interface{ CleanupComplete() bool }
		if errors.As(err, &cleanup) {
			out.CleanupConfirmed = cleanup.CleanupComplete()
			out.Pending = !out.CleanupConfirmed
		}
		var started interface{ NativeStarted() bool }
		if errors.As(err, &started) {
			out.NativeStarted = started.NativeStarted()
		}
		return out
	}

	// The operation remains active through publication, not just through
	// COMMIT. No listener may observe the new receipt with the old session.
	i.Egress = captured
	a.mu.Lock()
	if a.closed || a.selfFenced.Load() || a.persistNetworkUpdateLocked(runCtx, i, slot, receipt) != nil || a.selfFenced.Load() {
		a.mu.Unlock()
		return pending()
	}
	a.commitSandboxBrokerSession(i.ID, staged)
	staged = nil // The live session now owns these resources.
	desc := a.descriptorInstance(i)
	a.mu.Unlock()

	var listenerErr error
	var listenerStage string
	if slot >= 1 && slot <= 32767 && receipt.Validate() == nil {
		needDNS := len(captured.Domains) > 0 || captured.HasBroker()
		if needDNS {
			if lerr := a.attachEgressDNS(runCtx, helper, i.ID, slot, receipt); lerr != nil {
				listenerErr = lerr
				listenerStage = "dns"
			}
		} else {
			a.detachEgressDNS(slot, receipt.Birth)
		}
		if a.selfFenced.Load() {
			return pending()
		}
		if captured.HasBroker() {
			if hadBrokerBefore {
				a.dropEgressBrokerConnections(slot, receipt)
			}
			if lerr := a.attachEgressBroker(runCtx, i.ID, slot, receipt); lerr != nil && listenerErr == nil {
				listenerErr = lerr
				listenerStage = "broker"
			}
		} else {
			a.detachEgressBroker(slot, receipt.Birth)
		}
		if a.selfFenced.Load() {
			return pending()
		}
		// A prior listener availability failure must not mask an integrity fence.
		if lerr := a.reattachEgressAudit(runCtx, helper, i.ID, slot, receipt); lerr != nil && (listenerErr == nil || errors.Is(lerr, firecracker.ErrNetworkIntegrity)) {
			listenerErr = lerr
			listenerStage = "audit"
		}
	}

	if listenerErr != nil {
		slog.Warn("update_network listener failed", "sandbox_id", i.ID, "stage", listenerStage, "error", listenerErr)
		if errors.Is(listenerErr, firecracker.ErrNetworkIntegrity) {
			a.mu.Lock()
			_ = a.fenceEgressIntegrityLocked(i.ID)
			a.mu.Unlock()
		}
		return response{Code: "execution_failed", Pending: true, NativeStarted: true}
	}
	return response{Owner: i.Owner, Instance: &desc}
}

// Caller holds a.mu. Cancellation also interrupts waiting for the writer.
func (a *Agent) persistNetworkUpdateLocked(ctx context.Context, i core.Instance, slot int, receipt firecracker.NetworkReceipt) error {
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	raw, err := json.Marshal(instanceWire(i))
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE bindings SET payload=? WHERE id=? AND kind='instance'", raw, i.ID); err != nil {
		return err
	}
	if slot >= 1 && slot <= 32767 && receipt.Validate() == nil {
		binding, err := json.Marshal(egressSlotBinding{Version: 1, SandboxID: i.ID, Owner: i.Owner, Receipt: receipt})
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO authority(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", "egressSlot:"+strconv.Itoa(slot), binding); err != nil {
			return err
		}
	}
	if a.selfFenced.Load() {
		return context.Canceled
	}
	return tx.Commit()
}
