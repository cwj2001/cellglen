package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestCanonicalRecoveryRejectsObservationFromAnotherAcceptedExecution(t *testing.T) {
	for name, change := range map[string]func(*core.EnvdObservationOrigin){
		"subject":    func(o *core.EnvdObservationOrigin) { o.SandboxID = "another-sandbox" },
		"operation":  func(o *core.EnvdObservationOrigin) { o.OperationKey = "create:another-key" },
		"owner":      func(o *core.EnvdObservationOrigin) { o.Owner.Incarnation = "another-incarnation" },
		"generation": func(o *core.EnvdObservationOrigin) { o.Owner.Generation++ },
	} {
		t.Run(name, func(t *testing.T) {
			h := recoveryHarness(t)
			h.engine.version = "0.10.0-real-completion"
			q := h.request()
			key := "create:" + q.ID
			faultCompletion(t, h)
			_, err := h.client.Create(context.Background(), q)
			requirePending(t, err)
			clearCompletionFault(t, h)
			w, err := h.agent.readCompletion(key)
			mustOK(t, err)
			var binding []byte
			mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", q.ID).Scan(&binding))
			var accepted instanceDTO
			mustOK(t, json.Unmarshal(binding, &accepted))
			accepted.EnvdObservation = core.EnvdObservation{}
			accepted.State = "starting"
			binding, err = json.Marshal(accepted)
			mustOK(t, err)
			_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=?,phase='starting' WHERE id=?", binding, q.ID)
			mustOK(t, err)
			change(&w.Result.Instance.EnvdObservation.Origin)
			payload, err := json.Marshal(w)
			mustOK(t, err)
			foreign, err := json.Marshal(witnessEnvelope{SHA256: digestPayload(payload), Payload: payload})
			mustOK(t, err)
			path := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key))+".json")
			mustOK(t, os.WriteFile(path, foreign, 0600))
			h.stop()
			h.start()
			report, err := h.client.Reconcile(context.Background(), key)
			mustOK(t, err)
			if report.Recovered != 0 {
				t.Fatal("foreign process provenance activated accepted native execution")
			}
			_, phase, err := h.agent.journal.instance(q.ID)
			mustOK(t, err)
			var operationPhase string
			mustOK(t, h.agent.journal.db.QueryRow("SELECT phase FROM operations WHERE key=?", key).Scan(&operationPhase))
			retained, err := os.ReadFile(path)
			mustOK(t, err)
			if phase == "ready" || operationPhase != "pending" || h.engine.starts != 1 || h.agent.instanceCount != 1 || !bytes.Equal(retained, foreign) {
				t.Fatal("invalid metadata rewrote native outcome, released custody, reexecuted work or repaired original witness bytes")
			}
			mustOK(t, h.client.Remove(context.Background(), q.ID))
		})
	}
}

func TestPendingCanonicalObservationNeverSealsAcrossDeliveryAdapters(t *testing.T) {
	for _, missingWitness := range []bool{false, true} {
		t.Run(map[bool]string{false: "witness-retained", true: "witness-lost"}[missingWitness], func(t *testing.T) {
			h := portSetHarness(t, 6)
			h.engine.version = "0.10.0-pending-canonical"
			q := h.request()
			q.OperationID = q.ID
			key := "create:" + q.OperationID
			faultCompletion(t, h)
			initial, err := h.client.Create(context.Background(), q)
			requirePending(t, err)
			requireEnvdVersion(t, initial, "")
			clearCompletionFault(t, h)
			w, err := h.agent.readCompletion(key)
			mustOK(t, err)
			var beforeResult, beforeBinding []byte
			mustOK(t, h.agent.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", key).Scan(&beforeResult))
			mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", q.ID).Scan(&beforeBinding))
			var durable response
			mustOK(t, json.Unmarshal(beforeResult, &durable))
			if !durable.Pending || durable.Instance == nil || durable.Instance.EnvdObservation.IsZero() || w.Result.Instance == nil {
				t.Fatal("fixture lacks the witnessed, observed completion before DONE")
			}
			path := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key))+".json")
			beforeWitness, err := os.ReadFile(path)
			mustOK(t, err)
			if missingWitness {
				mustOK(t, os.Remove(path))
			}
			for name, service := range map[string]Service{"local": h.agent, "mtls": h.client} {
				t.Run(name, func(t *testing.T) {
					replayed, err := service.Create(context.Background(), q)
					requirePending(t, err)
					requireEnvdVersion(t, replayed, "")
					if !replayed.EnvdObservation.IsZero() || replayed.ID != q.ID || replayed.Owner != w.Owner ||
						replayed.AccessToken != w.Result.Instance.AccessToken || !slices.Equal(replayed.Ports, w.Result.Instance.Ports) ||
						!replayed.CreatedAt.Equal(w.ReadyAt) || !replayed.ExpiresAt.Equal(w.ExpiresAt) {
						t.Fatal("pending delivery changed canonical identity or disclosed an observation")
					}
					current, err := service.Instance(context.Background(), q.ID)
					requirePending(t, err)
					requireEnvdVersion(t, current, "")
				})
			}
			wire, err := h.client.call(context.Background(), command{Operation: "create", Key: key, Create: &q})
			requirePending(t, err)
			if !wire.Pending || wire.Instance == nil || !wire.Instance.EnvdObservation.IsZero() {
				t.Fatal("private RPC exposed a pending canonical observation")
			}
			deliveryError := errors.New("delivery interrupted after native completion")
			unsealed, gotError := instanceResult(w.Result, deliveryError)
			requireEnvdVersion(t, unsealed, "")
			if gotError != deliveryError || unsealed.ID != q.ID || !slices.Equal(unsealed.Ports, w.Result.Instance.Ports) {
				t.Fatal("typed delivery failure changed accepted identity or error")
			}
			var afterResult, afterBinding []byte
			var phase string
			mustOK(t, h.agent.journal.db.QueryRow("SELECT result,phase FROM operations WHERE key=?", key).Scan(&afterResult, &phase))
			mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", q.ID).Scan(&afterBinding))
			if phase != "pending" || !bytes.Equal(beforeResult, afterResult) || !bytes.Equal(beforeBinding, afterBinding) ||
				allocationRows(t, h.agent) != 3 || h.agent.instanceCount != 1 || h.engine.starts != 1 {
				t.Fatal("pending response sanitation rewrote outcome, released whole-set custody or repeated native work")
			}
			if missingWitness {
				if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("delivery repaired a lost canonical witness")
				}
			} else {
				afterWitness, err := os.ReadFile(path)
				mustOK(t, err)
				if !bytes.Equal(beforeWitness, afterWitness) {
					t.Fatal("pending delivery rewrote original witness bytes")
				}
			}
			mustOK(t, h.client.Remove(context.Background(), q.ID))
		})
	}
}

func TestExpiredReadyReplayCannotSealOrRewriteCanonicalOutcome(t *testing.T) {
	h := portSetHarness(t, 6)
	h.engine.version = "0.10.0-real-expiring-completion"
	q := h.request()
	q.OperationID, q.TimeoutSeconds = q.ID, 1
	original, err := h.client.Create(context.Background(), q)
	mustOK(t, err)
	requireEnvdVersion(t, original, h.engine.version)
	h.stop()
	// Stop the test agent's reaper so the expired binding remains inspectable.
	stopped, err := newAgent(h.cfg, h.engine, h.resources, true)
	mustOK(t, err)
	defer stopped.Close()
	stopped.expiryCancel()
	stopped.wg.Wait()
	stopped.lifeCtx = context.Background()
	key := "create:" + q.OperationID
	var beforeResult, beforeBinding []byte
	mustOK(t, stopped.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", key).Scan(&beforeResult))
	mustOK(t, stopped.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", q.ID).Scan(&beforeBinding))
	path := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key))+".json")
	beforeWitness, err := os.ReadFile(path)
	mustOK(t, err)
	if remaining := time.Until(original.ExpiresAt); remaining > 0 {
		time.Sleep(remaining + time.Millisecond)
	}
	stopped.mu.Lock()
	applicable := stopped.applicableObservation(instanceWire(original))
	stopped.mu.Unlock()
	if applicable {
		t.Fatal("expired canonical lease remained eligible for an observation seal")
	}
	replayed, err := stopped.Create(context.Background(), q)
	mustOK(t, err)
	requireEnvdVersion(t, replayed, "")
	if replayed.ID != original.ID || replayed.Owner != original.Owner || replayed.AccessToken != original.AccessToken ||
		!sameTestPorts(replayed, original) || !replayed.CreatedAt.Equal(original.CreatedAt) || !replayed.ExpiresAt.Equal(original.ExpiresAt) {
		t.Fatal("metadata expiry changed historical native success, identity or canonical lifetime")
	}
	var afterResult, afterBinding []byte
	var operationPhase, bindingPhase string
	mustOK(t, stopped.journal.db.QueryRow("SELECT result,phase FROM operations WHERE key=?", key).Scan(&afterResult, &operationPhase))
	mustOK(t, stopped.journal.db.QueryRow("SELECT payload,phase FROM bindings WHERE id=?", q.ID).Scan(&afterBinding, &bindingPhase))
	afterWitness, err := os.ReadFile(path)
	mustOK(t, err)
	if operationPhase != "done" || bindingPhase != "ready" || !bytes.Equal(beforeResult, afterResult) ||
		!bytes.Equal(beforeBinding, afterBinding) || !bytes.Equal(beforeWitness, afterWitness) ||
		allocationRows(t, stopped) != 3 || stopped.instanceCount != 1 || h.engine.starts != 1 {
		t.Fatal("expired response projection rewrote original authority, released custody or repeated Native")
	}
	mustOK(t, stopped.Remove(context.Background(), q.ID))
}
