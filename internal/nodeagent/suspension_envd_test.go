package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

func suspensionEnvdRequest(t *testing.T, h *harness) CreateRequest {
	t.Helper()
	q := h.request()
	q.OperationID = "ci1-" + strings.Repeat("b", 64)
	var err error
	q.ID, err = core.ExecutionIDForOperation(h.agent.routeTag, false, q.OperationID)
	mustOK(t, err)
	return q
}

func requireSuspensionEnvdReady(t *testing.T, service Service, q CreateRequest, original core.Instance, version string) {
	t.Helper()
	ctx := context.Background()
	current, err := service.Instance(ctx, original.ID)
	mustOK(t, err)
	sameSuspensionIdentity(t, original, current, "running")
	requireEnvdVersion(t, current, version)
	page, err := service.Instances(ctx, CatalogRequest{Limit: 1})
	mustOK(t, err)
	if len(page.Items) != 1 || page.Items[0].ID != original.ID {
		t.Fatal("resume disappeared from the current catalog")
	}
	requireEnvdVersion(t, page.Items[0], version)
	outcome, err := service.CreateResult(ctx, CreateResultRequest{ID: q.ID, OperationID: q.OperationID, Expected: &q})
	mustOK(t, err)
	if outcome.Acceptance != "accepted" || outcome.State != "ready" || outcome.Instance == nil {
		t.Fatalf("optional resume metadata changed original create Ready: %s/%s", outcome.Acceptance, outcome.State)
	}
	sameSuspensionIdentity(t, original, *outcome.Instance, "running")
	requireEnvdVersion(t, *outcome.Instance, version)
}

func TestSuspensionEnvdVersionFollowsCurrentResumeWithoutChangingCreateReady(t *testing.T) {
	for _, level := range []string{"resident", "hibernate"} {
		for _, destinationVersion := range []string{"v01.2.3-destination+Build.7", "", "invalid-version"} {
			t.Run(level+"/"+destinationVersion, func(t *testing.T) {
				suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, service Service, _ bool) {
					ctx := context.Background()
					e.version, e.restoreVersion = "0.10.0-source", destinationVersion
					q := suspensionEnvdRequest(t, h)
					original, err := service.Create(ctx, q)
					mustOK(t, err)
					requireEnvdVersion(t, original, e.version)
					createKey := "create:" + q.OperationID
					var createResult []byte
					mustOK(t, h.agent.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", createKey).Scan(&createResult))
					createWitness, err := h.agent.readCompletionData(createKey)
					mustOK(t, err)
					extension := service.(SuspensionService)
					suspended, err := extension.Suspend(ctx, original.ID, level, "sleep")
					mustOK(t, err)
					var forkBefore []byte
					var snapshotID string
					if level == "hibernate" {
						if !suspended.EnvdObservation.IsZero() {
							t.Fatal("hibernated execution advertised the captured health observation")
						}
						r, err := h.agent.suspension(original.ID)
						mustOK(t, err)
						snapshotID = r.SnapshotID
						mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", snapshotID).Scan(&forkBefore))
						var fork forkDTO
						mustOK(t, json.Unmarshal(forkBefore, &fork))
						if fork.EnvdObservation != original.EnvdObservation {
							t.Fatal("hibernation erased the historical capture observation")
						}
					}
					resumed, err := extension.Resume(ctx, original.ID, "wake")
					mustOK(t, err)
					sameSuspensionIdentity(t, original, resumed, "running")
					expected := destinationVersion
					if !core.ValidEnvdVersion(expected) {
						expected = ""
					}
					requireEnvdVersion(t, resumed, expected)
					resumeKey := "resume:" + original.ID + ":wake"
					if expected != "" && resumed.EnvdObservation.Origin != (core.EnvdObservationOrigin{Owner: original.Owner, SandboxID: original.ID, OperationKey: resumeKey}) {
						t.Fatal("resume retained create provenance instead of its accepted resume key")
					}
					var recordRaw []byte
					mustOK(t, h.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", "suspension:"+original.ID).Scan(&recordRaw))
					if expected == "" && bytes.Contains(recordRaw, []byte(`"envdObservation"`)) {
						t.Fatal("unknown resume version was persisted as an explicit observation")
					}
					proofs := e.runningProofs
					requireSuspensionEnvdReady(t, service, q, original, expected)
					e.restoreVersion = "9.9.9-must-not-backfill"
					replayed, err := extension.Resume(ctx, original.ID, "wake")
					mustOK(t, err)
					requireEnvdVersion(t, replayed, expected)
					if e.runningProofs != proofs || e.starts != 1 || e.pauseCalls != 1 ||
						level == "resident" && (e.resumes != 1 || e.restores != 0 || e.captures != 0) ||
						level == "hibernate" && (e.resumes != 0 || e.restores != 1 || e.captures != 1) {
						t.Fatal("optional metadata reads or duplicate delivery replayed native work/proof")
					}
					var retainedResult []byte
					mustOK(t, h.agent.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", createKey).Scan(&retainedResult))
					retainedWitness, err := h.agent.readCompletionData(createKey)
					mustOK(t, err)
					if !bytes.Equal(createResult, retainedResult) || !bytes.Equal(createWitness, retainedWitness) {
						t.Fatal("resume rewrote original create DONE or immutable completion witness")
					}
					if snapshotID != "" {
						var forkAfter []byte
						mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", snapshotID).Scan(&forkAfter))
						if !bytes.Equal(forkBefore, forkAfter) {
							t.Fatal("resume rewrote the captured historical process observation")
						}
					}
					mustOK(t, service.Remove(ctx, original.ID))
				})
			})
		}
	}
}

func TestSuspensionEnvdRunningWitnessRecoveryPreservesPublishedFact(t *testing.T) {
	for _, boundary := range []string{"running-stage", "done"} {
		for _, version := range []string{"0.11.0-published", ""} {
			t.Run(boundary+"/"+version, func(t *testing.T) {
				suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, service Service, local bool) {
					ctx := context.Background()
					e.version, e.restoreVersion = "0.10.0-captured", version
					q := suspensionEnvdRequest(t, h)
					original, err := service.Create(ctx, q)
					mustOK(t, err)
					_, err = service.(SuspensionService).Suspend(ctx, original.ID, "hibernate", "sleep")
					mustOK(t, err)
					if boundary == "done" {
						faultCompletion(t, h)
					} else {
						_, err = h.agent.journal.db.Exec("CREATE TRIGGER suspension_running_fault BEFORE UPDATE ON authority WHEN NEW.key GLOB 'suspension:*' AND json_extract(CAST(NEW.value AS TEXT),'$.stage')='running' BEGIN SELECT RAISE(FAIL,'running stage projection failure'); END")
						mustOK(t, err)
					}
					unknown, err := service.(SuspensionService).Resume(ctx, original.ID, "wake")
					requirePending(t, err)
					requireEnvdVersion(t, unknown, "")
					key := "resume:" + original.ID + ":wake"
					witnessPath := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key+":running"))+".suspension.json")
					published, err := os.ReadFile(witnessPath)
					mustOK(t, err)
					if boundary == "done" {
						clearCompletionFault(t, h)
					} else {
						_, err = h.agent.journal.db.Exec("DROP TRIGGER suspension_running_fault")
						mustOK(t, err)
					}
					e.restoreVersion = "9.9.9-readiness-only"
					h.stop()
					service = startSuspensionHarness(t, h, e, local)
					requireSuspensionEnvdReady(t, service, q, original, version)
					after, err := os.ReadFile(witnessPath)
					mustOK(t, err)
					if !bytes.Equal(published, after) || e.starts != 1 || e.captures != 1 || e.restores != 1 || e.resumes != 0 {
						t.Fatal("running-stage recovery rewrote publication, backfilled metadata, or replayed native work")
					}
					mustOK(t, service.Remove(ctx, original.ID))
				})
			})
		}
	}
}

func TestSuspensionEnvdDescriptorRequiresFreshCycleWitnessDoneAndWholeBinding(t *testing.T) {
	for _, mutation := range []string{"missing-witness", "corrupt-witness", "foreign-witness", "record-cycle", "record-observation", "result-observation", "result-body", "intent-bytes", "binding-observation", "stale-create-observation", "binding-ports", "reserved-ports", "deadline", "metadata"} {
		t.Run(mutation, func(t *testing.T) {
			suspensionServices(t, func(t *testing.T, h *harness, e *suspensionStateEngine, service Service, _ bool) {
				ctx := context.Background()
				e.version, e.restoreVersion = "0.10.0-created", "0.11.0-resumed"
				q := suspensionEnvdRequest(t, h)
				original, err := service.Create(ctx, q)
				mustOK(t, err)
				_, err = service.(SuspensionService).Suspend(ctx, original.ID, "resident", "sleep")
				mustOK(t, err)
				resumed, err := service.(SuspensionService).Resume(ctx, original.ID, "wake")
				mustOK(t, err)
				requireEnvdVersion(t, resumed, e.restoreVersion)
				key := "resume:" + original.ID + ":wake"
				witnessPath := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key+":running"))+".suspension.json")
				var binding, result, intent, record []byte
				mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", original.ID).Scan(&binding))
				mustOK(t, h.agent.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", key).Scan(&result))
				mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM intents WHERE key=?", key).Scan(&intent))
				mustOK(t, h.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", "suspension:"+original.ID).Scan(&record))
				originalRecord := bytes.Clone(record)
				var changed instanceDTO
				mustOK(t, json.Unmarshal(binding, &changed))
				ready := true
				switch mutation {
				case "missing-witness":
					mustOK(t, os.Remove(witnessPath))
				case "corrupt-witness":
					mustOK(t, os.WriteFile(witnessPath, []byte(`{"sha256":"wrong","payload":{}}`), 0600))
				case "foreign-witness":
					r, err := h.agent.readSuspensionStage(key, "running")
					mustOK(t, err)
					r.EnvdObservation.Version = "9.9.9-foreign"
					payload, err := json.Marshal(r)
					mustOK(t, err)
					data, err := json.Marshal(witnessEnvelope{SHA256: digestPayload(payload), Payload: payload})
					mustOK(t, err)
					mustOK(t, os.WriteFile(witnessPath, data, 0600))
				case "record-cycle", "record-observation":
					var r suspensionRecord
					mustOK(t, json.Unmarshal(record, &r))
					if mutation == "record-cycle" {
						r.Key = "resume:" + original.ID + ":foreign"
					} else {
						r.EnvdObservation.Version = "9.9.9-foreign"
					}
					record, err = json.Marshal(r)
					mustOK(t, err)
					_, err = h.agent.journal.db.Exec("UPDATE authority SET value=? WHERE key=?", record, "suspension:"+original.ID)
					mustOK(t, err)
				case "result-observation", "result-body":
					var done response
					mustOK(t, json.Unmarshal(result, &done))
					if mutation == "result-observation" {
						done.Instance.EnvdObservation.Version = "9.9.9-foreign"
					} else {
						done.NativeStarted = true
					}
					result, err = json.Marshal(done)
					mustOK(t, err)
					_, err = h.agent.journal.db.Exec("UPDATE operations SET result=? WHERE key=?", result, key)
					mustOK(t, err)
				case "intent-bytes":
					_, err = h.agent.journal.db.Exec("UPDATE intents SET payload=? WHERE key=?", append(intent, ' '), key)
					mustOK(t, err)
				case "binding-observation":
					changed.EnvdObservation.Version = "9.9.9-unproved"
				case "stale-create-observation":
					changed.EnvdObservation = original.EnvdObservation
				case "binding-ports":
					_, err = h.agent.journal.db.Exec("UPDATE binding_ports SET host_port=host_port+1 WHERE id=?", original.ID)
					mustOK(t, err)
					ready = false
				case "reserved-ports":
					h.agent.mu.Lock()
					h.agent.reservedPorts[original.ID] = nil
					h.agent.mu.Unlock()
					ready = false
				case "deadline":
					_, err = h.agent.journal.db.Exec("UPDATE deadlines SET expires=expires+1 WHERE id=?", original.ID)
					mustOK(t, err)
					ready = false
				case "metadata":
					changed.Metadata = map[string]string{"source": "tampered"}
					ready = false
				}
				if mutation == "binding-observation" || mutation == "stale-create-observation" || mutation == "metadata" {
					binding, err = json.Marshal(changed)
					mustOK(t, err)
					_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", binding, original.ID)
					mustOK(t, err)
				}
				proofs := e.runningProofs
				current, err := service.Instance(ctx, original.ID)
				mustOK(t, err)
				requireEnvdVersion(t, current, "")
				if current.State != "running" {
					t.Fatal("optional observation refusal changed readiness")
				}
				page, err := service.Instances(ctx, CatalogRequest{Limit: 1})
				mustOK(t, err)
				if len(page.Items) != 1 {
					t.Fatal("optional observation refusal removed the live catalog binding")
				}
				requireEnvdVersion(t, page.Items[0], "")
				outcome, err := service.CreateResult(ctx, CreateResultRequest{ID: q.ID, OperationID: q.OperationID, Expected: &q})
				mustOK(t, err)
				if ready {
					if outcome.State != "ready" || outcome.Instance == nil {
						t.Fatal("untrusted optional observation rejected original create Ready")
					}
					requireEnvdVersion(t, *outcome.Instance, "")
				} else if outcome.State == "ready" || outcome.Instance != nil {
					t.Fatal("nonoptional binding corruption was excluded from original create comparison")
				}
				var retained []byte
				mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", original.ID).Scan(&retained))
				if !bytes.Equal(retained, binding) || e.runningProofs != proofs || e.starts != 1 || e.resumes != 1 || e.captures != 0 || e.restores != 0 {
					t.Fatal("descriptor refusal rewrote authority or entered the suspension native seam")
				}
				// Restore only deliberately corrupted test custody before normal deletion.
				if mutation == "reserved-ports" {
					h.agent.mu.Lock()
					h.agent.reservedPorts[original.ID] = original.Ports
					h.agent.mu.Unlock()
				}
				if mutation == "record-cycle" {
					// The injected key disagrees with its retained observation
					// origin, so strict destructive cleanup correctly refuses it.
					// Retire only this test's fault after public refusal and
					// immutability assertions; never repair authority in production.
					var retainedRecord []byte
					mustOK(t, h.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", "suspension:"+original.ID).Scan(&retainedRecord))
					if !bytes.Equal(retainedRecord, record) {
						t.Fatal("descriptor refusal rewrote the deliberately corrupted cycle authority")
					}
					_, err = h.agent.journal.db.Exec("UPDATE authority SET value=? WHERE key=?", originalRecord, "suspension:"+original.ID)
					mustOK(t, err)
				}
				mustOK(t, service.Remove(ctx, original.ID))
			})
		})
	}
}
