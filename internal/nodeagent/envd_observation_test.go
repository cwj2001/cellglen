package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

func requireEnvdVersion(t *testing.T, i core.Instance, expected string) {
	t.Helper()
	actual, known := i.EnvdVersion()
	if actual != expected || known != (expected != "") {
		t.Fatalf("version=%q known=%v, expected %q", actual, known, expected)
	}
}

func TestEnvdObservationFollowsAcceptedOperationAcrossLocalAndMTLS(t *testing.T) {
	for _, version := range []string{"v01.2.3-rotation.local+Build.7", "", "not-a-version", strings.Repeat("1", 257)} {
		t.Run(version[:min(len(version), 32)], func(t *testing.T) {
			testServices(t, func(t *testing.T, h *harness, service Service) {
				ctx := context.Background()
				h.engine.version = version
				q := h.request()
				q.OperationID = "ci1-" + strings.Repeat("a", 64)
				var err error
				q.ID, err = core.ExecutionIDForOperation(h.agent.routeTag, false, q.OperationID)
				mustOK(t, err)
				created, err := service.Create(ctx, q)
				mustOK(t, err)
				expected := version
				if !core.ValidEnvdVersion(expected) {
					expected = ""
				}
				requireEnvdVersion(t, created, expected)
				if expected != "" && created.EnvdObservation.Origin != (core.EnvdObservationOrigin{Owner: created.Owner, SandboxID: q.ID, OperationKey: "create:" + q.OperationID}) {
					t.Fatal("guest metadata was not bound to the actual accepted operation")
				}
				var result []byte
				mustOK(t, h.agent.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", "create:"+q.OperationID).Scan(&result))
				if expected == "" && bytes.Contains(result, []byte(`"envdObservation"`)) {
					t.Fatal("unknown version was serialized as an explicit private fact")
				}
				h.engine.version = "9.9.9-must-not-backfill"
				duplicate, err := service.Create(ctx, q)
				mustOK(t, err)
				requireEnvdVersion(t, duplicate, expected)
				current, err := service.Instance(ctx, q.ID)
				mustOK(t, err)
				requireEnvdVersion(t, current, expected)
				page, err := service.Instances(ctx, CatalogRequest{Limit: 1})
				mustOK(t, err)
				if len(page.Items) != 1 {
					t.Fatal("accepted execution disappeared from catalog")
				}
				requireEnvdVersion(t, page.Items[0], expected)
				outcome, err := service.CreateResult(ctx, CreateResultRequest{ID: q.ID, OperationID: q.OperationID, Expected: &q})
				mustOK(t, err)
				if outcome.Acceptance != "accepted" || outcome.State != "ready" || outcome.Instance == nil {
					t.Fatal("optional metadata changed authoritative execution success")
				}
				requireEnvdVersion(t, *outcome.Instance, expected)
				if h.engine.starts != 1 || h.agent.instanceCount != 1 || duplicate.AccessToken != created.AccessToken || !duplicate.ExpiresAt.Equal(created.ExpiresAt) {
					t.Fatal("metadata processing replayed native work or changed identity, lease or custody")
				}
				mustOK(t, service.Remove(ctx, q.ID))
			})
		})
	}
}

func TestEnvdObservationWrongOriginCannotAuthorizeDescriptor(t *testing.T) {
	for name, change := range map[string]func(*core.EnvdObservation){
		"operation":   func(o *core.EnvdObservation) { o.Origin.OperationKey = "create:another-operation" },
		"node":        func(o *core.EnvdObservation) { o.Origin.Owner.NodeID = "another-node" },
		"incarnation": func(o *core.EnvdObservation) { o.Origin.Owner.Incarnation = "replacement" },
		"generation":  func(o *core.EnvdObservation) { o.Origin.Owner.Generation++ },
	} {
		t.Run(name, func(t *testing.T) {
			testServices(t, func(t *testing.T, h *harness, service Service) {
				h.engine.version = "0.10.0-observed"
				q := h.request()
				created, err := service.Create(context.Background(), q)
				mustOK(t, err)
				dto := instanceWire(created)
				change(&dto.EnvdObservation)
				raw, err := json.Marshal(dto)
				mustOK(t, err)
				_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", raw, q.ID)
				mustOK(t, err)
				current, err := service.Instance(context.Background(), q.ID)
				mustOK(t, err)
				requireEnvdVersion(t, current, "")
				page, err := service.Instances(context.Background(), CatalogRequest{})
				mustOK(t, err)
				if len(page.Items) != 1 {
					t.Fatal("unproved metadata erased accepted execution")
				}
				requireEnvdVersion(t, page.Items[0], "")
				var retained []byte
				mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", q.ID).Scan(&retained))
				if !bytes.Equal(retained, raw) || h.engine.starts != 1 || h.agent.instanceCount != 1 {
					t.Fatal("descriptor refusal rewrote audit evidence or freed/reexecuted native custody")
				}
				mustOK(t, service.Remove(context.Background(), q.ID))
			})
		})
	}
}

func TestEnvdObservationCatalogRequiresCurrentBindingAndExactCompletion(t *testing.T) {
	for _, mutation := range []string{"metadata", "state", "ports", "completion-bytes", "noncanonical-witness", "missing-witness", "duplicate-witness-result", "unknown-result-header", "case-equivalent-witness-result", "noncanonical-instance-order", "intent-bytes", "operation-phase", "witness-custody", "reserved-ports"} {
		t.Run(mutation, func(t *testing.T) {
			testServices(t, func(t *testing.T, h *harness, service Service) {
				h.engine.version = "0.10.0-observed"
				q := h.request()
				created, err := service.Create(context.Background(), q)
				mustOK(t, err)
				requireEnvdVersion(t, created, "0.10.0-observed")
				before, err := service.Instance(context.Background(), q.ID)
				mustOK(t, err)
				requireEnvdVersion(t, before, "0.10.0-observed")
				var reservedPorts []core.PortMapping
				var binding, result []byte
				key := created.EnvdObservation.Origin.OperationKey
				path := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key))+".json")
				mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", q.ID).Scan(&binding))
				mustOK(t, h.agent.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", key).Scan(&result))
				witnessMutation := mutation == "noncanonical-witness" || mutation == "missing-witness" || mutation == "duplicate-witness-result" || mutation == "unknown-result-header" || mutation == "case-equivalent-witness-result" || mutation == "noncanonical-instance-order" || mutation == "witness-custody"
				if witnessMutation {
					if mutation == "missing-witness" {
						mustOK(t, os.Remove(path))
					} else if mutation == "witness-custody" {
						mustOK(t, os.Chmod(path, 0644))
					} else if mutation == "duplicate-witness-result" || mutation == "case-equivalent-witness-result" {
						raw, readErr := os.ReadFile(path)
						mustOK(t, readErr)
						var envelope witnessEnvelope
						mustOK(t, json.Unmarshal(raw, &envelope))
						// The last result is valid canonical DONE evidence, but
						// the first duplicate has an unsupported private codec.
						first := []byte(`{"result":{"format":4},`)
						if mutation == "case-equivalent-witness-result" {
							first = []byte(`{"Result":{"format":4},`)
						}
						envelope.Payload = append(first, envelope.Payload[1:]...)
						envelope.SHA256 = digestPayload(envelope.Payload)
						raw, err = json.Marshal(envelope)
						mustOK(t, err)
						mustOK(t, os.WriteFile(path, raw, 0600))
					} else {
						// Both copies agree and the envelope checksum is valid,
						// but the result must still pass the strict header codec
						// and reproduce the original canonical field sequence.
						original := result
						if mutation == "noncanonical-instance-order" {
							var fields map[string]json.RawMessage
							mustOK(t, json.Unmarshal(result, &fields))
							if !bytes.Equal(fields["instance"], binding) {
								t.Fatal("fixture binding and completion instance differ before mutation")
							}
							var instance map[string]json.RawMessage
							mustOK(t, json.Unmarshal(binding, &instance))
							permuted, marshalErr := json.Marshal(instance)
							mustOK(t, marshalErr)
							if bytes.Equal(permuted, binding) {
								t.Fatal("fixture did not permute the original instance field sequence")
							}
							result = bytes.Replace(result, binding, permuted, 1)
							binding = permuted
							_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", binding, q.ID)
							mustOK(t, err)
						} else if mutation == "unknown-result-header" {
							result = append([]byte(`{"unknownHeader":true,`), result[1:]...)
						} else {
							result = bytes.Replace(result, []byte(`"format":3,`), []byte(`"format":3,"format":3,`), 1)
						}
						if bytes.Equal(result, original) {
							t.Fatal("fixture did not change the original result encoding")
						}
						raw, readErr := os.ReadFile(path)
						mustOK(t, readErr)
						var envelope witnessEnvelope
						mustOK(t, json.Unmarshal(raw, &envelope))
						var payload map[string]json.RawMessage
						mustOK(t, json.Unmarshal(envelope.Payload, &payload))
						payload["result"] = result
						envelope.Payload, err = json.Marshal(payload)
						mustOK(t, err)
						envelope.SHA256 = digestPayload(envelope.Payload)
						raw, err = json.Marshal(envelope)
						mustOK(t, err)
						mustOK(t, os.WriteFile(path, raw, 0600))
						_, err = h.agent.journal.db.Exec("UPDATE operations SET result=? WHERE key=?", result, key)
						mustOK(t, err)
					}
				}
				if mutation == "completion-bytes" {
					// Identical decoded fields are not the original canonical
					// bytes authenticated by the completion witness.
					result = append(result, '\n')
					_, err = h.agent.journal.db.Exec("UPDATE operations SET result=? WHERE key=?", result, key)
				} else if mutation == "intent-bytes" {
					var intent []byte
					mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM intents WHERE key=?", key).Scan(&intent))
					_, err = h.agent.journal.db.Exec("UPDATE intents SET payload=? WHERE key=?", append(intent, '\n'), key)
				} else if mutation == "operation-phase" {
					_, err = h.agent.journal.db.Exec("UPDATE operations SET phase='pending' WHERE key=?", key)
				} else if mutation == "reserved-ports" {
					h.agent.mu.Lock()
					reservedPorts = h.agent.reservedPorts[q.ID]
					changed := append([]core.PortMapping(nil), reservedPorts...)
					changed[0].HostPort++
					h.agent.reservedPorts[q.ID] = changed
					h.agent.mu.Unlock()
				} else if !witnessMutation {
					var current instanceDTO
					mustOK(t, json.Unmarshal(binding, &current))
					if mutation == "metadata" {
						current.Metadata = map[string]string{"changed": "after-completion"}
					} else if mutation == "ports" {
						current.Ports[0].HostPort++
					} else {
						current.State = "unknown"
					}
					binding, err = json.Marshal(current)
					mustOK(t, err)
					_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", binding, q.ID)
				}
				mustOK(t, err)
				var intent []byte
				var phase, digest string
				mustOK(t, h.agent.journal.db.QueryRow("SELECT o.phase,o.digest,t.payload FROM operations o JOIN intents t ON t.key=o.key WHERE o.key=?", key).Scan(&phase, &digest, &intent))
				var witness []byte
				if mutation != "missing-witness" {
					witness, err = os.ReadFile(path)
					mustOK(t, err)
				}
				current, err := service.Instance(context.Background(), q.ID)
				mustOK(t, err)
				requireEnvdVersion(t, current, "")
				page, err := service.Instances(context.Background(), CatalogRequest{Limit: 1})
				mustOK(t, err)
				if !page.Complete || len(page.Items) != 1 || page.Items[0].ID != q.ID {
					t.Fatal("inapplicable observation hid the accepted catalog binding")
				}
				requireEnvdVersion(t, page.Items[0], "")
				var afterBinding, afterResult []byte
				mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", q.ID).Scan(&afterBinding))
				mustOK(t, h.agent.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", key).Scan(&afterResult))
				if !bytes.Equal(binding, afterBinding) || !bytes.Equal(result, afterResult) || h.engine.starts != 1 || h.agent.instanceCount != 1 {
					t.Fatal("observation refusal changed original bytes or execution custody")
				}
				var afterIntent []byte
				var afterPhase, afterDigest string
				mustOK(t, h.agent.journal.db.QueryRow("SELECT o.phase,o.digest,t.payload FROM operations o JOIN intents t ON t.key=o.key WHERE o.key=?", key).Scan(&afterPhase, &afterDigest, &afterIntent))
				if phase != afterPhase || digest != afterDigest || !bytes.Equal(intent, afterIntent) {
					t.Fatal("descriptor refusal rewrote accepted command authority")
				}
				afterWitness, readErr := os.ReadFile(path)
				if mutation == "missing-witness" {
					if !os.IsNotExist(readErr) {
						t.Fatal("descriptor read recreated missing completion evidence")
					}
				} else if readErr != nil || !bytes.Equal(witness, afterWitness) {
					t.Fatal("descriptor read rewrote original completion evidence")
				}
				if mutation == "reserved-ports" {
					h.agent.mu.Lock()
					h.agent.reservedPorts[q.ID] = reservedPorts
					h.agent.mu.Unlock()
				}
				mustOK(t, service.Remove(context.Background(), q.ID))
			})
		})
	}
}

func TestEnvdObservationVerificationReuseDoesNotExtendExpiry(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, service Service) {
		h.engine.version = "0.10.0-observed"
		q := h.request()
		q.TimeoutSeconds = 1
		created, err := service.Create(context.Background(), q)
		mustOK(t, err)
		requireEnvdVersion(t, created, "0.10.0-observed")
		current, err := service.Instance(context.Background(), q.ID)
		mustOK(t, err)
		requireEnvdVersion(t, current, "0.10.0-observed")
		h.engine.mu.Lock()
		defer h.engine.mu.Unlock()
		timer := time.NewTimer(time.Until(created.ExpiresAt) + 10*time.Millisecond)
		defer timer.Stop()
		<-timer.C
		h.agent.mu.Lock()
		applicable := h.agent.applicableObservation(instanceWire(created))
		h.agent.mu.Unlock()
		if applicable {
			t.Fatal("identical verified proof bytes authorized an expired observation")
		}
		_, err = service.Instance(context.Background(), q.ID)
		var refused *Error
		if !errors.As(err, &refused) || refused.Code != "expired" {
			t.Fatal("verified observation extended the accepted execution lease")
		}
		page, err := service.Instances(context.Background(), CatalogRequest{})
		mustOK(t, err)
		if !page.Complete || page.Running != 0 || len(page.Items) != 0 {
			t.Fatal("verified observation made an expired execution catalog-eligible")
		}
	})
}

func TestEnvdObservationRecoveryMetadataRefusalKeepsReadyLifetime(t *testing.T) {
	h := recoveryHarness(t)
	h.engine.version = "0.10.0-observed"
	q := h.request()
	created, err := h.client.Create(context.Background(), q)
	mustOK(t, err)
	requireEnvdVersion(t, created, "0.10.0-observed")
	key := created.EnvdObservation.Origin.OperationKey
	var binding, result []byte
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", q.ID).Scan(&binding))
	mustOK(t, h.agent.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", key).Scan(&result))
	h.stop()
	path := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key))+".json")
	mustOK(t, os.Remove(path))
	h.start()
	current, err := h.client.Instance(context.Background(), q.ID)
	mustOK(t, err)
	requireEnvdVersion(t, current, "")
	if current.State != "running" || current.Owner != created.Owner || current.AccessToken != created.AccessToken ||
		!current.CreatedAt.Equal(created.CreatedAt) || !current.ExpiresAt.Equal(created.ExpiresAt) {
		t.Fatal("optional observation refusal changed the recovered ready lifetime")
	}
	var afterBinding, afterResult []byte
	var bindingPhase, operationPhase string
	mustOK(t, h.agent.journal.db.QueryRow("SELECT payload,phase FROM bindings WHERE id=?", q.ID).Scan(&afterBinding, &bindingPhase))
	mustOK(t, h.agent.journal.db.QueryRow("SELECT result,phase FROM operations WHERE key=?", key).Scan(&afterResult, &operationPhase))
	if bindingPhase != "ready" || operationPhase != "done" || !bytes.Equal(binding, afterBinding) || !bytes.Equal(result, afterResult) ||
		h.engine.starts != 1 || h.agent.instanceCount != 1 {
		t.Fatal("verification warming changed original authority or execution custody")
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("verification warming recreated missing completion evidence")
	}
	mustOK(t, h.client.Remove(context.Background(), q.ID))
}

func TestCatalogAndInstanceUseConsistentExpiryClockSnapshot(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, service Service) {
		h.engine.version = "0.10.0-observed"
		q := h.request()
		q.TimeoutSeconds = 30
		created, err := service.Create(context.Background(), q)
		mustOK(t, err)
		requireEnvdVersion(t, created, "0.10.0-observed")

		// A clock that crosses ExpiresAt between consecutive wallTime() reads
		// must never produce a torn running descriptor with an empty envdVersion.
		var calls int
		h.agent.mu.Lock()
		h.agent.wallNow = func() time.Time {
			calls++
			if calls == 1 {
				return created.ExpiresAt.Add(-time.Millisecond)
			}
			return created.ExpiresAt.Add(time.Millisecond)
		}
		h.agent.mu.Unlock()
		defer func() {
			h.agent.mu.Lock()
			h.agent.wallNow = nil
			h.agent.mu.Unlock()
		}()

		calls = 0
		page, err := service.Instances(context.Background(), CatalogRequest{})
		mustOK(t, err)
		if len(page.Items) != 1 {
			t.Fatalf("expected 1 catalog item from pre-expiry snapshot, got %d", len(page.Items))
		}
		requireEnvdVersion(t, page.Items[0], "0.10.0-observed")

		calls = 0
		got, err := service.Instance(context.Background(), q.ID)
		mustOK(t, err)
		requireEnvdVersion(t, got, "0.10.0-observed")

		h.agent.mu.Lock()
		h.agent.wallNow = nil
		h.agent.mu.Unlock()
		mustOK(t, service.Remove(context.Background(), q.ID))
	})
}
