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

// These exercise the real journal, immutable signed checkpoint store and both
// delivery adapters. The stateful engine supplies separate actual-cycle samples;
// neither source metadata nor a receipt is used as a running observation.
func TestRemoteEnvdObservationSeparatesCapturedSourceAndAcceptedCurrentRun(t *testing.T) {
	for _, version := range []string{"0.11.0-current+Remote.7", "", "malformed", strings.Repeat("1", 257)} {
		t.Run(version[:min(len(version), 32)], func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, service Service, local bool) {
				ctx := context.Background()
				e.version, e.restoreVersion = "0.10.0-original-source", version
				q := suspensionEnvdRequest(t, h)
				original, err := service.Create(ctx, q)
				mustOK(t, err)
				requireEnvdVersion(t, original, e.version)
				suspended, err := service.(SuspensionService).Suspend(ctx, original.ID, "remote", "sleep")
				mustOK(t, err)
				sameSuspensionIdentity(t, original, suspended, "remote-hibernated")
				if !suspended.EnvdObservation.IsZero() {
					t.Fatal("remote ended execution exposed the captured source sample")
				}
				record, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				captured, err := h.agent.capturedCheckpoint(record.SnapshotID)
				mustOK(t, err)
				if captured.Spec.Version != 4 || captured.Spec.Egress == nil || captured.Spec.Egress.Digest != original.Egress.Digest || captured.Spec.EnvdObservation != original.EnvdObservation {
					t.Fatal("portable Full lost its exact original capture observation")
				}
				var forkBefore, captureBefore []byte
				mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", record.SnapshotID).Scan(&forkBefore))
				mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM checkpoint_captures WHERE id=?", record.SnapshotID).Scan(&captureBefore))
				publication := remoteSuspensionPublication(t, h, record.Remote.PublicationKey)
				discardRemoteSuspensionLocalSource(t, h, e, record, publication)
				objects, writes := remoteSuspensionObjects(store), store.writes()
				h.stop()
				service = startRemoteSuspensionHarness(t, h, e, local)
				resumed, err := service.(SuspensionService).Resume(ctx, original.ID, "wake")
				mustOK(t, err)
				sameSuspensionIdentity(t, original, resumed, "running")
				expected := version
				if !core.ValidEnvdVersion(expected) {
					expected = ""
				}
				requireEnvdVersion(t, resumed, expected)
				key := "resume:" + original.ID + ":wake"
				if expected != "" && resumed.EnvdObservation.Origin != (core.EnvdObservationOrigin{Owner: original.Owner, SandboxID: original.ID, OperationKey: key}) {
					t.Fatal("remote continuation restamped a source observation as destination authority")
				}
				backed, err := h.agent.suspension(original.ID)
				mustOK(t, err)
				if backed.Remote != nil || backed.SnapshotID != "" || len(backed.Backings) != 1 || backed.Backings[0].SnapshotID != record.SnapshotID || backed.Backings[0].OperationKey != key {
					t.Fatal("running sample preceded exact charged source-to-backing transfer")
				}
				var resultBefore, authorityBefore []byte
				mustOK(t, h.agent.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", key).Scan(&resultBefore))
				mustOK(t, h.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", "suspension:"+original.ID).Scan(&authorityBefore))
				witnessPath := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key+":running"))+".suspension.json")
				witnessBefore, err := os.ReadFile(witnessPath)
				mustOK(t, err)
				if expected == "" && (bytes.Contains(resultBefore, []byte(`"envdObservation"`)) || bytes.Contains(authorityBefore, []byte(`"envdObservation"`))) {
					t.Fatal("missing or malformed optional sample acquired a private current observation")
				}
				proofs := e.runningProofs
				e.restoreVersion = "9.9.9-not-an-accepted-sample"
				requireSuspensionEnvdReady(t, service, q, original, expected)
				replayed, err := service.(SuspensionService).Resume(ctx, original.ID, "wake")
				mustOK(t, err)
				requireEnvdVersion(t, replayed, expected)
				if e.runningProofs != proofs {
					t.Fatal("metadata delivery probed the runtime instead of authenticating the accepted sample")
				}
				h.stop()
				service = startRemoteSuspensionHarness(t, h, e, local)
				requireSuspensionEnvdReady(t, service, q, original, expected)
				var intent []byte
				mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM intents WHERE key=?", key).Scan(&intent))
				var accepted command
				mustOK(t, json.Unmarshal(intent, &accepted))
				if !h.agent.reconcileSuspension(ctx, accepted) {
					t.Fatal("read-only strong reproof could not retain the accepted running cycle")
				}
				requireSuspensionEnvdReady(t, service, q, original, expected)
				var resultAfter, authorityAfter, forkAfter, captureAfter []byte
				mustOK(t, h.agent.journal.db.QueryRow("SELECT result FROM operations WHERE key=?", key).Scan(&resultAfter))
				mustOK(t, h.agent.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", "suspension:"+original.ID).Scan(&authorityAfter))
				mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", record.SnapshotID).Scan(&forkAfter))
				mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM checkpoint_captures WHERE id=?", record.SnapshotID).Scan(&captureAfter))
				witnessAfter, err := os.ReadFile(witnessPath)
				mustOK(t, err)
				if !bytes.Equal(resultBefore, resultAfter) || !bytes.Equal(authorityBefore, authorityAfter) || !bytes.Equal(witnessBefore, witnessAfter) || !bytes.Equal(forkBefore, forkAfter) || !bytes.Equal(captureBefore, captureAfter) || e.starts != 1 || e.captures != 1 || e.restores != 1 || e.restoreCalls != 1 || e.model.importAttempts != 1 || h.agent.snapshotCount != 1 {
					t.Fatal("restart/reproof rewrote first publication, source audit, native work or backing responsibility")
				}
				requireRemoteArchivesRetained(t, store, objects, writes)
				mustOK(t, service.Remove(ctx, original.ID))
				requireRemoteArchivesRetained(t, store, objects, writes)
			})
		})
	}
}

func TestRemoteEnvdFirstRunningWitnessSurvivesStageAndDoneProjectionLoss(t *testing.T) {
	for _, boundary := range []string{"running-stage", "done"} {
		for _, version := range []string{"0.11.0-first-running", ""} {
			t.Run(boundary+"/"+version, func(t *testing.T) {
				remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, service Service, local bool) {
					ctx := context.Background()
					e.version, e.restoreVersion = "0.10.0-captured", version
					q := suspensionEnvdRequest(t, h)
					original, err := service.Create(ctx, q)
					mustOK(t, err)
					_, err = service.(SuspensionService).Suspend(ctx, original.ID, "remote", "sleep")
					mustOK(t, err)
					objects, writes := remoteSuspensionObjects(store), store.writes()
					if boundary == "done" {
						faultCompletion(t, h)
					} else {
						_, err = h.agent.journal.db.Exec("CREATE TRIGGER remote_running_metadata_fault BEFORE UPDATE ON authority WHEN NEW.key GLOB 'suspension:*' AND json_extract(CAST(NEW.value AS TEXT),'$.stage')='running' BEGIN SELECT RAISE(FAIL,'running projection unavailable'); END")
						mustOK(t, err)
					}
					_, err = service.(SuspensionService).Resume(ctx, original.ID, "wake")
					requirePending(t, err)
					key := "resume:" + original.ID + ":wake"
					witnessPath := filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key+":running"))+".suspension.json")
					first, err := os.ReadFile(witnessPath)
					mustOK(t, err)
					r, err := h.agent.suspension(original.ID)
					mustOK(t, err)
					if r.Remote != nil || r.SnapshotID != "" || len(r.Backings) != 1 || h.agent.snapshotCount != 1 {
						t.Fatal("failed running publication lost the already-transferred source custody")
					}
					if boundary == "done" {
						clearCompletionFault(t, h)
					} else {
						_, err = h.agent.journal.db.Exec("DROP TRIGGER remote_running_metadata_fault")
						mustOK(t, err)
					}
					e.restoreVersion = "9.9.9-unaccepted-reproof"
					h.stop()
					service = startRemoteSuspensionHarness(t, h, e, local)
					requireSuspensionEnvdReady(t, service, q, original, version)
					after, err := os.ReadFile(witnessPath)
					mustOK(t, err)
					if !bytes.Equal(first, after) || e.starts != 1 || e.captures != 1 || e.restores != 1 || e.restoreCalls != 1 || e.model.importAttempts != 1 {
						t.Fatal("recovery restamped the first sample or replayed an accepted native effect")
					}
					requireRemoteArchivesRetained(t, store, objects, writes)
					mustOK(t, service.Remove(ctx, original.ID))
				})
			})
		}
	}
}

func TestRemoteEnvdPublicApplicabilityRejectsChangedCurrentOrCapturedAuthority(t *testing.T) {
	for _, mutation := range []string{"owner", "stale-source", "cycle", "deadline", "ports", "witness", "capture"} {
		t.Run(mutation, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, service Service, _ bool) {
				ctx := context.Background()
				e.version, e.restoreVersion = "0.10.0-source", "0.11.0-current"
				original, err := service.Create(ctx, h.request())
				mustOK(t, err)
				_, err = service.(SuspensionService).Suspend(ctx, original.ID, "remote", "sleep")
				mustOK(t, err)
				resumed, err := service.(SuspensionService).Resume(ctx, original.ID, "wake")
				mustOK(t, err)
				requireEnvdVersion(t, resumed, e.restoreVersion)
				objects, writes := remoteSuspensionObjects(store), store.writes()
				proofs := e.runningProofs
				var binding []byte
				mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM bindings WHERE id=?", original.ID).Scan(&binding))
				var changed instanceDTO
				mustOK(t, json.Unmarshal(binding, &changed))
				switch mutation {
				case "owner":
					changed.EnvdObservation.Origin.Owner.Generation++
				case "stale-source":
					changed.EnvdObservation = original.EnvdObservation
				case "cycle":
					changed.EnvdObservation.Origin.OperationKey = "resume:" + original.ID + ":another-cycle"
				case "deadline":
					_, err = h.agent.journal.db.Exec("UPDATE deadlines SET expires=expires+1 WHERE id=?", original.ID)
					mustOK(t, err)
				case "ports":
					unusedPort := 0
					for candidate := h.cfg.PortMin; candidate <= h.cfg.PortMax; candidate++ {
						var occupied bool
						mustOK(t, h.agent.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM binding_ports WHERE host_port=?)", candidate).Scan(&occupied))
						if !occupied {
							unusedPort = candidate
							break
						}
					}
					if unusedPort == 0 {
						t.Fatal("fixture lacks an unused host port for the binding substitution")
					}
					_, err = h.agent.journal.db.Exec("UPDATE binding_ports SET host_port=? WHERE id=? AND guest_port=?", unusedPort, original.ID, core.EnvdPort)
					mustOK(t, err)
				case "witness":
					key := resumed.EnvdObservation.Origin.OperationKey
					mustOK(t, os.Remove(filepath.Join(h.cfg.StateDir, "outcomes", digestPayload([]byte(key+":running"))+".suspension.json")))
				case "capture":
					r, err := h.agent.suspension(original.ID)
					mustOK(t, err)
					captured, err := h.agent.capturedCheckpoint(r.Backings[0].SnapshotID)
					mustOK(t, err)
					captured.Spec.EnvdObservation.Version = "9.9.9-altered-source"
					_, err = h.agent.journal.db.Exec("UPDATE checkpoint_captures SET payload=? WHERE id=?", fixtureJSON(t, captured), r.Backings[0].SnapshotID)
					mustOK(t, err)
				}
				if mutation == "owner" || mutation == "stale-source" || mutation == "cycle" {
					_, err = h.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", fixtureJSON(t, changed), original.ID)
					mustOK(t, err)
				}
				current, err := service.Instance(ctx, original.ID)
				if err != nil {
					requirePending(t, err)
				} else {
					requireEnvdVersion(t, current, "")
				}
				page, err := service.Instances(ctx, CatalogRequest{Limit: 1})
				mustOK(t, err)
				for _, item := range page.Items {
					requireEnvdVersion(t, item, "")
				}
				if e.runningProofs != proofs || e.starts != 1 || e.captures != 1 || e.restores != 1 || e.restoreCalls != 1 || e.model.importAttempts != 1 || h.agent.instanceCount != 1 || h.agent.snapshotCount != 1 {
					t.Fatal("optional metadata refusal probed/replayed native effects or released known custody")
				}
				requireRemoteArchivesRetained(t, store, objects, writes)
			})
		})
	}
}

func TestRemoteSuspensionRetiredImportProjectionRejectsUnretiredOrUnknownMarkers(t *testing.T) {
	for _, test := range []struct {
		name, stage, importPhase string
		retired, accepted        bool
	}{
		{"retired-verified-marker-cleared", "remote-imported", "", true, true},
		{"unretired-marker-missing", "remote-imported", "", false, false},
		{"retired-effect-marker-missing", "remote-import-effect", "", true, false},
		{"unretired-effect-marker-missing", "remote-import-effect", "", false, false},
		{"retired-unknown-effect-marker", "remote-imported", "effect", true, false},
		{"unretired-unknown-effect-marker", "remote-imported", "effect", false, false},
		{"unretired-verified-marker", "remote-imported", "verified", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := remoteAuthorityFixture()
			r.Key, r.Origin, r.Stage = "resume:original:original-import", "remote-hibernated", test.stage
			r.Remote.Receipt = remoteAuthorityReceipt()
			r.Remote.LocalRetired = test.retired
			if test.importPhase != "" {
				r.Remote.Import = remoteAuthorityImport(t, r)
				r.Remote.Import.Phase = test.importPhase
			}
			raw := fixtureJSON(t, r)
			decoded, err := decodeSuspensionAuthority(raw)
			if (err == nil) != test.accepted {
				t.Fatalf("retired=%t stage=%s phase=%q accepted=%t: %v", test.retired, test.stage, test.importPhase, test.accepted, err)
			}
			if err == nil && !bytes.Equal(raw, fixtureJSON(t, decoded)) {
				t.Fatal("retired projection changed original stage, receipt, source or import bytes")
			}
		})
	}
}
