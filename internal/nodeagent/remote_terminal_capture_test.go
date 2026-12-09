package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The existing stateful checkpoint model creates the actual serialized Full,
// then ends its original modeled run before losing the capture response. This
// is consumer coverage, not qualification of native process/header evidence.
type terminalCaptureCut struct {
	instance core.Instance
	snapshot string
	intent   worker.SuspensionIntent
	evidence worker.CheckpointCapture
	ended    bool
}

type terminalCaptureFaultEngine struct {
	*remoteSuspensionEngine
	cut              terminalCaptureCut
	keepOriginalLive bool
	partialRemoval   bool
	snapshotRemovals int
	beforeUnlink     func(core.Snapshot) error
}

func (e *terminalCaptureFaultEngine) CaptureSuspended(ctx context.Context, i core.Instance, id string, intent worker.SuspensionIntent) (string, error) {
	ref, err := e.remoteSuspensionEngine.CaptureSuspended(ctx, i, id, intent)
	if err != nil {
		return ref, err
	}
	e.model.graphMu.Lock()
	archive, exists := e.model.archives[ref]
	e.model.graphMu.Unlock()
	if !exists {
		return "", errors.New("actual modeled Full missing after capture")
	}
	if !e.keepOriginalLive {
		if err := e.remoteSuspensionEngine.Remove(ctx, i); err != nil {
			return "", err
		}
	}
	e.mu.Lock()
	e.cut = terminalCaptureCut{instance: i, snapshot: id, intent: intent, evidence: archive.Evidence, ended: !e.keepOriginalLive}
	e.mu.Unlock()
	return "", errors.New("original capture acknowledgement unavailable after Full creation")
}

func (e *terminalCaptureFaultEngine) Remove(ctx context.Context, i core.Instance) error {
	if e.keepOriginalLive {
		return errors.New("original modeled run remains live; native removal unproven")
	}
	return e.remoteSuspensionEngine.Remove(ctx, i)
}

func (e *terminalCaptureFaultEngine) RemoveSnapshot(ctx context.Context, snapshot core.Snapshot) error {
	e.mu.Lock()
	beforeUnlink := e.beforeUnlink
	e.mu.Unlock()
	if beforeUnlink != nil {
		if err := beforeUnlink(snapshot); err != nil {
			return err
		}
	}
	e.mu.Lock()
	e.snapshotRemovals++
	partial := e.partialRemoval
	e.partialRemoval = false
	e.mu.Unlock()
	if partial {
		// Lose only the indexed native member; serialized original contents
		// remain. Recovery must use durable ownership and subset proof, not
		// reinterpret the incomplete Full as capture completion.
		if err := e.stateEngine.RemoveSnapshot(ctx, snapshot); err != nil {
			return err
		}
		return errors.New("owned native member removed before cleanup acknowledgement")
	}
	return e.remoteSuspensionEngine.RemoveSnapshot(ctx, snapshot)
}

// Only this selected adapter advertises the optional readonly terminal proof.
// The embedded fault engine intentionally lacks that capability.
type terminalCaptureProofEngine struct {
	*terminalCaptureFaultEngine
	proofCalls int
	proofFault string
	afterProof func()
}

func (e *terminalCaptureProofEngine) ProveTerminalSuspendedCheckpoint(ctx context.Context, i core.Instance, snapshot core.Snapshot, intent worker.SuspensionIntent) (worker.CheckpointCapture, error) {
	e.mu.Lock()
	e.proofCalls++
	cut := e.cut
	fault, after := e.proofFault, e.afterProof
	freeze, portable := e.freeze[i.ID], e.portable[i.ID]
	e.mu.Unlock()
	if ctx.Err() != nil || fault == "unavailable" || !cut.ended || cut.snapshot != snapshot.ID || cut.intent != intent ||
		!sameInstanceIdentity(cut.instance, i) || !cut.instance.CreatedAt.Equal(i.CreatedAt) || !cut.instance.ExpiresAt.Equal(i.ExpiresAt) ||
		freeze != cut.intent.FreezeKey || portable != cut.intent.FreezeKey || snapshot.SourceID != cut.instance.ID ||
		snapshot.Owner != cut.instance.Owner || snapshot.AccessToken != cut.instance.AccessToken || snapshot.StorageMode != cut.instance.StorageMode || snapshot.StorageBindingID != cut.instance.StorageBindingID ||
		(intent.Origin != "ready" && intent.Origin != "paused" && intent.Origin != "hibernated") {
		return worker.CheckpointCapture{}, errors.New("original terminal capture/run/freeze authority unavailable")
	}
	if err := e.ProveInstanceAbsent(ctx, cut.instance.ID); err != nil {
		return worker.CheckpointCapture{}, err
	}
	if err := e.model.ProveCheckpointCapture(ctx, snapshot, cut.evidence); err != nil {
		return worker.CheckpointCapture{}, err
	}
	e.model.graphMu.Lock()
	actual, exists := e.model.archives[cut.evidence.Reference]
	e.model.graphMu.Unlock()
	if !exists || actual.Evidence != cut.evidence {
		return worker.CheckpointCapture{}, errors.New("original physical Full identity changed")
	}
	evidence := actual.Evidence
	if fault == "wrong-reference" {
		evidence.Reference = "platform-another-snapshot:capture"
	}
	if fault == "wrong-geometry" {
		evidence.Runtime.MemoryMB++
	}
	if after != nil {
		after()
	}
	return evidence, nil
}

func terminalCaptureService(t *testing.T, h *harness, base *remoteSuspensionEngine, local, capability, live bool) (Service, *terminalCaptureFaultEngine, *terminalCaptureProofEngine) {
	t.Helper()
	h.stop()
	fault := &terminalCaptureFaultEngine{remoteSuspensionEngine: base, keepOriginalLive: live}
	proof := &terminalCaptureProofEngine{terminalCaptureFaultEngine: fault}
	var selected worker.Engine = fault
	if capability {
		selected = proof
	}
	return startRemoteSuspensionHarness(t, h, selected, local), fault, proof
}

type terminalCaptureAuthority struct {
	original core.Instance
	record   suspensionRecord
	snapshot core.Snapshot
	intent   []byte
	result   []byte
	digest   string
}

func acceptTerminalCaptureCut(t *testing.T, h *harness, e *terminalCaptureFaultEngine, service Service, source string, expires bool) terminalCaptureAuthority {
	t.Helper()
	ctx := context.Background()
	e.version = "0.11.0-original-frozen-process"
	request := h.request()
	if expires {
		request.TimeoutSeconds = 2
	}
	original, err := service.Create(ctx, request)
	mustOK(t, err)
	if source == "paused" {
		_, err = service.(SuspensionService).Suspend(ctx, original.ID, "resident", "original-pause")
		mustOK(t, err)
	}
	unknown, err := service.(SuspensionService).Suspend(ctx, original.ID, "remote", "capture-without-ack")
	requirePending(t, err)
	sameSuspensionIdentity(t, original, unknown, "unknown")
	r, err := h.agent.suspension(original.ID)
	mustOK(t, err)
	snapshot, valid := h.agent.suspensionSnapshot(r, original)
	if !valid || r.Stage != "capture-intent" || r.Origin != source || r.Remote == nil || r.Remote.Receipt.Version != 0 || r.Remote.Import != nil || e.captures != 1 {
		t.Fatal("fixture did not retain the actual original unknown capture intent")
	}
	if _, err = h.agent.capturedCheckpoint(snapshot.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("capture response loss already manufactured captured checkpoint authority")
	}
	mustOK(t, e.model.ProveCheckpointCapture(ctx, snapshot, e.cut.evidence))
	out := terminalCaptureAuthority{original: original, record: r, snapshot: snapshot}
	mustOK(t, h.agent.journal.db.QueryRow("SELECT i.payload,o.result,o.digest FROM intents i JOIN operations o ON o.key=i.key WHERE i.key=?", r.Key).Scan(&out.intent, &out.result, &out.digest))
	return out
}

func assertTerminalCaptureNoReplay(t *testing.T, h *harness, e *terminalCaptureFaultEngine, store *remoteSuspensionStore, original terminalCaptureAuthority) {
	t.Helper()
	var intent, result []byte
	var digest string
	mustOK(t, h.agent.journal.db.QueryRow("SELECT i.payload,o.result,o.digest FROM intents i JOIN operations o ON o.key=i.key WHERE i.key=?", original.record.Key).Scan(&intent, &result, &digest))
	var outcome response
	mustOK(t, json.Unmarshal(result, &outcome))
	if !bytes.Equal(intent, original.intent) || digest != original.digest || !bytes.Equal(result, original.result) || !outcome.Pending || outcome.CleanupConfirmed || outcome.Checkpoint != nil ||
		e.captures != 1 || e.model.exports != 0 || e.model.importAttempts != 0 || e.restoreCalls != 0 || e.restores != 0 || e.resumes != 0 || store.writes() != 0 || len(remoteSuspensionObjects(store)) != 0 {
		t.Fatal("terminal ownership cleanup changed unknown capture into completion or replayed capture/export/upload/import/restore/resume")
	}
	var publications int
	mustOK(t, h.agent.journal.db.QueryRow("SELECT COUNT(*) FROM checkpoint_publications").Scan(&publications))
	if publications != 0 {
		t.Fatal("terminal ownership recovery invented a publication operation")
	}
}

func terminalOwnershipBeforeUnlink(t *testing.T, h *harness, e *terminalCaptureFaultEngine, original terminalCaptureAuthority) func(core.Snapshot) error {
	t.Helper()
	return func(snapshot core.Snapshot) error {
		captured, err := h.agent.capturedCheckpoint(snapshot.ID)
		if err != nil || captured.Evidence != e.cut.evidence || captured.Spec.EnvdObservation != original.original.EnvdObservation || snapshot.ID != original.snapshot.ID {
			return errors.New("unlink preceded durable exact original Full ownership metadata")
		}
		r, err := h.agent.suspension(original.original.ID)
		if err != nil || r.Stage != "capture-intent" || r.Key != original.record.Key || r.Digest != original.digest || r.FreezeKey != original.record.FreezeKey {
			return errors.New("terminal ownership metadata was promoted to capture completion")
		}
		return nil
	}
}

func TestRemoteTerminalCaptureWithoutAcknowledgementRetiresOnlyOwnedFull(t *testing.T) {
	for _, source := range []string{"ready", "paused"} {
		for _, terminal := range []string{"delete", "expiry", "reopen-owned-subset"} {
			t.Run(source+"/"+terminal, func(t *testing.T) {
				remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, store *remoteSuspensionStore, service Service, local bool) {
					service, e, proof := terminalCaptureService(t, h, base, local, true, false)
					var proofEntered chan struct{}
					var releaseProof func()
					if terminal == "expiry" {
						proofEntered = make(chan struct{}, 1)
						fixtureReady := make(chan struct{})
						var once sync.Once
						releaseProof = func() { once.Do(func() { close(fixtureReady) }) }
						defer releaseProof()
						// Expiry may arrive while the fixture is reading the lost
						// capture. Hold only its readonly proof, outside engine and
						// agent locks, until the ownership assertion is installed.
						e.mu.Lock()
						proof.afterProof = func() {
							select {
							case proofEntered <- struct{}{}:
							default:
							}
							<-fixtureReady
						}
						e.mu.Unlock()
					}
					original := acceptTerminalCaptureCut(t, h, e, service, source, terminal == "expiry")
					expiryDeadline := original.original.ExpiresAt.Add(4*time.Second + 10*time.Millisecond)
					if proofEntered != nil {
						select {
						case <-proofEntered:
						case <-time.After(time.Until(expiryDeadline)):
							t.Fatal("expiry did not reach the original readonly proof")
						}
					}
					ownershipChecked := make(chan struct{}, 1)
					checkOwnership := terminalOwnershipBeforeUnlink(t, h, e, original)
					e.mu.Lock()
					e.beforeUnlink = func(snapshot core.Snapshot) error {
						if err := checkOwnership(snapshot); err != nil {
							return err
						}
						select {
						case ownershipChecked <- struct{}{}:
						default:
						}
						return nil
					}
					e.mu.Unlock()
					if releaseProof != nil {
						releaseProof()
					}
					ctx := context.Background()
					if terminal == "reopen-owned-subset" {
						e.partialRemoval = true
						requirePending(t, service.Remove(ctx, original.original.ID))
						if _, err := h.agent.capturedCheckpoint(original.snapshot.ID); err != nil {
							t.Fatal("interrupted subset cleanup did not retain durable original ownership")
						}
						if e.model.ProveCheckpointCapture(ctx, original.snapshot, e.cut.evidence) == nil || e.ProveCheckpointGraphAbsent(ctx, original.snapshot.ID) == nil || h.agent.snapshotCount != 1 {
							t.Fatal("fixture did not retain a charged incomplete original native subset")
						}
						if _, err := service.Snapshot(ctx, original.snapshot.ID); err == nil {
							t.Fatal("cleanup ownership metadata granted public capture readiness")
						}
						if _, err := service.PublishCheckpoint(ctx, original.snapshot.ID, "ownership-is-not-publication"); err == nil {
							t.Fatal("cleanup ownership metadata authorized checkpoint publication")
						}
						if _, err := service.RestoreSandbox(ctx, original.snapshot.ID, h.request()); err == nil {
							t.Fatal("cleanup ownership metadata authorized snapshot restore")
						}
						calls := proof.proofCalls
						h.stop()
						service = startRemoteSuspensionHarness(t, h, proof, local)
						mustOK(t, service.Remove(ctx, original.original.ID))
						if proof.proofCalls != calls {
							t.Fatal("reopen replaced retained exact ownership by re-proving an incomplete Full")
						}
					} else if terminal == "expiry" {
						<-time.After(time.Until(original.original.ExpiresAt) + 10*time.Millisecond)
						// Keep the original four-second observation window anchored
						// to the accepted expiry, not to fixture setup completion.
						deadline := expiryDeadline
						for {
							h.agent.mu.Lock()
							_, phase, err := h.agent.journal.instance(original.original.ID)
							h.agent.mu.Unlock()
							if err == nil && phase == "removed" {
								break
							}
							if time.Now().After(deadline) {
								t.Fatal("expiry retained the exact disposable ended-run Full")
							}
							time.Sleep(10 * time.Millisecond)
						}
					} else {
						mustOK(t, service.Remove(ctx, original.original.ID))
					}
					mustOK(t, e.ProveInstanceAbsent(ctx, original.original.ID))
					mustOK(t, e.ProveCheckpointGraphAbsent(ctx, original.snapshot.ID))
					mustOK(t, h.resources.ConfirmAbsent(original.original.ID, h.cfg.Worker.Home))
					if proof.proofCalls != 1 || e.snapshotRemovals < 1 || h.agent.instanceCount != 0 || h.agent.snapshotCount != 0 {
						t.Fatal("terminal Full disposal lost its single readonly proof, exact cleanup or charge retirement")
					}
					select {
					case <-ownershipChecked:
					default:
						t.Fatal("unlink skipped the exact original ownership assertion")
					}
					assertTerminalCaptureNoReplay(t, h, e, store, original)
				})
			})
		}
	}
}

func TestRemoteTerminalCaptureWithoutAcknowledgementRefusesUnprovenOwnership(t *testing.T) {
	for _, boundary := range []string{"missing-capability", "proof-unavailable", "live-original", "nonterminal", "wrong-reference", "wrong-geometry", "active-export", "changed-authority", "ownership-commit-failure"} {
		t.Run(boundary, func(t *testing.T) {
			remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, store *remoteSuspensionStore, service Service, local bool) {
				service, e, proof := terminalCaptureService(t, h, base, local, boundary != "missing-capability", boundary == "live-original")
				original := acceptTerminalCaptureCut(t, h, e, service, "ready", false)
				switch boundary {
				case "proof-unavailable":
					proof.proofFault = "unavailable"
				case "wrong-reference", "wrong-geometry":
					proof.proofFault = boundary
				case "active-export":
					h.agent.mu.Lock()
					h.agent.active[original.snapshot.ID] = true
					h.agent.mu.Unlock()
				case "changed-authority":
					proof.afterProof = func() {
						// This lock must be available while readonly native evidence
						// is obtained; the later projection must reject this race.
						h.agent.mu.Lock()
						defer h.agent.mu.Unlock()
						changed := original.record
						changed.Digest = strings.Repeat("f", 64)
						_, err := h.agent.journal.db.Exec("UPDATE authority SET value=? WHERE key=?", fixtureJSON(t, changed), "suspension:"+original.original.ID)
						mustOK(t, err)
					}
				case "ownership-commit-failure":
					_, err := h.agent.journal.db.Exec(fmt.Sprintf("CREATE TRIGGER terminal_ownership_insert_fault BEFORE INSERT ON checkpoint_captures WHEN NEW.id='%s' BEGIN SELECT RAISE(FAIL,'owned metadata persistence unavailable'); END", original.snapshot.ID))
					mustOK(t, err)
				}
				ctx := context.Background()
				if boundary == "nonterminal" {
					_, err := service.Reconcile(ctx, original.record.Key)
					mustOK(t, err)
					if service.RemoveSnapshot(ctx, original.snapshot.ID) == nil {
						t.Fatal("nonterminal pending capture escaped original instance custody")
					}
				} else {
					requirePending(t, service.Remove(ctx, original.original.ID))
				}
				if _, err := h.agent.capturedCheckpoint(original.snapshot.ID); !errors.Is(err, sql.ErrNoRows) || e.snapshotRemovals != 0 || h.agent.snapshotCount != 1 {
					t.Fatal("unproven terminal capture fabricated metadata, unlinked Full or released its charge")
				}
				mustOK(t, e.model.ProveCheckpointCapture(ctx, original.snapshot, e.cut.evidence))
				assertTerminalCaptureNoReplay(t, h, e, store, original)
				if boundary == "nonterminal" || boundary == "active-export" || boundary == "missing-capability" || boundary == "live-original" {
					if proof.proofCalls != 0 {
						t.Fatal("terminal proof was requested without an eligible ended-run disposal scope")
					}
				} else if proof.proofCalls != 1 {
					t.Fatal("terminal ownership refusal bypassed the selected original readonly proof")
				}
				if boundary == "ownership-commit-failure" {
					_, err := h.agent.journal.db.Exec("DROP TRIGGER terminal_ownership_insert_fault")
					mustOK(t, err)
					e.beforeUnlink = terminalOwnershipBeforeUnlink(t, h, e, original)
					mustOK(t, service.Remove(ctx, original.original.ID))
					mustOK(t, e.ProveCheckpointGraphAbsent(ctx, original.snapshot.ID))
					assertTerminalCaptureNoReplay(t, h, e, store, original)
				}
			})
		})
	}
}
