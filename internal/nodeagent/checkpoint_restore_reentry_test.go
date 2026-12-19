package nodeagent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
)

func TestFailoverReplacementPinRetiresAfterRestart(t *testing.T) {
	ctx := t.Context()
	s3 := checkpointS3(t)
	source, _ := checkpointHarness(t, s3, "source-node")
	original, _, receipt := capturePublished(t, source)
	store := source.agent.checkpoints
	pin := func(t *testing.T, id, node string) {
		t.Helper()
		mustOK(t, store.PutPin(ctx, checkpointstore.Pin{Version: 1, CheckpointID: receipt.ID, ManifestSHA256: receipt.ManifestSHA256, SandboxID: id, NodeID: node, PinnedAt: time.Now().UTC()}))
	}
	pin(t, original.ID, original.Owner.NodeID)

	for _, expiry := range []bool{false, true} {
		name := "remove"
		if expiry {
			name = "expire_after_adopted_replay"
		}
		t.Run(name, func(t *testing.T) {
			target, receiver := checkpointHarness(t, s3, "target-node")
			request := target.request()
			pin(t, request.ID, target.cfg.ID)
			// Model an accepted restore from before pin adoption existed in
			// the expiry case. The replay must attach custody to that same VM.
			request.AdoptCheckpointPin = !expiry
			before, err := target.client.RestoreCheckpoint(ctx, receipt, request)
			mustOK(t, err)
			request.AdoptCheckpointPin = true
			replayed, err := target.client.RestoreCheckpoint(ctx, receipt, request)
			mustOK(t, err)
			if replayed.ID != before.ID || replayed.AccessToken != before.AccessToken || !replayed.ExpiresAt.Equal(before.ExpiresAt) {
				t.Fatal("failover replay did not retain the original receiver")
			}

			restartCheckpointHarness(t, target, receiver)
			pinned, err := store.HasPin(ctx, receipt.ID, request.ID)
			mustOK(t, err)
			if !pinned {
				t.Fatal("live replacement lost its checkpoint pin")
			}
			if expiry {
				// Stop the background reaper and drive the real expiry path at
				// the persisted deadline rather than waiting for wall time.
				target.agent.expiryCancel()
				target.agent.wg.Wait()
				setWallTime(target.agent, before.ExpiresAt)
				target.agent.mu.Lock()
				task := target.agent.expiryCommandLocked(request.ID)
				target.agent.mu.Unlock()
				mustOK(t, remoteError(target.agent.executeExpiryTask(ctx, task)))
			} else {
				mustOK(t, target.client.Remove(ctx, request.ID))
			}

			pins, err := store.ListPins(ctx, receipt.ID)
			mustOK(t, err)
			if len(pins) != 1 || pins[0].SandboxID != original.ID {
				t.Fatalf("terminal receiver did not release only its replacement pin: %+v", pins)
			}
		})
	}
}

func TestSharedRestoreReentryRequiresCurrentReadyAfterBusinessProofDemotion(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	target, receiver := checkpointHarness(t, store, "target-node")
	_, _, receipt := capturePublished(t, source)
	request := target.request()
	original, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
	mustOK(t, err)
	// Treat that completed response as lost. Restart cannot prove current
	// business readiness, even though the historical restore result is DONE.
	target.stop()
	receiver.mu.Lock()
	saved := receiver.storage.CredentialsFile
	receiver.storage.CredentialsFile = "temporary-business-proof-unavailable"
	receiver.mu.Unlock()
	restartCheckpointHarness(t, target, receiver)
	_, phase, err := target.agent.journal.instance(request.ID)
	mustOK(t, err)
	if phase != "unknown" {
		t.Fatal("fixture did not demote current receiver readiness")
	}
	pendingInstance, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
	var pendingError *Error
	if !errors.As(err, &pendingError) || !pendingError.Pending || pendingInstance.ID != request.ID {
		t.Fatal("historical DONE bypassed current UNKNOWN shared readiness")
	}
	receiver.graphMu.Lock()
	imports, restores := receiver.imports, receiver.restores
	receiver.graphMu.Unlock()
	if imports != 1 || restores != 1 {
		t.Fatal("readiness demotion replayed native import or VM restore")
	}
	receiver.mu.Lock()
	receiver.storage.CredentialsFile = saved
	receiver.mu.Unlock()
	report, err := target.client.Reconcile(context.Background(), "restore:"+request.ID)
	mustOK(t, err)
	if report.Reproved != 1 {
		t.Fatal("current full-health proof did not recover same binding")
	}
	recovered, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
	mustOK(t, err)
	if recovered.ID != original.ID || recovered.Owner != original.Owner || recovered.AccessToken != original.AccessToken || !recovered.ExpiresAt.Equal(original.ExpiresAt) {
		t.Fatal("current-ready reentry changed accepted identity or canonical lease")
	}
	mustOK(t, target.client.Remove(context.Background(), request.ID))
}

func TestSharedRestoreReentryRejectsCanonicalExpiryBeforeAnyReaper(t *testing.T) {
	store := checkpointS3(t)
	source, _ := checkpointHarness(t, store, "source-node")
	target, receiver := checkpointHarness(t, store, "target-node")
	receiver.restoreVersion = "0.10.0-expiring-destination"
	_, _, receipt := capturePublished(t, source)
	request := target.request()
	request.TimeoutSeconds = 1
	original, err := target.client.RestoreCheckpoint(context.Background(), receipt, request)
	mustOK(t, err)
	requireEnvdVersion(t, original, "0.10.0-expiring-destination")
	target.stop()
	// Stop the test agent's reaper so real expiry leaves the binding inspectable.
	stopped, err := newAgent(target.cfg, receiver, target.resources, true)
	mustOK(t, err)
	defer stopped.Close()
	stopped.expiryCancel()
	stopped.wg.Wait()
	stopped.lifeCtx = context.Background()
	if remaining := time.Until(original.ExpiresAt); remaining > 0 {
		time.Sleep(remaining + time.Millisecond)
	}
	binding, phase, err := stopped.journal.instance(request.ID)
	mustOK(t, err)
	if phase != "ready" || !binding.ExpiresAt.Equal(original.ExpiresAt) {
		t.Fatal("expiry fixture was reaped or canonical time changed")
	}
	_, err = stopped.RestoreCheckpoint(context.Background(), receipt, request)
	var expired *Error
	if !errors.As(err, &expired) || expired.Code != "expired" || expired.Pending {
		t.Fatalf("expected canonical expiry refusal before reaper, got %v", err)
	}
	receiver.graphMu.Lock()
	imports, restores := receiver.imports, receiver.restores
	receiver.graphMu.Unlock()
	if imports != 1 || restores != 1 {
		t.Fatal("expired replay reexecuted native restore/import")
	}
	mustOK(t, stopped.Remove(context.Background(), request.ID))
}
