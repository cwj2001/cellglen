package nodeagent

import (
	"context"
	"errors"
	"testing"
	"time"
)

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
