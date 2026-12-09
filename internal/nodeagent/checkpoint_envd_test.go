package nodeagent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestPortableVersionUsesSavedCaptureCutAndFreshDestinationResult(t *testing.T) {
	for _, destinationVersion := range []string{"0.11.0-destination", ""} {
		t.Run(destinationVersion, func(t *testing.T) {
			store := checkpointS3(t)
			source, producer := checkpointHarness(t, store, "source-node")
			target, receiver := checkpointHarness(t, store, "target-node")
			producer.version = "v0.10.0-source+Captured"
			receiver.restoreVersion = destinationVersion
			ctx := context.Background()
			original, err := source.client.Create(ctx, source.request())
			mustOK(t, err)
			snapshot, err := source.client.Capture(ctx, original.ID, "version-cut")
			mustOK(t, err)
			captured, err := source.agent.capturedCheckpoint(snapshot.ID)
			mustOK(t, err)
			if captured.Spec.Version != 4 || captured.Spec.Egress == nil || captured.Spec.Egress.Digest != original.Egress.Digest || len(captured.Spec.GuestPorts) != 1 || captured.Spec.GuestPorts[0] != core.EnvdPort || captured.Spec.EnvdObservation != original.EnvdObservation {
				t.Fatal("capture lost the saved execution observation or advertised unsupported guest ports")
			}
			// Advance only the live projection after the accepted cut. Publication
			// must consume the SAVED fork, never read this later process metadata.
			later := instanceWire(original)
			later.EnvdObservation.Version = "9.9.9-later-process"
			later.EnvdObservation.Origin.OperationKey = "restore:later-generation"
			raw, err := json.Marshal(later)
			mustOK(t, err)
			_, err = source.agent.journal.db.Exec("UPDATE bindings SET payload=? WHERE id=?", raw, original.ID)
			mustOK(t, err)
			receipt, err := source.client.PublishCheckpoint(ctx, snapshot.ID, "version-publication")
			mustOK(t, err)
			mustOK(t, source.client.Remove(ctx, original.ID))
			mustOK(t, source.client.RemoveSnapshot(ctx, snapshot.ID))
			source.stop()
			request := target.request()
			request.OperationID = "fresh-destination-observation"
			restored, err := target.client.RestoreCheckpoint(ctx, receipt, request)
			mustOK(t, err)
			requireEnvdVersion(t, restored, destinationVersion)
			if destinationVersion != "" && restored.EnvdObservation.Origin != (core.EnvdObservationOrigin{Owner: restored.Owner, SandboxID: restored.ID, OperationKey: "restore:" + request.OperationID}) {
				t.Fatal("destination inherited source provenance or used the outer import key instead of accepted restore key")
			}
			var imported checkpointImport
			var importedRaw []byte
			mustOK(t, target.agent.journal.db.QueryRow("SELECT payload FROM checkpoint_imports WHERE target_sid=?", restored.ID).Scan(&importedRaw))
			mustOK(t, json.Unmarshal(importedRaw, &imported))
			if imported.Spec.EnvdObservation != original.EnvdObservation || imported.Spec.EnvdObservation == later.EnvdObservation {
				t.Fatal("portable publication/import changed observation origin or used a post-cut source value")
			}
			target.stop()
			receiver.restoreVersion = "9.9.9-must-not-reexecute"
			restartCheckpointHarness(t, target, receiver)
			replayed, err := target.client.RestoreCheckpoint(ctx, receipt, request)
			mustOK(t, err)
			requireEnvdVersion(t, replayed, destinationVersion)
			if receiver.imports != 1 || receiver.restores != 1 || replayed.AccessToken != restored.AccessToken || !replayed.ExpiresAt.Equal(restored.ExpiresAt) {
				t.Fatal("reopen or duplicate result reexecuted native transfer or changed canonical destination identity")
			}
			mustOK(t, target.client.Remove(ctx, restored.ID))
		})
	}
}

func TestLocalRestoreObservesDestinationInsteadOfCapturedVersion(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, service Service) {
		h.engine.version = "0.10.0-source"
		h.engine.restoreVersion = "0.11.0-restored"
		ctx := context.Background()
		source, err := service.Create(ctx, h.request())
		mustOK(t, err)
		snapshot, err := service.Capture(ctx, source.ID, "local-version-source")
		mustOK(t, err)
		var raw []byte
		mustOK(t, h.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", snapshot.ID).Scan(&raw))
		var saved forkDTO
		mustOK(t, json.Unmarshal(raw, &saved))
		if saved.EnvdObservation != source.EnvdObservation {
			t.Fatal("local capture lost immutable observation cut")
		}
		request := h.request()
		request.OperationID = "local-destination-operation"
		destination, err := service.RestoreSandbox(ctx, snapshot.ID, request)
		mustOK(t, err)
		requireEnvdVersion(t, destination, "0.11.0-restored")
		if destination.EnvdObservation.Origin.SandboxID != destination.ID || destination.EnvdObservation.Origin.OperationKey != "restore:"+request.OperationID || destination.EnvdObservation == source.EnvdObservation {
			t.Fatal("local destination inherited source observation")
		}
		mustOK(t, service.Remove(ctx, destination.ID))
		mustOK(t, service.Remove(ctx, source.ID))
		mustOK(t, service.RemoveSnapshot(ctx, snapshot.ID))
	})
}
