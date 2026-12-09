package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/core"
)

func (a *Agent) capturedWitness(w completionWitness) (*capturedCheckpoint, error) {
	if w.Captured == nil {
		if w.Result.CaptureRuntimeRequired {
			return nil, errors.New("capture-time runtime witness missing")
		}
		return nil, nil
	}
	if w.Result.Snapshot == nil || w.Result.CaptureEvidence == nil {
		return nil, errors.New("capture witness result incomplete")
	}
	expected, err := a.captureRecord(w.Result.Snapshot.core(), w.Result.CaptureEvidence)
	if err != nil {
		return nil, err
	}
	// Capture witnesses must match the current private specification exactly.
	retained := *w.Captured
	x, _ := json.Marshal(expected)
	y, _ := json.Marshal(retained)
	if string(x) != string(y) {
		return nil, errors.New("canonical private fork/runtime witness conflict")
	}
	return w.Captured, nil
}
func (a *Agent) proveCapturedWitness(ctx context.Context, snapshot core.Snapshot, w completionWitness) bool {
	if w.Captured != nil {
		backend, ok := a.engine.(checkpointBackend)
		return ok && backend.ProveCheckpointCapture(ctx, snapshot, w.Captured.Evidence) == nil
	}
	return a.proveSnapshot(ctx, snapshot)
}
