package nodeagent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
)

const (
	volumeAttachOperation = "volumeAttach"
	volumeDetachOperation = "volumeDetach"
	volumeListOperation   = "volumeList"

	// Eight attachment records fit even when every path character is escaped.
	maxLiveVolumeResponseBytes = 32 << 10
)

func isLiveVolumeOperation(op string) bool {
	return op == volumeAttachOperation || op == volumeDetachOperation || op == volumeListOperation
}

var (
	errLiveVolumeOwnerMismatch = errors.New("live volume owner mismatch")
	errLiveVolumeWire          = errors.New("invalid live volume envelope")
)

// Only stable error identities cross the wire, not native/catalog messages.
// Sandbox absence keeps the existing not_found code; volume absence is distinct.
var liveVolumeErrors = [...]struct {
	code   string
	target error
}{
	{"volume_invalid_input", volumes.ErrInvalidInput},
	{"volume_not_found", volumes.ErrNotFound},
	{"volume_attachment_not_found", volumes.ErrAttachmentNotFound},
	{"volume_busy", volumes.ErrVolumeBusy},
	{"volume_in_use", volumes.ErrVolumeInUse},
	{"volume_stale_fence", volumes.ErrStaleFenceToken},
	{"volume_quota_exceeded", volumes.ErrQuotaExceeded},
	{"volume_unsupported_state", volumes.ErrUnsupportedState},
	{"volume_revision_conflict", volumes.ErrRevisionConflict},
	{"live_volumes_unsupported", ErrLiveVolumesUnsupported},
}

func liveVolumeErrorTarget(code string) error {
	for _, entry := range liveVolumeErrors {
		if entry.code == code {
			return entry.target
		}
	}
	return nil
}

func knownLiveVolumeError(code string) bool {
	switch code {
	case "invalid_request", "request_cancelled", "owner_mismatch", "closed", "not_found", "operation_conflict", "volume_operation_unavailable",
		"sandbox_oom_killed", "sandbox_failed":
		return true
	default:
		return liveVolumeErrorTarget(code) != nil
	}
}

func liveVolumeFailure(err error, op string) response {
	if code := sandboxFailureCode(err); code != "" {
		return refused(code)
	}
	switch {
	case errors.Is(err, errLiveVolumeOwnerMismatch):
		return refused("owner_mismatch")
	case errors.Is(err, ErrClosed):
		return refused("closed")
	case errors.Is(err, ErrNotFound):
		return refused("not_found")
	case errors.Is(err, ErrConflict):
		return response{Code: "operation_conflict"}
	}
	for _, entry := range liveVolumeErrors {
		if errors.Is(err, entry.target) {
			return response{Code: entry.code}
		}
	}
	out := response{Code: "volume_operation_unavailable"}
	if op != volumeListOperation {
		// A failed stage, mount, or publication may still have custody. Do not
		// claim a mutation is cleanly refused when we lack that evidence.
		out.Pending, out.NativeStarted = true, true
	}
	return out
}

func (a *Agent) executeLiveVolumeCommand(ctx context.Context, q command, owner *core.ExecutionOwner) response {
	if !validCommand(q) {
		return refused("invalid_request")
	}
	if owner != nil && owner.Generation == 0 {
		return refused("owner_mismatch")
	}
	if ctx.Err() != nil {
		return refused("request_cancelled")
	}
	out := response{VolumeSandboxID: q.ID}
	var err error
	switch q.Operation {
	case volumeAttachOperation:
		var item SandboxVolumeAttachment
		item, err = a.attachSandboxVolume(ctx, LiveVolumeAttachRequest{
			SandboxID: q.ID, VolumeID: q.VolumeID, MountPath: q.VolumeMountPath, ReadOnly: q.VolumeReadOnly,
		}, owner)
		out.Volume = &item
	case volumeDetachOperation:
		err = a.detachSandboxVolume(ctx, LiveVolumeDetachRequest{SandboxID: q.ID, VolumeID: q.VolumeID}, owner)
		out.VolumeDetached = q.VolumeID
	case volumeListOperation:
		var items []SandboxVolumeAttachment
		items, err = a.listSandboxVolumes(ctx, q.ID, owner)
		out.Volumes = &items
	}
	if err != nil {
		return liveVolumeFailure(err, q.Operation)
	}
	return out
}

func marshalLiveVolumeCommand(q command) ([]byte, error) {
	if !validCommand(q) {
		return nil, errLiveVolumeWire
	}
	wire := struct {
		Format    int     `json:"format"`
		Operation string  `json:"operation"`
		ID        string  `json:"id"`
		VolumeID  *string `json:"volumeID,omitempty"`
		MountPath string  `json:"mountPath,omitempty"`
		ReadOnly  bool    `json:"readOnly,omitempty"`
	}{Format: 3, Operation: q.Operation, ID: q.ID, MountPath: q.VolumeMountPath, ReadOnly: q.VolumeReadOnly}
	if q.Operation != volumeListOperation {
		wire.VolumeID = &q.VolumeID
	}
	return json.Marshal(wire)
}

// Decode exact keys with duplicate detection before deciding which fields are
// admissible for this command, disposition, or observation.
func liveVolumeFields(data []byte, nested ...string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if !uniquePersistedFields(data, nested...) || json.Unmarshal(data, &fields) != nil || fields == nil {
		return nil, errLiveVolumeWire
	}
	return fields, nil
}

func takeLiveVolumeField[T any](fields map[string]json.RawMessage, key string, dst *T, required bool) bool {
	raw, ok := fields[key]
	if !ok {
		return !required
	}
	delete(fields, key)
	return !bytes.Equal(raw, []byte("null")) && json.Unmarshal(raw, dst) == nil
}

// Additive observations are ignored, but aliases and fields belonging to a
// different response shape are not extensions.
func onlyVolumeExtensions(fields map[string]json.RawMessage, reserved ...string) bool {
	for key := range fields {
		for _, field := range reserved {
			if strings.EqualFold(key, field) {
				return false
			}
		}
	}
	return true
}

func decodePeerOwner(raw json.RawMessage, owner *core.ExecutionOwner) error {
	fields, err := liveVolumeFields(raw)
	if err != nil || !takeLiveVolumeField(fields, "nodeId", &owner.NodeID, true) ||
		!takeLiveVolumeField(fields, "incarnation", &owner.Incarnation, true) ||
		!takeLiveVolumeField(fields, "generation", &owner.Generation, true) || len(fields) != 0 {
		return errLiveVolumeWire
	}
	return nil
}

func unmarshalLiveVolumeCommand(data []byte, q *command, op string) error {
	fields, err := liveVolumeFields(data)
	if err != nil {
		return err
	}
	var wire command
	var format int
	if !takeLiveVolumeField(fields, "format", &format, true) || format != 3 ||
		!takeLiveVolumeField(fields, "operation", &wire.Operation, true) || wire.Operation != op ||
		!takeLiveVolumeField(fields, "id", &wire.ID, true) {
		return errLiveVolumeWire
	}
	if op != volumeListOperation && !takeLiveVolumeField(fields, "volumeID", &wire.VolumeID, true) {
		return errLiveVolumeWire
	}
	if op == volumeAttachOperation && (!takeLiveVolumeField(fields, "mountPath", &wire.VolumeMountPath, false) ||
		!takeLiveVolumeField(fields, "readOnly", &wire.VolumeReadOnly, false)) {
		return errLiveVolumeWire
	}
	if len(fields) != 0 {
		return errLiveVolumeWire
	}
	*q = wire
	return nil
}

func decodeLiveVolumeAttachment(raw json.RawMessage) (SandboxVolumeAttachment, error) {
	var item SandboxVolumeAttachment
	fields, err := liveVolumeFields(raw)
	if err != nil || !takeLiveVolumeField(fields, "volumeID", &item.VolumeID, true) ||
		!takeLiveVolumeField(fields, "mountPath", &item.MountPath, true) ||
		!takeLiveVolumeField(fields, "readOnly", &item.ReadOnly, true) ||
		!takeLiveVolumeField(fields, "slot", &item.Slot, true) ||
		!onlyVolumeExtensions(fields, "volumeID", "mountPath", "readOnly", "slot") ||
		item.Slot < 0 || item.Slot >= volumes.MaxVolumesPerSandbox ||
		volumes.ValidateVolumeID(item.VolumeID) != nil || volumes.ValidateMountPath(item.MountPath) != nil {
		return SandboxVolumeAttachment{}, errLiveVolumeWire
	}
	return item, nil
}

func decodeLiveVolumeResponse(r io.Reader, q command) (response, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return response{}, err
	}
	fields, err := liveVolumeFields(data, "owner", "volume", "volumes")
	if err != nil {
		return response{}, err
	}
	var out response
	var format int
	if decodePeerOwner(fields["owner"], &out.Owner) != nil ||
		!takeLiveVolumeField(fields, "format", &format, true) || format != 3 {
		return response{}, errLiveVolumeWire
	}
	delete(fields, "owner")
	if _, failed := fields["code"]; failed {
		if !takeLiveVolumeField(fields, "code", &out.Code, true) || !knownLiveVolumeError(out.Code) ||
			!takeLiveVolumeField(fields, "pending", &out.Pending, false) ||
			!takeLiveVolumeField(fields, "nativeStarted", &out.NativeStarted, false) ||
			!takeLiveVolumeField(fields, "cleanupComplete", &out.CleanupConfirmed, false) ||
			out.Pending != out.NativeStarted || out.Pending && out.CleanupConfirmed || len(fields) != 0 {
			return response{}, errLiveVolumeWire
		}
		if (out.Code == "sandbox_oom_killed" || out.Code == "sandbox_failed") && !out.CleanupConfirmed {
			return response{}, errLiveVolumeWire
		}
		return out, nil
	}
	if !takeLiveVolumeField(fields, "volumeSandboxID", &out.VolumeSandboxID, true) || out.VolumeSandboxID != q.ID {
		return response{}, errLiveVolumeWire
	}
	switch q.Operation {
	case volumeAttachOperation:
		item, err := decodeLiveVolumeAttachment(fields["volume"])
		if err != nil || item.VolumeID != q.VolumeID || item.ReadOnly != q.VolumeReadOnly ||
			item.MountPath != cmp.Or(q.VolumeMountPath, volumes.DefaultMountPath) {
			return response{}, errLiveVolumeWire
		}
		delete(fields, "volume")
		out.Volume = &item
	case volumeDetachOperation:
		if !takeLiveVolumeField(fields, "detached", &out.VolumeDetached, true) || out.VolumeDetached != q.VolumeID {
			return response{}, errLiveVolumeWire
		}
	case volumeListOperation:
		var raw []json.RawMessage
		if !takeLiveVolumeField(fields, "volumes", &raw, true) || len(raw) > volumes.MaxVolumesPerSandbox {
			return response{}, errLiveVolumeWire
		}
		items := make([]SandboxVolumeAttachment, len(raw))
		for n, data := range raw {
			item, err := decodeLiveVolumeAttachment(data)
			if err != nil || n > 0 && item.Slot <= items[n-1].Slot {
				return response{}, errLiveVolumeWire
			}
			for _, prior := range items[:n] {
				if item.VolumeID == prior.VolumeID || liveVolumePathsOverlap(item.MountPath, prior.MountPath) {
					return response{}, errLiveVolumeWire
				}
			}
			items[n] = item
		}
		out.Volumes = &items
	}
	if !onlyVolumeExtensions(fields, "format", "owner", "code", "pending", "nativeStarted", "cleanupComplete",
		"volumeSandboxID", "volume", "volumes", "detached", "authenticatedDisposition") {
		return response{}, errLiveVolumeWire
	}
	return out, nil
}
