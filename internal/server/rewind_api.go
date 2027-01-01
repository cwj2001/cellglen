package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
)

const rewindBodyLimit = 16 << 10

var (
	ErrRewindUnauthorized = errors.New("rewind authorization required")
	// ErrRewindSandboxNotFound covers both unknown and unowned sandboxes.
	ErrRewindSandboxNotFound = errors.New("rewind sandbox not found")
)

// RewindAuthorizer resolves the current, caller-owned identity server-side.
type RewindAuthorizer interface {
	AuthorizeSandbox(r *http.Request, sandboxID string) (nodeagent.SandboxIdentity, error)
}

// RewindService is the subset of nodeagent.RewindManager used by the HTTP API.
// Listing returns one snapshot so its active step and generation cannot disagree.
type RewindService interface {
	CaptureStep(context.Context, nodeagent.CaptureStepRequest) (nodeagent.StepCheckpoint, error)
	ListStepsWithGeneration(sandboxID string) ([]nodeagent.StepCheckpoint, uint64, error)
	Rewind(context.Context, nodeagent.RewindRequest) (nodeagent.RewindResult, error)
}

type RewindAPI struct {
	svc                 RewindService
	auth                RewindAuthorizer
	optionalContentType bool
	management          bool
}

type RewindAPIOption func(*RewindAPI)

// WithRewindOptionalContentType permits clients to omit Content-Type. A supplied
// media type must still be application/json, and decoding remains strict.
func WithRewindOptionalContentType() RewindAPIOption {
	return func(api *RewindAPI) { api.optionalContentType = true }
}

func NewRewindAPI(svc RewindService, auth RewindAuthorizer, opts ...RewindAPIOption) *RewindAPI {
	api := &RewindAPI{svc: svc, auth: auth}
	for _, opt := range opts {
		opt(api)
	}
	return api
}

func (api *RewindAPI) Register(mux *http.ServeMux) {
	registerRewindHandlers(mux, api.CreateStepCheckpoint, api.ListStepCheckpoints, api.RewindSandbox)
}

func registerRewindHandlers(mux *http.ServeMux, capture, list, rewind http.HandlerFunc) {
	mux.HandleFunc("POST /v2/sandboxes/{id}/checkpoints/step", capture)
	mux.HandleFunc("GET /v2/sandboxes/{id}/checkpoints/steps", list)
	mux.HandleFunc("POST /v2/sandboxes/{id}/rewind", rewind)
}

func (api *RewindAPI) rewindAuthorize(w http.ResponseWriter, r *http.Request) (nodeagent.SandboxIdentity, bool) {
	sandboxID := r.PathValue("id")
	if !nodeagent.ValidRewindSandboxID(sandboxID) {
		reject(w, http.StatusBadRequest, "invalid sandbox ID")
		return nodeagent.SandboxIdentity{}, false
	}
	if api.auth == nil || api.svc == nil {
		reject(w, http.StatusServiceUnavailable, "rewind unavailable")
		return nodeagent.SandboxIdentity{}, false
	}
	id, err := api.auth.AuthorizeSandbox(r, sandboxID)
	if code := sandboxFailureCode(core.Instance{}, err); code != "" {
		rejectSandboxFailure(w, code)
		return nodeagent.SandboxIdentity{}, false
	}
	switch {
	case errors.Is(err, ErrRewindUnauthorized):
		reject(w, http.StatusUnauthorized, "authorization required")
	case errors.Is(err, ErrRewindSandboxNotFound), err == nil && id.SandboxID != sandboxID:
		reject(w, http.StatusNotFound, "sandbox not found")
	case err != nil:
		reject(w, http.StatusServiceUnavailable, "rewind unavailable")
	default:
		return id, true
	}
	return nodeagent.SandboxIdentity{}, false
}

func (api *RewindAPI) rewindDecode(w http.ResponseWriter, r *http.Request, body any) bool {
	contentType := r.Header.Get("Content-Type")
	if contentType != "" || !api.optionalContentType {
		mediaType, _, err := mime.ParseMediaType(contentType)
		if err != nil || mediaType != "application/json" {
			return false
		}
	}
	if api.management {
		return managementjson.Decode(w, r, body, rewindBodyLimit) == nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, rewindBodyLimit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	return decoder.Decode(body) == nil && decoder.Decode(&struct{}{}) == io.EOF
}

const writableVolumesHint = "Flush guest writes, then use 'cellglen sandbox volume list SID' and 'cellglen sandbox volume detach SID VOLUME_ID' to detach each writable volume before retrying."

func rewindReject(w http.ResponseWriter, err error) {
	if code := sandboxFailureCode(core.Instance{}, err); code != "" {
		rejectSandboxFailure(w, code)
		return
	}
	switch {
	case errors.Is(err, nodeagent.ErrForkRolledBack):
		reject(w, http.StatusConflict, "step fork rolled back")
	case errors.Is(err, nodeagent.ErrInvalidForkCount):
		reject(w, http.StatusBadRequest, "invalid step fork count")
	case errors.Is(err, nodeagent.ErrInvalidStepName), errors.Is(err, nodeagent.ErrInvalidSandboxID):
		reject(w, http.StatusBadRequest, "invalid step or sandbox ID")
	case errors.Is(err, nodeagent.ErrStepNotFound), errors.Is(err, nodeagent.ErrSandboxNotFound):
		reject(w, http.StatusNotFound, "step or sandbox not found")
	case errors.Is(err, worker.ErrRetiredCheckpointHooks):
		reject(w, http.StatusConflict, worker.ErrRetiredCheckpointHooks.Error())
	case errors.Is(err, nodeagent.ErrRewindVolumesAttached):
		rejectWithHint(w, http.StatusConflict, "writable_volumes_attached", "step checkpoints and rewind are not supported while writable volumes are attached", writableVolumesHint)
	case errors.Is(err, nodeagent.ErrRewindVolumeMismatch):
		rejectWithHint(w, http.StatusConflict, "rewind_volume_mismatch", nodeagent.ErrRewindVolumeMismatch.Error(),
			"The same read-only volumes, slots, mount paths and image versions are required. For older steps without volume identity, use a new checkpoint.")
	case errors.Is(err, nodeagent.ErrStepExists), errors.Is(err, nodeagent.ErrRewindInProgress):
		reject(w, http.StatusConflict, "step already exists or sandbox is busy")
	default:
		reject(w, http.StatusServiceUnavailable, "rewind unavailable")
	}
}

type rewindCheckpointResponse struct {
	Name         string    `json:"name"`
	SandboxID    string    `json:"sandboxID"`
	CreatedAt    time.Time `json:"createdAt"`
	Sequence     uint64    `json:"sequence"`
	Active       bool      `json:"active"`
	ArtifactRef  string    `json:"artifactRef"`
	EvictedSteps []string  `json:"evictedSteps,omitempty"`
}

func rewindCheckpoint(step nodeagent.StepCheckpoint) rewindCheckpointResponse {
	return rewindCheckpointResponse{
		Name: step.Name, SandboxID: step.SandboxID, CreatedAt: step.CreatedAt,
		Sequence: step.Sequence, Active: step.Active, ArtifactRef: step.Artifact.Ref,
		EvictedSteps: step.EvictedSteps,
	}
}

// CreateStepCheckpoint returns 201 for every new capture, including overwrites.
func (api *RewindAPI) CreateStepCheckpoint(w http.ResponseWriter, r *http.Request) {
	id, ok := api.rewindAuthorize(w, r)
	if !ok {
		return
	}
	var body struct {
		Step      string `json:"step"`
		Overwrite bool   `json:"overwrite"`
	}
	if !api.rewindDecode(w, r, &body) || !nodeagent.ValidRewindStepName(body.Step) {
		reject(w, http.StatusBadRequest, "invalid step checkpoint request")
		return
	}
	step, err := api.svc.CaptureStep(r.Context(), nodeagent.CaptureStepRequest{
		Identity: id, Step: body.Step, Overwrite: body.Overwrite,
	})
	if err != nil {
		rewindReject(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rewindCheckpoint(step))
}

func (api *RewindAPI) ListStepCheckpoints(w http.ResponseWriter, r *http.Request) {
	id, ok := api.rewindAuthorize(w, r)
	if !ok {
		return
	}
	steps, generation, err := api.svc.ListStepsWithGeneration(id.SandboxID)
	if err != nil {
		rewindReject(w, err)
		return
	}
	out := make([]rewindCheckpointResponse, len(steps))
	for i, step := range steps {
		out[i] = rewindCheckpoint(step)
	}
	writeJSON(w, http.StatusOK, map[string]any{"sandboxID": id.SandboxID, "generation": generation, "steps": out})
}

func (api *RewindAPI) RewindSandbox(w http.ResponseWriter, r *http.Request) {
	id, ok := api.rewindAuthorize(w, r)
	if !ok {
		return
	}
	var body struct {
		Step string `json:"step"`
	}
	if !api.rewindDecode(w, r, &body) || !nodeagent.ValidRewindStepName(body.Step) {
		reject(w, http.StatusBadRequest, "invalid rewind request")
		return
	}
	result, err := api.svc.Rewind(r.Context(), nodeagent.RewindRequest{Identity: id, Step: body.Step})
	if err != nil {
		rewindReject(w, err)
		return
	}
	if !result.IdentityPreserved || !result.Identity.Equal(id) {
		rewindReject(w, nodeagent.ErrRewindIdentityMismatch)
		return
	}
	// Project only public fields, never the access token or artifact metadata.
	writeJSON(w, http.StatusOK, map[string]any{
		"sandboxID": id.SandboxID, "step": result.Step, "generation": result.Generation,
		"previousGeneration": result.PreviousGeneration, "restoredAt": result.RestoredAt,
		"identityPreserved": true, "envdPort": id.EnvdPort, "templateID": id.TemplateID,
		"leaseDeadline": id.LeaseDeadline,
	})
}
