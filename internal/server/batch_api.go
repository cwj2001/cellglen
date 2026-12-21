//go:build linux

package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"sync"

	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

const (
	MaxBatchItems    = 64
	BatchConcurrency = 16
	batchBodyLimit   = 256 << 10
	batchPattern     = "POST /v2/sandboxes/batch"
)

// BatchSandboxService delegates create and delete to the control plane.
// Implementations authenticate the caller from the shared, read-only request.
type BatchSandboxService interface {
	CreateSandbox(r *http.Request, req BatchCreateSpec) (nodeagent.SandboxIdentity, string, error)
	DeleteSandbox(r *http.Request, id nodeagent.SandboxIdentity) error
}

type BatchCreateSpec struct {
	TemplateID     string
	TimeoutSeconds int
	Metadata       map[string]string
	Deterministic  *nodeagent.DeterministicRolloutSpec // Shared read-only across creates.
}

// BatchHandler runs independent operations concurrently after validating the entire batch.
// Only successful creates return an accessToken, so the caller can use the new sandbox.
type BatchHandler struct {
	sandboxes BatchSandboxService
	auth      RewindAuthorizer
	rewind    RewindService
}

func NewBatchHandler(sandboxes BatchSandboxService, auth RewindAuthorizer, rewind RewindService) *BatchHandler {
	return &BatchHandler{sandboxes: sandboxes, auth: auth, rewind: rewind}
}

func (h *BatchHandler) Register(mux *http.ServeMux) {
	mux.Handle(batchPattern, h)
}

type batchRequest struct {
	Deterministic *nodeagent.DeterministicRolloutSpec `json:"deterministic"`
	Items         []batchItem                         `json:"items"`
}

type batchItem struct {
	Op             string                        `json:"op"`
	TemplateID     batchField[string]            `json:"templateID"`
	TimeoutSeconds int                           `json:"timeoutSeconds"`
	Metadata       batchField[map[string]string] `json:"metadata"`
	SandboxID      batchField[string]            `json:"sandboxID"`
	Step           batchField[string]            `json:"step"`
}

// A field forbidden for an operation is invalid even when explicitly empty or null.
type batchField[T any] struct {
	value T
	set   bool
}

func (f *batchField[T]) UnmarshalJSON(data []byte) error {
	f.set = true
	return json.Unmarshal(data, &f.value)
}

func (b *batchRequest) valid() bool {
	if len(b.Items) == 0 || len(b.Items) > MaxBatchItems {
		return false
	}
	seen := make(map[string]bool)
	for i := range b.Items {
		item := &b.Items[i]
		switch item.Op {
		case "create":
			if item.TemplateID.value == "" || item.SandboxID.set || item.Step.set || item.TimeoutSeconds < 0 {
				return false
			}
			continue
		case "rewind":
			if !nodeagent.ValidRewindStepName(item.Step.value) {
				return false
			}
		case "delete":
			if item.Step.set {
				return false
			}
		default:
			return false
		}
		if item.TemplateID.set || item.Metadata.set || item.TimeoutSeconds != 0 {
			return false
		}
		id := item.SandboxID.value
		if !nodeagent.ValidRewindSandboxID(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

type batchResponse struct {
	Results   []batchResult `json:"results"`
	Succeeded int           `json:"succeeded"`
	Failed    int           `json:"failed"`
}

type batchResult struct {
	Index       int    `json:"index"`
	Op          string `json:"op"`
	Status      int    `json:"status"`
	State       string `json:"state,omitempty"`
	SandboxID   string `json:"sandboxID,omitempty"`
	EnvdPort    int    `json:"envdPort,omitempty"`
	TemplateID  string `json:"templateID,omitempty"`
	AccessToken string `json:"accessToken,omitempty"`
	Step        string `json:"step,omitempty"`
	Generation  uint64 `json:"generation,omitempty"`
	Error       string `json:"error,omitempty"`
}

func (h *BatchHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serveBatch(w, r, false, h.execute)
}

func (b *batchRequest) decode(w http.ResponseWriter, r *http.Request, management bool) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return false
	}
	if management {
		return managementjson.Decode(w, r, b, batchBodyLimit) == nil
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, batchBodyLimit))
	decoder.DisallowUnknownFields()
	return decoder.Decode(b) == nil && decoder.Decode(&struct{}{}) == io.EOF
}

func serveBatch(w http.ResponseWriter, r *http.Request, management bool, execute func(*http.Request, *batchItem, *nodeagent.DeterministicRolloutSpec, *batchResult) error) {
	var body batchRequest
	if !body.decode(w, r, management) || !body.valid() {
		reject(w, http.StatusBadRequest, "invalid batch request")
		return
	}

	results := make([]batchResult, len(body.Items))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(BatchConcurrency, len(body.Items)) {
		wg.Go(func() {
			for i := range jobs {
				item := &body.Items[i]
				result := &results[i]
				result.Index, result.Op = i, item.Op
				if err := execute(r, item, body.Deterministic, result); err != nil {
					result.Status, result.Error = batchStatus(err)
				}
			}
		})
	}
	for i := range body.Items {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	failed, status := 0, http.StatusOK
	for i := range results {
		if results[i].Error != "" {
			failed++
		} else if results[i].Status == http.StatusAccepted {
			status = http.StatusAccepted
		}
	}
	if status == http.StatusAccepted {
		acceptedHeaders(w, r, "")
	}
	writeJSON(w, status, batchResponse{
		Results: results, Succeeded: len(results) - failed, Failed: failed,
	})
}

func (h *BatchHandler) execute(r *http.Request, item *batchItem, deterministic *nodeagent.DeterministicRolloutSpec, result *batchResult) error {
	ctx := r.Context()
	if err := ctx.Err(); err != nil {
		return err
	}
	if item.Op == "create" {
		if h.sandboxes == nil {
			return nodeagent.ErrRewindBackendUnavailable
		}
		id, state, err := h.sandboxes.CreateSandbox(r, BatchCreateSpec{
			TemplateID: item.TemplateID.value, TimeoutSeconds: item.TimeoutSeconds,
			Metadata: item.Metadata.value, Deterministic: deterministic,
		})
		if err != nil {
			return err
		}
		result.Status, result.SandboxID = http.StatusCreated, id.SandboxID
		if asyncRequested(r) {
			result.Status, result.State = http.StatusAccepted, state
		}
		result.EnvdPort, result.TemplateID, result.AccessToken = id.EnvdPort, id.TemplateID, id.AccessToken
		return nil
	}

	if h.auth == nil || (item.Op == "rewind" && h.rewind == nil) || (item.Op == "delete" && h.sandboxes == nil) {
		return nodeagent.ErrRewindBackendUnavailable
	}
	id, err := h.auth.AuthorizeSandbox(r, item.SandboxID.value)
	if err != nil {
		return err
	}
	if id.SandboxID != item.SandboxID.value {
		return ErrRewindSandboxNotFound
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if item.Op == "delete" {
		if err := h.sandboxes.DeleteSandbox(r, id); err != nil {
			return err
		}
		result.Status = http.StatusNoContent
	} else {
		restored, err := h.rewind.Rewind(ctx, nodeagent.RewindRequest{Identity: id, Step: item.Step.value})
		if err != nil {
			return err
		}
		result.Status, result.Step, result.Generation = http.StatusOK, item.Step.value, restored.Generation
	}
	result.SandboxID = id.SandboxID
	return nil
}

func batchStatus(err error) (int, string) {
	var failure *batchOperationError
	switch {
	case errors.As(err, &failure):
		return failure.status, failure.Message
	case errors.Is(err, ErrRewindUnauthorized):
		return http.StatusUnauthorized, "authorization required"
	case errors.Is(err, nodeagent.ErrInvalidStepName), errors.Is(err, nodeagent.ErrInvalidSandboxID):
		return http.StatusBadRequest, "invalid step or sandbox ID"
	case errors.Is(err, ErrRewindSandboxNotFound), errors.Is(err, nodeagent.ErrStepNotFound), errors.Is(err, nodeagent.ErrSandboxNotFound):
		return http.StatusNotFound, "step or sandbox not found"
	case errors.Is(err, nodeagent.ErrRewindVolumesAttached):
		return http.StatusConflict, nodeagent.ErrRewindVolumesAttached.Error()
	case errors.Is(err, nodeagent.ErrStepExists), errors.Is(err, nodeagent.ErrRewindInProgress):
		return http.StatusConflict, "step already exists or sandbox is busy"
	default:
		return http.StatusServiceUnavailable, "sandbox operation unavailable"
	}
}
