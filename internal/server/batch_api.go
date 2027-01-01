//go:build linux

package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"sync"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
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
	TemplateID          string                              `json:"templateID,omitempty"`
	Image               string                              `json:"image,omitempty"`
	AutoImport          bool                                `json:"autoImport,omitempty"`
	CPUCount            int                                 `json:"cpuCount,omitempty"`
	MemoryMB            int                                 `json:"memoryMB,omitempty"`
	DiskSizeMB          int                                 `json:"diskSizeMB,omitempty"`
	TimeoutSeconds      int                                 `json:"timeout,omitempty"`
	Metadata            map[string]string                   `json:"metadata,omitempty"`
	EnvVars             map[string]string                   `json:"envVars,omitempty"`
	Egress              json.RawMessage                     `json:"egress,omitempty"`
	Network             json.RawMessage                     `json:"network,omitempty"`
	AllowInternetAccess *bool                               `json:"allow_internet_access,omitempty"`
	Volumes             []nodeagent.VolumeAttachmentRequest `json:"volumes,omitempty"`
	SharedDirs          []firecracker.SharedDirMountSpec    `json:"sharedDirs,omitempty"`
	HTTPPorts           []int                               `json:"-"`
	TCPPorts            []uint16                            `json:"tcpPorts,omitempty"`
	NodeSelector        *LabelSelector                      `json:"nodeSelector,omitempty"`
	Tolerations         []Toleration                        `json:"tolerations,omitempty"`
	AutoPause           *bool                               `json:"autoPause,omitempty"`
	Deterministic       *nodeagent.DeterministicRolloutSpec `json:"deterministic,omitempty"` // Shared read-only across creates.
	QoS                 *qos.WorkloadQoS                    `json:"qos,omitempty"`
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

// BatchRequest is the input schema shared by the HTTP endpoint and CLI.
type BatchRequest struct {
	Deterministic *nodeagent.DeterministicRolloutSpec `json:"deterministic"`
	Items         []batchItem                         `json:"items"`
}

type batchItem struct {
	Op        string
	SandboxID string
	Step      string
	create    BatchCreateSpec
}

func (item *batchItem) UnmarshalJSON(data []byte) error {
	fields, err := createIntentObject(data, "op", "sandboxID", "step", "timeoutSeconds",
		"templateID", "image", "autoImport", "cpuCount", "memoryMB", "diskSizeMB",
		"metadata", "envVars", "egress", "network", "allowInternetAccess", "allow_internet_access",
		"volumes", "sharedDirs", "httpPorts", "tcpPorts", "nodeSelector", "tolerations", "autoPause", "qos")
	if err != nil || !createIntentRequired(fields, "op", &item.Op) {
		return errCreateIntentShape
	}
	delete(fields, "op")
	var timeout int
	if raw, ok := fields["timeoutSeconds"]; ok {
		if !createIntentRequired(fields, "timeoutSeconds", &timeout) || timeout < 0 {
			return errCreateIntentShape
		}
		// Zero has always meant omitted, including in mixed batches
		// serialized by clients that set it on every item.
		delete(fields, "timeoutSeconds")
		if timeout != 0 {
			fields["timeout"] = raw
		}
	}
	switch item.Op {
	case "create":
		if _, hasID := fields["sandboxID"]; hasID {
			return errCreateIntentShape
		}
		if _, hasStep := fields["step"]; hasStep {
			return errCreateIntentShape
		}
		return item.decodeCreate(fields, timeout)
	case "rewind":
		if !createIntentRequired(fields, "step", &item.Step) || !nodeagent.ValidRewindStepName(item.Step) {
			return errCreateIntentShape
		}
		delete(fields, "step")
	case "delete":
	default:
		return errCreateIntentShape
	}
	if len(fields) != 1 || !createIntentRequired(fields, "sandboxID", &item.SandboxID) || !nodeagent.ValidRewindSandboxID(item.SandboxID) {
		return errCreateIntentShape
	}
	return nil
}

func (item *batchItem) decodeCreate(fields map[string]json.RawMessage, timeout int) error {
	data, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	var request createRequest
	if err := request.decodeFields(data, fields); err != nil {
		return err
	}
	if request.TemplateID == "" && request.Image == "" || request.imageConflict() != "" || !mapsValid(request.Metadata, false) || !mapsValid(request.EnvVars, true) {
		return errCreateIntentShape
	}
	item.create = BatchCreateSpec{
		TemplateID: request.TemplateID, TimeoutSeconds: timeout,
		Image: request.Image, AutoImport: request.AutoImport, CPUCount: request.CPUCount, MemoryMB: request.MemoryMB, DiskSizeMB: request.DiskSizeMB,
		Metadata: request.Metadata, EnvVars: request.EnvVars,
		Egress: request.Egress, Network: request.Network, AllowInternetAccess: request.AllowInternet, QoS: request.QoS,
		Volumes: request.Volumes, SharedDirs: request.SharedDirs, HTTPPorts: request.HTTPPorts, TCPPorts: request.TCPPorts,
		NodeSelector: request.NodeSelector, Tolerations: request.Tolerations, AutoPause: request.AutoPause,
	}
	return nil
}

// Valid checks the shared options and cross-item bounds before any operation.
func (b *BatchRequest) Valid() bool {
	if !b.Deterministic.Valid() || len(b.Items) == 0 || len(b.Items) > MaxBatchItems {
		return false
	}
	seen := make(map[string]bool)
	for i := range b.Items {
		item := &b.Items[i]
		if item.Op == "create" {
			continue
		}
		if seen[item.SandboxID] {
			return false
		}
		seen[item.SandboxID] = true
	}
	return true
}

type batchResponse struct {
	Results   []batchResult `json:"results"`
	ErrorCode string        `json:"error_code,omitempty"`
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
	BuildID     string `json:"buildID,omitempty"`
	ErrorCode   string `json:"error_code,omitempty"`
	Hint        string `json:"hint,omitempty"`
	AccessToken string `json:"accessToken,omitempty"`
	Step        string `json:"step,omitempty"`
	Generation  uint64 `json:"generation,omitempty"`
	Error       string `json:"error,omitempty"`
}

func (h *BatchHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serveBatch(w, r, false, h.execute)
}

func (b *BatchRequest) decode(w http.ResponseWriter, r *http.Request, management bool) bool {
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
	var body BatchRequest
	if !body.decode(w, r, management) || !body.Valid() {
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
					var failure *batchOperationError
					if errors.As(err, &failure) {
						switch failure.ErrorCode {
						case "image_not_cached", "image_not_found", "image_import_in_progress", qosExceedsPolicy:
							result.ErrorCode, result.Hint = failure.ErrorCode, failure.Hint
							result.TemplateID, result.BuildID = failure.TemplateID, failure.BuildID
						case "sandbox_oom_killed", "sandbox_failed":
							result.ErrorCode, result.Hint = failure.ErrorCode, failure.Hint
						}
					} else if result.Status == http.StatusGone {
						result.ErrorCode = sandboxFailureCode(core.Instance{}, err)
						_, result.Hint = rejectionAdvice(http.StatusGone)
					}
				}
			}
		})
	}
	for i := range body.Items {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	failed, qosRefused, status := 0, 0, http.StatusOK
	for i := range results {
		if results[i].Error != "" {
			failed++
			if results[i].ErrorCode == qosExceedsPolicy {
				qosRefused++
			}
		} else if results[i].Status == http.StatusAccepted {
			status = http.StatusAccepted
		}
	}
	out := batchResponse{Results: results, Succeeded: len(results) - failed, Failed: failed}
	if qosRefused == len(results) {
		// Mixed batches still report each outcome: a sibling may have run.
		status, out.ErrorCode = http.StatusBadRequest, qosExceedsPolicy
	} else if status == http.StatusAccepted {
		acceptedHeaders(w, r, "")
	}
	writeJSON(w, status, out)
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
		item.create.Deterministic = deterministic
		id, state, err := h.sandboxes.CreateSandbox(r, item.create)
		if err != nil {
			return err
		}
		result.Status, result.SandboxID = http.StatusCreated, id.SandboxID
		if asyncRequested(r) || item.create.AutoImport && (state == "queued" || state == "starting") {
			result.Status, result.State = http.StatusAccepted, state
		}
		result.EnvdPort, result.TemplateID, result.AccessToken = id.EnvdPort, id.TemplateID, id.AccessToken
		return nil
	}

	if h.auth == nil || (item.Op == "rewind" && h.rewind == nil) || (item.Op == "delete" && h.sandboxes == nil) {
		return nodeagent.ErrRewindBackendUnavailable
	}
	id, err := h.auth.AuthorizeSandbox(r, item.SandboxID)
	if err != nil {
		return err
	}
	if id.SandboxID != item.SandboxID {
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
		restored, err := h.rewind.Rewind(ctx, nodeagent.RewindRequest{Identity: id, Step: item.Step})
		if err != nil {
			return err
		}
		result.Status, result.Step, result.Generation = http.StatusOK, item.Step, restored.Generation
	}
	result.SandboxID = id.SandboxID
	return nil
}

func batchStatus(err error) (int, string) {
	var failure *batchOperationError
	switch {
	case errors.As(err, &failure):
		return failure.status, failure.Message
	case errors.Is(err, nodeagent.ErrFailed):
		return http.StatusGone, sandboxFailureMessage(sandboxFailureCode(core.Instance{}, err))
	case errors.Is(err, ErrRewindUnauthorized):
		return http.StatusUnauthorized, "authorization required"
	case errors.Is(err, nodeagent.ErrInvalidStepName), errors.Is(err, nodeagent.ErrInvalidSandboxID):
		return http.StatusBadRequest, "invalid step or sandbox ID"
	case errors.Is(err, ErrRewindSandboxNotFound), errors.Is(err, nodeagent.ErrStepNotFound), errors.Is(err, nodeagent.ErrSandboxNotFound):
		return http.StatusNotFound, "step or sandbox not found"
	case errors.Is(err, worker.ErrRetiredCheckpointHooks):
		return http.StatusConflict, worker.ErrRetiredCheckpointHooks.Error()
	case errors.Is(err, nodeagent.ErrRewindVolumesAttached):
		return http.StatusConflict, nodeagent.ErrRewindVolumesAttached.Error()
	case errors.Is(err, nodeagent.ErrRewindVolumeMismatch):
		return http.StatusConflict, nodeagent.ErrRewindVolumeMismatch.Error()
	case errors.Is(err, nodeagent.ErrStepExists), errors.Is(err, nodeagent.ErrRewindInProgress):
		return http.StatusConflict, "step already exists or sandbox is busy"
	default:
		return http.StatusServiceUnavailable, "sandbox operation unavailable"
	}
}
