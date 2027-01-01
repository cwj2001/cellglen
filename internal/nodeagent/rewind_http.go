package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/worker"
)

type stepResponse struct {
	Name         string    `json:"name"`
	SandboxID    string    `json:"sandboxID"`
	CreatedAt    time.Time `json:"createdAt"`
	Sequence     uint64    `json:"sequence"`
	Active       bool      `json:"active"`
	ArtifactRef  string    `json:"artifactRef"`
	EvictedSteps []string  `json:"evictedSteps,omitempty"`
}

type stepForkRequest struct {
	Step            string                    `json:"step"`
	Count           int                       `json:"count"`
	Concurrency     int                       `json:"concurrency,omitempty"`
	RollbackOnError bool                      `json:"rollbackOnError,omitempty"`
	Deterministic   *DeterministicRolloutSpec `json:"deterministic,omitempty"`
}

type stepForkBranchResponse struct {
	Branch      int    `json:"branch"`
	SandboxID   string `json:"sandboxID,omitempty"`
	AccessToken string `json:"accessToken,omitempty"`
	Error       string `json:"error,omitempty"`
	RolledBack  bool   `json:"rolledBack,omitempty"`
}

type stepForkResponse struct {
	SourceSandboxID string                   `json:"sourceSandboxID"`
	Step            string                   `json:"step"`
	ArtifactRef     string                   `json:"artifactRef"`
	Created         int                      `json:"created"`
	Failed          int                      `json:"failed"`
	Branches        []stepForkBranchResponse `json:"branches"`
}

func publicStepFork(result ForkFromStepResult) stepForkResponse {
	out := stepForkResponse{
		SourceSandboxID: result.SourceSandboxID, Step: result.Step, ArtifactRef: result.Artifact.Ref,
		Created: result.Created, Failed: result.Failed, Branches: make([]stepForkBranchResponse, len(result.Branches)),
	}
	for n, b := range result.Branches {
		branch := &out.Branches[n]
		branch.Branch, branch.RolledBack = b.Branch, b.RolledBack
		if !b.RolledBack {
			branch.SandboxID, branch.AccessToken = b.Identity.SandboxID, b.Identity.AccessToken
		}
		if b.Err == nil {
			continue
		}
		switch {
		case branch.SandboxID != "":
			branch.Error = "rollback_failed"
		case errors.Is(b.Err, context.Canceled), errors.Is(b.Err, context.DeadlineExceeded):
			branch.Error = "cancelled"
		case errors.Is(b.Err, ErrRewindVolumesAttached):
			branch.Error = "rewind_volumes_attached"
		case errors.Is(b.Err, ErrRewindIdentityMismatch):
			branch.Error = "identity_mismatch"
		default:
			branch.Error = "spawn_failed"
		}
	}
	return out
}

func publicStep(s StepCheckpoint) stepResponse {
	return stepResponse{s.Name, s.SandboxID, s.CreatedAt, s.Sequence, s.Active, s.Artifact.Ref, s.EvictedSteps}
}

func writeStepJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func sandboxFailureCode(err error) string {
	if !errors.Is(err, ErrFailed) {
		return ""
	}
	var execution *Error
	if errors.As(err, &execution) && execution.Code == "sandbox_oom_killed" {
		return execution.Code
	}
	return "sandbox_failed"
}

func writeStepError(w http.ResponseWriter, err error) {
	if code := sandboxFailureCode(err); code != "" {
		message := "Sandbox failed; inspect its details or logs, or delete it to dismiss the failure."
		if code == "sandbox_oom_killed" {
			message = "Sandbox was killed after exceeding its memory limit; inspect its logs or delete it to dismiss the failure."
		}
		writeStepJSON(w, http.StatusGone, struct {
			Code      int    `json:"code"`
			ErrorCode string `json:"error_code"`
			Message   string `json:"message"`
		}{Code: http.StatusGone, ErrorCode: code, Message: message})
		return
	}
	status := http.StatusServiceUnavailable
	switch {
	case errors.Is(err, ErrForkRolledBack):
		writeStepJSON(w, http.StatusConflict, map[string]string{"error": "fork_rolled_back"})
		return
	case errors.Is(err, ErrDenied):
		status = http.StatusForbidden
	case errors.Is(err, ErrInvalidSandboxID), errors.Is(err, ErrInvalidStepName), errors.Is(err, ErrInvalidForkCount), errors.Is(err, ErrInvalidRolloutClock):
		status = http.StatusBadRequest
	case errors.Is(err, ErrSandboxNotFound), errors.Is(err, ErrStepNotFound):
		status = http.StatusNotFound
	case errors.Is(err, worker.ErrRetiredCheckpointHooks):
		writeStepJSON(w, http.StatusConflict, map[string]string{"error": "retired_lifecycle_hooks"})
		return
	case errors.Is(err, ErrRewindVolumesAttached):
		writeStepJSON(w, http.StatusConflict, map[string]string{"error": "rewind_volumes_attached"})
		return
	case errors.Is(err, ErrRewindVolumeMismatch):
		writeStepJSON(w, http.StatusConflict, map[string]string{"error": "rewind_volume_mismatch"})
		return
	case errors.Is(err, ErrStepExists), errors.Is(err, ErrRewindInProgress), errors.Is(err, errRewindNetworkMismatch):
		status = http.StatusConflict
	}
	// Never send a native error, private artifact metadata or credentials.
	writeStepJSON(w, status, map[string]string{"error": http.StatusText(status)})
}

func optionalStepHeader(r *http.Request, name, want string) bool {
	values := r.Header.Values(name)
	return len(values) == 0 || len(values) == 1 && values[0] == want
}

func (a *Agent) serveRewind(w http.ResponseWriter, r *http.Request) {
	if !a.local && (r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
		!a.peerMatchesRole(r.TLS.PeerCertificates[0], roleController)) ||
		!optionalStepHeader(r, HeaderNodeID, a.cfg.ID) || !optionalStepHeader(r, HeaderClusterID, a.cfg.ClusterID) ||
		!optionalStepHeader(r, HeaderIncarnation, a.Incarnation()) {
		writeStepError(w, ErrDenied)
		return
	}
	sid, path, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/sandboxes/"), "/")
	if !ValidRewindSandboxID(sid) || r.URL.RawPath != "" || r.URL.RawQuery != "" {
		writeStepError(w, ErrInvalidSandboxID)
		return
	}
	var op string
	switch r.Method + " " + path {
	case "POST checkpoints/step":
		op = "step"
	case "POST checkpoints/step/fork":
		op = "fork"
	case "GET checkpoints/steps":
		op = "steps"
	case "POST rewind":
		op = "rewind"
	default:
		writeStepError(w, ErrSandboxNotFound)
		return
	}
	a.mu.Lock()
	i, err := a.rewindInstanceLocked(r.Context(), sid, op == "rewind")
	if err == nil {
		a.wg.Add(1)
	}
	a.mu.Unlock()
	if err == nil {
		defer a.wg.Done()
	}
	if !optionalStepHeader(r, HeaderGeneration, "0") && !optionalStepHeader(r, HeaderGeneration, strconv.FormatUint(i.Owner.Generation, 10)) {
		writeStepError(w, ErrDenied)
		return
	}
	w, r = a.traceManagement(w, r, op)
	if err != nil {
		writeStepError(w, err)
		return
	}
	var input struct {
		Step      string `json:"step"`
		Overwrite bool   `json:"overwrite"`
	}
	var fork stepForkRequest
	if op != "steps" {
		var rewind struct {
			Step string `json:"step"`
		}
		var body any = &input
		switch op {
		case "rewind":
			body = &rewind
		case "fork":
			body = &fork
		}
		if !a.decodeStep(w, r, body) {
			writeStepError(w, ErrInvalidStepName)
			return
		}
		switch op {
		case "rewind":
			input.Step = rewind.Step
		case "fork":
			input.Step = fork.Step
			if fork.Count < 1 || fork.Count > MaxForkCount || fork.Concurrency < 0 {
				writeStepError(w, ErrInvalidForkCount)
				return
			}
			if !fork.Deterministic.Valid() {
				writeStepError(w, ErrInvalidRolloutClock)
				return
			}
		}
		if !ValidRewindStepName(input.Step) {
			writeStepError(w, ErrInvalidStepName)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(a.cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	stop := context.AfterFunc(a.lifeCtx, cancel)
	defer stop()
	identity := rewindIdentity(i)
	if op == "steps" || op == "fork" {
		if err := a.rewind.backend.VerifySandboxState(ctx, identity); err != nil {
			writeStepError(w, err)
			return
		}
	}
	switch op {
	case "fork":
		if a.hasWritableVolumesAttached(sid) {
			writeStepError(w, ErrRewindVolumesAttached)
			return
		}
		result, err := a.stepForker.ForkFromStep(ctx, ForkFromStepRequest{
			SourceSandboxID: sid, StepName: fork.Step, Count: fork.Count, Concurrency: fork.Concurrency,
			RollbackOnError: fork.RollbackOnError, Deterministic: fork.Deterministic,
		})
		if err != nil {
			if result.Created > 0 {
				writeStepJSON(w, http.StatusInternalServerError, publicStepFork(result))
			} else {
				writeStepError(w, err)
			}
			return
		}
		writeStepJSON(w, http.StatusOK, publicStepFork(result))
	case "step":
		s, err := a.rewind.CaptureStep(ctx, CaptureStepRequest{Identity: identity, Step: input.Step, Overwrite: input.Overwrite})
		if err != nil {
			writeStepError(w, err)
			return
		}
		writeStepJSON(w, http.StatusCreated, publicStep(s))
	case "steps":
		steps, generation, err := a.rewind.ListStepsWithGeneration(sid)
		if err != nil {
			writeStepError(w, err)
			return
		}
		list := make([]stepResponse, len(steps))
		for n, s := range steps {
			list[n] = publicStep(s)
		}
		writeStepJSON(w, http.StatusOK, map[string]any{"sandboxID": sid, "generation": generation, "steps": list})
	case "rewind":
		result, err := a.rewind.Rewind(ctx, RewindRequest{Identity: identity, Step: input.Step})
		if err != nil {
			writeStepError(w, err)
			return
		}
		writeStepJSON(w, http.StatusOK, map[string]any{"sandboxID": sid, "step": result.Step, "generation": result.Generation,
			"previousGeneration": result.PreviousGeneration, "restoredAt": result.RestoredAt, "identityPreserved": result.IdentityPreserved})
	}
}

func (a *Agent) decodeStep(w http.ResponseWriter, r *http.Request, body any) bool {
	media, _, err := mime.ParseMediaType(one(r, "Content-Type"))
	if err != nil || media != "application/json" {
		return false
	}
	const limit = 16 << 10
	if !a.local {
		allowance, _ := managementjson.Allowance(a.cfg.ManagementBodyTimeoutSeconds)
		return managementjson.Decode(w, managementjson.WithAllowance(r, allowance), body, limit) == nil
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	return decoder.Decode(body) == nil && decoder.Decode(&struct{}{}) == io.EOF
}
