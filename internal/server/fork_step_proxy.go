//go:build linux

package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

type localStepForkerProvider interface {
	LocalStepForker(context.Context, core.Instance) (*nodeagent.StepForker, func(), error)
}

// The controller and node share this public wire format, not the engine's
// internal artifact, identity and error representations.
type forkStepRequest struct {
	Step            string                              `json:"step,omitempty"`
	Count           int                                 `json:"count,omitempty"`
	Concurrency     int                                 `json:"concurrency,omitempty"`
	RollbackOnError bool                                `json:"rollbackOnError,omitempty"`
	Deterministic   *nodeagent.DeterministicRolloutSpec `json:"deterministic,omitempty"`
}

type forkStepResponse struct {
	SourceSandboxID string           `json:"sourceSandboxID,omitempty"`
	Step            string           `json:"step,omitempty"`
	ArtifactRef     string           `json:"artifactRef,omitempty"`
	Created         int              `json:"created"`
	Failed          int              `json:"failed"`
	Branches        []forkStepBranch `json:"branches,omitempty"`
}

type forkStepBranch struct {
	Branch      int    `json:"branch"`
	SandboxID   string `json:"sandboxID,omitempty"`
	AccessToken string `json:"accessToken,omitempty"`
	Error       string `json:"error,omitempty"`
	RolledBack  bool   `json:"rolledBack,omitempty"`
}

func (s *sandboxGateway) forkStep(w http.ResponseWriter, r *http.Request) {
	proxy := &rewindProxy{gateway: s, ctx: r.Context()}
	defer proxy.close()
	api := proxy.api()
	id, ok := api.rewindAuthorize(w, r)
	if !ok {
		return
	}
	var body forkStepRequest
	if !api.rewindDecode(w, r, &body) || !nodeagent.ValidRewindStepName(body.Step) || body.Count < 1 || body.Count > nodeagent.MaxForkCount || body.Concurrency < 0 || !body.Deterministic.Valid() {
		reject(w, http.StatusBadRequest, "invalid step fork request")
		return
	}
	if !s.router.admits(proxy.node) {
		s.rejectCapacity(w, "no accepting execution node")
		return
	}

	var result forkStepResponse
	var err error
	status := http.StatusOK
	if proxy.node.config.Address == "" {
		result, err = proxy.forkLocal(r.Context(), body)
		if err != nil && result.Created > 0 {
			status, err = http.StatusInternalServerError, nil
		}
	} else {
		status, err = proxy.call(r.Context(), id.SandboxID, "checkpoints/step/fork", &body, http.StatusOK, &result)
	}
	if err != nil {
		rewindReject(w, err)
		return
	}
	partial := status == http.StatusInternalServerError
	if result.SourceSandboxID != id.SandboxID || len(result.Branches) != body.Count || result.Created < 0 || result.Failed < 0 ||
		result.Step != body.Step && (!partial || result.Step != "") {
		rewindReject(w, nodeagent.ErrRewindIdentityMismatch)
		return
	}

	// A surviving branch can report a rollback error, but a successfully
	// rolled-back branch must never expose credentials.
	live := 0
	for i := range result.Branches {
		b := &result.Branches[i]
		if b.RolledBack || (!partial && b.Error != "") {
			b.SandboxID, b.AccessToken = "", ""
			continue
		}
		if b.SandboxID == "" && b.AccessToken == "" {
			continue
		}
		if b.SandboxID == "" || b.SandboxID == id.SandboxID || (id.AccessToken != "" && b.AccessToken == id.AccessToken) {
			rewindReject(w, nodeagent.ErrRewindIdentityMismatch)
			return
		}
		live++
	}
	if partial && (live == 0 || live != result.Created) {
		rewindReject(w, nodeagent.ErrRewindBackendUnavailable)
		return
	}
	if sink := s.currentSink(); sink != nil {
		// Every branch uses the source's pinned profile, including on a remote node.
		event := creationEvent(proxy.forkSource)
		for _, branch := range result.Branches {
			if branch.SandboxID != "" {
				event.SandboxID = branch.SandboxID
				sink.Emit(event)
			}
		}
	}
	writeJSON(w, status, result)
}

func (p *rewindProxy) forkLocal(ctx context.Context, body forkStepRequest) (forkStepResponse, error) {
	provider, ok := p.node.service.(localStepForkerProvider)
	if !ok {
		return forkStepResponse{}, nodeagent.ErrRewindBackendUnavailable
	}
	forker, release, err := provider.LocalStepForker(ctx, *p.forkSource)
	if err != nil {
		return forkStepResponse{}, err
	}
	defer release()
	result, err := forker.ForkFromStep(ctx, nodeagent.ForkFromStepRequest{
		SourceSandboxID: p.forkSource.ID, StepName: body.Step, Count: body.Count,
		Concurrency: body.Concurrency, RollbackOnError: body.RollbackOnError, Deterministic: body.Deterministic,
	})
	if err != nil && result.Created == 0 {
		return forkStepResponse{}, err
	}
	out := forkStepResponse{
		SourceSandboxID: result.SourceSandboxID, Step: result.Step, ArtifactRef: result.Artifact.Ref,
		Created: result.Created, Failed: result.Failed, Branches: make([]forkStepBranch, len(result.Branches)),
	}
	for i, br := range result.Branches {
		b := &out.Branches[i]
		b.Branch, b.RolledBack = br.Branch, br.RolledBack
		if !br.RolledBack {
			b.SandboxID, b.AccessToken = br.Identity.SandboxID, br.Identity.AccessToken
		}
		switch {
		case br.Err == nil:
		case b.SandboxID != "":
			b.Error = "rollback_failed"
		case errors.Is(br.Err, context.Canceled), errors.Is(br.Err, context.DeadlineExceeded):
			b.Error = "cancelled"
		case errors.Is(br.Err, nodeagent.ErrRewindVolumesAttached):
			b.Error = "rewind_volumes_attached"
		case errors.Is(br.Err, nodeagent.ErrRewindIdentityMismatch):
			b.Error = "identity_mismatch"
		default:
			b.Error = "spawn_failed"
		}
	}
	return out, err
}
