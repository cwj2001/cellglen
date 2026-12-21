//go:build linux

package server

import (
	"context"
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
	if !api.rewindDecode(w, r, &body) || !nodeagent.ValidRewindStepName(body.Step) || body.Count < 1 || body.Count > nodeagent.MaxForkCount || body.Concurrency < 0 {
		reject(w, http.StatusBadRequest, "invalid step fork request")
		return
	}
	var result forkStepResponse
	var err error
	if proxy.forkSource != nil {
		result, err = proxy.forkLocal(r.Context(), body)
	} else {
		err = proxy.call(r.Context(), id.SandboxID, "checkpoints/step/fork", &body, http.StatusOK, &result)
	}
	if err != nil {
		rewindReject(w, err)
		return
	}
	if result.SourceSandboxID != id.SandboxID || result.Step != body.Step || len(result.Branches) != body.Count || result.Created < 0 || result.Failed < 0 {
		rewindReject(w, nodeagent.ErrRewindIdentityMismatch)
		return
	}
	writeJSON(w, http.StatusOK, result)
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
	if err != nil {
		return forkStepResponse{}, err
	}
	out := forkStepResponse{
		SourceSandboxID: result.SourceSandboxID, Step: result.Step, ArtifactRef: result.Artifact.Ref,
		Created: result.Created, Failed: result.Failed, Branches: make([]forkStepBranch, len(result.Branches)),
	}
	for i, br := range result.Branches {
		b := &out.Branches[i]
		b.Branch, b.RolledBack = br.Branch, br.RolledBack
		if br.Err != nil {
			b.Error = br.Err.Error()
		} else if !br.RolledBack {
			b.SandboxID, b.AccessToken = br.Identity.SandboxID, br.Identity.AccessToken
		}
	}
	return out, nil
}
