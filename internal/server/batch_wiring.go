//go:build linux

package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func (s *sandboxGateway) registerBatchRoute(mux *http.ServeMux, create http.HandlerFunc) {
	execute := func(r *http.Request, item *batchItem, deterministic *nodeagent.DeterministicRolloutSpec, result *batchResult) error {
		// Authorization pins a node (and, locally, an agent lifetime) to one item.
		svc := &batchSandboxService{
			rewindProxy: rewindProxy{gateway: s, ctx: r.Context()},
			create:      create, op: item.Op, index: result.Index,
		}
		defer svc.close()
		err := NewBatchHandler(svc, svc, svc).execute(r, item, deterministic, result)
		result.BuildID = svc.buildID
		return err
	}
	mux.HandleFunc(batchPattern, s.api(func(w http.ResponseWriter, r *http.Request) {
		serveBatch(w, r, true, execute)
	}))
}

type batchSandboxService struct {
	rewindProxy
	create  http.HandlerFunc
	op      string
	index   int
	buildID string
}

func (s *batchSandboxService) AuthorizeSandbox(r *http.Request, id string) (nodeagent.SandboxIdentity, error) {
	return s.authorizeSandbox(r, id, s.op)
}

func (s *batchSandboxService) CreateSandbox(r *http.Request, spec BatchCreateSpec) (nodeagent.SandboxIdentity, string, error) {
	var id nodeagent.SandboxIdentity
	var httpPorts *[]int
	if spec.HTTPPorts != nil {
		// [] closes every app port; omission retains the node defaults.
		httpPorts = &spec.HTTPPorts
	}
	body, err := json.Marshal(struct {
		BatchCreateSpec
		HTTPPorts *[]int `json:"httpPorts,omitempty"`
	}{spec, httpPorts})
	if err != nil {
		return id, "", err
	}
	req, err := http.NewRequestWithContext(WithWritePriority(r.Context(), PriorityBatch), http.MethodPost, "/v2/sandboxes", bytes.NewReader(body))
	if err != nil {
		return id, "", err
	}
	req.Header = r.Header
	want := http.StatusCreated
	if asyncRequested(r) {
		req.URL.RawQuery = "async=true"
		want = http.StatusAccepted
	}
	if keys := r.Header.Values("Idempotency-Key"); validIdempotencyKey(keys) {
		// Distinct, bounded keys even for identical creates in the same batch.
		// Leave invalid headers for the single-create handler to reject.
		req.Header = r.Header.Clone()
		req.Header.Set("Idempotency-Key", fmt.Sprintf("batch:%x:%d", sha256.Sum256([]byte(keys[0])), s.index))
	}
	data, err := batchOperation(s.create, req, want)
	if err != nil {
		return id, "", err
	}
	var descriptor struct{ SandboxID, TemplateID, EnvdAccessToken, State, BuildID string }
	if err := json.Unmarshal(data, &descriptor); err != nil {
		return id, "", err
	}
	s.buildID = descriptor.BuildID
	return nodeagent.SandboxIdentity{
		SandboxID: descriptor.SandboxID, TemplateID: descriptor.TemplateID,
		AccessToken: descriptor.EnvdAccessToken, EnvdPort: core.EnvdPort,
	}, descriptor.State, nil
}

func (s *batchSandboxService) DeleteSandbox(r *http.Request, id nodeagent.SandboxIdentity) error {
	if s.node.routeCtx != nil && s.node.routeCtx.Err() != nil {
		return ErrRewindSandboxNotFound
	}
	_, err := batchOperation(func(w http.ResponseWriter, r *http.Request) {
		s.gateway.deleteOnNode(w, r.Context(), s.node, id.SandboxID)
	}, r, http.StatusNoContent)
	return err
}

// Only propagate errors already projected for a single-item API caller.
type batchOperationError struct {
	status     int
	Message    string `json:"message,omitempty"`
	ErrorCode  string `json:"error_code,omitempty"`
	Hint       string `json:"hint,omitempty"`
	TemplateID string `json:"templateID,omitempty"`
	BuildID    string `json:"buildID,omitempty"`
}

func (e *batchOperationError) Error() string { return e.Message }

func batchOperation(handler http.HandlerFunc, r *http.Request, want int) ([]byte, error) {
	w := &createCapture{header: make(http.Header)}
	handler(w, r)
	if w.status == want || want == http.StatusCreated && w.status == http.StatusAccepted {
		return w.Bytes(), nil
	}
	failure := &batchOperationError{status: w.status}
	if json.Unmarshal(w.Bytes(), failure) != nil || failure.Message == "" {
		return nil, nodeagent.ErrRewindBackendUnavailable
	}
	return nil, failure
}
