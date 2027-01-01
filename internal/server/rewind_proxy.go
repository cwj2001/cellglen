package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Each request (or batch item) owns its proxy. Operations must use the exact
// node authorized for that request, even when the route changes concurrently.
type rewindProxy struct {
	gateway    *sandboxGateway
	node       *executionNode
	ctx        context.Context
	local      *nodeagent.RewindManager
	forkSource *core.Instance
	port       int
	release    func()
}

func (p *rewindProxy) close() {
	if p.release != nil {
		p.release()
	}
}

func (p *rewindProxy) api() *RewindAPI {
	api := NewRewindAPI(p, p, WithRewindOptionalContentType())
	api.management = true
	return api
}

func (s *sandboxGateway) registerRewindRoutes(mux *http.ServeMux) {
	wrap := func(handler func(*RewindAPI, http.ResponseWriter, *http.Request)) http.HandlerFunc {
		return s.api(func(w http.ResponseWriter, r *http.Request) {
			proxy := &rewindProxy{gateway: s, ctx: r.Context()}
			defer proxy.close()
			handler(proxy.api(), w, r)
		})
	}
	registerRewindHandlers(mux, wrap((*RewindAPI).CreateStepCheckpoint), wrap((*RewindAPI).ListStepCheckpoints), wrap((*RewindAPI).RewindSandbox))
	mux.HandleFunc("POST /v2/sandboxes/{id}/checkpoints/step/fork", s.sandboxWriteAPI(observability.OpCreate, s.forkStep))
}

func (p *rewindProxy) AuthorizeSandbox(r *http.Request, id string) (nodeagent.SandboxIdentity, error) {
	return p.authorizeSandbox(r, id, path.Base(r.URL.Path))
}

func (p *rewindProxy) authorizeSandbox(r *http.Request, id, op string) (nodeagent.SandboxIdentity, error) {
	n, err := p.gateway.router.resolve(id)
	if err != nil {
		return nodeagent.SandboxIdentity{}, ErrRewindSandboxNotFound
	}
	i, err := n.service.Instance(r.Context(), id)
	failureCode := sandboxFailureCode(i, err)
	var execution *nodeagent.Error
	retry := i.State == "rewind-pending" && op == "rewind" && errors.As(err, &execution) && execution.Pending
	if err != nil && !retry && failureCode == "" {
		if errors.Is(err, nodeagent.ErrNotFound) || errors.Is(err, nodeagent.ErrDenied) || errors.As(err, &execution) && execution.Code == "expired" {
			err = ErrRewindSandboxNotFound
		}
		return nodeagent.SandboxIdentity{}, err
	}
	if i.ID != id || i.Owner != n.info.Owner || (n.routeCtx != nil && n.routeCtx.Err() != nil) {
		return nodeagent.SandboxIdentity{}, ErrRewindSandboxNotFound
	}
	if failureCode != "" && (op != "delete" || i.State != "failed") {
		return nodeagent.SandboxIdentity{}, &nodeagent.Error{Code: failureCode}
	}
	if failureCode == "" && !i.ExpiresAt.After(time.Now()) {
		return nodeagent.SandboxIdentity{}, ErrRewindSandboxNotFound
	}
	// Deletion needs no rewind manager and also applies to suspended
	// sandboxes and to retained failures past their original lease.
	if op == "delete" {
		p.node = n
		return nodeagent.SandboxIdentity{SandboxID: id}, nil
	}
	if i.State != "running" && !retry {
		return nodeagent.SandboxIdentity{}, ErrRewindSandboxNotFound
	}
	p.node = n
	if op == "fork" {
		p.forkSource = new(i)
	} else if n.config.Address == "" {
		a, ok := n.service.(*nodeagent.Agent)
		if !ok {
			return nodeagent.SandboxIdentity{}, nodeagent.ErrRewindBackendUnavailable
		}
		p.local, p.release, err = a.LocalRewind(r.Context(), i, r.Method == http.MethodGet)
		if err != nil {
			return nodeagent.SandboxIdentity{}, err
		}
		p.port, _ = i.HostPort(core.EnvdPort)
		if p.port == 0 {
			p.port = core.EnvdPort // Direct peer networking has no host port.
		}
	}
	return nodeagent.SandboxIdentity{SandboxID: id, AccessToken: i.AccessToken, EnvdPort: core.EnvdPort, TemplateID: i.TemplateID, LeaseDeadline: i.ExpiresAt}, nil
}

// The pool, execution headers and TLS pin all belong to one route snapshot.
type rewindNodeTransport struct {
	node      *executionNode
	address   string
	owner     core.ExecutionOwner
	routeCtx  context.Context
	transport *http.Transport
	stop      func() bool
}

func (e *rewindNodeTransport) close() {
	if e.stop != nil {
		e.stop()
	}
	e.transport.CloseIdleConnections()
}

func (s *sandboxGateway) rewindTransport(n *executionNode) (*rewindNodeTransport, error) {
	s.rewindTransportsMu.Lock()
	defer s.rewindTransportsMu.Unlock()
	owner, address, route := n.info.Owner, n.config.Address, n.routeCtx
	if s.rewindTransportsClosed || route != nil && route.Err() != nil {
		return nil, nodeagent.ErrRewindBackendUnavailable
	}
	if old := s.rewindTransports[owner.NodeID]; old != nil {
		if old.node == n && old.address == address && old.owner == owner && old.routeCtx == route {
			return old, nil
		}
		delete(s.rewindTransports, owner.NodeID)
		old.close()
	}
	if address == "" || s.cfg.TLS == nil {
		return nil, nodeagent.ErrRewindBackendUnavailable
	}
	tr, err := nodeagent.ControllerTransport(*s.cfg.TLS, s.cfg.ControllerIdentity, func(cert *x509.Certificate) bool {
		return cert.Subject.CommonName == owner.NodeID
	})
	if err != nil {
		return nil, err
	}
	tr.MaxIdleConns, tr.MaxIdleConnsPerHost = 16, 8
	e := &rewindNodeTransport{node: n, address: address, owner: owner, routeCtx: route, transport: tr}
	if route != nil {
		e.stop = context.AfterFunc(route, func() {
			s.rewindTransportsMu.Lock()
			defer s.rewindTransportsMu.Unlock()
			if s.rewindTransports[owner.NodeID] == e {
				delete(s.rewindTransports, owner.NodeID)
				e.transport.CloseIdleConnections()
			}
		})
	}
	if s.rewindTransports == nil {
		s.rewindTransports = make(map[string]*rewindNodeTransport)
	}
	s.rewindTransports[owner.NodeID] = e
	return e, nil
}

func (s *sandboxGateway) closeRewindTransports() {
	s.rewindTransportsMu.Lock()
	s.rewindTransportsClosed = true
	entries := s.rewindTransports
	s.rewindTransports = nil
	s.rewindTransportsMu.Unlock()
	for _, e := range entries {
		e.close()
	}
}

// The command client exposes neither an arbitrary HTTP method nor its private
// transport. Use the same pinned mTLS role and execution headers, no redirects.
func (p *rewindProxy) call(ctx context.Context, id, action string, body any, want int, out any) (int, error) {
	e, err := p.gateway.rewindTransport(p.node)
	if err != nil {
		return 0, err
	}
	owner, cfg := e.owner, &p.gateway.cfg
	method := http.MethodGet
	var reader io.Reader
	if body != nil {
		method = http.MethodPost
		data, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(data)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(cfg.Worker.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	endpoint := strings.TrimSuffix(e.address, "/") + "/v1/sandboxes/" + id + "/" + action
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return 0, err
	}
	nodeagent.InjectTraceparent(req)
	req.Header.Set(nodeagent.HeaderClusterID, cfg.ClusterID)
	req.Header.Set(nodeagent.HeaderNodeID, owner.NodeID)
	req.Header.Set(nodeagent.HeaderIncarnation, owner.Incarnation)
	req.Header.Set(nodeagent.HeaderGeneration, strconv.FormatUint(owner.Generation, 10))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if e.routeCtx != nil && e.routeCtx.Err() != nil {
		return 0, nodeagent.ErrRewindBackendUnavailable
	}
	resp, err := e.transport.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
	}()
	switch resp.StatusCode {
	case 400:
		return 0, nodeagent.ErrInvalidStepName
	case 404:
		return 0, nodeagent.ErrStepNotFound
	case http.StatusGone:
		var problem struct {
			Code      int    `json:"code"`
			ErrorCode string `json:"error_code"`
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, rewindBodyLimit+1))
		if err == nil && len(data) <= rewindBodyLimit && json.Unmarshal(data, &problem) == nil && problem.Code == http.StatusGone {
			switch problem.ErrorCode {
			case "sandbox_oom_killed", "sandbox_failed":
				return 0, &nodeagent.Error{Code: problem.ErrorCode}
			}
		}
	case 409:
		var problem struct {
			Error string `json:"error"`
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, rewindBodyLimit+1))
		if err == nil && len(data) <= rewindBodyLimit && json.Unmarshal(data, &problem) == nil {
			switch problem.Error {
			case "retired_lifecycle_hooks":
				return 0, worker.ErrRetiredCheckpointHooks
			case "rewind_volumes_attached":
				return 0, nodeagent.ErrRewindVolumesAttached
			case "rewind_volume_mismatch":
				return 0, nodeagent.ErrRewindVolumeMismatch
			case "fork_rolled_back":
				return 0, nodeagent.ErrForkRolledBack
			}
		}
		return 0, nodeagent.ErrStepExists
	case want, http.StatusInternalServerError:
		// A failed step rollback can still return live sandbox identities.
		if resp.StatusCode != want && action != "checkpoints/step/fork" {
			break
		}
		limited := &io.LimitedReader{R: resp.Body, N: (2 << 20) + 1}
		dec := json.NewDecoder(limited)
		if dec.Decode(out) == nil && dec.Decode(new(any)) == io.EOF && limited.N > 0 {
			return resp.StatusCode, nil
		}
	}
	return 0, nodeagent.ErrRewindBackendUnavailable
}

func (step rewindCheckpointResponse) checkpoint() nodeagent.StepCheckpoint {
	return nodeagent.StepCheckpoint{
		Name: step.Name, SandboxID: step.SandboxID, CreatedAt: step.CreatedAt,
		Sequence: step.Sequence, Active: step.Active, Artifact: nodeagent.StepArtifact{Ref: step.ArtifactRef}, EvictedSteps: step.EvictedSteps,
	}
}

func (p *rewindProxy) CaptureStep(ctx context.Context, req nodeagent.CaptureStepRequest) (nodeagent.StepCheckpoint, error) {
	if p.local != nil {
		req.Identity.EnvdPort = p.port
		return p.local.CaptureStep(ctx, req)
	}
	var step rewindCheckpointResponse
	body := map[string]any{"step": req.Step, "overwrite": req.Overwrite}
	if _, err := p.call(ctx, req.Identity.SandboxID, "checkpoints/step", body, 201, &step); err != nil {
		return nodeagent.StepCheckpoint{}, err
	}
	if step.SandboxID != req.Identity.SandboxID || step.Name != req.Step {
		return nodeagent.StepCheckpoint{}, nodeagent.ErrRewindIdentityMismatch
	}
	return step.checkpoint(), nil
}

func (p *rewindProxy) ListStepsWithGeneration(id string) ([]nodeagent.StepCheckpoint, uint64, error) {
	if p.local != nil {
		return p.local.ListStepsWithGeneration(id)
	}
	var result struct {
		SandboxID  string
		Generation uint64
		Steps      []rewindCheckpointResponse
	}
	if _, err := p.call(p.ctx, id, "checkpoints/steps", nil, 200, &result); err != nil {
		return nil, 0, err
	}
	if result.SandboxID != id {
		return nil, 0, nodeagent.ErrRewindIdentityMismatch
	}
	steps := make([]nodeagent.StepCheckpoint, len(result.Steps))
	for i, step := range result.Steps {
		if step.SandboxID != id {
			return nil, 0, nodeagent.ErrRewindIdentityMismatch
		}
		steps[i] = step.checkpoint()
	}
	return steps, result.Generation, nil
}

func (p *rewindProxy) Rewind(ctx context.Context, req nodeagent.RewindRequest) (nodeagent.RewindResult, error) {
	if p.local != nil {
		req.Identity.EnvdPort = p.port
		result, err := p.local.Rewind(ctx, req)
		result.Identity.EnvdPort = core.EnvdPort
		return result, err
	}
	var result struct {
		SandboxID string
		nodeagent.RewindResult
	}
	if _, err := p.call(ctx, req.Identity.SandboxID, "rewind", map[string]string{"step": req.Step}, 200, &result); err != nil {
		return nodeagent.RewindResult{}, err
	}
	if result.SandboxID != req.Identity.SandboxID || result.Step != req.Step || !result.IdentityPreserved {
		return nodeagent.RewindResult{}, nodeagent.ErrRewindIdentityMismatch
	}
	result.Identity = req.Identity
	return result.RewindResult, nil
}
