package server

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/phasetrace"
)

const lifetimeOperationHeader = "X-CellGlen-Operation-ID"
const lifetimeOutcomeHeader = "X-CellGlen-Lifetime-Outcome"

// Match the node's logical operation identity vocabulary, not execution IDs:
// callers may use UUIDs or their own stable identities within this SID's scope.
var lifetimeOperationIdentity = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,200}$`)
var suspensionOperationIdentity = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func suspensionOperation(w http.ResponseWriter, r *http.Request, node *executionNode) (string, bool) {
	values := r.Header.Values(lifetimeOperationHeader)
	var operation string
	if len(values) != 0 {
		if len(values) != 1 || !suspensionOperationIdentity.MatchString(values[0]) {
			reject(w, 400, "invalid suspension operation identity")
			return "", false
		}
		operation = values[0]
	} else {
		var err error
		operation, err = core.NewExecutionID(node.info.RouteTag, false)
		if err != nil {
			reject(w, 503, "operation identity unavailable")
			return "", false
		}
	}
	w.Header().Set(lifetimeOperationHeader, operation)
	return operation, true
}

func lifetimeOperation(w http.ResponseWriter, r *http.Request, node *executionNode) (string, bool) {
	values := r.Header.Values(lifetimeOperationHeader)
	var operation string
	if len(values) != 0 {
		if len(values) != 1 || !lifetimeOperationIdentity.MatchString(values[0]) {
			reject(w, 400, "invalid lifetime operation identity")
			return "", false
		}
		operation = values[0]
	} else {
		var err error
		operation, err = core.NewExecutionID(node.info.RouteTag, false)
		if err != nil {
			reject(w, 503, "operation identity unavailable")
			return "", false
		}
	}
	w.Header().Set(lifetimeOperationHeader, operation)
	return operation, true
}

func (s *sandboxGateway) setTimeout(w http.ResponseWriter, r *http.Request) {
	principal := spawnPrincipal(r.Context())
	if principal != nil && !s.checkSpawnChild(w, r, principal) {
		return
	}
	var request struct {
		Timeout *int `json:"timeout"`
	}
	if err := decode(w, r, &request); err != nil || request.Timeout == nil {
		reject(w, 400, "timeout must be an integer number of seconds")
		return
	}
	if _, err := s.timeout(request.Timeout); err != nil {
		reject(w, 400, err.Error())
		return
	}
	// Resolve the owner locator without reading current expiry. The node must
	// authenticate an original operation replay before checking today's lease.
	node, err := s.router.resolve(r.PathValue("id"))
	if err != nil {
		s.instanceError(w, err)
		return
	}
	if _, ok := s.router.scope(node).timeout(request.Timeout, *request.Timeout); !ok {
		reject(w, 400, "timeout outside configured limits")
		return
	}
	operation, ok := lifetimeOperation(w, r, node)
	if !ok {
		return
	}
	command := nodeagent.TimeoutRequest{ID: r.PathValue("id"), OperationID: operation, TimeoutSeconds: *request.Timeout}
	if principal != nil {
		deadline, live := s.liveSpawnDeadline(w, r.Context(), principal.claims)
		if !live {
			return
		}
		if time.Now().Add(time.Duration(*request.Timeout) * time.Second).After(deadline) {
			reject(w, http.StatusForbidden, "timeout exceeds spawn capability deadline")
			return
		}
		command.ExpiresNoLaterThan = deadline.UTC()
		command.OperationID = "spawn-" + scopedSpawnIdentity(principal, operation)
	}
	_, err = node.service.SetTimeout(r.Context(), command)
	if err != nil {
		s.operationError(w, err, "lifetime update failed")
		return
	}
	w.Header().Set(lifetimeOutcomeHeader, "succeeded")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (s *sandboxGateway) connect(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Timeout *int  `json:"timeout"`
		Memory  *bool `json:"memory"`
	}
	if r.ContentLength != 0 {
		if err := decode(w, r, &request); err != nil {
			reject(w, 400, "invalid connect request")
			return
		}
	}
	if request.Memory != nil && !*request.Memory {
		reject(w, 400, "filesystem-only resume connect option is not supported")
		return
	}
	id := r.PathValue("id")
	if request.Timeout != nil {
		if _, err := s.timeout(request.Timeout); err != nil {
			reject(w, 400, err.Error())
			return
		}
	}
	w, r, trace := s.traceRequest(w, r, "connect")
	resolve := trace.Start("connect", "owner")
	node, err := s.router.resolve(id)
	resolve.End()
	if err != nil {
		s.instanceError(w, err)
		return
	}
	if request.Timeout != nil {
		if _, ok := s.router.scope(node).timeout(request.Timeout, *request.Timeout); !ok {
			reject(w, 400, "timeout outside configured limits")
			return
		}
	}
	// Check current state first so suspended sandboxes auto-resume per E2B v2.55.0
	// (returning 201 Created), while running sandboxes retain the exact 200 OK path.
	lookup := trace.Start("connect", "instance")
	// A ready journal row can precede the release of the startup's mutation
	// fence. WaitReady also covers that window and is an instant read otherwise.
	var instance core.Instance
	if waiter, ok := node.service.(interface {
		WaitReady(context.Context, string) (core.Instance, error)
	}); ok {
		instance, err = waiter.WaitReady(r.Context(), id)
	} else {
		instance, err = node.service.Instance(r.Context(), id)
	}
	lookup.End()
	if s.rejectIfFailed(w, instance, err) {
		return
	}
	var execution *nodeagent.Error
	if errors.As(err, &execution) && execution.Code == "startup_wait_unavailable" {
		s.instanceError(w, err)
		return
	}
	if err == nil && (instance.State == "queued" || instance.State == "starting") {
		s.instanceError(w, nodeagent.ErrConflict)
		return
	}
	if err == nil && (instance.State == "paused" || instance.State == "hibernated" || instance.State == "remote-hibernated") {
		s.autoResumeConnect(w, r, node, id, request.Timeout, trace)
		return
	}
	if request.Timeout == nil {
		if err != nil {
			s.instanceError(w, err)
			return
		}
		if instance.State != "running" {
			s.instanceError(w, nodeagent.ErrConflict)
			return
		}
		s.writeDescriptor(w, http.StatusOK, instance, false, "")
		return
	}
	operation, ok := lifetimeOperation(w, r, node)
	if !ok {
		return
	}
	update := trace.Start("connect", "extend")
	_, err = node.service.SetTimeout(r.Context(), nodeagent.TimeoutRequest{ID: id, OperationID: operation, TimeoutSeconds: *request.Timeout, ExtendOnly: true})
	update.End()
	if err != nil {
		s.operationError(w, err, "lifetime update failed")
		return
	}
	// The original lifetime operation succeeded, even if it is a replay whose
	// lease has since expired or current readiness/custody cannot provide a
	// connection. Never undo or resubmit the update because this read fails.
	w.Header().Set(lifetimeOutcomeHeader, "succeeded")
	instance, err = node.service.Instance(r.Context(), id)
	if s.rejectIfFailed(w, instance, err) {
		return
	}
	if err != nil {
		s.operationError(w, err, "lifetime update succeeded; current connection unavailable")
		return
	}
	if instance.State != "running" {
		s.instanceError(w, nodeagent.ErrConflict)
		return
	}
	s.writeDescriptor(w, http.StatusOK, instance, false, "lifetimeSet:"+operation)
}

func (s *sandboxGateway) autoResumeConnect(w http.ResponseWriter, r *http.Request, node *executionNode, id string, timeout *int, trace *phasetrace.Recorder) {
	service, ok := node.service.(nodeagent.SuspensionService)
	if !ok {
		s.instanceError(w, nodeagent.ErrConflict)
		return
	}
	operation, ok := suspensionOperation(w, r, node)
	if !ok {
		return
	}
	call := trace.Start("connect", "node_resume")
	ctx, span := s.currentOTLP().Start(r.Context(), "resume")
	resumed, err := service.Resume(ctx, id, operation)
	span.End(err == nil && completedSuspension(resumed, id, "running", node.info.Owner))
	call.End()
	if err != nil {
		s.instanceError(w, err)
		return
	}
	if !completedSuspension(resumed, id, "running", node.info.Owner) {
		s.operationError(w, &nodeagent.Error{Code: "unknown"}, "sandbox resume failed")
		return
	}
	if timeout != nil {
		tOp := operation + ":t"
		if _, tErr := node.service.SetTimeout(r.Context(), nodeagent.TimeoutRequest{ID: id, OperationID: tOp, TimeoutSeconds: *timeout, ExtendOnly: true}); tErr != nil {
			s.operationError(w, tErr, "lifetime update failed after resume")
			return
		}
		w.Header().Set(lifetimeOutcomeHeader, "succeeded")
		refreshed, err := node.service.Instance(r.Context(), id)
		if s.rejectIfFailed(w, refreshed, err) {
			return
		}
		if err != nil {
			s.operationError(w, err, "lifetime update succeeded; current connection unavailable")
			return
		}
		if refreshed.State != "running" {
			s.instanceError(w, nodeagent.ErrConflict)
			return
		}
		resumed = refreshed
	}
	s.writeDescriptor(w, http.StatusCreated, resumed, false, "resume:"+operation)
}
