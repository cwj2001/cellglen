package server

import (
	"net/http"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func (s *sandboxGateway) suspend(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Level       string `json:"level"`
		OperationID string `json:"operationID"`
	}
	if decode(w, r, &request) != nil || (request.Level != "resident" && request.Level != "hibernate" && request.Level != "remote") || !identifier.MatchString(request.OperationID) {
		reject(w, 400, "suspend requires level resident, hibernate or remote and a stable operationID")
		return
	}
	// Resolve only the original pinned owner. Suspension is not placement and
	// must never consult admission, mint an identity or acquire a new lifetime.
	node, err := s.router.resolve(r.PathValue("id"))
	if err != nil {
		s.instanceError(w, err)
		return
	}
	service, ok := node.service.(nodeagent.SuspensionService)
	if !ok {
		s.instanceError(w, nodeagent.ErrConflict)
		return
	}
	instance, err := service.Suspend(r.Context(), r.PathValue("id"), request.Level, request.OperationID)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	state := "paused"
	switch request.Level {
	case "hibernate":
		state = "hibernated"
	case "remote":
		state = "remote-hibernated"
	}
	if !completedSuspension(instance, r.PathValue("id"), state, node.info.Owner) {
		s.operationError(w, &nodeagent.Error{Code: "unknown"}, "sandbox suspension failed")
		return
	}
	writeJSON(w, 200, s.details(instance))
}

func (s *sandboxGateway) resume(w http.ResponseWriter, r *http.Request) {
	var request struct {
		OperationID string `json:"operationID"`
	}
	if decode(w, r, &request) != nil || !identifier.MatchString(request.OperationID) {
		reject(w, 400, "resume requires a stable operationID")
		return
	}
	w, r, trace := s.traceRequest(w, r, "resume")
	resolve := trace.Start("resume", "owner")
	node, err := s.router.resolve(r.PathValue("id"))
	resolve.End()
	if err != nil {
		s.instanceError(w, err)
		return
	}
	service, ok := node.service.(nodeagent.SuspensionService)
	if !ok {
		s.instanceError(w, nodeagent.ErrConflict)
		return
	}
	call := trace.Start("resume", "node_resume")
	instance, err := service.Resume(r.Context(), r.PathValue("id"), request.OperationID)
	call.End()
	if err != nil {
		s.instanceError(w, err)
		return
	}
	if !completedSuspension(instance, r.PathValue("id"), "running", node.info.Owner) {
		s.operationError(w, &nodeagent.Error{Code: "unknown"}, "sandbox resume failed")
		return
	}
	// Resume is an explicitly authorized token-bearing response, like connect;
	// status/list/suspend remain token-free.
	response := s.details(instance)
	response["envdAccessToken"] = instance.AccessToken
	writeJSON(w, 200, response)
}

func completedSuspension(instance core.Instance, id, state string, owner core.ExecutionOwner) bool {
	return instance.ID == id && instance.State == state && instance.Owner.NodeID == owner.NodeID && instance.Owner.Incarnation == owner.Incarnation && instance.Owner.Generation > 0
}
