package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/volumes"
)

// Leave time for the structured reply before the node's 15s publish-head budget.
const volumeHeadPublicationTimeout = 12 * time.Second

func (s *Server) registerInternalVolumeRoutes(mux *http.ServeMux) {
	for _, op := range []string{"can-attach", "attach", "renew", "suspend", "reattach", "detach", "list-node-attachments", "inspect-node-volume", "publish-head"} {
		mux.HandleFunc("POST /internal/volumes/"+op, s.managementInput(func(w http.ResponseWriter, r *http.Request) {
			if s.volumes == nil {
				reject(w, http.StatusNotImplemented, "persistent workspace volumes are disabled")
				return
			}
			if op == "publish-head" {
				ctx, cancel := context.WithTimeout(r.Context(), volumeHeadPublicationTimeout)
				defer cancel()
				r = r.WithContext(ctx)
			}
			node, installed := s.authenticateNodeVolumeRPC(w, r, op)
			if node == "" {
				return
			}
			var q nodeagent.VolumeLeaseRequest
			if r.URL.RawQuery != "" || decode(w, r, &q) != nil {
				writeInternalVolumeError(w, volumes.ErrInvalidInput)
				return
			}
			if !installed {
				// A new agent needs to expose its incarnation before it can
				// be registered. Never read a prior owner's leases by name.
				if q.NodeID != node {
					writeInternalVolumeError(w, volumes.ErrAttachmentOwner)
					return
				}
				writeJSON(w, http.StatusOK, nodeagent.VolumeLeaseResponse{Attachments: &[]volumes.Attachment{}})
				return
			}
			out, err := s.volumes.nodeLease(r.Context(), node, op, q)
			if err != nil {
				writeInternalVolumeError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		}))
	}
}

func oneHeader(r *http.Request, key string) string {
	if values := r.Header.Values(key); len(values) == 1 {
		return values[0]
	}
	return ""
}

// Only list-node-attachments can authenticate an uninstalled identity. An
// empty node means the request was rejected and the response already sent.
func (s *Server) authenticateNodeVolumeRPC(w http.ResponseWriter, r *http.Request, op string) (nodeID string, installed bool) {
	node, inc := oneHeader(r, nodeagent.HeaderNodeID), oneHeader(r, nodeagent.HeaderIncarnation)
	if inc == "" || !s.nodePeer(r, node) ||
		oneHeader(r, nodeagent.HeaderClusterID) != s.cfg.ClusterID || oneHeader(r, nodeagent.HeaderGeneration) != "0" {
		reject(w, http.StatusForbidden, "node identity mismatch")
		return "", false
	}
	observability.MarkTraceAuthorized(r.Context())
	for polled := false; ; polled = true {
		s.router.mu.RLock()
		n := s.router.byID[node]
		fenced := s.isIncarnationFencedLocked(node, inc, n)
		current := ""
		if n != nil {
			current = n.info.Owner.Incarnation
		}
		staticOwner := n != nil && current == inc && !n.registered
		s.router.mu.RUnlock()
		// A new identity may have reached a different controller first. A
		// failed refresh is never evidence of lost authority.
		if !fenced && current != inc && !polled && s.directory != nil {
			if _, err := s.directory.PollOnce(r.Context()); err != nil {
				writeInternalVolumeError(w, err)
				return "", false
			}
			continue
		}
		if !fenced && !staticOwner && s.directory != nil {
			// Even a matching router entry may have just been removed on
			// another replica. The recent projection is not exact authority.
			retired, err := s.directory.cfg.Store.IsIncarnationTombstoned(r.Context(), node, inc)
			if err != nil {
				writeInternalVolumeError(w, err)
				return "", false
			}
			fenced = retired
		}
		if fenced {
			writeJSON(w, http.StatusConflict, nodeagent.VolumeLeaseError{Code: http.StatusConflict,
				ErrorCode: nodeagent.ErrorCodeNodeIncarnationFenced, VolumeError: "stale_fence_token",
				Message: "node incarnation is fenced", NodeID: node, FencedIncarnation: inc})
			return "", false
		}
		if current == inc {
			return node, true
		}
		if n == nil && op == "list-node-attachments" {
			return node, false
		}
		if current != "" {
			writeJSON(w, http.StatusConflict, nodeagent.VolumeLeaseError{Code: http.StatusConflict,
				ErrorCode: "node_incarnation_superseded", VolumeError: "stale_fence_token", Message: "node incarnation superseded"})
		} else {
			reject(w, http.StatusServiceUnavailable, "node directory unavailable")
		}
		return "", false
	}
}

func (api *volumeAPI) nodeLease(ctx context.Context, node, op string, q nodeagent.VolumeLeaseRequest) (nodeagent.VolumeLeaseResponse, error) {
	var out nodeagent.VolumeLeaseResponse
	if (op == "attach" && q.Phase == "begin" || op == "reattach" || op == "list-node-attachments" || q.NodeID != "") && q.NodeID != node {
		return out, volumes.ErrAttachmentOwner
	}
	id, sandbox, token := q.VolumeID, q.SandboxID, q.FenceToken
	store := api.store
	if op == "attach" && q.Phase == "confirm" || op == "renew" || op == "suspend" || op == "detach" || op == "reattach" {
		att, err := store.GetAttachment(ctx, id, sandbox)
		switch {
		case err == nil && att.NodeID != node:
			return out, volumes.ErrAttachmentOwner
		case err != nil && !errors.Is(err, volumes.ErrAttachmentNotFound):
			return out, err
		}
		// Let the catalog distinguish missing bindings from older fence
		// epochs. It rechecks ownership transactionally before mutation.
		ctx = volumes.WithAttachmentNode(ctx, node)
	}
	now := time.Now().UTC()
	var err error
	var v volumes.Volume
	var b volumes.Attachment
	var list []volumes.Attachment
	switch op {
	case "can-attach":
		allowed, err := store.CanAttach(ctx, id, sandbox, q.ReadOnly)
		return nodeagent.VolumeLeaseResponse{CanAttach: &allowed}, err
	case "attach":
		switch q.Phase {
		case "begin":
			v, b, err = store.AttachVolume(ctx, volumes.AttachSpec{VolumeID: id, SandboxID: sandbox, NodeID: node,
				MountPath: q.MountPath, ReadOnly: q.ReadOnly, LeaseTTL: q.LeaseTTL, ExpectedRevision: q.ExpectedRevision}, now)
		case "confirm":
			b, err = store.ConfirmAttach(ctx, id, sandbox, token, now)
			if err == nil {
				v, err = store.GetVolume(ctx, id)
			}
		default:
			return out, volumes.ErrInvalidInput
		}
		out.Volume, out.Attachment = &v, &b
	case "renew":
		b, err = store.RenewLease(ctx, id, sandbox, token, now.Add(q.LeaseTTL), now)
		out.Attachment = &b
	case "suspend":
		v, b, err = store.PrepareSuspend(ctx, id, sandbox, token, now)
		out.Volume, out.Attachment = &v, &b
	case "reattach":
		if token == 0 {
			return out, volumes.ErrInvalidInput
		}
		v, b, err = store.ReattachOnResume(ctx, volumes.ReattachSpec{VolumeID: id, SandboxID: sandbox, NodeID: node,
			MountPath: q.MountPath, FenceToken: token, PreserveFenceToken: q.PreserveFenceToken, LeaseTTL: q.LeaseTTL}, now)
		out.Volume, out.Attachment = &v, &b
	case "detach":
		v, err = store.DetachVolume(ctx, id, sandbox, token, now)
		out.Volume = &v
	case "list-node-attachments":
		list, err = store.ListNodeAttachments(ctx, node)
		out.Attachments = &list
	case "publish-head":
		if q.Publication == nil {
			return out, volumes.ErrInvalidInput
		}
		if api.manager == nil {
			return out, volumes.ErrUnsupportedState
		}
		if err := api.manager.PublishHead(ctx, node, id, sandbox, token, *q.Publication); err != nil {
			return out, err
		}
		out.PublishedManifest = q.Publication.ManifestSHA256
	case "inspect-node-volume":
		v, err = store.GetVolume(ctx, id)
		if err == nil {
			list, err = store.ListAttachments(ctx, id)
		}
		list = slices.DeleteFunc(list, func(a volumes.Attachment) bool { return a.NodeID != node })
		out.Volume, out.Attachments = &v, &list
	default:
		return out, volumes.ErrInvalidInput
	}
	if out.Attachments != nil && list == nil {
		list = []volumes.Attachment{}
	}
	// The parent epoch can identify a different reader's lease. Only the
	// caller's own binding tokens are authority on the node wire.
	if out.Volume != nil {
		out.Volume.FenceToken = 0
	}
	return out, err
}

func writeInternalVolumeError(w http.ResponseWriter, err error) {
	if errors.Is(err, volumes.ErrAttachmentOwner) {
		reject(w, http.StatusForbidden, "volume attachment owner mismatch")
		return
	}
	failure := nodeagent.VolumeLeaseFailure(err)
	retryAfterUnavailable(w, failure.Code)
	writeJSON(w, failure.Code, failure)
}
