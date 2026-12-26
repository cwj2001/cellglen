package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/volumes"
)

var errOwningNodeNotFenced = errors.New("owning node is not fenced or absent")

func (s *Server) verifyNodeFencedOrAbsent(ctx context.Context, nodeID string) error {
	var store NodeRegistryStore
	if s.registryAPI != nil {
		store = s.registryAPI.cfg.Store
	} else if s.directory != nil {
		store = s.directory.cfg.Store
	}
	// Neither the watcher's absence nor an older router fence can authorize a
	// mutation: another controller may already have installed a new owner.
	var reg RegisteredNode
	if store != nil {
		var err error
		reg, err = lookupRegisteredNode(ctx, store, nodeID)
		if err != nil && !errors.Is(err, ErrRegisteredNodeNotFound) {
			return err
		}
	}

	s.router.mu.RLock()
	defer s.router.mu.RUnlock()
	n := s.router.byID[nodeID]
	if n != nil && !n.registered {
		// Static pins take precedence over a conflicting registry record.
		if s.isNodeFencedLocked(n) {
			return nil
		}
		return errOwningNodeNotFenced
	}
	if reg.NodeID != "" {
		if reg.FencedIncarnation != "" && reg.FencedIncarnation == reg.Incarnation {
			return nil
		}
		if n != nil && n.info.Owner.Incarnation == reg.Incarnation &&
			s.cfg.NodeFailover != nil && s.cfg.NodeFailover.FencedIncarnations[nodeID] == reg.Incarnation {
			return nil
		}
		return errOwningNodeNotFenced
	}
	if n == nil || s.isNodeFencedLocked(n) {
		return nil
	}
	return errOwningNodeNotFenced
}

// Use the bounded management decoder before checking the exact wire keys,
// including duplicates and nulls which encoding/json otherwise accepts.
func decodeNodeCleanupRequest(w http.ResponseWriter, r *http.Request, dst any, optional bool, keys ...string) error {
	var raw json.RawMessage
	var err error
	if optional {
		err = managementjson.DecodeOptional(w, r, &raw, 64<<10)
	} else {
		err = decode(w, r, &raw)
	}
	if err != nil || len(raw) == 0 {
		return err
	}
	return parseNodeCleanupRequest(raw, dst, keys...)
}

type forceDetachVolumeRequest struct {
	NodeID    string `json:"nodeID"`
	SandboxID string `json:"sandboxID,omitempty"`
}

func (s *Server) forceDetachVolume(w http.ResponseWriter, r *http.Request) {
	if s.volumes == nil {
		reject(w, http.StatusNotImplemented, "persistent workspace volumes are disabled")
		return
	}
	id, ctx := r.PathValue("id"), r.Context()
	var req forceDetachVolumeRequest
	if r.URL.ForceQuery || r.URL.RawQuery != "" || decodeNodeCleanupRequest(w, r, &req, true, "nodeID", "sandboxID") != nil ||
		volumes.ValidateVolumeID(id) != nil || req.NodeID != "" && volumes.ValidateNodeID(req.NodeID) != nil ||
		req.SandboxID != "" && volumes.ValidateSandboxID(req.SandboxID) != nil {
		volumeError(w, volumes.ErrInvalidInput)
		return
	}
	if req.NodeID == "" {
		attachments, err := s.volumes.store.ListAttachments(ctx, id)
		if err != nil {
			volumeError(w, err)
			return
		}
		if len(attachments) == 0 {
			reject(w, http.StatusNotFound, "volume attachment not found")
			return
		}
		req.NodeID = attachments[0].NodeID
		for _, a := range attachments[1:] {
			if a.NodeID != req.NodeID {
				reject(w, http.StatusBadRequest, "nodeID required when volume has attachments across multiple nodes")
				return
			}
		}
	}
	switch err := s.verifyNodeFencedOrAbsent(ctx, req.NodeID); {
	case errors.Is(err, errOwningNodeNotFenced):
		rejectNodeCleanupConflict(w, "owning_node_not_fenced", "owning node must be fenced or removed from the cluster before force-detaching its volumes")
		return
	case err != nil:
		reject(w, http.StatusServiceUnavailable, "node registry unavailable")
		return
	}
	evicted, err := s.volumes.manager.ForceReleaseVolumeAttachments(ctx, id, req.NodeID, req.SandboxID)
	switch {
	case errors.Is(err, volumes.ErrAttachmentNotFound):
		reject(w, http.StatusNotFound, "volume attachment not found")
	case err != nil:
		volumeError(w, err)
	default:
		writeJSON(w, http.StatusOK, struct {
			VolumeID      string                      `json:"volumeID"`
			NodeID        string                      `json:"nodeID"`
			EvictedCount  int                         `json:"evictedCount"`
			NewFenceToken uint64                      `json:"newFenceToken"`
			Evicted       []volumes.EvictedAttachment `json:"evicted"`
		}{id, req.NodeID, len(evicted), evicted[0].NewFenceToken, evicted})
	}
}
