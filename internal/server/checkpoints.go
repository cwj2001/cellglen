package server

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

var checkpointCursor = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

func (s *sandboxGateway) registerCheckpointRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/snapshots/{id}/publish", s.api(s.publishCheckpoint))
	mux.HandleFunc("GET /v1/checkpoints", s.api(s.listCheckpoints))
	mux.HandleFunc("GET /v1/checkpoints/{id}", s.api(s.checkpointInfo))
	mux.HandleFunc("DELETE /v1/checkpoints/{id}", s.api(s.deleteCheckpoint))
	mux.HandleFunc("POST /v1/checkpoints/{id}/restore", s.sandboxWriteAPI(observability.OpRestore, s.restoreCheckpoint))
}

func checkpointQuery(raw string) (url.Values, bool) {
	query, err := url.ParseQuery(raw)
	if err != nil {
		return nil, false
	}
	for _, values := range query {
		if len(values) != 1 || values[0] == "" {
			return nil, false
		}
	}
	return query, true
}

func (s *sandboxGateway) listCheckpoints(w http.ResponseWriter, r *http.Request) {
	if s.checkpoints == nil {
		reject(w, http.StatusNotImplemented, "shared checkpoints are not configured")
		return
	}
	query, ok := checkpointQuery(r.URL.RawQuery)
	if !ok {
		reject(w, http.StatusBadRequest, "invalid checkpoint list query")
		return
	}
	opts := checkpointstore.ListOptions{Limit: 50}
	for key, values := range query {
		switch key {
		case "limit":
			limit, err := strconv.ParseUint(values[0], 10, 8)
			if err != nil || limit < 1 || limit > 200 {
				reject(w, http.StatusBadRequest, "invalid checkpoint list limit")
				return
			}
			opts.Limit = int(limit)
		case "cursor":
			if !checkpointCursor.MatchString(values[0]) {
				reject(w, http.StatusBadRequest, "invalid checkpoint list cursor")
				return
			}
			opts.Cursor = values[0]
		default:
			reject(w, http.StatusBadRequest, "invalid checkpoint list query")
			return
		}
	}
	page, err := s.checkpoints.List(r.Context(), opts)
	if err != nil {
		checkpointStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *sandboxGateway) deleteCheckpoint(w http.ResponseWriter, r *http.Request) {
	if s.checkpoints == nil {
		reject(w, http.StatusNotImplemented, "shared checkpoints are not configured")
		return
	}
	if emptyBody(w, r) != nil {
		reject(w, http.StatusBadRequest, "invalid checkpoint delete request")
		return
	}
	tombstone, err := s.checkpoints.Delete(r.Context(), r.PathValue("id"))
	if err != nil {
		checkpointStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		ID             string    `json:"id"`
		ManifestSHA256 string    `json:"manifestSHA256"`
		DeletedAt      time.Time `json:"deletedAt"`
		State          string    `json:"state"`
	}{tombstone.ID, tombstone.ManifestSHA256, tombstone.DeletedAt, "tombstoned"})
}

func checkpointStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, checkpointstore.ErrInvalid):
		reject(w, http.StatusBadRequest, "invalid checkpoint request")
	case errors.Is(err, checkpointstore.ErrNotFound):
		reject(w, http.StatusNotFound, "checkpoint is not published")
	case errors.Is(err, checkpointstore.ErrPinned):
		reject(w, http.StatusConflict, "checkpoint is pinned by active remote-hibernated sandbox")
	case errors.Is(err, checkpointstore.ErrConflict), errors.Is(err, checkpointstore.ErrCorrupt):
		reject(w, http.StatusConflict, "checkpoint identity or content conflict")
	default:
		reject(w, http.StatusServiceUnavailable, "checkpoint store unavailable")
	}
}

// Publication and accepted restore history belong to the pinned node. Current
// template metadata governs only new admissions, never a change of receiver.
type checkpointPublishRequest struct {
	Version         int    `json:"version,omitempty"`
	SnapshotID      string `json:"snapshotID,omitempty"`
	OperationID     string `json:"operationID"`
	NodeID          string `json:"nodeID,omitempty"`
	NodeIncarnation string `json:"nodeIncarnation,omitempty"`
	Generation      uint64 `json:"generation,omitempty"`
	State           string `json:"state,omitempty"`
}

func (s *sandboxGateway) publishCheckpoint(w http.ResponseWriter, r *http.Request) {
	var request checkpointPublishRequest
	if r.ContentLength != 0 {
		if decode(w, r, &request) != nil {
			reject(w, 400, "invalid checkpoint publication request")
			return
		}
	}
	id := r.PathValue("id")
	if request.OperationID == "" {
		request.OperationID = id
	}
	if len(request.OperationID) > 200 {
		reject(w, 400, "invalid publication identity")
		return
	}
	node, err := s.router.resolve(id)
	if err != nil {
		s.instanceError(w, err)
		return
	}
	if (request.Version != 0 && request.Version != 1) || (request.SnapshotID != "" && request.SnapshotID != id) || (request.NodeID != "" && request.NodeID != node.config.ID) || (request.NodeIncarnation != "" && request.NodeIncarnation != node.info.Owner.Incarnation) || (request.Generation != 0 && request.Generation != node.info.Owner.Generation) {
		reject(w, 409, "saved publication owner changed")
		return
	}
	receipt, err := node.service.PublishCheckpoint(r.Context(), id, request.OperationID)
	if err != nil {
		var execution *nodeagent.Error
		if errors.As(err, &execution) && execution.Pending {
			writeJSON(w, http.StatusAccepted, checkpointPublishRequest{Version: 1, SnapshotID: id, OperationID: request.OperationID, NodeID: node.config.ID, NodeIncarnation: node.info.Owner.Incarnation, Generation: node.info.Owner.Generation, State: "unknown"})
			return
		}
		s.checkpointError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, receipt)
}

type checkpointRestoreRequest struct {
	Version                int               `json:"version,omitempty"`
	ManifestVersion        int               `json:"manifestVersion,omitempty"`
	State                  string            `json:"state,omitempty"`
	CheckpointID           string            `json:"checkpointID,omitempty"`
	NodeIncarnation        string            `json:"nodeIncarnation,omitempty"`
	Generation             uint64            `json:"generation,omitempty"`
	TemplateID             string            `json:"templateID,omitempty"`
	TemplateManifestSHA256 string            `json:"templateManifestSHA256,omitempty"`
	CPUCount               int               `json:"cpuCount,omitempty"`
	MemoryMB               int               `json:"memoryMB,omitempty"`
	DiskSizeMB             int               `json:"diskSizeMB,omitempty"`
	ManifestSHA256         string            `json:"manifestSHA256"`
	Timeout                *int              `json:"timeout"`
	NodeID                 string            `json:"nodeID"`
	OperationID            string            `json:"operationID"`
	SandboxID              string            `json:"sandboxID"`
	StorageBindingID       string            `json:"storageBindingID"`
	StorageMode            string            `json:"storageMode,omitempty"`
	CredentialRoutes       []string          `json:"credentialRoutes,omitempty"`
	Volumes                volumeAttachments `json:"volumes,omitempty"`
}

func (d *executionRouter) checkpointReceiver(id string) (*executionNode, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	node := d.byID[id]
	if node == nil {
		return nil, nodeagent.ErrNotFound
	}
	return node, nil
}
func (s *sandboxGateway) restoreCheckpoint(w http.ResponseWriter, r *http.Request) {
	var request checkpointRestoreRequest
	if decode(w, r, &request) != nil || request.ManifestSHA256 == "" {
		reject(w, 400, "invalid checkpoint restore request")
		return
	}
	manifestVersion := request.ManifestVersion
	if manifestVersion == 0 {
		manifestVersion = 1
	}
	if !checkpointstore.ValidReceiptVersion(manifestVersion) {
		reject(w, 400, "invalid checkpoint restore request")
		return
	}
	var restoreRoutes []string
	if len(request.CredentialRoutes) > 0 {
		var routeErr error
		restoreRoutes, routeErr = egress.NormalizeCredentialRoutes(request.CredentialRoutes)
		if routeErr != nil {
			reject(w, 400, "invalid checkpoint restore request")
			return
		}
	}
	seconds, err := s.timeout(request.Timeout)
	if err != nil {
		reject(w, 400, "timeout outside configured limits")
		return
	}
	if request.OperationID != "" && request.NodeID == "" && request.SandboxID == "" {
		reject(w, 400, "stable restore operation requires nodeID or saved sandboxID")
		return
	}
	if len(request.OperationID) > 180 {
		reject(w, 400, "invalid restore identity")
		return
	}
	fresh := request.SandboxID == ""
	selectedTemplate := request.TemplateID
	var manifest string
	if fresh && selectedTemplate != "" {
		selectedTemplate, manifest, err = s.resolveTemplate(r.Context(), selectedTemplate)
		if err != nil {
			templateBuildError(w, err)
			return
		}
	}
	var node *executionNode
	if !fresh {
		node, err = s.router.resolve(request.SandboxID)
		if err == nil && request.NodeID != "" && node.config.ID != request.NodeID {
			reject(w, 409, "saved restore target conflicts with requested node")
			return
		}
	} else if request.NodeID != "" {
		node, err = s.router.checkpointReceiver(request.NodeID)
	} else {
		node, err = s.router.candidateFor(r.Context(), selectedTemplate)
	}
	if err != nil {
		s.checkpointError(w, err)
		return
	}
	receipt := checkpointstore.Receipt{Version: manifestVersion, ID: r.PathValue("id"), ManifestSHA256: request.ManifestSHA256}
	if selectedTemplate == "" {
		var ok bool
		selectedTemplate, ok = s.router.nodeDefaultCheckpointTemplate(node)
		if !ok {
			reject(w, 409, "saved restore owner or profile changed")
			return
		}
		// Resolve an implicit multi-template selection before first admission.
		// Never inspect an archive just to replay a saved command.
		if fresh && selectedTemplate == "" && s.templateMetadata != nil {
			desc, err := node.service.CheckpointInfo(r.Context(), receipt)
			if err != nil {
				s.checkpointError(w, err)
				return
			}
			selectedTemplate = desc.TemplateID
		}
	}

	// A saved SID proves routing, not acceptance. Preserve the original
	// command even if the name was withdrawn or rebound to another template.
	var publicationErr error
	if !fresh || request.TemplateID == "" {
		resolved, pin, err := s.resolveTemplate(r.Context(), selectedTemplate)
		switch {
		case err != nil:
			publicationErr = err
		case !fresh && resolved != selectedTemplate, selectedTemplate == "" && s.templateMetadata != nil:
			publicationErr = templatebuild.ErrNotReady
		default:
			selectedTemplate, manifest = resolved, pin
		}
		if fresh && publicationErr != nil {
			templateBuildError(w, publicationErr)
			return
		}
	}
	var profileCPU, profileMem, profileDisk int
	if selectedTemplate != "" {
		tpl, ok := s.router.nodeTemplate(node, selectedTemplate)
		if !ok || !matchesPublication(tpl, manifest) ||
			(!fresh || request.TemplateManifestSHA256 != "") && request.TemplateManifestSHA256 != tpl.ManifestSHA256 {
			if fresh {
				reject(w, 409, "saved restore owner or profile changed")
				return
			}
			if publicationErr == nil {
				publicationErr = templatebuild.ErrNotReady
			}
			profileCPU, profileMem, profileDisk = request.CPUCount, request.MemoryMB, request.DiskSizeMB
		} else {
			profileCPU, profileMem, profileDisk = tpl.Profile.CPUCount, tpl.Profile.MemoryMB, tpl.Profile.DiskSizeMB
			if fresh {
				request.TemplateManifestSHA256 = tpl.ManifestSHA256
			}
		}
	}
	if (request.Version != 0 && request.Version != 1) || (request.CheckpointID != "" && request.CheckpointID != r.PathValue("id")) || (request.NodeIncarnation != "" && request.NodeIncarnation != node.info.Owner.Incarnation) || (request.Generation != 0 && request.Generation != node.info.Owner.Generation) || (request.CPUCount != 0 && request.CPUCount != profileCPU) || (request.MemoryMB != 0 && request.MemoryMB != profileMem) || (request.DiskSizeMB != 0 && request.DiskSizeMB != profileDisk) {
		reject(w, 409, "saved restore owner or profile changed")
		return
	}
	command := nodeagent.CreateRequest{TemplateID: selectedTemplate, TimeoutSeconds: seconds}
	if request.SandboxID != "" {
		command.ID = request.SandboxID
		command.OperationID = request.OperationID
		if command.OperationID == "" {
			command.OperationID = request.SandboxID
		}
	} else if request.OperationID != "" {
		command.OperationID = request.OperationID
		command.ID, err = core.ExecutionIDForOperation(node.info.RouteTag, false, "checkpoint-restore:"+request.OperationID)
		if err != nil {
			reject(w, 400, "invalid restore operation identity")
			return
		}
	} else {
		command, err = s.requestForTemplate(node, selectedTemplate, seconds)
		if err != nil {
			reject(w, 503, "sandbox identity unavailable")
			return
		}
	}
	// Replay the original command digest, including legacy unpinned restores.
	command.TemplateManifestSHA256 = request.TemplateManifestSHA256
	allowed := s.router.admits(node)
	if !allowed && fresh && request.OperationID == "" {
		s.rejectCapacity(w, "no accepting execution node")
		return
	}
	if !allowed || publicationErr != nil {
		// A stable operation may already be accepted. Only its journal can
		// distinguish a replay from an attempt to bypass current admission.
		command.CheckpointAdmission = nodeagent.CheckpointReplayOnly
	} else if manifest == "" && s.templateMetadata != nil {
		// A namespace miss authorizes static templates, not a stale dynamic
		// installation left in the receiver catalog after deletion.
		command.CheckpointAdmission = nodeagent.CheckpointStaticOnly
	}
	command.StorageBindingID = request.StorageBindingID
	command.StorageMode = request.StorageMode
	command.Volumes = request.Volumes
	if len(restoreRoutes) > 0 {
		command.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: restoreRoutes}}
	}
	instance, err := node.service.RestoreCheckpoint(r.Context(), receipt, command)
	if err != nil {
		var execution *nodeagent.Error
		if command.CheckpointAdmission == nodeagent.CheckpointReplayOnly && nodeagent.NotAccepted(err) && errors.As(err, &execution) && execution.Code == "not_accepted" {
			if publicationErr != nil {
				templateBuildError(w, publicationErr)
			} else {
				s.rejectCapacity(w, "no accepting execution node")
			}
			return
		}
		if errors.As(err, &execution) && execution.Pending {
			writeJSON(w, http.StatusAccepted, checkpointRestoreRequest{Version: 1, ManifestVersion: request.ManifestVersion, State: "unknown", CheckpointID: receipt.ID, ManifestSHA256: receipt.ManifestSHA256, Timeout: &seconds, NodeID: node.config.ID, NodeIncarnation: node.info.Owner.Incarnation, Generation: node.info.Owner.Generation, TemplateID: command.TemplateID, TemplateManifestSHA256: command.TemplateManifestSHA256, CPUCount: profileCPU, MemoryMB: profileMem, DiskSizeMB: profileDisk, OperationID: command.OperationID, SandboxID: command.ID, StorageBindingID: command.StorageBindingID, StorageMode: command.StorageMode, CredentialRoutes: restoreRoutes, Volumes: command.Volumes})
			return
		}
		s.checkpointError(w, err)
		return
	}
	s.writeDescriptor(w, http.StatusCreated, instance, false, "restore:"+command.OperationID)
}
func (s *sandboxGateway) checkpointInfo(w http.ResponseWriter, r *http.Request) {
	query, ok := checkpointQuery(r.URL.RawQuery)
	if !ok {
		reject(w, 400, "invalid checkpoint info query")
		return
	}
	receipt := checkpointstore.Receipt{Version: 1, ID: r.PathValue("id")}
	var nodeID string
	for key, values := range query {
		switch key {
		case "manifestSHA256":
			receipt.ManifestSHA256 = values[0]
		case "nodeID":
			nodeID = values[0]
		case "manifestVersion":
			switch values[0] {
			case "0", "1":
			case "2":
				receipt.Version = 2
			default:
				reject(w, 400, "invalid checkpoint manifest version")
				return
			}
		default:
			reject(w, 400, "invalid checkpoint info query")
			return
		}
	}
	if receipt.ManifestSHA256 == "" {
		reject(w, 400, "checkpoint receipt digest required")
		return
	}
	var node *executionNode
	var err error
	if nodeID != "" {
		node, err = s.router.checkpointReceiver(nodeID)
	} else {
		node, err = s.router.candidate(r.Context())
	}
	if err != nil {
		s.checkpointError(w, err)
		return
	}
	descriptor, err := node.service.CheckpointInfo(r.Context(), receipt)
	if err != nil {
		s.checkpointError(w, err)
		return
	}
	writeJSON(w, 200, descriptor)
}
func (s *sandboxGateway) checkpointError(w http.ResponseWriter, err error) {
	var execution *nodeagent.Error
	if errors.As(err, &execution) {
		switch execution.Code {
		case "checkpoint_unsupported":
			reject(w, 501, "shared checkpoints are not configured on this node")
			return
		case "checkpoint_runtime_unproven":
			reject(w, 409, "artifact lacks capture-time runtime evidence")
			return
		case "checkpoint_not_found":
			reject(w, 404, "checkpoint is not published")
			return
		case "checkpoint_invalid", "invalid_request":
			reject(w, 400, "invalid checkpoint request")
			return
		case "checkpoint_incompatible", "checkpoint_corrupt", "checkpoint_conflict", "operation_conflict", "snapshot_binding_mismatch", "template_manifest_mismatch", "instance_cancelled", "instance_conflict":
			reject(w, 409, "checkpoint identity, compatibility or target binding conflict")
			return
		}
	}
	s.operationError(w, err, "checkpoint operation unavailable")
}
