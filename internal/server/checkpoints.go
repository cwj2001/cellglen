package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/observability"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

var checkpointCursor = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var checkpointUnpinSandboxID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func (s *sandboxGateway) registerCheckpointRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/snapshots/{id}/publish", s.api(s.publishCheckpoint))
	mux.HandleFunc("GET /v1/checkpoints", s.api(s.listCheckpoints))
	mux.HandleFunc("GET /v1/checkpoints/{id}", s.api(s.checkpointInfo))
	mux.HandleFunc("DELETE /v1/checkpoints/{id}", s.api(s.deleteCheckpoint))
	mux.HandleFunc("POST /v1/checkpoints/{id}/plan", s.api(s.planCheckpoint))
	mux.HandleFunc("POST /v1/checkpoints/{id}/restore", s.sandboxWriteAPI(observability.OpRestore, s.restoreCheckpoint))
}

func (s *Server) registerCheckpointCleanupRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/checkpoints/{id}/unpin", s.writeAPI(s.unpinCheckpoint))
}

func (s *Server) unpinCheckpoint(w http.ResponseWriter, r *http.Request) {
	if s.checkpoints == nil {
		reject(w, http.StatusNotImplemented, "shared checkpoints are not configured")
		return
	}
	var req struct {
		SandboxID string `json:"sandboxID"`
		NodeID    string `json:"nodeID"`
		Force     bool   `json:"force"`
	}
	if r.URL.ForceQuery || r.URL.RawQuery != "" ||
		decodeNodeCleanupRequest(w, r, &req, false, "sandboxID", "nodeID", "force") != nil ||
		!checkpointUnpinSandboxID.MatchString(req.SandboxID) {
		reject(w, http.StatusBadRequest, "invalid checkpoint unpin request")
		return
	}
	ctx, id := r.Context(), r.PathValue("id")
	pins, err := s.checkpoints.ListPins(ctx, id)
	if err != nil {
		checkpointStoreError(w, err)
		return
	}
	for _, pin := range pins {
		if pin.SandboxID != req.SandboxID {
			continue
		}
		if req.NodeID != "" && pin.NodeID != req.NodeID {
			rejectNodeCleanupConflict(w, "pin_owner_mismatch", "checkpoint pin belongs to a different node")
			return
		}
		if !req.Force {
			switch err := s.verifyNodeFencedOrAbsent(ctx, pin.NodeID); {
			case errors.Is(err, errOwningNodeNotFenced):
				rejectNodeCleanupConflict(w, "pin_owner_not_fenced", "checkpoint pin owner must be fenced or removed from the cluster, or force must be true")
				return
			case err != nil:
				reject(w, http.StatusServiceUnavailable, "node registry unavailable")
				return
			}
		}
		if err := s.checkpoints.DeletePin(ctx, id, req.SandboxID); err != nil {
			checkpointStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			CheckpointID string `json:"checkpointID"`
			SandboxID    string `json:"sandboxID"`
			NodeID       string `json:"nodeID"`
			Unpinned     bool   `json:"unpinned"`
		}{id, req.SandboxID, pin.NodeID, true})
		return
	}
	reject(w, http.StatusNotFound, "checkpoint pin not found")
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
	Version                int                             `json:"version,omitempty"`
	ManifestVersion        int                             `json:"manifestVersion,omitempty"`
	State                  string                          `json:"state,omitempty"`
	CheckpointID           string                          `json:"checkpointID,omitempty"`
	NodeIncarnation        string                          `json:"nodeIncarnation,omitempty"`
	Generation             uint64                          `json:"generation,omitempty"`
	TemplateID             string                          `json:"templateID,omitempty"`
	TemplateManifestSHA256 string                          `json:"templateManifestSHA256,omitempty"`
	CPUCount               int                             `json:"cpuCount,omitempty"`
	MemoryMB               int                             `json:"memoryMB,omitempty"`
	DiskSizeMB             int                             `json:"diskSizeMB,omitempty"`
	ManifestSHA256         string                          `json:"manifestSHA256"`
	Timeout                *int                            `json:"timeout"`
	NodeID                 string                          `json:"nodeID"`
	OperationID            string                          `json:"operationID"`
	SandboxID              string                          `json:"sandboxID"`
	StorageBindingID       string                          `json:"storageBindingID"`
	StorageMode            string                          `json:"storageMode,omitempty"`
	CredentialRoutes       []string                        `json:"credentialRoutes,omitempty"`
	Volumes                volumeAttachments               `json:"volumes,omitempty"`
	MinFidelity            checkpointstore.RestoreFidelity `json:"minFidelity,omitempty"`
	AllowDowngrade         bool                            `json:"allowDowngrade,omitempty"`
}

// An ambiguous or null authorization must never relax the memory default.
// Keep normal management decoding for the rest of the continuation.
func (q *checkpointRestoreRequest) UnmarshalJSON(data []byte) error {
	fields, err := decodeStrictJSONObject(data)
	if err != nil {
		return err
	}
	for key, raw := range fields {
		if strings.EqualFold(key, "allowDowngrade") || strings.EqualFold(key, "minFidelity") {
			if key != "allowDowngrade" && key != "minFidelity" || bytes.Equal(raw, []byte("null")) {
				return errors.New("invalid downgrade authorization")
			}
		}
	}
	type request checkpointRestoreRequest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode((*request)(q))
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

func (s *sandboxGateway) planCheckpoint(w http.ResponseWriter, r *http.Request) {
	var target struct {
		ManifestVersion        int    `json:"manifestVersion,omitempty"`
		ManifestSHA256         string `json:"manifestSHA256"`
		NodeID                 string `json:"nodeID,omitempty"`
		TemplateID             string `json:"templateID,omitempty"`
		TemplateManifestSHA256 string `json:"templateManifestSHA256,omitempty"`
	}
	if decode(w, r, &target) != nil || target.ManifestSHA256 == "" {
		reject(w, 400, "invalid checkpoint plan request")
		return
	}
	s.routeCheckpointRestore(w, r, checkpointRestoreRequest{
		ManifestVersion: target.ManifestVersion, ManifestSHA256: target.ManifestSHA256,
		NodeID: target.NodeID, TemplateID: target.TemplateID, TemplateManifestSHA256: target.TemplateManifestSHA256,
	}, true)
}

func (s *sandboxGateway) restoreCheckpoint(w http.ResponseWriter, r *http.Request) {
	var request checkpointRestoreRequest
	if decode(w, r, &request) != nil || request.ManifestSHA256 == "" {
		reject(w, 400, "invalid checkpoint restore request")
		return
	}
	switch request.MinFidelity {
	case "", checkpointstore.FidelityMemory, checkpointstore.FidelityRootfs, checkpointstore.FidelityVolumesOnly:
	default:
		reject(w, 400, "invalid minFidelity")
		return
	}
	s.routeCheckpointRestore(w, r, request, false)
}

// Planning shares publication, template and receiver resolution with restore,
// but never generates an execution ID or crosses the admission fence.
func (s *sandboxGateway) routeCheckpointRestore(w http.ResponseWriter, r *http.Request, request checkpointRestoreRequest, dryRun bool) {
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
	receipt := checkpointstore.Receipt{Version: manifestVersion, ID: r.PathValue("id"), ManifestSHA256: request.ManifestSHA256}
	fresh := request.SandboxID == ""
	var node *executionNode
	if !fresh {
		node, err = s.router.resolve(request.SandboxID)
		if err == nil && request.NodeID != "" && node.config.ID != request.NodeID {
			reject(w, 409, "saved restore target conflicts with requested node")
			return
		}
	} else if request.NodeID != "" {
		node, err = s.router.checkpointReceiver(request.NodeID)
	}
	if err != nil {
		s.checkpointError(w, err)
		return
	}

	// The node inspecting a shared receipt need not host its template. Only
	// an explicit template selection can retarget a fresh restore.
	selectedTemplate := request.TemplateID
	if fresh && selectedTemplate == "" {
		inspector := node
		if inspector == nil {
			inspector, err = s.router.candidate(r.Context())
			if err != nil {
				s.checkpointError(w, err)
				return
			}
		}
		desc, err := inspector.service.CheckpointInfo(r.Context(), receipt)
		if err != nil {
			s.checkpointError(w, err)
			return
		}
		if desc.ID != receipt.ID || desc.TemplateID == "" {
			reject(w, 409, "checkpoint identity or template missing")
			return
		}
		selectedTemplate = desc.TemplateID
	}

	// Captured and saved template IDs are identities, not aliases. Never
	// re-inspect an archive or substitute a new default on a saved command.
	resolved, manifest, _, publicationErr := s.resolveTemplate(r.Context(), selectedTemplate)
	if publicationErr == nil {
		if (!fresh || request.TemplateID == "") && resolved != selectedTemplate || selectedTemplate == "" && s.templateMetadata != nil {
			publicationErr = templatebuild.ErrNotReady
		} else {
			selectedTemplate = resolved
		}
	}
	if fresh && publicationErr != nil {
		templateBuildError(w, publicationErr)
		return
	}
	var publication templatebuild.BuildRecord
	if node == nil {
		node, err = s.router.candidateFor(r.Context(), selectedTemplate)
		if err != nil && !dryRun && manifest != "" {
			publication, err = s.readyPublication(r.Context(), selectedTemplate, manifest)
			if err == nil {
				var complete func()
				placement := capacityRequest{storage: placementStorage{Mode: request.StorageMode, BindingID: request.StorageBindingID}, p2c: s.cfg.PlacementP2C}
				node, complete, err = s.router.candidateForProfile(r.Context(), publication.Spec, &placement, nil)
				if err == nil {
					defer complete()
				}
			}
		}
		if err != nil {
			if request.TemplateID == "" {
				if known, complete := s.router.templateStatus(selectedTemplate); !known && complete {
					reject(w, http.StatusConflict, "checkpoint template is not available")
				} else {
					s.rejectCapacity(w, "no accepting execution node")
				}
				return
			}
			s.checkpointError(w, err)
			return
		}
	}
	var profileCPU, profileMem, profileDisk int
	if selectedTemplate != "" {
		tpl, ok := s.router.nodeTemplate(node, selectedTemplate)
		if !ok && !dryRun && publicationErr == nil && manifest != "" {
			if _, supported := node.service.(nodeagent.TemplateSyncService); supported {
				if publication.BuildID == "" {
					publication, err = s.readyPublication(r.Context(), selectedTemplate, manifest)
					if err != nil {
						templateBuildError(w, err)
						return
					}
				}
				tpl.Profile, tpl.ManifestSHA256, ok = buildProfile(publication.Spec), publication.ManifestSHA256, true
			}
		}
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
	fidelityService, supportsFidelity := node.service.(nodeagent.CheckpointFidelityService)
	authorizeCold := request.AllowDowngrade && (request.MinFidelity == checkpointstore.FidelityRootfs || request.MinFidelity == checkpointstore.FidelityVolumesOnly)
	if (dryRun || authorizeCold) && !supportsFidelity {
		reject(w, http.StatusNotImplemented, "checkpoint fidelity planning is not supported on this node")
		return
	}
	if dryRun {
		plan, err := fidelityService.PlanCheckpointRestore(r.Context(), receipt, nodeagent.CheckpointPlanTarget{
			TemplateID: selectedTemplate, TemplateManifestSHA256: request.TemplateManifestSHA256,
			StaticOnly: manifest == "" && s.templateMetadata != nil,
		})
		if err != nil {
			s.checkpointError(w, err)
			return
		}
		if plan.Reasons == nil {
			plan.Reasons = []checkpointstore.DowngradeReason{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"nodeID": node.config.ID, "templateID": selectedTemplate, "fidelity": plan.Fidelity,
			"reasons": plan.Reasons, "downgradeReason": plan.PrimaryReason(),
		})
		return
	}
	seconds, done, permitted := s.admitScopedCreate(w, r.Context(), node, request.Timeout, seconds)
	if !permitted {
		return
	}
	if done != nil {
		defer done()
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
	} else if publication.BuildID != "" {
		if err := s.recordLazyInstall(r.Context(), node, publication); err != nil {
			templateBuildError(w, err)
			return
		}
		command.LazyTemplateSync = syncRequest(publication)
	}
	command.StorageBindingID = request.StorageBindingID
	command.StorageMode = request.StorageMode
	command.Volumes = request.Volumes
	if len(restoreRoutes) > 0 {
		command.Egress = egress.Request{Native: &egress.Selection{Mode: egress.Deny, CredentialRoutes: restoreRoutes}}
	}
	var instance core.Instance
	plan := checkpointstore.RestorePlan{Fidelity: checkpointstore.FidelityMemory}
	if authorizeCold {
		command.MinFidelity = request.MinFidelity
		instance, plan, err = fidelityService.RestoreCheckpointWithPlan(r.Context(), receipt, command)
	} else {
		instance, err = node.service.RestoreCheckpoint(r.Context(), receipt, command)
	}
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
			writeJSON(w, http.StatusAccepted, checkpointRestoreRequest{
				Version: 1, ManifestVersion: request.ManifestVersion, State: "unknown", CheckpointID: receipt.ID,
				ManifestSHA256: receipt.ManifestSHA256, Timeout: &seconds, NodeID: node.config.ID,
				NodeIncarnation: node.info.Owner.Incarnation, Generation: node.info.Owner.Generation,
				TemplateID: command.TemplateID, TemplateManifestSHA256: command.TemplateManifestSHA256,
				CPUCount: profileCPU, MemoryMB: profileMem, DiskSizeMB: profileDisk, OperationID: command.OperationID,
				SandboxID: command.ID, StorageBindingID: command.StorageBindingID, StorageMode: command.StorageMode,
				CredentialRoutes: restoreRoutes, Volumes: command.Volumes,
				MinFidelity: request.MinFidelity, AllowDowngrade: request.AllowDowngrade,
			})
			return
		}
		s.checkpointError(w, err)
		return
	}
	result, ok := s.descriptor(instance, false)
	if !ok {
		reject(w, http.StatusConflict, versionUnavailableMessage(instance, "restore:"+command.OperationID))
		return
	}
	result["fidelity"], result["downgradeReason"] = plan.Fidelity, plan.PrimaryReason()
	writeJSON(w, http.StatusCreated, result)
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
		case "checkpoint_not_finalized":
			reject(w, 409, "checkpoint workspace volume capture is not finalized")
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
