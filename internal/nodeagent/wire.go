// Package nodeagent implements the private, fenced execution-node protocol.
package nodeagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/cwj2001/cellglen/internal/worker"
	"io"
	"slices"
	"strings"
	"time"
)

const (
	HeaderNodeID           = "X-CellGlen-Node-ID"
	HeaderIncarnation      = "X-CellGlen-Incarnation"
	HeaderGeneration       = "X-CellGlen-Generation"
	HeaderClusterID        = "X-CellGlen-Cluster-ID"
	HeaderBootVerify       = "X-CellGlen-Boot-Verify"
	HeaderPublicApp        = "X-CellGlen-Public-App"
	HeaderPublicHost       = "X-Cellglen-Public-Host"
	HeaderPortTokenAuth    = "X-CellGlen-Port-Token-Auth"
	portTokenAuthCookie    = "cookie"
	portTokenAuthBootstrap = "bootstrap"
	// Older command clients reject unknown response fields.
	headerPlacementHint  = "X-CellGlen-Placement-Hint"
	headerIncludeFailed  = "X-CellGlen-Include-Failed"
	headerDismissFailure = "X-CellGlen-Dismiss-Failure"
)

type instanceDTO struct {
	Placement        core.Placement       `json:"placement,omitzero"`
	Egress           egress.Captured      `json:"egress"`
	EnvdObservation  core.EnvdObservation `json:"envdObservation,omitzero"`
	ID               string               `json:"id"`
	StorageBindingID string               `json:"storageBindingId"`
	StorageMode      string               `json:"storageMode,omitempty"`
	TemplateID       string               `json:"templateId"`
	Ports            []core.PortMapping   `json:"ports"`
	AccessToken      string               `json:"accessToken"`
	CPUCount         int                  `json:"cpuCount"`
	MemoryMB         int                  `json:"memoryMB"`
	DiskSizeMB       int                  `json:"diskSizeMB"`
	CreatedAt        time.Time            `json:"createdAt"`
	ExpiresAt        time.Time            `json:"expiresAt"`
	Metadata         map[string]string    `json:"metadata"`
	EnvVars          map[string]string    `json:"envVars"`
	Owner            core.ExecutionOwner  `json:"owner"`
	State            string               `json:"state"`
	// Only set on read projections, never on journal or witness inputs.
	ErrorCode string       `json:"errorCode,omitempty"`
	Exit      *core.VMExit `json:"exit,omitempty"`

	AutoPause               bool             `json:"autoPause,omitempty"`
	AutoPauseTimeoutSeconds int              `json:"autoPauseTimeoutSeconds,omitempty"`
	DisableAutoResume       bool             `json:"disableAutoResume,omitempty"`
	QoS                     *qos.WorkloadQoS `json:"qos,omitempty"`
}

func instanceWire(i core.Instance) instanceDTO {
	return instanceDTO{Placement: i.Placement, Egress: i.Egress, EnvdObservation: i.EnvdObservation, ID: i.ID, StorageBindingID: i.StorageBindingID, StorageMode: i.StorageMode, TemplateID: i.TemplateID, Ports: i.Ports, AccessToken: i.AccessToken, CPUCount: i.CPUCount, MemoryMB: i.MemoryMB, DiskSizeMB: i.DiskSizeMB, CreatedAt: i.CreatedAt.UTC(), ExpiresAt: i.ExpiresAt.UTC(), AutoPause: i.AutoPause, AutoPauseTimeoutSeconds: i.AutoPauseTimeoutSeconds, DisableAutoResume: i.DisableAutoResume, Metadata: i.Metadata, EnvVars: i.EnvVars, Owner: i.Owner, State: i.State, QoS: i.QoS, ErrorCode: i.ErrorCode, Exit: i.Exit}
}
func (i instanceDTO) core() core.Instance {
	return core.Instance{Placement: i.Placement, Egress: i.Egress, EnvdObservation: i.EnvdObservation, ID: i.ID, StorageBindingID: i.StorageBindingID, StorageMode: i.StorageMode, TemplateID: i.TemplateID, Ports: slices.Clone(i.Ports), AccessToken: i.AccessToken, CPUCount: i.CPUCount, MemoryMB: i.MemoryMB, DiskSizeMB: i.DiskSizeMB, CreatedAt: i.CreatedAt, ExpiresAt: i.ExpiresAt, AutoPause: i.AutoPause, AutoPauseTimeoutSeconds: i.AutoPauseTimeoutSeconds, DisableAutoResume: i.DisableAutoResume, Metadata: i.Metadata, EnvVars: i.EnvVars, Owner: i.Owner, State: i.State, QoS: i.QoS, ErrorCode: i.ErrorCode, Exit: i.Exit}
}

// Only responses from the authenticated execution authority cross this seam.
// That authority has already checked canonical/native eligibility; a wall-time
// projection cannot override it. CreateResult additionally charges the native
// disclosure window at its consumer. Audit core() alone grants no applicability.
func (i instanceDTO) trustedCore() core.Instance {
	out := i.core()
	if i.EnvdObservation.Origin.Owner == i.Owner {
		out.AcceptEnvdObservation(i.EnvdObservation.Origin)
	}
	return out
}

type snapshotDTO struct {
	Egress           egress.Captured     `json:"egress"`
	ID               string              `json:"id"`
	StorageBindingID string              `json:"storageBindingId"`
	StorageMode      string              `json:"storageMode,omitempty"`
	SourceID         string              `json:"sourceId"`
	EngineRef        string              `json:"engineRef"`
	AccessToken      string              `json:"accessToken"`
	Endpoint         string              `json:"endpoint"`
	Bucket           string              `json:"bucket"`
	CreatedAt        time.Time           `json:"createdAt"`
	Owner            core.ExecutionOwner `json:"owner"`
	State            string              `json:"state"`
}

func snapshotWire(s core.Snapshot) snapshotDTO {
	return snapshotDTO{s.Egress, s.ID, s.StorageBindingID, s.StorageMode, s.SourceID, s.EngineRef, s.AccessToken, s.Endpoint, s.Bucket, s.CreatedAt.UTC(), s.Owner, s.State}
}
func (s snapshotDTO) core() core.Snapshot {
	return core.Snapshot{Egress: s.Egress, ID: s.ID, StorageBindingID: s.StorageBindingID, StorageMode: s.StorageMode, SourceID: s.SourceID, EngineRef: s.EngineRef, AccessToken: s.AccessToken, Endpoint: s.Endpoint, Bucket: s.Bucket, CreatedAt: s.CreatedAt, Owner: s.Owner, State: s.State}
}

func (s *snapshotDTO) UnmarshalJSON(data []byte) error {
	type value snapshotDTO
	var decoded value
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var extra any
	if !uniquePersistedFields(data) || d.Decode(&decoded) != nil || d.Decode(&extra) != io.EOF {
		return errors.New("invalid private snapshot")
	}
	if decoded.StorageMode != "" && core.ValidateStorageMode(decoded.StorageMode, decoded.StorageBindingID) != nil ||
		decoded.StorageMode == "none" && (decoded.Endpoint != "" || decoded.Bucket != "") {
		return errors.New("invalid private snapshot storage")
	}
	if (decoded.AccessToken != "" || decoded.Egress.Version != 0) && egress.ValidateCaptured(decoded.Egress) != nil {
		return errors.New("invalid private snapshot egress")
	}
	*s = snapshotDTO(decoded)
	return nil
}

type createResultDTO struct {
	Acceptance string       `json:"acceptance"`
	State      string       `json:"state"`
	Code       string       `json:"code,omitempty"`
	Instance   *instanceDTO `json:"instance,omitempty"`
}

type command struct {
	Key             string                       `json:"key,omitempty"`
	Operation       string                       `json:"operation"`
	ID              string                       `json:"id,omitempty"`
	Create          *CreateRequest               `json:"create,omitempty"`
	WaitReady       bool                         `json:"waitReady,omitempty"`
	AcceptedEgress  *egress.Captured             `json:"acceptedEgress,omitempty"`
	Catalog         *CatalogRequest              `json:"catalog,omitempty"`
	Policy          *NodePolicy                  `json:"policy,omitempty"`
	StreamPolicy    *controlstreams.PolicyBundle `json:"streamPolicy,omitempty"`
	Checkpoint      *checkpointstore.Receipt     `json:"checkpoint,omitempty"`
	PlanTarget      *CheckpointPlanTarget        `json:"planTarget,omitempty"`
	Diagnostic      *diagnostics.Query           `json:"diagnostic,omitempty"`
	CreateResult    *CreateResultRequest         `json:"createResult,omitempty"`
	Timeout         *TimeoutRequest              `json:"timeout,omitempty"`
	UpdateNetwork   *UpdateNetworkRequest        `json:"updateNetwork,omitempty"`
	TemplateSync    *TemplateSyncRequest         `json:"templateSync,omitempty"`
	Audit           *EgressAuditQuery            `json:"egressAudit,omitempty"`
	expiry          bool
	startupCleanup  bool                         // Local only; the startup worker must not join its own teardown.
	abandonedStart  bool                         // Local GC must not remove a start resumed after its scan.
	demotion        bool                         // Local only; reject a stale tier observation before admission.
	brokerAdmission *egressbroker.RouteAdmission // RAM-only, never part of the wire intent.

	RequiredDrainPolicyVersion uint64 `json:"requiredDrainPolicyVersion,omitempty"`

	// Live volume commands use an exact wire shape, not the general envelope.
	VolumeID        string `json:"-"`
	VolumeMountPath string `json:"-"`
	VolumeReadOnly  bool   `json:"-"`
}

func (q command) eviction() bool {
	return q.Operation == "remove" || q.Operation == "pause" || hibernateSuspensionOperation(q.Operation)
}

func validCommand(q command) bool {
	if (q.StreamPolicy != nil) != (q.Operation == "applyStreamPolicy") {
		return false
	}
	if q.WaitReady && q.Operation != "instance" || q.Create != nil && q.Create.Async && q.Operation != "create" && q.Operation != "restore" {
		return false
	}
	if q.RequiredDrainPolicyVersion != 0 && !q.eviction() {
		return false
	}
	if q.Create != nil && q.Create.TemplateManifestSHA256 != "" && !validCheckpointDigest(q.Create.TemplateManifestSHA256) {
		return false
	}
	if q.Create != nil && !validTemplateStartup(q.Operation, q.Create) {
		return false
	}
	if r := q.Create; r != nil && r.QoS != nil && (q.Operation != "create" || r.QoS.ValidateOverride() != nil) {
		return false
	}
	if q.Create != nil && len(q.Create.SharedDirs) != 0 && (q.Operation != "create" && q.Operation != "restore" || firecracker.ValidateSharedDirMounts(q.Create.SharedDirs) != nil) {
		return false
	}
	if q.Create != nil && q.Create.AdoptCheckpointPin && q.Operation != "checkpointRestore" {
		return false
	}
	if r := q.Create; r != nil && r.AdoptVolumeLeases && (q.Operation != "checkpointRestore" || r.Async || len(r.Volumes) != 0 || r.RestoreFidelity != "" || r.MinFidelity != "") {
		return false
	}
	if q.Create != nil && q.Create.CheckpointAdmission != "" {
		if q.Operation != "checkpointRestore" || (q.Create.CheckpointAdmission != CheckpointReplayOnly && q.Create.CheckpointAdmission != CheckpointStaticOnly) {
			return false
		}
	}
	if q.AcceptedEgress != nil && ((q.Operation != "create" && q.Operation != "restore") || egress.ValidateCaptured(*q.AcceptedEgress) != nil) {
		return false
	}
	if q.Audit != nil && q.Operation != "egressAudit" {
		return false
	}
	if q.Timeout != nil && q.Operation != "lifetimeSet" {
		return false
	}
	if q.UpdateNetwork != nil && q.Operation != "updateNetwork" {
		return false
	}
	if q.CreateResult != nil {
		expected := q.CreateResult.Expected
		if q.Operation != "createResult" || expected != nil && (expected.AdoptCheckpointPin || expected.AdoptVolumeLeases || expected.CheckpointAdmission != "" || expected.TemplateManifestSHA256 != "" && !validCheckpointDigest(expected.TemplateManifestSHA256) || !validTemplateStartup("create", expected) || expected.QoS != nil && expected.QoS.ValidateOverride() != nil) {
			return false
		}
	}
	if q.Diagnostic != nil && q.Operation != "diagnostics" {
		return false
	}
	if q.Create != nil && q.Create.MinFidelity != "" {
		if q.Operation != "checkpointRestore" || q.Create.RestoreFidelity != "" ||
			(q.Create.MinFidelity != checkpointstore.FidelityRootfs && q.Create.MinFidelity != checkpointstore.FidelityVolumesOnly) {
			return false
		}
	}
	if q.PlanTarget != nil && q.Operation != "checkpointPlan" {
		return false
	}
	if q.Checkpoint != nil && q.Operation != "checkpointInfo" && q.Operation != "checkpointPlan" && q.Operation != "checkpointRestore" {
		return false
	}
	if q.TemplateSync != nil && q.Operation != "templateSync" {
		return false
	}
	switch q.Operation {
	case volumeAttachOperation, volumeDetachOperation, volumeListOperation:
		return q.Key == "" && q.Create == nil && q.Catalog == nil && q.Policy == nil &&
			(q.Operation == volumeAttachOperation || q.VolumeMountPath == "" && !q.VolumeReadOnly) &&
			(q.Operation != volumeListOperation || q.VolumeID == "")
	case "templateSync":
		return q.TemplateSync != nil && q.ID == "" && q.Key == "" && q.Create == nil && q.Catalog == nil && q.Policy == nil
	case "templateRemove":
		return q.Key == "" && q.Create == nil && q.Catalog == nil && q.Policy == nil
	case "templateRemoveBuild":
		return identifier.MatchString(q.ID) && q.Key != "" && q.Create == nil && q.Catalog == nil && q.Policy == nil
	case "applyStreamPolicy":
		return q.ID == "" && q.Key == "" && q.Create == nil && q.Catalog == nil && q.Policy == nil
	case "egressAudit":
		return q.Audit != nil && validEgressAuditQuery(*q.Audit) && q.ID == "" && q.Key == "" && q.Create == nil && q.Catalog == nil && q.Policy == nil && q.Checkpoint == nil && q.Diagnostic == nil && q.CreateResult == nil && q.Timeout == nil
	case "lifetimeSet":
		return q.Timeout != nil && validTimeoutRequest(*q.Timeout) && q.ID == q.Timeout.ID && q.Key == "lifetimeSet:"+q.ID+":"+q.Timeout.OperationID && q.Create == nil && q.Catalog == nil && q.Policy == nil && q.Checkpoint == nil && q.Diagnostic == nil && q.CreateResult == nil
	case "updateNetwork":
		return q.UpdateNetwork != nil && validUpdateNetworkRequest(*q.UpdateNetwork) && q.ID == q.UpdateNetwork.ID && q.Key == "updateNetwork:"+q.ID+":"+q.UpdateNetwork.OperationID && q.Create == nil && q.Catalog == nil && q.Policy == nil && q.Checkpoint == nil && q.Diagnostic == nil && q.CreateResult == nil && q.Timeout == nil && q.Audit == nil
	case "createResult":
		return q.CreateResult != nil && q.ID == "" && q.Key == "" && q.Create == nil && q.Catalog == nil && q.Policy == nil && q.Checkpoint == nil && q.Diagnostic == nil
	case "diagnostics":
		return q.ID == "" && q.Key == "" && q.Diagnostic != nil && q.Create == nil && q.Catalog == nil && q.Policy == nil && q.Checkpoint == nil && validDiagnosticQuery(*q.Diagnostic)
	case "checkpointPublish":
		return identifier.MatchString(q.ID) && strings.HasPrefix(q.Key, "publish:") && len(q.Key) > len("publish:") && len(q.Key) <= 256 && !strings.ContainsAny(q.Key, "\r\n\x00") && q.Checkpoint == nil && q.Create == nil && q.Catalog == nil && q.Policy == nil
	case "checkpointInfo":
		return q.ID == "" && q.Key == "" && q.Checkpoint != nil && q.Create == nil && q.Catalog == nil && q.Policy == nil
	case "checkpointPlan":
		return q.ID == "" && q.Key == "" && q.Checkpoint != nil && q.Create == nil && q.Catalog == nil && q.Policy == nil &&
			q.PlanTarget != nil && (q.PlanTarget.TemplateID == "" || core.ValidStaticTemplateID(q.PlanTarget.TemplateID)) &&
			(q.PlanTarget.TemplateManifestSHA256 == "" || validCheckpointDigest(q.PlanTarget.TemplateManifestSHA256))
	case "checkpointRestore":
		return q.ID == "" && q.Checkpoint != nil && q.Create != nil && q.Create.OperationID != "" && q.Key == "checkpointRestore:"+q.Create.OperationID && q.Catalog == nil && q.Policy == nil && len(q.Key) > 0 && len(q.Key) <= 256 && !strings.ContainsAny(q.Key, "\r\n\x00")
	case "info", "proof":
		return q.ID == "" && q.Key == "" && q.Create == nil && q.Catalog == nil && q.Policy == nil
	case "reconcile":
		return q.ID == "" && len(q.Key) <= 256 && !strings.ContainsAny(q.Key, "\r\n\x00") && q.Create == nil && q.Catalog == nil && q.Policy == nil
	case "instance", "snapshot":
		return identifier.MatchString(q.ID) && q.Key == "" && q.Create == nil && q.Catalog == nil && q.Policy == nil
	case "instances", "snapshots":
		return q.ID == "" && q.Key == "" && q.Create == nil && q.Policy == nil
	case "create":
		return q.ID == "" && q.Create != nil && q.Catalog == nil && q.Policy == nil
	case "restore":
		return identifier.MatchString(q.ID) && q.Create != nil && q.Catalog == nil && q.Policy == nil
	case "pause", "hibernate", "remoteHibernate", "resume":
		prefix := q.Operation + ":" + q.ID + ":"
		return identifier.MatchString(q.ID) && strings.HasPrefix(q.Key, prefix) && validSuspensionOperationID(strings.TrimPrefix(q.Key, prefix)) && q.Create == nil && q.Catalog == nil && q.Policy == nil
	case "capture", "refresh", "remove", "removeSnapshot":
		return identifier.MatchString(q.ID) && q.Create == nil && q.Catalog == nil && q.Policy == nil
	case "policy":
		return q.ID == "" && q.Key == "" && q.Policy != nil && q.Create == nil && q.Catalog == nil
	}
	return false
}

type response struct {
	Owner                   core.ExecutionOwner         `json:"owner"`
	Code                    string                      `json:"code,omitempty"`
	Pending                 bool                        `json:"pending,omitempty"`
	NativeStarted           bool                        `json:"nativeStarted,omitempty"`
	CleanupConfirmed        bool                        `json:"cleanupComplete,omitempty"`
	CustodyUnknown          bool                        `json:"custodyUnknown,omitempty"`
	VolumesAbortedSuspended bool                        `json:"volumesAbortedSuspended,omitempty"`
	Info                    *NodeInfo                   `json:"info,omitempty"`
	PlacementHint           *PlacementCapacityHint      `json:"placementHint,omitempty"`
	Instance                *instanceDTO                `json:"instance,omitempty"`
	Snapshot                *snapshotDTO                `json:"snapshot,omitempty"`
	Instances               []instanceDTO               `json:"instances,omitempty"`
	Snapshots               []snapshotDTO               `json:"snapshots,omitempty"`
	NextCursor              string                      `json:"nextCursor,omitempty"`
	Running                 int                         `json:"running,omitempty"`
	Complete                bool                        `json:"complete,omitempty"`
	Reconcile               *ReconcileReport            `json:"reconcile,omitempty"`
	Checkpoint              *checkpointstore.Receipt    `json:"checkpoint,omitempty"`
	CheckpointInfo          *checkpointstore.Descriptor `json:"checkpointInfo,omitempty"`
	CaptureEvidence         *worker.CheckpointCapture   `json:"captureEvidence,omitempty"`
	CaptureRuntimeRequired  bool                        `json:"captureRuntimeRequired,omitempty"`
	Template                *TemplateInfo               `json:"template,omitempty"`
	Templates               []TemplateInfo              `json:"templates,omitempty"`
	StartupStage            string                      `json:"startupStage,omitempty"`
	Diagnostic              *diagnostics.Node           `json:"diagnostic,omitempty"`
	CreateResult            *createResultDTO            `json:"createResult,omitempty"`
	Audit                   *EgressAuditResult          `json:"egressAudit,omitempty"`
	VolumeSandboxID         string                      `json:"volumeSandboxID,omitempty"`
	Volume                  *SandboxVolumeAttachment    `json:"volume,omitempty"`
	Volumes                 *[]SandboxVolumeAttachment  `json:"volumes,omitempty"`
	VolumeDetached          string                      `json:"detached,omitempty"`

	// Only planning and the final, owner-verified import response disclose a tier.
	CheckpointPlan *checkpointstore.RestorePlan `json:"checkpointPlan,omitempty"`
}
type Error struct {
	Code                     string
	Pending                  bool
	Started                  bool
	Cleaned                  bool
	CustodyUnknown           bool                   `json:"custodyUnknown,omitempty"`
	VolumesAbortedSuspended  bool                   `json:"volumesAbortedSuspended,omitempty"`
	StartupStage             string                 `json:"startupStage,omitempty"`
	PlacementHint            *PlacementCapacityHint `json:"-"`
	authenticatedDisposition bool
}

func (e *Error) Error() string {
	message := "execution node: " + e.Code
	if stage := safeStartupStage(e.StartupStage); stage != "" {
		message += " (startup stage: " + stage + ")"
	}
	return message
}
func (e *Error) CleanupComplete() bool { return e.Cleaned }
func (e *Error) NativeStarted() bool   { return e.Started }

// IndeterminateCustody forbids slot-based cleanup even after a disconnect.
func (e *Error) IndeterminateCustody() bool { return e.CustodyUnknown }

// AuthenticatedDisposition reports whether this error's disposition was received
// by Client from a TLS-authenticated, HTTP-200, strictly decoded response with a
// matching execution owner. Local Agent errors, transport/fence failures and
// UNKNOWN synthesized for a missing success payload return false.
func (e *Error) AuthenticatedDisposition() bool { return e.authenticatedDisposition }

func (e *Error) Is(target error) bool {
	return (target == worker.ErrStorageNotApplicable && e.Code == "storage_not_applicable") ||
		(target == worker.ErrRetiredCheckpointHooks && e.Code == "execution_failed" && e.StartupStage == "retired lifecycle hooks" && e.Cleaned && !e.Pending) ||
		(target == worker.ErrStorageBusy && e.Code == "storage_busy") ||
		(target == ErrNotFound && e.Code == "not_found") ||
		(target == ErrFailed && (e.Code == "sandbox_oom_killed" || e.Code == "sandbox_failed")) ||
		(target == ErrDenied && e.Code == "access_denied") ||
		(target == ErrRewindVolumesAttached && e.Code == "writable_volumes_attached") ||
		(target != nil && liveVolumeErrorTarget(e.Code) == target) ||
		(target == ErrConflict && (e.Code == "operation_conflict" || e.Code == "policy_version_conflict" || e.Code == "template_in_use" || e.Code == "template_static_conflict" || e.Code == "writable_volumes_attached"))
}

var ErrClosed = errors.New("execution agent closed")
var ErrNotFound = errors.New("execution not found")
var ErrFailed = errors.New("sandbox failed")
var ErrDenied = errors.New("execution access denied")

func remoteError(r response) error {
	if r.Code == "" {
		return nil
	}
	return &Error{Code: r.Code, Pending: r.Pending, Started: r.NativeStarted, Cleaned: r.CleanupConfirmed, CustodyUnknown: r.CustodyUnknown, VolumesAbortedSuspended: r.VolumesAbortedSuspended, StartupStage: safeStartupStage(r.StartupStage), PlacementHint: r.PlacementHint}
}
func pending() response {
	return response{Code: "operation_pending", Pending: true, NativeStarted: true}
}
func custodyPending() response {
	out := pending()
	out.CustodyUnknown = true
	return out
}
func refused(code string) response { return response{Code: code, CleanupConfirmed: true} }

// Only fixed lifecycle labels are public diagnostics. Never forward a native
// error message, path, command argument, guest output, or unknown future label.
func safeStartupStage(stage string) string {
	if len(stage) == 0 || len(stage) > 96 {
		return ""
	}
	for _, character := range stage {
		if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == ' ' || character == '-') {
			return ""
		}
	}
	switch stage {
	case "validation", "node resources", "network", "native restore", "retired lifecycle hooks", "envd initialization",
		"storage bootstrap transaction", "envd health",
		"application startup", "application readiness", "host listener readiness":
		return stage
	}
	return ""
}
func onlyStorageBusy(err error) bool {
	if err == worker.ErrStorageBusy {
		return true
	}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		v := j.Unwrap()
		if len(v) == 0 {
			return false
		}
		for _, e := range v {
			if !onlyStorageBusy(e) {
				return false
			}
		}
		return true
	}
	if w, ok := err.(interface{ Unwrap() error }); ok {
		return onlyStorageBusy(w.Unwrap())
	}
	return false
}
