package nodeagent

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/diagnostics"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/egressbroker"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/qos"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// CheckpointAdmission restricts first admission, not the identity of a restore.
// The zero value permits a normal restore with the supplied generation pin.
type CheckpointAdmission string

const (
	CheckpointReplayOnly CheckpointAdmission = "replayOnly"
	CheckpointStaticOnly CheckpointAdmission = "staticOnly"
)

type VolumeAttachmentRequest struct {
	VolumeID  string `json:"volumeId"`
	MountPath string `json:"mountPath,omitempty"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
}

type CreateRequest struct {
	Placement                   core.Placement                  `json:"placement,omitzero"`
	Async                       bool                            `json:"async,omitempty"`
	Egress                      egress.Request                  `json:"egress"`
	DynamicCredentials          []egressbroker.DynamicRoute     `json:"dynamicCredentials,omitempty"`
	ID                          string                          `json:"id,omitempty"`
	OperationID                 string                          `json:"operationId,omitempty"`
	StorageBindingID            string                          `json:"storageBindingId"`
	StorageMode                 string                          `json:"storageMode,omitempty"`
	TemplateID                  string                          `json:"templateId"`
	TemplateManifestSHA256      string                          `json:"templateManifestSHA256,omitempty"`
	LazyTemplateSync            *TemplateSyncRequest            `json:"lazyTemplateSync,omitempty"`
	AwaitTemplateBuildID        string                          `json:"awaitTemplateBuildId,omitempty"`
	ProfileHint                 *imagespec.Profile              `json:"profileHint,omitempty"`
	TemplateBuildTimeoutSeconds int                             `json:"templateBuildTimeoutSeconds,omitempty"`
	CheckpointAdmission         CheckpointAdmission             `json:"checkpointAdmission,omitempty"`
	RestoreFidelity             checkpointstore.RestoreFidelity `json:"restoreFidelity,omitempty"`
	AdoptCheckpointPin          bool                            `json:"adoptCheckpointPin,omitempty"`
	AdoptVolumeLeases           bool                            `json:"adoptVolumeLeases,omitempty"`
	TimeoutSeconds              int                             `json:"timeoutSeconds"`
	// Spawn grants are absolute even when startup delays the ready-time lease.
	ExpiresNoLaterThan  time.Time                        `json:"expiresNoLaterThan,omitzero"`
	SpawnNetworkCeiling *egress.Ceiling                  `json:"spawnNetworkCeiling,omitempty"`
	AutoPause           bool                             `json:"autoPause,omitempty"`
	DisableAutoResume   bool                             `json:"disableAutoResume,omitempty"`
	Metadata            map[string]string                `json:"metadata,omitempty"`
	EnvVars             map[string]string                `json:"envVars,omitempty"`
	Deterministic       *DeterministicRolloutSpec        `json:"deterministic,omitempty"`
	Volumes             []VolumeAttachmentRequest        `json:"volumes,omitempty"`
	SharedDirs          []firecracker.SharedDirMountSpec `json:"sharedDirs,omitempty"`

	// MinFidelity is an explicitly authorized floor for a shared import.
	// RestoreFidelity remains the exact private grant / resolved inner tier.
	MinFidelity checkpointstore.RestoreFidelity `json:"minFidelity,omitempty"`

	// QoS contains only the caller's create override, never a policy projection.
	QoS *qos.WorkloadQoS `json:"qos,omitempty"`
}

// Direct node callers may omit IDs too. Use the same command identity for
// admission and result lookups without rewriting caller-owned grants.
func (r *CreateRequest) withSharedDirIDs() (*CreateRequest, error) {
	if r == nil || len(r.SharedDirs) < 2 {
		return r, nil
	}
	mounts, err := firecracker.NormalizeSharedDirMounts(r.SharedDirs)
	if err != nil {
		return nil, err
	}
	if slices.Equal(mounts, r.SharedDirs) {
		return r, nil
	}
	out := *r
	out.SharedDirs = mounts
	return &out, nil
}

// withRollout never writes through a caller's or a checkpoint's maps.
func (r *CreateRequest) withRollout(branch *int) *CreateRequest {
	if r == nil || r.Deterministic == nil {
		return r
	}
	out := *r
	out.EnvVars = maps.Clone(r.EnvVars)
	if out.EnvVars == nil {
		out.EnvVars = make(map[string]string, 3)
	}
	out.Metadata = maps.Clone(r.Metadata)
	if out.Metadata == nil {
		out.Metadata = make(map[string]string, 3)
	}
	seed := strconv.FormatUint(r.Deterministic.Seed, 10)
	clock := strconv.FormatInt(r.Deterministic.FixedClockUnix, 10)
	out.EnvVars["CELLGLEN_ROLLOUT_SEED"] = seed
	out.EnvVars["CELLGLEN_FIXED_CLOCK_UNIX"] = clock
	out.Metadata["cellglen.io/rollout-seed"] = seed
	out.Metadata["cellglen.io/fixed-clock-unix"] = clock
	if branch != nil {
		index := strconv.Itoa(*branch)
		out.EnvVars["CELLGLEN_ROLLOUT_BRANCH"] = index
		out.Metadata["cellglen.io/rollout-branch"] = index
	} else {
		delete(out.EnvVars, "CELLGLEN_ROLLOUT_BRANCH")
		delete(out.Metadata, "cellglen.io/rollout-branch")
	}
	return &out
}

// UpdateNetworkRequest atomically replaces a running sandbox's egress policy
// and optional RAM-only dynamic credential transform routes.
type UpdateNetworkRequest struct {
	ID                 string                      `json:"id"`
	OperationID        string                      `json:"operationId"`
	Egress             egress.Request              `json:"egress"`
	DynamicCredentials []egressbroker.DynamicRoute `json:"dynamicCredentials,omitempty"`
}

// TimeoutRequest identifies one journal lease extension. Exact replay returns
// the original outcome; a changed timeout within that scope conflicts.
type TimeoutRequest struct {
	ID                 string    `json:"id"`
	OperationID        string    `json:"operationId"`
	TimeoutSeconds     int       `json:"timeoutSeconds"`
	ExtendOnly         bool      `json:"extendOnly,omitempty"`
	ExpiresNoLaterThan time.Time `json:"expiresNoLaterThan,omitzero"`
}

type CreateResultRequest struct {
	ID          string         `json:"id"`
	OperationID string         `json:"operationId"`
	Expected    *CreateRequest `json:"expected,omitempty"`
}

// CreateResult reports the node's authenticated current lifecycle observation.
// Ready is authoritative as of that read; Instance.ExpiresAt is the canonical
// journal lease deadline.
type CreateResult struct {
	Acceptance string
	State      string
	Code       string
	Instance   *core.Instance
}

// TemplateArtifactsInvalid is a sanitized static-template load failure.
const TemplateArtifactsInvalid = "TemplateArtifactsInvalid"

type TemplateInfo struct {
	TemplateID     string            `json:"templateID"`
	ManifestSHA256 string            `json:"manifestSHA256"`
	Profile        imagespec.Profile `json:"profile"`
	Ready          bool              `json:"ready"`
	Managed        *bool             `json:"managed,omitempty"`
	LoadError      string            `json:"loadError,omitempty"`
}

// Older agents omit managed even for dynamically installed templates.
func (t TemplateInfo) IsStatic() bool {
	return t.Managed != nil && !*t.Managed
}

func (t TemplateInfo) Equal(other TemplateInfo) bool {
	return t.TemplateID == other.TemplateID && t.ManifestSHA256 == other.ManifestSHA256 &&
		t.Profile == other.Profile && t.Ready == other.Ready && t.LoadError == other.LoadError &&
		(t.Managed == other.Managed || t.Managed != nil && other.Managed != nil && *t.Managed == *other.Managed)
}

type NodeInfo struct {
	Owner                           core.ExecutionOwner   `json:"owner"`
	Heartbeat                       core.NodeHeartbeat    `json:"heartbeat"`
	Conditions                      []NodeConditionReport `json:"conditions,omitempty"`
	RouteTag                        string                `json:"routeTag"`
	PoolIdentity                    string                `json:"poolIdentity"`
	NativeHomeIdentity              string                `json:"nativeHomeIdentity"`
	PortMin, PortMax                int
	HTTPPorts                       []int           `json:"httpPorts,omitempty"`
	DynamicHTTPPorts                bool            `json:"dynamicHttpPorts,omitempty"`
	DynamicPlaceholderSubstitutions bool            `json:"dynamicPlaceholderSubstitutions,omitempty"`
	HTTPPortPolicy                  *HTTPPortPolicy `json:"httpPortPolicy,omitempty"`
	TieredDemotionSource            string          `json:"tieredDemotionSource,omitempty"`
	MaxInstances, MaxSnapshots      int
	// PolicyMaxInstances retains the independently versioned CAS limit when a
	// runtime overlay changes the effective admission window.
	PolicyMaxInstances         int `json:"policyMaxInstances,omitempty"`
	PolicyVersion              uint64
	Quiescent                  bool
	Diagnostics                bool            `json:"diagnostics"`
	RemoteHibernate            bool            `json:"remoteHibernate,omitempty"`
	SupportsRelocatableVolumes bool            `json:"supportsRelocatableVolumes,omitempty"`
	TemplateCatalog            []TemplateInfo  `json:"templateCatalog"`
	Placement                  *PlacementInfo  `json:"placement,omitempty"`
	AdmissionReasonCode        string          `json:"admissionReasonCode,omitempty"`
	SharedFSExports            map[string]bool `json:"sharedFSExports,omitempty"`
}

func (i *NodeInfo) DurableMaxInstances() int {
	if i.PolicyMaxInstances != 0 {
		return i.PolicyMaxInstances
	}
	return i.MaxInstances
}

var hardwareToken = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// SanitizeHardware applies the same label limits to remote observations as
// local capture, without retaining a pointer owned by the sender.
func SanitizeHardware(h *core.NodeHardwareFingerprint) *core.NodeHardwareFingerprint {
	if h == nil || !hardwareToken.MatchString(h.Architecture) || h.VCPUs < 0 {
		return nil
	}
	out := *h
	if !cpuModelLabel.MatchString(out.CPUModel) || hardwareIPv4.MatchString(out.CPUModel) {
		out.CPUModel = ""
	}
	out.KernelRelease = hardwareKernelRelease(out.KernelRelease)
	if !hardwareToken.MatchString(out.StateFilesystem) {
		out.StateFilesystem = ""
	}
	return &out
}

type CatalogRequest struct {
	Cursor        string
	Limit         int
	Drain         bool `json:"drain,omitempty"` // Include transitional bindings, even without a live lease.
	IncludeFailed bool `json:"-"`               // Negotiated by header, outside the strict command codec.
}

// InstancePage reports node-authoritative live instances and running count.
// The node evaluates canonical journal deadlines before including an instance.
type InstancePage struct {
	Items      []core.Instance
	NextCursor string
	Running    int
	Complete   bool
}
type SnapshotPage struct {
	Items      []core.Snapshot
	NextCursor string
	Complete   bool
}
type NodePolicy struct {
	Version                    uint64
	Draining                   bool
	MaxInstances, MaxSnapshots int
	TieredDemotion             *TieredDemoterConfig `json:"tieredDemotion,omitempty"`
	// Omission preserves an override. Clear is a delivery instruction only;
	// never copy the file's effective value into the durable policy.
	ClearTieredDemotion bool `json:"clearTieredDemotion,omitempty"`
	// Omission preserves a previously applied policy; an explicit {} resets it.
	HTTPPortPolicy *HTTPPortPolicy `json:"httpPortPolicy,omitempty"`
}

type drainPolicyKey struct{}

// WithDrainPolicyVersion pins eviction commands to one cordon, not a later
// drain of the same owner. Ordinary suspension and deletion carry no pin.
func WithDrainPolicyVersion(ctx context.Context, version uint64) context.Context {
	return context.WithValue(ctx, drainPolicyKey{}, version)
}

func RequiredDrainPolicyVersion(ctx context.Context) uint64 {
	version, _ := ctx.Value(drainPolicyKey{}).(uint64)
	return version
}

// SuspensionService is an optional explicit lifecycle extension. Operation IDs
// identify one caller intent, not a permanent sandbox-level desired state.
type SuspensionService interface {
	Suspend(context.Context, string, string, string) (core.Instance, error)
	Resume(context.Context, string, string) (core.Instance, error)
}

// NetworkUpdateService is an optional runtime egress policy update extension.
type NetworkUpdateService interface {
	UpdateNetwork(context.Context, UpdateNetworkRequest) (core.Instance, error)
}

// DiagnosticService is additive: older execution services may not support reads.
type DiagnosticService interface {
	Diagnostics(context.Context, diagnostics.Query) (diagnostics.Node, error)
}

type Service interface {
	Info(context.Context) (NodeInfo, error)
	Reconcile(context.Context, string) (ReconcileReport, error)
	Create(context.Context, CreateRequest) (core.Instance, error)
	CreateResult(context.Context, CreateResultRequest) (CreateResult, error)
	Instance(context.Context, string) (core.Instance, error)
	Instances(context.Context, CatalogRequest) (InstancePage, error)
	Capture(context.Context, string, string) (core.Snapshot, error)
	Snapshot(context.Context, string) (core.Snapshot, error)
	Snapshots(context.Context, CatalogRequest) (SnapshotPage, error)
	RestoreSandbox(context.Context, string, CreateRequest) (core.Instance, error)
	PublishCheckpoint(context.Context, string, string) (checkpointstore.Receipt, error)
	CheckpointInfo(context.Context, checkpointstore.Receipt) (checkpointstore.Descriptor, error)
	RestoreCheckpoint(context.Context, checkpointstore.Receipt, CreateRequest) (core.Instance, error)
	Remove(context.Context, string) error
	RemoveSnapshot(context.Context, string) error
	RefreshStorage(context.Context, string, string) (core.Instance, error)
	SetTimeout(context.Context, TimeoutRequest) (core.Instance, error)
	ApplyPolicy(context.Context, NodePolicy) error
	DataTarget(context.Context, string, string, int) (url.URL, http.RoundTripper, error)
	Close() error
}
