// Package diagnostics defines bounded, secret-free observations of existing
// execution authority. A diagnostic view never advances or settles that authority.
package diagnostics

import (
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

const (
	Version          = 1
	DefaultLimit     = 25
	MaxLimit         = 100
	MaxResponseBytes = 64 << 10
	MaxKeyBytes      = 256
	MaxCursorBytes   = 2048
)

// Query selects one node-local read. Keys are scoped to the selected node;
// diagnostics does not introduce global operation ownership or discovery.
type Query struct {
	Kind      string    `json:"kind"`
	Key       string    `json:"key,omitempty"`
	SandboxID string    `json:"sandboxID,omitempty"`
	Cursor    string    `json:"cursor,omitempty"`
	Limit     int       `json:"limit,omitempty"`
	Since     time.Time `json:"since,omitzero"`
}

// Operation contains only recorded identity, state and allowlisted failure codes.
// Missing stage or cleanup evidence is not evidence of success or absence.
type Operation struct {
	Key             string `json:"key"`
	Kind            string `json:"kind"`
	SandboxID       string `json:"sandboxID,omitempty"`
	State           string `json:"state"`
	Phase           string `json:"phase"`
	Stage           string `json:"stage,omitempty"`
	ReasonCode      string `json:"reasonCode,omitempty"`
	NativeStarted   *bool  `json:"nativeStarted,omitempty"`
	CleanupComplete *bool  `json:"cleanupComplete,omitempty"`
}

// DiskCapacity exposes physical disk byte, host inode and bounded host cache
// accounting when the node has enrolled explicit disk/inode protection.
// Nil when disk protection is not enrolled ("disk" remains in Unsupported).
type DiskCapacity struct {
	PoolBytes             int64 `json:"poolBytes"`
	CommittedBytes        int64 `json:"committedBytes"`
	PendingBytes          int64 `json:"pendingBytes"`
	AvailableBytes        int64 `json:"availableBytes"`
	HeadroomBytes         int64 `json:"headroomBytes"`
	RecoveryReserveBytes  int64 `json:"recoveryReserveBytes"`
	InodePool             int64 `json:"inodePool"`
	CommittedInodes       int64 `json:"committedInodes"`
	PendingInodes         int64 `json:"pendingInodes"`
	AvailableInodes       int64 `json:"availableInodes"`
	HeadroomInodes        int64 `json:"headroomInodes"`
	RecoveryReserveInodes int64 `json:"recoveryReserveInodes"`
	MaxSandboxDiskBytes   int64 `json:"maxSandboxDiskBytes"`
	MaxSandboxInodes      int64 `json:"maxSandboxInodes"`
	PerSandboxHostInodes  int64 `json:"perSandboxHostInodes"`
	CacheBudgetBytes      int64 `json:"cacheBudgetBytes"`
	CacheCommittedBytes   int64 `json:"cacheCommittedBytes"`
	CacheAvailableBytes   int64 `json:"cacheAvailableBytes"`
	CacheBudgetInodes     int64 `json:"cacheBudgetInodes"`
	CacheCommittedInodes  int64 `json:"cacheCommittedInodes"`
	CacheAvailableInodes  int64 `json:"cacheAvailableInodes"`
}

// Capacity separates configured promises from sampled startup admission. It is
// neither a future CPU/RSS guarantee nor an implementation of unsupported bounds.
type Capacity struct {
	Availability         string        `json:"availability"`
	ReasonCode           string        `json:"reasonCode,omitempty"`
	ObservedAt           time.Time     `json:"observedAt"`
	Stale                bool          `json:"stale"`
	MemoryPolicy         string        `json:"memoryPolicy,omitempty"`
	MemoryPoolBytes      int64         `json:"memoryPoolBytes"`
	CommittedMemoryBytes int64         `json:"committedMemoryBytes"`
	PendingMemoryBytes   int64         `json:"pendingMemoryBytes"`
	AvailableMemoryBytes int64         `json:"availableMemoryBytes"`
	ClaimedCPUMilli      int64         `json:"claimedCPUMilli"`
	AvailableCPUMilli    int64         `json:"availableCPUMilli"`
	CapacityCPUMilli     int64         `json:"capacityCPUMilli"`
	Disk                 *DiskCapacity `json:"disk,omitempty"`
	TrackedResidents     *int          `json:"trackedResidents,omitempty"`
	Waiting              int           `json:"waiting"`
	Unsupported          []string      `json:"unsupported"`
}

type Sandbox struct {
	ID         string              `json:"id"`
	TemplateID string              `json:"templateID,omitempty"`
	Owner      core.ExecutionOwner `json:"owner"`
	State      string              `json:"state"`
	Phase      string              `json:"phase"`
	CreatedAt  time.Time           `json:"createdAt"`
	ExpiresAt  time.Time           `json:"expiresAt"`
}

// BacklogItem identifies a durable unsettled fact. Key is the original primary
// key in Source, not an invented global operation identity. Several facts can
// refer to one subject; rows must not be counted as distinct sandboxes.
type BacklogItem struct {
	Source     string               `json:"source"`
	Key        string               `json:"key"`
	SubjectID  string               `json:"subjectID,omitempty"`
	Kind       string               `json:"kind"`
	State      string               `json:"state"`
	Phase      string               `json:"phase"`
	ReasonCode string               `json:"reasonCode,omitempty"`
	Owner      *core.ExecutionOwner `json:"owner,omitempty"`
}

// VolumeRenewal summarizes the node's (or selected sandbox's) latest local
// lease-renewal observations. ConsecutiveFailures is the maximum across the
// included leases; FenceRisk includes a confirmed loss of lease authority.
// LastErrorCode is a fixed code, never a datastore error string.
type VolumeRenewal struct {
	ConsecutiveFailures int        `json:"consecutiveFailures"`
	FenceRisk           bool       `json:"fenceRisk"`
	LastErrorCode       string     `json:"lastErrorCode,omitempty"`
	LastFailureAt       *time.Time `json:"lastFailureAt,omitempty"`
	LastSuccessAt       *time.Time `json:"lastSuccessAt,omitempty"`
}

// Node is an observational projection, not a completion witness or an atomic
// cross-authority cut. Pagination does not promise history across requests.
type Node struct {
	Version             int                 `json:"version"`
	ObservedAt          time.Time           `json:"observedAt"`
	Owner               core.ExecutionOwner `json:"owner"`
	Availability        string              `json:"availability"`
	ReasonCode          string              `json:"reasonCode,omitempty"`
	AdmissionReasonCode string              `json:"admissionReasonCode,omitempty"`
	VolumeRenewal       *VolumeRenewal      `json:"volumeRenewal,omitempty"`
	Capacity            *Capacity           `json:"capacity,omitempty"`
	Sandbox             *Sandbox            `json:"sandbox,omitempty"`
	Logs                *SandboxLogs        `json:"logs,omitempty"`
	Operations          []Operation         `json:"operations"`
	Backlog             []BacklogItem       `json:"backlog"`
	NextCursor          string              `json:"nextCursor,omitempty"`
	Truncated           bool                `json:"truncated"`
}
