// Package volumes manages persistent workspace images and their fenced leases.
// A volume revision protects metadata updates. A fence token identifies a lease,
// not a snapshot: one lease may commit several successive image generations.
package volumes

import "time"

type VolumeState string

const (
	VolumeStateAvailable VolumeState = "available"
	VolumeStateAttached  VolumeState = "attached"
	VolumeStateDeleting  VolumeState = "deleting"
	VolumeStateError     VolumeState = "error"
)

type AttachmentState string

const (
	AttachmentStateAttaching      AttachmentState = "attaching"
	AttachmentStateAttached       AttachmentState = "attached"
	AttachmentStateDetaching      AttachmentState = "detaching"
	AttachmentStateSuspendedBound AttachmentState = "suspended-bound"
)

type FilesystemType string

const FilesystemExt4 FilesystemType = "ext4"

type Volume struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	State      VolumeState       `json:"state"`
	SizeMiB    int64             `json:"size_mib"`
	Filesystem FilesystemType    `json:"filesystem"`
	Labels     map[string]string `json:"labels"`
	MountPath  string            `json:"mount_path"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
	Revision   uint64            `json:"revision"`
	FenceToken uint64            `json:"fence_token"`
}

type Attachment struct {
	VolumeID       string          `json:"volume_id"`
	SandboxID      string          `json:"sandbox_id"`
	NodeID         string          `json:"node_id"`
	MountPath      string          `json:"mount_path"`
	ReadOnly       bool            `json:"read_only"`
	FenceToken     uint64          `json:"fence_token"`
	State          AttachmentState `json:"state"`
	LeaseExpiresAt time.Time       `json:"lease_expires_at"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

type VolumeSpec struct {
	ID         string
	Name       string
	SizeMiB    int64
	Filesystem FilesystemType
	Labels     map[string]string
	MountPath  string
}

type AttachSpec struct {
	VolumeID         string
	SandboxID        string
	NodeID           string
	MountPath        string
	ReadOnly         bool
	LeaseTTL         time.Duration
	ExpectedRevision uint64
}

type ReattachSpec struct {
	VolumeID           string
	SandboxID          string
	NodeID             string
	MountPath          string
	LeaseTTL           time.Duration
	PreserveFenceToken bool
	// FenceToken, if supplied, must identify the suspended binding.
	FenceToken uint64
}

type ListOptions struct {
	Cursor string
	Limit  int
	Labels map[string]string
	State  VolumeState
}

type ListResult struct {
	Volumes    []Volume `json:"volumes"`
	NextCursor string   `json:"next_cursor,omitempty"`
}

type EvictedAttachment struct {
	Attachment
	NewFenceToken uint64 `json:"new_fence_token"`
}
