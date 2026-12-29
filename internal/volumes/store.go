package volumes

import (
	"context"
	"time"
)

// Store serializes acquisitions, state changes and removals for each volume.
// An expectedRevision of zero disables the revision check. Lease mutations
// compare the individual binding's token, since readers can coexist.
type Store interface {
	CreateVolume(ctx context.Context, vol Volume) (Volume, error)
	GetVolume(ctx context.Context, id string) (Volume, error)
	GetVolumeByName(ctx context.Context, name string) (Volume, error)
	ListVolumes(ctx context.Context, opts ListOptions) (ListResult, error)
	UpdateVolumeState(ctx context.Context, id string, state VolumeState, expectedRevision uint64, now time.Time) (Volume, error)
	// MarkDeleting reserves cleanup of this exact, still-idle provisioning attempt.
	MarkDeleting(ctx context.Context, expected Volume, now time.Time) (Volume, error)
	// RollbackVolumeCreate removes only the exact, still-idle provisioning attempt.
	RollbackVolumeCreate(ctx context.Context, expected Volume) error
	DeleteVolume(ctx context.Context, id string, expectedRevision uint64) error

	// CanAttach is advisory. Only AttachVolume checks and acquires atomically.
	CanAttach(ctx context.Context, volumeID, sandboxID string, readOnly bool) (bool, error)
	AttachVolume(ctx context.Context, spec AttachSpec, now time.Time) (Volume, Attachment, error)
	ConfirmAttach(ctx context.Context, volumeID, sandboxID string, fenceToken uint64, now time.Time) (Attachment, error)
	RenewLease(ctx context.Context, volumeID, sandboxID string, fenceToken uint64, newExpiry, now time.Time) (Attachment, error)
	PrepareSuspend(ctx context.Context, volumeID, sandboxID string, fenceToken uint64, now time.Time) (Volume, Attachment, error)
	ReattachOnResume(ctx context.Context, spec ReattachSpec, now time.Time) (Volume, Attachment, error)
	DetachVolume(ctx context.Context, volumeID, sandboxID string, fenceToken uint64, now time.Time) (Volume, error)
	ForceEvictExpired(ctx context.Context, now time.Time) ([]EvictedAttachment, error)
	// Force release includes suspended-bound leases and advances each affected
	// volume's fence exactly once. The caller must verify node authority first.
	ForceReleaseVolumeAttachments(ctx context.Context, volumeID, nodeID, sandboxID string, now time.Time) ([]EvictedAttachment, error)
	ForceReleaseNodeAttachments(ctx context.Context, nodeID string, now time.Time) ([]EvictedAttachment, error)
	GetAttachment(ctx context.Context, volumeID, sandboxID string) (Attachment, error)
	ListAttachments(ctx context.Context, volumeID string) ([]Attachment, error)
	ListNodeAttachments(ctx context.Context, nodeID string) ([]Attachment, error)
	Close() error
}

// ObjectBroker is the node-side catalog protocol. Inspection is a snapshot,
// not a lock: a remote writer must delegate the final mutable object PUT.
type ObjectBroker interface {
	InspectNodeVolume(context.Context, string) (Volume, []Attachment, error)
	PublishHead(ctx context.Context, volumeID, sandboxID string, token uint64, publication HeadPublication) error
}

// SuspendedAttachmentRelocator is the server-side capability for moving a
// suspended sandbox's leases atomically. It is not part of the node Store.
type SuspendedAttachmentRelocator interface {
	RelocateSuspendedAttachments(ctx context.Context, fromSandboxID, fromNodeID, toSandboxID, toNodeID string, leaseTTL time.Duration) ([]Attachment, error)
}
