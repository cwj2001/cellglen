package volumes

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"slices"
	"time"
)

type ManagerConfig struct {
	Store  Store
	Driver Driver // nil for a metadata-only control plane
	// ObjectSweep opts in only for a prefix exclusively owned by this catalog.
	ObjectSweep     bool
	Clock           func() time.Time
	DefaultLeaseTTL time.Duration
}

type Manager struct {
	store       Store
	driver      Driver
	clock       func() time.Time
	ttl         time.Duration
	objectSweep bool
}

func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.Store == nil {
		return nil, invalid("store is required")
	}
	if err := validateTTL(cfg.DefaultLeaseTTL); err != nil {
		return nil, err
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.ObjectSweep {
		d, ok := cfg.Driver.(*ObjectStoreDriver)
		if !ok {
			return nil, invalid("object sweep requires an object driver")
		}
		if _, ok := cfg.Store.(objectVolumeCatalog); !ok {
			return nil, invalid("object sweep requires a coordinated catalog")
		}
		if _, ok := d.cfg.Client.(objectPager); !ok {
			return nil, invalid("object sweep requires a bounded object listing")
		}
	}
	return &Manager{store: cfg.Store, driver: cfg.Driver, clock: cfg.Clock, ttl: cmp.Or(cfg.DefaultLeaseTTL, DefaultLeaseTTL), objectSweep: cfg.ObjectSweep}, nil
}

func (m *Manager) now() time.Time { return m.clock().UTC() }

func (m *Manager) IsObjectStore() bool {
	_, ok := m.driver.(*ObjectStoreDriver)
	return ok
}

func (m *Manager) Create(ctx context.Context, spec VolumeSpec) (Volume, error) {
	if err := ValidateVolumeSpec(spec); err != nil {
		return Volume{}, err
	}
	if spec.ID == "" {
		var b [12]byte
		rand.Read(b[:])
		spec.ID = "vol_" + hex.EncodeToString(b[:])
	}
	now := m.now()
	v, err := m.store.CreateVolume(ctx, Volume{
		ID: spec.ID, Name: spec.Name, SizeMiB: spec.SizeMiB, Filesystem: cmp.Or(spec.Filesystem, FilesystemExt4),
		Labels: spec.Labels, MountPath: cmp.Or(spec.MountPath, DefaultMountPath), State: VolumeStateAvailable,
		CreatedAt: now, UpdatedAt: now, Revision: 1,
	})
	if err != nil {
		return Volume{}, err
	}
	if m.driver == nil {
		return v, nil
	}
	var mayHaveWritten bool
	var attempted ObjectManifestRef
	object, _ := m.driver.(*ObjectStoreDriver)
	provision := func(ctx context.Context, v Volume) (err error) {
		if object != nil {
			mayHaveWritten, err = object.provision(ctx, v, &attempted)
			return err
		}
		// Only the local driver is known to have no remote side effects.
		_, local := m.driver.(*LocalDriver)
		mayHaveWritten = !local
		return m.driver.Provision(ctx, v)
	}
	if err := m.changeObjectImage(ctx, v, provision); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if !mayHaveWritten || errors.Is(err, ErrAlreadyExists) {
			return Volume{}, errors.Join(err, m.store.RollbackVolumeCreate(cleanup, v))
		}
		// Take exclusive deletion custody before touching any object, even if
		// head.json was never written. A raced lease or revision vetoes cleanup.
		deleting, reserveErr := m.store.MarkDeleting(cleanup, v, m.now())
		if reserveErr != nil || errors.Is(err, errUnverifiedProvision) {
			// Retain custody but never compensate over a possibly foreign prefix.
			return Volume{}, errors.Join(err, reserveErr)
		}
		// Even an empty listing isn't proof that a cancelled PUT cannot arrive
		// later. Keep the deleting row so an explicit Delete can settle it.
		return Volume{}, errors.Join(err, m.changeObjectImage(cleanup, deleting, func(ctx context.Context, v Volume) error {
			// A transport failure can hide a competing conditional PUT.
			// Check under the deletion barrier, not on the expired request.
			if object != nil {
				head, _, readErr := object.readHead(ctx, v.ID)
				if readErr != nil && !errors.Is(readErr, ErrNotFound) {
					return readErr
				}
				if readErr == nil && head.objectRef() != attempted {
					return errUnverifiedProvision
				}
			}
			return m.driver.Delete(ctx, v)
		}))
	}
	return v, nil
}

func (m *Manager) Get(ctx context.Context, id string) (Volume, error) {
	return m.store.GetVolume(ctx, id)
}

func (m *Manager) GetByName(ctx context.Context, name string) (Volume, error) {
	return m.store.GetVolumeByName(ctx, name)
}

func (m *Manager) List(ctx context.Context, opts ListOptions) (ListResult, error) {
	return m.store.ListVolumes(ctx, opts)
}

type localDeleteCatalog interface {
	deleteLocalVolume(context.Context, Volume, *LocalDriver) error
}

// Delete reserves the idle volume before any destructive I/O. A failed driver
// delete leaves it deleting, so a retry is safe and no new lease can start.
func (m *Manager) Delete(ctx context.Context, id string, expectedRevision uint64) error {
	if m.driver != nil {
		local, _ := m.driver.(*LocalDriver)
		catalog, _ := m.store.(localDeleteCatalog)
		if local != nil && catalog == nil {
			return ErrUnsupportedState
		}
		v, err := m.store.UpdateVolumeState(ctx, id, VolumeStateDeleting, expectedRevision, m.now())
		if err != nil {
			return err
		}
		if local != nil {
			return catalog.deleteLocalVolume(ctx, v, local)
		}
		if err := m.changeObjectImage(ctx, v, m.driver.Delete); err != nil {
			return err
		}
		expectedRevision = v.Revision
	}
	return m.store.DeleteVolume(ctx, id, expectedRevision)
}

// BeginAttach reserves the lease for a caller that must stage an image before
// confirming it. Detach releases the reservation if staging fails.
func (m *Manager) BeginAttach(ctx context.Context, spec AttachSpec) (Volume, Attachment, error) {
	if err := ValidateAttachSpec(spec); err != nil {
		return Volume{}, Attachment{}, err
	}
	spec.LeaseTTL = cmp.Or(spec.LeaseTTL, m.ttl)
	return m.store.AttachVolume(ctx, spec, m.now())
}

// Attach completes both metadata transitions when no staging barrier is needed.
func (m *Manager) Attach(ctx context.Context, spec AttachSpec) (Volume, Attachment, error) {
	v, a, err := m.BeginAttach(ctx, spec)
	if err != nil {
		return Volume{}, Attachment{}, err
	}
	confirmed, err := m.ConfirmAttach(ctx, v.ID, a.SandboxID, a.FenceToken)
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_, rollback := m.Detach(cleanup, v.ID, a.SandboxID, a.FenceToken)
		return Volume{}, Attachment{}, errors.Join(err, rollback)
	}
	return v, confirmed, nil
}

// CanAttach checks whether an attachment would conflict without acquiring a lease.
func (m *Manager) CanAttach(ctx context.Context, id, sandbox string, readOnly bool) (bool, error) {
	return m.store.CanAttach(ctx, id, sandbox, readOnly)
}

// ListNodeAttachments returns the persistent leases owned by a node.
func (m *Manager) ListNodeAttachments(ctx context.Context, nodeID string) ([]Attachment, error) {
	return m.store.ListNodeAttachments(ctx, nodeID)
}

func (m *Manager) ConfirmAttach(ctx context.Context, id, sandbox string, token uint64) (Attachment, error) {
	return m.store.ConfirmAttach(ctx, id, sandbox, token, m.now())
}

func (m *Manager) RenewLease(ctx context.Context, id, sandbox string, token uint64, ttl time.Duration) (Attachment, error) {
	if err := validateTTL(ttl); err != nil {
		return Attachment{}, err
	}
	now := m.now()
	return m.store.RenewLease(ctx, id, sandbox, token, now.Add(cmp.Or(ttl, m.ttl)), now)
}

// PrepareSuspend retains the binding even after its original expiry. Only a
// resume or explicit detach releases it from the suspended-bound state.
func (m *Manager) PrepareSuspend(ctx context.Context, id, sandbox string, token uint64) (Volume, Attachment, error) {
	return m.store.PrepareSuspend(ctx, id, sandbox, token, m.now())
}

func (m *Manager) SuspendBind(ctx context.Context, id, sandbox string, token uint64) (Volume, Attachment, error) {
	return m.PrepareSuspend(ctx, id, sandbox, token)
}

func (m *Manager) ReattachOnResume(ctx context.Context, spec ReattachSpec) (Volume, Attachment, error) {
	if err := ValidateReattachSpec(spec); err != nil {
		return Volume{}, Attachment{}, err
	}
	spec.LeaseTTL = cmp.Or(spec.LeaseTTL, m.ttl)
	return m.store.ReattachOnResume(ctx, spec, m.now())
}

// RelocateSuspendedAttachments transfers suspended leases to a replacement
// owner and fences the previous owner without touching the volume images.
func (m *Manager) RelocateSuspendedAttachments(ctx context.Context, fromSandboxID, fromNodeID, toSandboxID, toNodeID string, leaseTTL time.Duration) ([]Attachment, error) {
	r, ok := m.store.(SuspendedAttachmentRelocator)
	if !ok {
		return nil, ErrUnsupportedState
	}
	if err := validateRelocation(fromSandboxID, fromNodeID, toSandboxID, toNodeID, leaseTTL); err != nil {
		return nil, err
	}
	return r.RelocateSuspendedAttachments(ctx, fromSandboxID, fromNodeID, toSandboxID, toNodeID, cmp.Or(leaseTTL, m.ttl))
}

func (m *Manager) Detach(ctx context.Context, id, sandbox string, token uint64) (Volume, error) {
	return m.store.DetachVolume(ctx, id, sandbox, token, m.now())
}

// RunLeaseCleanup sweeps an owned catalog until shutdown. The store rechecks
// expiry under the same locks used by renewals and suspend transitions.
func (m *Manager) RunLeaseCleanup(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			cleanup, cancel := context.WithTimeout(ctx, 15*time.Second)
			_, err := m.ForceEvictExpired(cleanup)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Warn("volume lease cleanup failed", "error", err)
			}
		}
	}
}

func (m *Manager) ForceEvictExpired(ctx context.Context) ([]EvictedAttachment, error) {
	return m.ForceEvictExpiredAt(ctx, m.now())
}

func (m *Manager) ForceEvictExpiredAt(ctx context.Context, now time.Time) ([]EvictedAttachment, error) {
	return m.store.ForceEvictExpired(ctx, now.UTC())
}

func (m *Manager) ForceReleaseVolumeAttachments(ctx context.Context, volumeID, nodeID, sandboxID string) ([]EvictedAttachment, error) {
	return m.store.ForceReleaseVolumeAttachments(ctx, volumeID, nodeID, sandboxID, m.now())
}

func (m *Manager) ForceReleaseNodeAttachments(ctx context.Context, nodeID string) ([]EvictedAttachment, error) {
	return m.store.ForceReleaseNodeAttachments(ctx, nodeID, m.now())
}

func (m *Manager) activeLease(token uint64, read func() ([]Attachment, error)) (Attachment, error) {
	if token == 0 {
		return Attachment{}, ErrStaleFenceToken
	}
	leases, err := read()
	if err != nil {
		return Attachment{}, err
	}
	for _, a := range leases {
		if a.FenceToken == token && a.State != AttachmentStateSuspendedBound && a.LeaseExpiresAt.After(m.now()) {
			return a, nil
		}
	}
	return Attachment{}, ErrStaleFenceToken
}

func (m *Manager) Stage(ctx context.Context, id string, token uint64, targetDir string) (*StagedVolume, error) {
	if m.driver == nil {
		return nil, ErrUnsupportedState
	}
	return m.stage(ctx, id, token, func(v Volume) (*StagedVolume, error) {
		return m.driver.Stage(ctx, v, token, targetDir)
	})
}

// StagePinned creates a working copy only if the current object head matches pin.
func (m *Manager) StagePinned(ctx context.Context, id string, token uint64, targetDir string, pin PinnedObjectManifest) (*StagedVolume, error) {
	d, ok := m.driver.(*ObjectStoreDriver)
	if !ok {
		return nil, ErrUnsupportedState
	}
	return m.stage(ctx, id, token, func(v Volume) (*StagedVolume, error) {
		return d.StagePinned(ctx, v, token, targetDir, pin)
	})
}

func (m *Manager) stage(ctx context.Context, id string, token uint64, create func(Volume) (*StagedVolume, error)) (*StagedVolume, error) {
	var staged *StagedVolume
	err := m.withObjectVolume(ctx, id, func(v Volume, read func() ([]Attachment, error)) error {
		a, err := m.activeLease(token, read)
		if err != nil {
			return err
		}
		if a.State == AttachmentStateDetaching {
			return ErrUnsupportedState
		}
		staged, err = create(v)
		if err == nil {
			staged.ReadOnly = a.ReadOnly
		}
		return err
	})
	return staged, err
}

func (m *Manager) StageVolume(ctx context.Context, id string, token uint64, targetDir string) (*StagedVolume, error) {
	return m.Stage(ctx, id, token, targetDir)
}

// RecoverStage reopens the existing working image for a persisted attachment.
// A missing working image is valid: its publication or abort may already have
// completed before the process could update the lease.
func (m *Manager) RecoverStage(ctx context.Context, a Attachment, targetDir string) (*StagedVolume, error) {
	driver, ok := m.driver.(interface {
		recoverStage(context.Context, Volume, Attachment, string) (*StagedVolume, error)
	})
	if !ok {
		return nil, ErrUnsupportedState
	}
	var staged *StagedVolume
	err := m.withObjectVolume(ctx, a.VolumeID, func(v Volume, _ func() ([]Attachment, error)) error {
		var err error
		staged, err = driver.recoverStage(ctx, v, a, targetDir)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err == nil {
			staged.ReadOnly = a.ReadOnly
		}
		return err
	})
	return staged, err
}

// ReadCommittedHead resolves an uncertain object commit under the exact binding.
// A broker may redact the volume's fence token; only the attachment is authority.
func (m *Manager) ReadCommittedHead(ctx context.Context, id, sandboxID, nodeID string, token uint64) (ObjectManifestRef, uint64, error) {
	d, ok := m.driver.(*ObjectStoreDriver)
	if !ok {
		return ObjectManifestRef{}, 0, ErrUnsupportedState
	}
	if err := validateBinding(id, sandboxID); err != nil {
		return ObjectManifestRef{}, 0, err
	}
	if err := ValidateNodeID(nodeID); err != nil {
		return ObjectManifestRef{}, 0, err
	}
	if token == 0 {
		return ObjectManifestRef{}, 0, ErrStaleFenceToken
	}
	var head VolumeHead
	err := m.withObjectVolume(ctx, id, func(v Volume, read func() ([]Attachment, error)) error {
		leases, err := read()
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(leases, func(a Attachment) bool {
			return a.VolumeID == id && a.SandboxID == sandboxID && a.NodeID == nodeID && a.FenceToken == token &&
				(a.State == AttachmentStateSuspendedBound || (a.State == AttachmentStateAttached && a.LeaseExpiresAt.After(m.now())))
		}) {
			return ErrStaleFenceToken
		}
		head, _, err = d.readHead(ctx, id)
		if err != nil {
			return err
		}
		if head.SizeBytes != v.SizeMiB*mib {
			return ErrCorrupt
		}
		if head.FenceToken > token {
			return ErrStaleFenceToken
		}
		return nil
	})
	if err != nil {
		return ObjectManifestRef{}, 0, err
	}
	return head.objectRef(), head.FenceToken, nil
}

// CommitStage commits an object-backed working copy without releasing it.
// Stop guest I/O before calling. onPrepared durably records the proposed reference
// before any mutable head write; it may be called again on a retry.
func (m *Manager) CommitStage(ctx context.Context, staged *StagedVolume, onPrepared func(ObjectManifestRef) error) (ObjectManifestRef, error) {
	d, ok := m.driver.(*ObjectStoreDriver)
	if !ok {
		return ObjectManifestRef{}, ErrUnsupportedState
	}
	if staged == nil {
		return ObjectManifestRef{}, invalid("stage")
	}
	checked := false
	var ref ObjectManifestRef
	err := m.withObjectVolume(ctx, staged.VolumeID, func(_ Volume, read func() ([]Attachment, error)) error {
		checked = true
		a, err := m.activeLease(staged.FenceToken, read)
		if err != nil {
			return err
		}
		if a.State != AttachmentStateAttached {
			return ErrUnsupportedState
		}
		publish := d.putHead
		if broker, ok := m.store.(ObjectBroker); ok {
			publish = func(ctx context.Context, head VolumeHead, etag string) error {
				return broker.PublishHead(ctx, a.VolumeID, a.SandboxID, a.FenceToken, HeadPublication{
					ExpectedHeadETag: etag, BaseGeneration: head.Generation - 1,
					ManifestSHA256: head.ManifestSHA256, ImageSHA256: head.ImageSHA256,
				})
			}
		}
		ref, err = d.commitStage(ctx, staged, a.ReadOnly, onPrepared, publish)
		return err
	})
	if !checked && errors.Is(err, ErrNotFound) {
		return ObjectManifestRef{}, ErrStaleFenceToken
	}
	return ref, err
}

// DiscardStage removes only the local working copy. For split commit, call it
// only after durably recording the committed reference or deciding to abort.
func (m *Manager) DiscardStage(ctx context.Context, staged *StagedVolume) error {
	if d, ok := m.driver.(interface {
		AbortStage(context.Context, *StagedVolume) error
	}); ok {
		return d.AbortStage(ctx, staged)
	}
	return staged.Release()
}

// SyncAndRelease consumes the working copy, not the lease. A retryable
// failure leaves the stage intact. Read-only and fenced copies are discarded.
func (m *Manager) SyncAndRelease(ctx context.Context, staged *StagedVolume) error {
	if m.driver == nil {
		return ErrUnsupportedState
	}
	if staged == nil {
		return invalid("stage")
	}
	if m.IsObjectStore() {
		_, err := m.CommitStage(ctx, staged, nil)
		if err == nil || errors.Is(err, ErrStaleFenceToken) {
			return errors.Join(err, m.DiscardStage(ctx, staged))
		}
		return err
	}
	checked := false
	err := m.withObjectVolume(ctx, staged.VolumeID, func(_ Volume, read func() ([]Attachment, error)) error {
		checked = true
		a, err := m.activeLease(staged.FenceToken, read)
		if errors.Is(err, ErrStaleFenceToken) {
			return errors.Join(err, m.AbortStage(ctx, staged))
		}
		if err != nil {
			return err
		}
		if a.ReadOnly {
			return m.AbortStage(ctx, staged)
		}
		if _, brokered := m.store.(ObjectBroker); brokered {
			return ErrUnsupportedState
		}
		return m.driver.SyncAndRelease(ctx, staged)
	})
	if !checked && errors.Is(err, ErrNotFound) {
		return errors.Join(ErrStaleFenceToken, m.AbortStage(ctx, staged))
	}
	return err
}

func (m *Manager) AbortStage(ctx context.Context, staged *StagedVolume) error {
	return m.DiscardStage(ctx, staged)
}
