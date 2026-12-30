package volumes

import "context"

// HeadPublication names the immutable bytes prepared by a worker. Only the
// controller chooses the destination key, next generation, size and parent.
type HeadPublication struct {
	ExpectedHeadETag string `json:"expectedHeadETag"`
	BaseGeneration   uint64 `json:"baseGeneration"`
	ManifestSHA256   string `json:"manifestSHA256"`
	ImageSHA256      string `json:"imageSHA256"`
}

// PublishHead is the controller half of a brokered release. node must be the
// authenticated peer, never a node ID supplied in the request body. Lease
// changes and sweep cannot cross the check-to-PUT interval, even on cancel.
func (m *Manager) PublishHead(ctx context.Context, node, id, sandbox string, token uint64, p HeadPublication) error {
	if err := validateBinding(id, sandbox); err != nil {
		return err
	}
	if p.ExpectedHeadETag == "" || p.ExpectedHeadETag == "*" || p.BaseGeneration == 0 || p.BaseGeneration+1 == 0 ||
		!objectDigest(p.ManifestSHA256) || !objectDigest(p.ImageSHA256) {
		return invalid("head publication")
	}
	catalog, coordinated := m.store.(objectVolumeCatalog)
	d, object := m.driver.(*ObjectStoreDriver)
	if !coordinated || !object {
		return ErrUnsupportedState
	}
	return catalog.withObjectVolume(ctx, id, objectPublish, func(v Volume, read func() ([]Attachment, error)) error {
		a, err := m.activeLease(token, read)
		if err != nil {
			return err
		}
		if a.NodeID != node {
			return ErrAttachmentOwner
		}
		if a.SandboxID != sandbox || a.ReadOnly || a.State != AttachmentStateAttached || v.State != VolumeStateAttached || v.FenceToken != token {
			return ErrStaleFenceToken
		}
		parent, etag, err := d.readHead(ctx, id)
		if err != nil {
			return err
		}
		if parent.FenceToken > token {
			return ErrStaleFenceToken
		}
		if etag != p.ExpectedHeadETag || parent.Generation != p.BaseGeneration {
			return ErrPreconditionFailed
		}
		if parent.SizeBytes != v.SizeMiB*mib {
			return ErrCorrupt
		}
		parentManifest, err := d.readManifest(ctx, parent)
		if err != nil {
			return err
		}
		head := VolumeHead{
			Version: 1, VolumeID: id, FenceToken: token, Generation: parent.Generation + 1,
			ManifestKey: manifestKey(d.prefix(id), token, parent.Generation+1), ManifestSHA256: p.ManifestSHA256,
			SizeBytes: parent.SizeBytes, ImageSHA256: p.ImageSHA256,
		}
		manifest, err := d.readManifest(ctx, head)
		if err != nil {
			return err
		}
		sameChunkSize := manifest.ChunkSize == parentManifest.ChunkSize
		promoted := d.autoChunkSize && manifest.ChunkSize == defaultObjectChunkSize(parent.SizeBytes) && manifest.ChunkSize > parentManifest.ChunkSize
		if (!sameChunkSize && !promoted) || manifest.ParentManifestKey != parent.ManifestKey || manifest.CreatedAt.IsZero() {
			return ErrCorrupt
		}
		head.UpdatedAt = manifest.CreatedAt
		if !a.LeaseExpiresAt.After(m.now()) {
			return ErrStaleFenceToken
		}
		return d.putHead(ctx, head, etag)
	})
}
