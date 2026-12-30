package checkpointstore

import (
	"context"
	"encoding/json"
)

// ExpectedReceipt binds lookup to an already accepted immutable archive summary
// and private specification. It performs no I/O and cannot publish a checkpoint.
// This permits original-operation recovery even after local delivery bytes end.
func (s *Store) ExpectedReceipt(id, archiveSHA256 string, archiveBytes int64, spec ForkSpec) (Receipt, error) {
	return s.expectedReceipt(id, objectRef{archiveSHA256, archiveBytes}, spec, nil)
}

// ExpectedIncrementalReceipt binds the diff and its full base without I/O.
func (s *Store) ExpectedIncrementalReceipt(id, diffArchiveSHA256 string, diffArchiveBytes int64, spec ForkSpec, parent ParentRef) (Receipt, error) {
	return s.expectedReceipt(id, objectRef{diffArchiveSHA256, diffArchiveBytes}, spec, &parent)
}

func (s *Store) expectedReceipt(id string, archive objectRef, spec ForkSpec, parent *ParentRef) (Receipt, error) {
	if s == nil || !archive.valid(s.config.MaxArchiveBytes) {
		return Receipt{}, ErrInvalid
	}
	m, _, err := s.prepareManifest(id, spec, parent)
	if err != nil {
		return Receipt{}, err
	}
	m.Archive = archive
	_, receipt, err := m.encode()
	return receipt, err
}

// ResolveDelivery recovers a lost acknowledgement without the local archive.
// A committed child survives parent deletion. Only consult tombstones when
// there is no visible commit; absence alone is not a terminal refusal.
func (s *Store) ResolveDelivery(ctx context.Context, id, archiveSHA256 string, archiveBytes int64, spec ForkSpec, parent *ParentRef) (Receipt, error) {
	expected, err := s.expectedReceipt(id, objectRef{archiveSHA256, archiveBytes}, spec, parent)
	if err != nil {
		return Receipt{}, err
	}
	receipt, err := s.Resolve(ctx, id, expected.ManifestSHA256)
	if err == ErrNotFound {
		retired, probeErr := s.isTombstoned(ctx, id)
		if probeErr == nil && !retired && parent != nil {
			retired, probeErr = s.isTombstoned(ctx, parent.CheckpointID)
		}
		if probeErr != nil {
			return Receipt{}, probeErr
		}
		if retired {
			return Receipt{}, ErrConflict
		}
	}
	if err != nil {
		return Receipt{}, err
	}
	if spec.RangeRestore != nil {
		if err := s.VerifyRangeCompanions(ctx, archiveSHA256, parent, spec.RangeRestore); err != nil {
			return Receipt{}, err
		}
	}
	return receipt, nil
}

func (m manifest) validParent(limit int64) bool {
	return checkpointID.MatchString(m.ParentCheckpointID) && m.ParentCheckpointID != m.ID &&
		m.BaseArchive != nil && m.BaseArchive.valid(limit)
}

// Use the exact same canonical bytes for prediction and publication. Only the
// archive identity (held inode vs accepted summary) differs between the two.
func (s *Store) prepareManifest(id string, spec ForkSpec, parent *ParentRef) (manifest, []byte, error) {
	if !checkpointID.MatchString(id) || !boundedSpec(spec) || !validSpec(spec) ||
		spec.RangeRestore != nil && (spec.RangeRestore.BaseMetaArchive != nil) != (parent != nil) {
		return manifest{}, nil, ErrInvalid
	}
	m := manifest{Version: manifestVersion, ID: id, Runtime: spec.Runtime}
	if parent != nil {
		m.Version = manifestVersionV2
		m.ParentCheckpointID = parent.CheckpointID
		m.BaseArchive = &objectRef{parent.BaseArchiveSHA256, parent.BaseArchiveBytes}
		if !m.validParent(s.config.MaxArchiveBytes) {
			return manifest{}, nil, ErrInvalid
		}
	}
	data, err := json.Marshal(spec)
	if err != nil || int64(len(data)) > maxSpecBytes {
		return manifest{}, nil, ErrInvalid
	}
	m.Spec = objectRef{digest(data), int64(len(data))}
	return m, data, nil
}

func (m manifest) encode() ([]byte, Receipt, error) {
	data, err := json.Marshal(m)
	if err != nil {
		return nil, Receipt{}, ErrInvalid
	}
	return data, Receipt{Version: m.Version, ID: m.ID, ManifestSHA256: digest(data)}, nil
}
