package checkpointstore

import "encoding/json"

// ExpectedReceipt binds lookup to an already accepted immutable archive summary
// and private specification. It performs no I/O and cannot publish a checkpoint.
// This permits original-operation recovery even after local delivery bytes end.
func (s *Store) ExpectedReceipt(id, archiveSHA256 string, archiveBytes int64, spec ForkSpec) (Receipt, error) {
	if s == nil || !checkpointID.MatchString(id) || !sha256Hex.MatchString(archiveSHA256) || archiveBytes < 1 || archiveBytes > s.config.MaxArchiveBytes || !boundedSpec(spec) || !validSpec(spec) {
		return Receipt{}, ErrInvalid
	}
	specData, err := json.Marshal(spec)
	if err != nil || int64(len(specData)) > maxSpecBytes {
		return Receipt{}, ErrInvalid
	}
	m := manifest{Version: manifestVersion, ID: id, Archive: objectRef{SHA256: archiveSHA256, Bytes: archiveBytes}, Spec: objectRef{SHA256: digest(specData), Bytes: int64(len(specData))}, Runtime: spec.Runtime}
	data, err := json.Marshal(m)
	if err != nil {
		return Receipt{}, ErrInvalid
	}
	return Receipt{Version: manifestVersion, ID: id, ManifestSHA256: digest(data)}, nil
}
