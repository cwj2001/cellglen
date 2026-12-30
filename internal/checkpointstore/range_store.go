package checkpointstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
)

// PutRangeChunkObject and PutRangeChunkFile publish legacy CGUFFD1 objects.
func (s *Store) PutRangeChunkObject(ctx context.Context, archiveSHA256 string, data []byte) error {
	key, err := s.RangeChunkKey(archiveSHA256)
	if err != nil || len(data) < RangeChunkFooterSize {
		return ErrInvalid
	}
	return s.putCompanion(ctx, key, bytes.NewReader(data), objectRef{digest(data), int64(len(data))})
}

func (s *Store) PutRangeChunkFile(ctx context.Context, archiveSHA256 string, file *os.File, size int64, contentSHA256 string) error {
	return s.putCompanionFile(ctx, "uffd", archiveSHA256, file, objectRef{contentSHA256, size})
}

func (s *Store) PutRangeChunkV2File(ctx context.Context, archiveSHA256 string, file *os.File, size int64, contentSHA256 string) error {
	return s.putCompanionFile(ctx, "uffd2", archiveSHA256, file, objectRef{contentSHA256, size})
}

func (s *Store) PutRangeMetaFile(ctx context.Context, archiveSHA256 string, file *os.File, size int64, contentSHA256 string) error {
	return s.putCompanionFile(ctx, "uffd-meta", archiveSHA256, file, objectRef{contentSHA256, size})
}

func (s *Store) putCompanionFile(ctx context.Context, kind, archiveSHA256 string, file *os.File, ref objectRef) error {
	if !sha256Hex.MatchString(archiveSHA256) || file == nil || !ref.valid(maxObjectBytes) || kind != "uffd-meta" && ref.Bytes < RangeChunkFooterSize {
		return ErrInvalid
	}
	st, err := file.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() != ref.Bytes {
		return ErrInvalid
	}
	return s.putCompanion(ctx, s.key(kind, archiveSHA256), io.NewSectionReader(file, 0, ref.Bytes), ref)
}

// The archive key is not a digest of its companion. A HEAD hit saves an
// upload, never the byte verification or the GC refresh of a reused object.
func (s *Store) putCompanion(ctx context.Context, key string, src io.Reader, ref objectRef) error {
	client := s.RangeClient()
	size, etag, err := client.HeadObject(ctx, key)
	if s.client != nil && errors.Is(err, ErrNotFound) {
		return s.putImmutable(ctx, key, src, ref, false)
	}
	if err != nil {
		return err
	}
	if size != ref.Bytes {
		return ErrCorrupt
	}
	if s.client != nil {
		return s.verifyImmutable(ctx, key, ref, true)
	}
	// A read-only range adapter can only confirm an existing object.
	h := sha256.New()
	for off := int64(0); off < size; {
		n := min(size-off, 4<<20)
		data, err := client.GetObjectRange(ctx, key, off, n, etag)
		if err != nil {
			return err
		}
		if int64(len(data)) != n {
			return ErrCorrupt
		}
		h.Write(data)
		off += n
	}
	if hex.EncodeToString(h.Sum(nil)) != ref.SHA256 {
		return ErrCorrupt
	}
	return nil
}

// VerifyRangeMeta renews a previously pinned full base before publishing a diff.
func (s *Store) VerifyRangeMeta(ctx context.Context, archiveSHA256 string, ref objectRef) error {
	if !sha256Hex.MatchString(archiveSHA256) || !ref.valid(maxObjectBytes) {
		return ErrInvalid
	}
	return s.verifyImmutable(ctx, s.key("uffd-meta", archiveSHA256), ref, true)
}

// VerifyRangeCompanions resumes an immutable delivery without requiring a
// still-live parent manifest. The child pins all three object identities.
func (s *Store) VerifyRangeCompanions(ctx context.Context, archiveSHA256 string, parent *ParentRef, ref *RangeRestoreRef) error {
	if !sha256Hex.MatchString(archiveSHA256) || ref == nil || !ref.valid() ||
		(parent != nil) != (ref.BaseMetaArchive != nil) {
		return ErrInvalid
	}
	metaErr := s.VerifyRangeMeta(ctx, archiveSHA256, ref.MetaArchive)
	rangeErr := s.verifyImmutable(ctx, s.key("uffd2", archiveSHA256), ref.RangeObject, true)
	var baseErr error
	if parent != nil {
		baseErr = s.VerifyRangeMeta(ctx, parent.BaseArchiveSHA256, *ref.BaseMetaArchive)
	}
	// Rebuild only missing bytes. A missing sibling must not mask corruption
	// or an unavailable store and trigger a needless overlay reconstruction.
	var missing error
	for _, err := range []error{metaErr, rangeErr, baseErr} {
		if err == ErrNotFound {
			missing = err
		} else if err != nil {
			return err
		}
	}
	return missing
}

// OpenRangeChunkForReceipt is only for legacy captures. Never substitute an
// unpinned CGUFFD1 object for a capture that commits to CGUFFD2.
func (s *Store) OpenRangeChunkForReceipt(ctx context.Context, receipt Receipt, opts RangeChunkReaderOptions) (*RangeChunkReader, Descriptor, ForkSpec, error) {
	m, spec, err := s.receiptFork(ctx, receipt, true)
	if err != nil {
		return nil, Descriptor{}, ForkSpec{}, err
	}
	if spec.RangeRestore != nil {
		return nil, Descriptor{}, ForkSpec{}, ErrNotFound
	}
	reader, err := OpenRangeChunkReader(ctx, s.RangeClient(), s.key("uffd", m.Archive.SHA256), opts)
	if err != nil {
		return nil, Descriptor{}, ForkSpec{}, err
	}
	return reader, m.descriptor(spec), spec, nil
}

// ErrRangeCompanion distinguishes a missing or corrupt optional object from
// failure to authenticate the receipt, including a newly observed tombstone.
var ErrRangeCompanion = errors.New("checkpoint range companion missing or corrupt")

func rangeCompanionError(err error) error {
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrCorrupt) {
		return errors.Join(ErrRangeCompanion, err)
	}
	return err
}

// OpenRangeChunkV2ForReceipt checks the journal's pins against the receipt on
// both admission and dispatch. Only the latter may outlive a tombstone.
func (s *Store) OpenRangeChunkV2ForReceipt(ctx context.Context, receipt Receipt, ref *RangeRestoreRef, active bool) (*RangeChunkReader, error) {
	m, spec, err := s.receiptFork(ctx, receipt, active)
	if err != nil {
		return nil, err
	}
	pinned := spec.RangeRestore
	if pinned == nil || !pinned.Equal(ref) || int64(m.Runtime.MemoryMB) > math.MaxInt64>>20 {
		return nil, ErrCorrupt
	}
	reader, err := OpenRangeChunkV2(ctx, s.RangeClient(), s.key("uffd2", m.Archive.SHA256), RangeChunkReaderOptions{}, pinned, int64(m.Runtime.MemoryMB)<<20)
	return reader, rangeCompanionError(err)
}
