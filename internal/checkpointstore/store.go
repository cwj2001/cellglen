package checkpointstore

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/minio/minio-go/v7"
)

const (
	manifestVersionV1         = 1
	manifestVersionV2         = 2
	manifestVersion           = manifestVersionV1
	maxManifestBytes    int64 = 32 * 1024
	maxSpecBytes        int64 = 1024 * 1024
	immutableRefreshAge       = time.Hour
)

type objectRef struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

func (ref objectRef) valid(limit int64) bool {
	return ref.Bytes >= 1 && ref.Bytes <= limit && sha256Hex.MatchString(ref.SHA256)
}

type manifest struct {
	Version            int             `json:"version"`
	ID                 string          `json:"id"`
	ParentCheckpointID string          `json:"parentCheckpointID,omitempty"`
	BaseArchive        *objectRef      `json:"baseArchive,omitempty"`
	Archive            objectRef       `json:"archive"`
	Spec               objectRef       `json:"spec"`
	Runtime            RuntimeIdentity `json:"runtime"`
}

const objectKeyVersion = "v1/"

func objectKeyPrefix(prefix string) (string, string) {
	if prefix != "" {
		return prefix, "/" + objectKeyVersion
	}
	return "", objectKeyVersion
}

func digest(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func (s *Store) key(kind, identity string) string {
	prefix, version := objectKeyPrefix(s.config.Prefix)
	return prefix + version + kind + "/" + identity
}

// RangeClient returns the range client configured for this store.
func (s *Store) RangeClient() RangeObjectClient {
	if s.rangeClient != nil {
		return s.rangeClient
	}
	return MinIORangeObjectClient{Client: s.client, Bucket: s.config.Bucket}
}

// SetRangeClient overrides range requests; nil restores the MinIO adapter.
// Configure it before sharing the store with concurrent callers.
func (s *Store) SetRangeClient(c RangeObjectClient) {
	s.rangeClient = c
}

// RangeChunkKey returns the companion range object's key for an archive digest.
func (s *Store) RangeChunkKey(archiveSHA256 string) (string, error) {
	if !sha256Hex.MatchString(archiveSHA256) {
		return "", ErrInvalid
	}
	return s.key("uffd", archiveSHA256), nil
}

func validRuntime(r RuntimeIdentity) bool {
	return (r.Architecture == "amd64" || r.Architecture == "arm64" || r.Architecture == "x86_64" || r.Architecture == "aarch64") &&
		r.Format != "" && len(r.Format) <= 128 && sha256Hex.MatchString(r.EngineSHA256) && sha256Hex.MatchString(r.FirmwareSHA256) &&
		sha256Hex.MatchString(r.EnvdSHA256) && (r.BaseImageSHA256 == "" || sha256Hex.MatchString(r.BaseImageSHA256)) &&
		r.CPUCount > 0 && r.MemoryMB > 0 && r.DiskSizeMB > 0 && r.RAMBytes > 0
}
func validSpec(spec ForkSpec) bool {
	if spec.Version == 0 {
		if len(spec.GuestPorts) != 0 || !spec.EnvdObservation.IsZero() {
			return false
		}
	} else if spec.Version != 2 && spec.Version != 3 && spec.Version != 4 || !core.ValidGuestPorts(spec.GuestPorts) ||
		spec.Version == 2 && !spec.EnvdObservation.IsZero() ||
		!spec.EnvdObservation.IsZero() && (!spec.EnvdObservation.Valid() || spec.EnvdObservation.Origin.SandboxID != spec.SourceID) {
		return false
	}
	if spec.Version < 4 && spec.Egress != nil || spec.Version == 4 && (spec.Egress == nil || egress.ValidateCaptured(*spec.Egress) != nil) {
		return false
	}
	if !spec.validCaptureMetadata() || core.ValidateStorageMode(spec.StorageMode, spec.StorageBindingID) != nil {
		return false
	}
	if spec.StorageMode == "none" {
		if spec.Endpoint != "" || spec.Bucket != "" {
			return false
		}
	} else if _, ok := endpointURL(spec.Endpoint, false); !ok || spec.Bucket == "" {
		return false
	}
	return checkpointID.MatchString(spec.SourceID) && spec.Origin.NodeID != "" && spec.Origin.Incarnation != "" && spec.Origin.Generation > 0 && spec.AccessToken != "" && spec.TemplateID != "" && validRuntime(spec.Runtime)
}

func ValidReceiptVersion(v int) bool {
	return v == manifestVersionV1 || v == manifestVersionV2
}

func validReceipt(r Receipt) bool {
	return ValidReceiptVersion(r.Version) && checkpointID.MatchString(r.ID) && sha256Hex.MatchString(r.ManifestSHA256)
}

// Bound caller-supplied strings/maps before JSON's allocation. Six bytes per
// byte covers JSON escaping; fixed fields and entry delimiters have headroom.
func boundedSpec(spec ForkSpec) bool {
	budget := maxSpecBytes/6 - 4096
	// Each canonical decimal guest port plus its delimiter is at most six bytes.
	budget -= int64(len(spec.GuestPorts))
	consume := func(value string) bool {
		if int64(len(value)) > budget {
			return false
		}
		budget -= int64(len(value))
		return true
	}
	for _, value := range []string{spec.SourceID, spec.Origin.NodeID, spec.Origin.Incarnation, spec.AccessToken, spec.StorageBindingID, spec.StorageMode, spec.Endpoint, spec.Bucket, spec.TemplateID, spec.Runtime.Architecture, spec.Runtime.Format, spec.Runtime.EngineSHA256, spec.Runtime.FirmwareSHA256, spec.Runtime.EnvdSHA256, spec.EnvdObservation.Version, spec.EnvdObservation.Origin.Owner.NodeID, spec.EnvdObservation.Origin.Owner.Incarnation, spec.EnvdObservation.Origin.SandboxID, spec.EnvdObservation.Origin.OperationKey} {
		if !consume(value) {
			return false
		}
	}
	for _, ref := range spec.WorkspaceVolumes {
		if !consume(ref.VolumeID) || !consume(ref.MountPath) || !consume(ref.ManifestKey) ||
			!consume(ref.ManifestSHA256) || !consume(ref.ImageSHA256) {
			return false
		}
	}
	for _, expression := range spec.RequiredExpressions {
		if !consume(expression.Key) || !consume(expression.Operator) {
			return false
		}
		for _, value := range expression.Values {
			if !consume(value) {
				return false
			}
			budget--
		}
	}
	for _, values := range []map[string]string{spec.Metadata, spec.EnvVars, spec.RequiredLabels} {
		for key, value := range values {
			if budget < 8 || !consume(key) || !consume(value) {
				return false
			}
			budget -= 8
		}
	}
	return budget >= 0
}

// Publish hashes a held, owned, regular single-link archive, stores immutable
// content and the private fork specification, then commits the manifest with
// atomic If-None-Match: *. Archive must be a complete self-contained export;
// this module never invokes VMM tooling or infers completeness from local capture.
// A failed/unknown commit is resolved using the SAME ID and expected digest.
func (s *Store) Publish(ctx context.Context, id, archivePath string, spec ForkSpec) (Receipt, error) {
	return s.publish(ctx, id, archivePath, spec, nil)
}

// PublishIncremental commits a diff against a published, single-hop full base.
// The base remains content-addressed even if its own manifest is later retired.
func (s *Store) PublishIncremental(ctx context.Context, id, diffArchivePath string, spec ForkSpec, parent ParentRef) (Receipt, error) {
	return s.publish(ctx, id, diffArchivePath, spec, &parent)
}

func (s *Store) publish(ctx context.Context, id, archivePath string, spec ForkSpec, parent *ParentRef) (Receipt, error) {
	m, specData, err := s.prepareManifest(id, spec, parent)
	if err != nil {
		return Receipt{}, err
	}
	archive, err := openPath(archivePath, false)
	if err != nil {
		return Receipt{}, err
	}
	defer archive.Close()
	info, err := archive.Stat()
	if err != nil || info.Size() < 1 || info.Size() > s.config.MaxArchiveBytes {
		return Receipt{}, ErrInvalid
	}
	if parent != nil {
		if err := checkEnvelope(ctx, archive, info.Size(), ArchiveMagicDiff); err != nil {
			if err == ErrCorrupt {
				return Receipt{}, ErrInvalid
			}
			return Receipt{}, err
		}
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(contextReader{ctx, archive}, s.config.MaxArchiveBytes+1))
	if err != nil {
		return Receipt{}, safeError(ctx, err)
	}
	if n != info.Size() || !privateFile(archive, false) {
		return Receipt{}, ErrPrivatePath
	}
	m.Archive = objectRef{hex.EncodeToString(hash.Sum(nil)), n}
	data, receipt, err := m.encode()
	if err != nil {
		return Receipt{}, err
	}
	if deleted, err := s.isTombstoned(ctx, id); err != nil {
		return Receipt{}, err
	} else if deleted {
		return Receipt{}, ErrConflict
	}
	// Existing IDs are inspected, not overwritten. This is only a replay
	// optimization: the final conditional PUT is the sole commit decision.
	if existing, err := s.Resolve(ctx, id, receipt.ManifestSHA256); err == nil {
		return existing, nil
	} else if err != ErrNotFound {
		return Receipt{}, err
	}
	if err := s.checkParent(ctx, m, true); err != nil {
		return Receipt{}, err
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return Receipt{}, ErrPrivatePath
	}
	if err := s.putImmutable(ctx, s.key("archives", m.Archive.SHA256), archive, m.Archive, false); err != nil {
		return Receipt{}, err
	}
	if !privateFile(archive, false) {
		return Receipt{}, ErrPrivatePath
	}
	if err := s.putImmutable(ctx, s.key("specs", m.Spec.SHA256), bytes.NewReader(specData), m.Spec, true); err != nil {
		return Receipt{}, err
	}
	// v7.0.90 PutObjectOptions.SetMatchETagExcept("*") emits the unquoted
	// If-None-Match: * (api-put-object.go:133-141). DisableMultipart forces
	// this small final manifest through one conditional PUT, never stat+PUT.
	opts := minio.PutObjectOptions{ContentType: "application/json", DisableMultipart: true}
	opts.SetMatchETagExcept("*")
	_, putErr := s.client.PutObject(ctx, s.config.Bucket, s.key("manifests", id), bytes.NewReader(data), int64(len(data)), opts)
	// Even an error may mean committed/lost ACK. Both immutable PUTs already
	// verified their blobs; only the exact manifest commitment remains to prove.
	resolved, resolveErr := s.resolve(ctx, id, receipt.ManifestSHA256, false)
	if resolveErr == nil {
		return resolved, nil
	}
	if resolveErr == ErrConflict || resolveErr == ErrCorrupt {
		return Receipt{}, resolveErr
	}
	if putErr != nil {
		return Receipt{}, safeError(ctx, putErr)
	}
	return Receipt{}, resolveErr
}

func (s *Store) putIfAbsent(ctx context.Context, key string, reader io.Reader, ref objectRef, small bool) error {
	if !small && ref.Bytes > archivePartBytes {
		return s.putArchiveMultipart(ctx, key, reader, ref)
	}
	opts := minio.PutObjectOptions{ContentType: "application/octet-stream", DisableMultipart: true}
	opts.SetMatchETagExcept("*")
	_, err := s.client.PutObject(ctx, s.config.Bucket, key, reader, ref.Bytes, opts)
	return err
}

func (s *Store) putImmutable(ctx context.Context, key string, reader io.Reader, ref objectRef, small bool) error {
	putErr := s.putIfAbsent(ctx, key, reader, ref, small)
	if putErr == ErrCorrupt {
		return ErrCorrupt
	}
	// Never treat an ETag as a SHA256. Read the immutable object back on both
	// success and failure, including precondition races and lost acknowledgments.
	err := s.verifyImmutable(ctx, key, ref, putErr != nil)
	if putErr != nil && err == ErrNotFound {
		return safeError(ctx, putErr)
	}
	return err
}

func (s *Store) verifyImmutable(ctx context.Context, key string, ref objectRef, reused bool) error {
	info, err := s.verifyObject(ctx, key, ref, io.Discard)
	if err == nil && reused && time.Since(info.LastModified) >= immutableRefreshAge {
		return s.refreshImmutable(ctx, key, ref, info)
	}
	return err
}

func validETag(etag string) bool {
	return etag != "" && etag != "*" && !strings.ContainsAny(etag, "\"\r\n")
}

// Move a reused blob out of any pending sweep before committing the manifest.
func (s *Store) refreshImmutable(ctx context.Context, key string, ref objectRef, info minio.ObjectInfo) error {
	held, release, err := s.blobLease(ctx, key, 5*time.Second)
	if err != nil {
		return err
	}
	defer release()

	current, err := s.client.StatObject(held, s.config.Bucket, key, minio.StatObjectOptions{})
	if err != nil {
		return safeError(held, err)
	}
	if !validETag(current.ETag) || current.Size != ref.Bytes {
		return ErrCorrupt
	}
	if current.ETag != info.ETag {
		// A replacement can look fresh without containing the verified bytes.
		verified, err := s.verifyObject(held, key, ref, io.Discard)
		if err != nil {
			return err
		}
		if verified.ETag != current.ETag {
			return ErrUnavailable // An uncoordinated writer replaced it again.
		}
	}
	if !current.LastModified.IsZero() && time.Since(current.LastModified) < immutableRefreshAge {
		return held.Err()
	}
	current.ContentType = cmp.Or(current.ContentType, info.ContentType)
	return s.copyImmutable(held, key, current)
}

func (s *Store) copyImmutable(ctx context.Context, key string, info minio.ObjectInfo) error {
	// CopySrcOptions sends MatchETag verbatim, unlike SetMatchETag.
	src := minio.CopySrcOptions{Bucket: s.config.Bucket, Object: key, MatchETag: `"` + info.ETag + `"`}
	dst := minio.CopyDestOptions{Bucket: s.config.Bucket, Object: key, ReplaceMetadata: true, UserMetadata: map[string]string{"Content-Type": info.ContentType}}
	var copied minio.UploadInfo
	var err error
	if info.Size > 5<<30 {
		copied, err = s.client.ComposeObject(ctx, dst, src)
	} else {
		copied, err = s.client.CopyObject(ctx, dst, src)
	}
	if err != nil {
		return safeError(ctx, err)
	}
	if copied.ETag == "" {
		return ErrUnavailable // CopyObject can return an error body with HTTP 200.
	}
	return nil
}

// Resolve recovers committed publication by stable identity and optional known
// digest. Empty expectedManifestSHA256 permits operator discovery, but still
// validates every referenced object before returning a receipt.
func (s *Store) Resolve(ctx context.Context, id, expectedManifestSHA256 string) (Receipt, error) {
	return s.resolve(ctx, id, expectedManifestSHA256, true)
}

func (s *Store) resolve(ctx context.Context, id, expectedManifestSHA256 string, verifyBlobs bool) (Receipt, error) {
	if !checkpointID.MatchString(id) || (expectedManifestSHA256 != "" && !sha256Hex.MatchString(expectedManifestSHA256)) {
		return Receipt{}, ErrInvalid
	}
	r := Receipt{Version: manifestVersion, ID: id, ManifestSHA256: expectedManifestSHA256}
	m, actual, err := s.loadManifest(ctx, r, true)
	if err != nil {
		return Receipt{}, err
	}
	r.Version, r.ManifestSHA256 = m.Version, actual
	if !verifyBlobs {
		return r, nil
	}
	if _, err := s.loadFork(ctx, m); err != nil {
		return Receipt{}, err
	}
	for _, ref := range []*objectRef{&m.Archive, m.BaseArchive} {
		if ref == nil {
			continue
		}
		if _, err := s.verifyObject(ctx, s.key("archives", ref.SHA256), *ref, io.Discard); err != nil {
			return Receipt{}, referencedError(err)
		}
	}
	return r, nil
}

func (s *Store) statArchive(ctx context.Context, ref objectRef) error {
	info, err := s.client.StatObject(ctx, s.config.Bucket, s.key("archives", ref.SHA256), minio.StatObjectOptions{})
	if err != nil {
		return referencedError(safeError(ctx, err))
	}
	if info.Size != ref.Bytes {
		return ErrCorrupt
	}
	return nil
}

// Publication needs a live full parent. Once committed, a child owns its base
// reference independently, but a still-present parent must agree with it.
func (s *Store) checkParent(ctx context.Context, m manifest, publishing bool) error {
	if m.BaseArchive == nil {
		return nil
	}
	if publishing {
		if deleted, err := s.isTombstoned(ctx, m.ParentCheckpointID); err != nil {
			return err
		} else if deleted {
			return ErrConflict
		}
	}
	parent, _, err := s.readManifest(ctx, m.ParentCheckpointID)
	if err == ErrNotFound && !publishing {
		return nil
	}
	if err != nil {
		return err
	}
	if parent.Version != manifestVersionV1 || parent.Archive != *m.BaseArchive || parent.Runtime != m.Runtime {
		if publishing {
			return ErrConflict
		}
		return ErrCorrupt
	}
	if publishing {
		return s.statArchive(ctx, *m.BaseArchive)
	}
	return nil
}

// Inspect verifies committed metadata, private spec and archive presence/length,
// without downloading the large archive. It is not a runtime compatibility grant
// or a substitute for Materialize's full stream hash verification.
func (s *Store) Inspect(ctx context.Context, receipt Receipt) (Descriptor, error) {
	d, _, err := s.InspectFork(ctx, receipt)
	return d, err
}

// InspectFork returns verified restore bindings without downloading native state.
func (s *Store) InspectFork(ctx context.Context, receipt Receipt) (Descriptor, ForkSpec, error) {
	m, spec, err := s.inspectReceipt(ctx, receipt)
	if err != nil {
		return Descriptor{}, ForkSpec{}, err
	}
	return m.descriptor(spec), spec, nil
}

func (s *Store) inspectReceipt(ctx context.Context, receipt Receipt) (manifest, ForkSpec, error) {
	if !validReceipt(receipt) {
		return manifest{}, ForkSpec{}, ErrInvalid
	}
	m, _, err := s.loadManifest(ctx, receipt, true)
	if err != nil {
		return manifest{}, ForkSpec{}, err
	}
	spec, err := s.inspectManifest(ctx, m)
	return m, spec, err
}

// receiptFork verifies the complete chain from the receipt to the private spec.
// An admitted restore may finish during the deletion grace period.
func (s *Store) receiptFork(ctx context.Context, receipt Receipt, active bool) (manifest, ForkSpec, error) {
	if !validReceipt(receipt) {
		return manifest{}, ForkSpec{}, ErrInvalid
	}
	m, _, err := s.loadManifest(ctx, receipt, active)
	if err != nil {
		return manifest{}, ForkSpec{}, err
	}
	spec, err := s.loadFork(ctx, m)
	return m, spec, err
}

// InspectAdmittedFork resumes staging for an already journaled restore.
func (s *Store) InspectAdmittedFork(ctx context.Context, receipt Receipt) (Descriptor, ForkSpec, error) {
	m, spec, err := s.receiptFork(ctx, receipt, false)
	if err != nil {
		return Descriptor{}, ForkSpec{}, err
	}
	return m.descriptor(spec), spec, nil
}

// LookupBase discovers a live full checkpoint and verifies its fork and archive
// metadata without downloading the archive.
func (s *Store) LookupBase(ctx context.Context, id string) (Receipt, Descriptor, error) {
	if !checkpointID.MatchString(id) {
		return Receipt{}, Descriptor{}, ErrInvalid
	}
	m, sha, err := s.loadManifest(ctx, Receipt{Version: manifestVersionV1, ID: id}, false)
	if err != nil {
		if err == ErrNotFound {
			if deleted, tombErr := s.isTombstoned(ctx, id); tombErr != nil {
				return Receipt{}, Descriptor{}, tombErr
			} else if deleted {
				return Receipt{}, Descriptor{}, ErrConflict
			}
		}
		return Receipt{}, Descriptor{}, err
	}
	if deleted, err := s.isTombstoned(ctx, id); err != nil {
		return Receipt{}, Descriptor{}, err
	} else if deleted || m.Version != manifestVersionV1 {
		return Receipt{}, Descriptor{}, ErrConflict
	}
	spec, err := s.inspectManifest(ctx, m)
	if err != nil {
		return Receipt{}, Descriptor{}, err
	}
	return Receipt{Version: m.Version, ID: m.ID, ManifestSHA256: sha}, m.descriptor(spec), nil
}

func (s *Store) inspectManifest(ctx context.Context, m manifest) (ForkSpec, error) {
	spec, err := s.loadFork(ctx, m)
	if err != nil {
		return ForkSpec{}, err
	}
	if err := s.statArchive(ctx, m.Archive); err != nil {
		return ForkSpec{}, err
	}
	if m.BaseArchive != nil {
		if err := s.statArchive(ctx, *m.BaseArchive); err != nil {
			return ForkSpec{}, err
		}
	}
	return spec, nil
}

func (m manifest) descriptor(spec ForkSpec) Descriptor {
	guests := spec.GuestPorts
	if spec.Version == 0 {
		guests = []int{core.EnvdPort}
	}
	d := Descriptor{
		Version: m.Version, ID: m.ID, TemplateID: spec.TemplateID, Runtime: m.Runtime,
		ArchiveBytes: m.Archive.Bytes, ArchiveSHA256: m.Archive.SHA256, GuestPorts: guests,
	}
	if m.BaseArchive != nil {
		d.ParentCheckpointID = m.ParentCheckpointID
		d.BaseArchiveBytes = m.BaseArchive.Bytes
		d.BaseArchiveSHA256 = m.BaseArchive.SHA256
	}
	return d
}

// Materialize never interprets a portable endpoint as a download URL. All keys
// derive only from trusted config, a validated receipt, and validated digests.
func (s *Store) Materialize(ctx context.Context, receipt Receipt, destinationParent string) (*Bundle, error) {
	return s.materialize(ctx, receipt, destinationParent, "archives", true, false)
}

// MaterializeDiff downloads and verifies the diff without fetching its base.
// The returned bundle requires a local base directory for coalescing.
func (s *Store) MaterializeDiff(ctx context.Context, receipt Receipt, destinationParent string) (*Bundle, error) {
	return s.materialize(ctx, receipt, destinationParent, "archives", false, false)
}

// MaterializeRangeMeta verifies the two-member archive and, unless the caller
// has a verified local base, its incremental parent. Fresh admissions require
// an active receipt; a journaled restore may finish during deletion grace.
func (s *Store) MaterializeRangeMeta(ctx context.Context, receipt Receipt, destinationParent string, includeBase, active bool) (*Bundle, error) {
	return s.materialize(ctx, receipt, destinationParent, "uffd-meta", includeBase, active)
}

// MaterializePinnedBase stages only the full archive pinned by an incremental
// publication. Retiring the parent manifest does not revoke the child's bytes.
func (s *Store) MaterializePinnedBase(ctx context.Context, parent ParentRef, destinationParent string) (*Bundle, error) {
	ref := objectRef{parent.BaseArchiveSHA256, parent.BaseArchiveBytes}
	if !ref.valid(s.config.MaxArchiveBytes) {
		return nil, ErrInvalid
	}
	return s.stageArchives(ctx, destinationParent, archiveDownload{s.key("archives", ref.SHA256), ref, ArchiveMagicFull}, nil)
}

type archiveDownload struct {
	key   string
	ref   objectRef
	magic string
}

func (s *Store) materialize(ctx context.Context, receipt Receipt, destinationParent, kind string, includeBase, active bool) (_ *Bundle, resultErr error) {
	m, spec, err := s.receiptFork(ctx, receipt, active)
	if err != nil {
		return nil, err
	}
	if !includeBase && m.BaseArchive == nil {
		return nil, ErrInvalid
	}
	archive, base := m.Archive, m.BaseArchive
	if kind == "uffd-meta" {
		// Receipt and fork errors above are never optional companion failures.
		defer func() { resultErr = rangeCompanionError(resultErr) }()
		ref := spec.RangeRestore
		if ref == nil || ref.MetaArchive.Bytes > s.config.MaxArchiveBytes ||
			includeBase && ref.BaseMetaArchive != nil && ref.BaseMetaArchive.Bytes > s.config.MaxArchiveBytes {
			return nil, ErrCorrupt
		}
		archive, base = ref.MetaArchive, ref.BaseMetaArchive
	}
	head := archiveDownload{key: s.key(kind, m.Archive.SHA256), ref: archive}
	var parent *archiveDownload
	if m.BaseArchive != nil {
		head.magic = ArchiveMagicDiff
		if includeBase {
			parent = &archiveDownload{s.key(kind, m.BaseArchive.SHA256), *base, ArchiveMagicFull}
		}
	} else if kind == "uffd-meta" {
		head.magic = ArchiveMagicFull
	}
	bundle, err := s.stageArchives(ctx, destinationParent, head, parent)
	if err != nil {
		return nil, err
	}
	bundle.Spec = spec
	return bundle, nil
}

func (s *Store) stageArchives(ctx context.Context, destinationParent string, head archiveDownload, base *archiveDownload) (*Bundle, error) {
	bundle, err := newStage(destinationParent)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			bundle.Close()
		}
	}()
	bundle.incremental = head.magic == ArchiveMagicDiff
	if base != nil {
		if err := bundle.createBaseArchive(); err != nil {
			return nil, err
		}
	}
	if s.config.PreallocateMaterializedArchive {
		if err := bundle.allocateArchive(ctx, head.ref.Bytes+1); err != nil {
			return nil, err
		}
		if base != nil {
			if err := allocateFile(ctx, bundle.baseArchive, base.ref.Bytes+1); err != nil {
				return nil, err
			}
		}
	}
	download := func(src archiveDownload, dst *os.File) error {
		if _, err := s.verifyObject(ctx, src.key, src.ref, dst); err != nil {
			return referencedError(err)
		}
		if src.magic != "" {
			return checkEnvelope(ctx, dst, src.ref.Bytes, src.magic)
		}
		return nil
	}
	if err := download(head, bundle.archive); err != nil {
		return nil, err
	}
	if base != nil {
		if err := download(*base, bundle.baseArchive); err != nil {
			return nil, err
		}
	}
	if err := bundle.sealArchives(); err != nil {
		return nil, err
	}
	ok = true
	return bundle, nil
}

// readManifest reads a committed manifest even if tombstoned. Parent lookups
// and GC deliberately do not recurse into dependencies or fetch any blobs.
func (s *Store) readManifest(ctx context.Context, id string) (manifest, string, error) {
	return s.loadManifest(ctx, Receipt{Version: manifestVersion, ID: id}, false)
}

func (s *Store) loadManifest(ctx context.Context, r Receipt, active bool) (manifest, string, error) {
	data, err := s.readObject(ctx, s.key("manifests", r.ID), maxManifestBytes)
	if err != nil {
		return manifest{}, "", err
	}
	if active {
		if deleted, err := s.isTombstoned(ctx, r.ID); err != nil {
			return manifest{}, "", err
		} else if deleted {
			return manifest{}, "", ErrNotFound
		}
	}
	actual := digest(data)
	if r.ManifestSHA256 != "" && actual != r.ManifestSHA256 {
		return manifest{}, "", ErrConflict
	}
	m, err := s.parseManifest(data, r)
	return m, actual, err
}

func (s *Store) parseManifest(data []byte, r Receipt) (manifest, error) {
	var m manifest
	if decodeStrict(data, &m) != nil {
		return m, ErrCorrupt
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(canonical, data) || !ValidReceiptVersion(m.Version) ||
		r.Version == manifestVersionV2 && m.Version != manifestVersionV2 || m.ID != r.ID ||
		!validRuntime(m.Runtime) || !m.Archive.valid(s.config.MaxArchiveBytes) || !m.Spec.valid(maxSpecBytes) {
		return m, ErrCorrupt
	}
	if m.Version == manifestVersionV1 {
		if m.ParentCheckpointID != "" || m.BaseArchive != nil {
			return m, ErrCorrupt
		}
	} else if !m.validParent(s.config.MaxArchiveBytes) {
		return m, ErrCorrupt
	}
	return m, nil
}

func (s *Store) loadFork(ctx context.Context, m manifest) (ForkSpec, error) {
	if err := s.checkParent(ctx, m, false); err != nil {
		return ForkSpec{}, err
	}
	var buf bytes.Buffer
	if _, err := s.verifyObject(ctx, s.key("specs", m.Spec.SHA256), m.Spec, &buf); err != nil {
		return ForkSpec{}, referencedError(err)
	}
	var spec ForkSpec
	if decodeStrict(buf.Bytes(), &spec) != nil || !validSpec(spec) || spec.Runtime != m.Runtime ||
		spec.RangeRestore != nil && (spec.RangeRestore.BaseMetaArchive != nil) != (m.BaseArchive != nil) {
		return ForkSpec{}, ErrCorrupt
	}
	canonical, err := json.Marshal(spec)
	if err != nil || !bytes.Equal(canonical, buf.Bytes()) {
		return ForkSpec{}, ErrCorrupt
	}
	return spec, nil
}

func (s *Store) readObject(ctx context.Context, key string, max int64) ([]byte, error) {
	data, _, err := s.readObjectWithETag(ctx, key, max)
	return data, err
}

func (s *Store) readObjectWithETag(ctx context.Context, key string, max int64) ([]byte, string, error) {
	reader, info, _, err := (minio.Core{Client: s.client}).GetObject(ctx, s.config.Bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, "", safeError(ctx, err)
	}
	defer reader.Close()
	if info.Size < 1 || info.Size > max {
		return nil, "", ErrCorrupt
	}
	data, err := io.ReadAll(io.LimitReader(contextReader{ctx, reader}, max+1))
	if err != nil {
		return nil, "", safeError(ctx, err)
	}
	if int64(len(data)) != info.Size || int64(len(data)) > max {
		return nil, "", ErrCorrupt
	}
	return data, info.ETag, nil
}

func (s *Store) verifyObject(ctx context.Context, key string, ref objectRef, writer io.Writer) (minio.ObjectInfo, error) {
	reader, info, _, err := (minio.Core{Client: s.client}).GetObject(ctx, s.config.Bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return info, safeError(ctx, err)
	}
	defer reader.Close()
	if info.Size != ref.Bytes {
		return info, ErrCorrupt
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(writer, hash), io.LimitReader(contextReader{ctx, reader}, ref.Bytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return info, ctx.Err()
		}
		if err == io.ErrUnexpectedEOF || err == io.EOF {
			return info, ErrCorrupt
		}
		return info, ErrUnavailable
	}
	if n != ref.Bytes || hex.EncodeToString(hash.Sum(nil)) != ref.SHA256 {
		return info, ErrCorrupt
	}
	return info, nil
}
func safeError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	response := minio.ToErrorResponse(err)
	if response.Code == "NoSuchKey" || response.Code == "NoSuchObject" || (response.StatusCode == 404 && response.Code != "NoSuchBucket") {
		return ErrNotFound
	}
	return ErrUnavailable
}
func referencedError(err error) error {
	if err == ErrNotFound {
		return ErrCorrupt
	}
	return err
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}
