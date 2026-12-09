package checkpointstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/minio/minio-go/v7"
)

const manifestVersion = 1
const maxManifestBytes int64 = 32 * 1024
const maxSpecBytes int64 = 1024 * 1024

type objectRef struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}
type manifest struct {
	Version int             `json:"version"`
	ID      string          `json:"id"`
	Archive objectRef       `json:"archive"`
	Spec    objectRef       `json:"spec"`
	Runtime RuntimeIdentity `json:"runtime"`
}

func digest(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func (s *Store) key(kind, identity string) string {
	key := "v1/" + kind + "/" + identity
	if s.config.Prefix != "" {
		return s.config.Prefix + "/" + key
	}
	return key
}
func validRuntime(r RuntimeIdentity) bool {
	return (r.Architecture == "amd64" || r.Architecture == "arm64" || r.Architecture == "x86_64" || r.Architecture == "aarch64") && r.Format != "" && len(r.Format) <= 128 && sha256Hex.MatchString(r.EngineSHA256) && sha256Hex.MatchString(r.FirmwareSHA256) && sha256Hex.MatchString(r.EnvdSHA256) && r.CPUCount > 0 && r.MemoryMB > 0 && r.DiskSizeMB > 0 && r.RAMBytes > 0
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
	if core.ValidateStorageMode(spec.StorageMode, spec.StorageBindingID) != nil {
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
func validReceipt(r Receipt) bool {
	return r.Version == manifestVersion && checkpointID.MatchString(r.ID) && sha256Hex.MatchString(r.ManifestSHA256)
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
	for _, values := range []map[string]string{spec.Metadata, spec.EnvVars} {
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
	if !checkpointID.MatchString(id) || !boundedSpec(spec) || !validSpec(spec) {
		return Receipt{}, ErrInvalid
	}
	specData, err := json.Marshal(spec)
	if err != nil || int64(len(specData)) > maxSpecBytes {
		return Receipt{}, ErrInvalid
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
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(contextReader{ctx, archive}, s.config.MaxArchiveBytes+1))
	if err != nil {
		return Receipt{}, safeError(ctx, err)
	}
	if n != info.Size() || !privateFile(archive, false) {
		return Receipt{}, ErrPrivatePath
	}
	m := manifest{Version: manifestVersion, ID: id, Archive: objectRef{hex.EncodeToString(hash.Sum(nil)), n}, Spec: objectRef{digest(specData), int64(len(specData))}, Runtime: spec.Runtime}
	data, err := json.Marshal(m)
	if err != nil {
		return Receipt{}, ErrInvalid
	}
	receipt := Receipt{Version: manifestVersion, ID: id, ManifestSHA256: digest(data)}
	// Existing IDs are inspected, not overwritten. This is only a replay
	// optimization: the final conditional PUT is the sole commit decision.
	if existing, err := s.Resolve(ctx, id, receipt.ManifestSHA256); err == nil {
		return existing, nil
	} else if err != ErrNotFound {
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
	// Even an error may mean committed/lost ACK. Resolve verifies the same
	// ID+digest and all referenced content. Never delete or invent a new ID.
	resolved, resolveErr := s.Resolve(ctx, id, receipt.ManifestSHA256)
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

func (s *Store) putImmutable(ctx context.Context, key string, reader io.Reader, ref objectRef, small bool) error {
	var putErr error
	if !small && ref.Bytes > archivePartBytes {
		putErr = s.putArchiveMultipart(ctx, key, reader, ref)
	} else {
		opts := minio.PutObjectOptions{ContentType: "application/octet-stream", DisableMultipart: true}
		opts.SetMatchETagExcept("*")
		_, putErr = s.client.PutObject(ctx, s.config.Bucket, key, reader, ref.Bytes, opts)
	}
	if putErr == ErrCorrupt {
		return ErrCorrupt
	}
	// Never treat an ETag as a SHA256. Read the immutable object back on both
	// success and failure, including precondition races and lost acknowledgments.
	if err := s.verifyObject(ctx, key, ref, io.Discard); err != nil {
		if putErr != nil && err == ErrNotFound {
			return safeError(ctx, putErr)
		}
		return err
	}
	return nil
}

// Resolve recovers committed publication by stable identity and optional known
// digest. Empty expectedManifestSHA256 permits operator discovery, but still
// validates every referenced object before returning a receipt.
func (s *Store) Resolve(ctx context.Context, id, expectedManifestSHA256 string) (Receipt, error) {
	if !checkpointID.MatchString(id) || (expectedManifestSHA256 != "" && !sha256Hex.MatchString(expectedManifestSHA256)) {
		return Receipt{}, ErrInvalid
	}
	data, err := s.readObject(ctx, s.key("manifests", id), maxManifestBytes)
	if err != nil {
		return Receipt{}, err
	}
	actual := digest(data)
	if expectedManifestSHA256 != "" && actual != expectedManifestSHA256 {
		return Receipt{}, ErrConflict
	}
	r := Receipt{Version: manifestVersion, ID: id, ManifestSHA256: actual}
	m, err := s.parseManifest(data, r)
	if err != nil {
		return Receipt{}, err
	}
	if _, err := s.loadSpec(ctx, m); err != nil {
		return Receipt{}, err
	}
	if err := s.verifyObject(ctx, s.key("archives", m.Archive.SHA256), m.Archive, io.Discard); err != nil {
		return Receipt{}, referencedError(err)
	}
	return r, nil
}

// Inspect verifies committed metadata, private spec and archive presence/length,
// without downloading the large archive. It is not a runtime compatibility grant
// or a substitute for Materialize's full stream hash verification.
func (s *Store) Inspect(ctx context.Context, receipt Receipt) (Descriptor, error) {
	m, err := s.loadManifest(ctx, receipt)
	if err != nil {
		return Descriptor{}, err
	}
	spec, err := s.loadSpec(ctx, m)
	if err != nil {
		return Descriptor{}, err
	}
	info, err := s.client.StatObject(ctx, s.config.Bucket, s.key("archives", m.Archive.SHA256), minio.StatObjectOptions{})
	if err != nil {
		return Descriptor{}, referencedError(safeError(ctx, err))
	}
	if info.Size != m.Archive.Bytes {
		return Descriptor{}, ErrCorrupt
	}
	guests := append([]int(nil), spec.GuestPorts...)
	if spec.Version == 0 {
		guests = []int{core.EnvdPort}
	}
	return Descriptor{ID: m.ID, TemplateID: spec.TemplateID, Runtime: m.Runtime, ArchiveBytes: m.Archive.Bytes, ArchiveSHA256: m.Archive.SHA256, GuestPorts: guests}, nil
}

// Materialize never interprets a portable endpoint as a download URL. All keys
// derive only from trusted config, a validated receipt, and validated digests.
func (s *Store) Materialize(ctx context.Context, receipt Receipt, destinationParent string) (*Bundle, error) {
	m, err := s.loadManifest(ctx, receipt)
	if err != nil {
		return nil, err
	}
	spec, err := s.loadSpec(ctx, m)
	if err != nil {
		return nil, err
	}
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
	if s.config.PreallocateMaterializedArchive {
		if err := bundle.allocateArchive(ctx, m.Archive.Bytes+1); err != nil {
			return nil, err
		}
	}
	if err := s.verifyObject(ctx, s.key("archives", m.Archive.SHA256), m.Archive, bundle.archive); err != nil {
		return nil, referencedError(err)
	}
	if !privateFile(bundle.archive, false) || !privateFile(bundle.stage, true) {
		return nil, ErrPrivatePath
	}
	if bundle.archive.Sync() != nil || bundle.stage.Sync() != nil || bundle.parent.Sync() != nil {
		return nil, ErrPrivatePath
	}
	if err = bundle.sealArchive(); err != nil {
		return nil, err
	}
	bundle.Spec = spec
	ok = true
	return bundle, nil
}

func (s *Store) loadManifest(ctx context.Context, r Receipt) (manifest, error) {
	if !validReceipt(r) {
		return manifest{}, ErrInvalid
	}
	data, err := s.readObject(ctx, s.key("manifests", r.ID), maxManifestBytes)
	if err != nil {
		return manifest{}, err
	}
	if digest(data) != r.ManifestSHA256 {
		return manifest{}, ErrConflict
	}
	return s.parseManifest(data, r)
}
func (s *Store) parseManifest(data []byte, r Receipt) (manifest, error) {
	var m manifest
	if decodeStrict(data, &m) != nil {
		return m, ErrCorrupt
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(canonical, data) || m.Version != manifestVersion || m.ID != r.ID || !validRuntime(m.Runtime) || !sha256Hex.MatchString(m.Archive.SHA256) || m.Archive.Bytes < 1 || m.Archive.Bytes > s.config.MaxArchiveBytes || !sha256Hex.MatchString(m.Spec.SHA256) || m.Spec.Bytes < 1 || m.Spec.Bytes > maxSpecBytes {
		return m, ErrCorrupt
	}
	return m, nil
}
func (s *Store) loadSpec(ctx context.Context, m manifest) (ForkSpec, error) {
	var buf bytes.Buffer
	if err := s.verifyObject(ctx, s.key("specs", m.Spec.SHA256), m.Spec, &buf); err != nil {
		return ForkSpec{}, referencedError(err)
	}
	var spec ForkSpec
	if decodeStrict(buf.Bytes(), &spec) != nil || !validSpec(spec) || spec.Runtime != m.Runtime {
		return ForkSpec{}, ErrCorrupt
	}
	canonical, err := json.Marshal(spec)
	if err != nil || !bytes.Equal(canonical, buf.Bytes()) {
		return ForkSpec{}, ErrCorrupt
	}
	return spec, nil
}
func (s *Store) readObject(ctx context.Context, key string, max int64) ([]byte, error) {
	reader, info, _, err := (minio.Core{Client: s.client}).GetObject(ctx, s.config.Bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, safeError(ctx, err)
	}
	defer reader.Close()
	if info.Size < 1 || info.Size > max {
		return nil, ErrCorrupt
	}
	data, err := io.ReadAll(io.LimitReader(contextReader{ctx, reader}, max+1))
	if err != nil {
		return nil, safeError(ctx, err)
	}
	if int64(len(data)) != info.Size || int64(len(data)) > max {
		return nil, ErrCorrupt
	}
	return data, nil
}
func (s *Store) verifyObject(ctx context.Context, key string, ref objectRef, writer io.Writer) error {
	reader, info, _, err := (minio.Core{Client: s.client}).GetObject(ctx, s.config.Bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return safeError(ctx, err)
	}
	defer reader.Close()
	if info.Size != ref.Bytes {
		return ErrCorrupt
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(writer, hash), io.LimitReader(contextReader{ctx, reader}, ref.Bytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == io.ErrUnexpectedEOF || err == io.EOF {
			return ErrCorrupt
		}
		return ErrUnavailable
	}
	if n != ref.Bytes || hex.EncodeToString(hash.Sum(nil)) != ref.SHA256 {
		return ErrCorrupt
	}
	return nil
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
