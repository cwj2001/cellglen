package volumes

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
	"golang.org/x/sys/unix"
)

const (
	objectChunkConcurrency = 8
	minObjectChunkSize     = 4096
	objectDeletePageSize   = 999 // The pager requests one extra key; S3 caps the list at 1000.
)

type ObjectStoreDriverConfig struct {
	Client     ObjectClient
	Prefix     string
	ChunkSize  int64
	SkipFormat bool
	MkfsBinary string
	ScratchDir string
}

type ObjectStoreDriver struct {
	cfg           ObjectStoreDriverConfig
	autoChunkSize bool
	encoder       *zstd.Encoder
	decoder       *zstd.Decoder
}

var _ Driver = (*ObjectStoreDriver)(nil)

type VolumeHead struct {
	Version        int       `json:"version"`
	VolumeID       string    `json:"volume_id"`
	FenceToken     uint64    `json:"fence_token"`
	Generation     uint64    `json:"generation"`
	ManifestKey    string    `json:"manifest_key"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	SizeBytes      int64     `json:"size_bytes"`
	ImageSHA256    string    `json:"image_sha256"`
	Deleted        bool      `json:"deleted"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (h VolumeHead) objectRef() ObjectManifestRef {
	return ObjectManifestRef{
		ManifestKey: h.ManifestKey, ManifestSHA256: h.ManifestSHA256, ImageSHA256: h.ImageSHA256,
		SizeBytes: h.SizeBytes, Generation: h.Generation,
	}
}

type VolumeManifest struct {
	Version           int               `json:"version"`
	VolumeID          string            `json:"volume_id"`
	FenceToken        uint64            `json:"fence_token"`
	Generation        uint64            `json:"generation"`
	ParentManifestKey string            `json:"parent_manifest_key"`
	SizeBytes         int64             `json:"size_bytes"`
	ChunkSize         int64             `json:"chunk_size"`
	ImageSHA256       string            `json:"image_sha256"`
	Chunks            []ChunkDescriptor `json:"chunks"`
	CreatedAt         time.Time         `json:"created_at"`
}

type ChunkDescriptor struct {
	Index           int64  `json:"index"`
	RawSHA256       string `json:"raw_sha256"`
	RawBytes        int64  `json:"raw_bytes"`
	CompressedBytes int64  `json:"compressed_bytes"`
	BlobKey         string `json:"blob_key"`
}

func validChunkSize(size int64) bool {
	return size >= minObjectChunkSize && size <= 64*mib && (size&(size-1) == 0 || size%minObjectChunkSize == 0)
}

// Budget for a header and one descriptor per possible chunk, without
// trusting the manifest's chunk size or exceeding what sweep can inspect.
func manifestByteLimit(size int64) int64 {
	return min(objectSweepMaxManifest, max(mib, (size/minObjectChunkSize+1)*512+4096))
}

func defaultObjectChunkSize(sizeBytes int64) int64 {
	switch {
	case sizeBytes <= 16<<30:
		return 256 << 10
	case sizeBytes <= 64<<30:
		return 1 << 20
	default:
		return 4 << 20
	}
}

func NewObjectStoreDriver(cfg ObjectStoreDriverConfig) (*ObjectStoreDriver, error) {
	if cfg.Client == nil {
		return nil, invalid("object client required")
	}
	cfg.Prefix = strings.Trim(cfg.Prefix, "/")
	if cfg.Prefix != "" && (path.Clean(cfg.Prefix) != cfg.Prefix || cfg.Prefix == "." || cfg.Prefix == ".." || strings.HasPrefix(cfg.Prefix, "../") || strings.ContainsAny(cfg.Prefix, "\\\x00")) {
		return nil, invalid("object prefix")
	}
	autoChunkSize := cfg.ChunkSize == 0
	cfg.ChunkSize = cmp.Or(cfg.ChunkSize, defaultObjectChunkSize(0))
	if !validChunkSize(cfg.ChunkSize) {
		return nil, invalid("chunk size")
	}
	if cfg.ScratchDir == "" {
		cfg.ScratchDir = os.TempDir()
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(objectChunkConcurrency))
	if err != nil {
		return nil, err
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(objectChunkConcurrency), zstd.WithDecodeAllCapLimit(true))
	if err != nil {
		enc.Close()
		return nil, err
	}
	return &ObjectStoreDriver{cfg: cfg, autoChunkSize: autoChunkSize, encoder: enc, decoder: dec}, nil
}

func (d *ObjectStoreDriver) prefix(id string) string {
	return path.Join(d.cfg.Prefix, "volumes", id) + "/"
}

func manifestKey(prefix string, token, generation uint64) string {
	return fmt.Sprintf("%smanifests/%020d-%020d.json", prefix, token, generation)
}

func (d *ObjectStoreDriver) get(ctx context.Context, key string, limit int64) ([]byte, string, error) {
	body, info, err := d.cfg.Client.GetObject(ctx, key)
	if err != nil {
		return nil, "", err
	}
	defer body.Close()
	if info.Size < 0 || info.Size > limit {
		return nil, "", ErrCorrupt
	}
	data, err := readBounded(body, info.Size)
	if err != nil {
		return nil, "", err
	}
	if int64(len(data)) != info.Size {
		return nil, "", ErrCorrupt
	}
	return data, info.ETag, nil
}

func (d *ObjectStoreDriver) readHead(ctx context.Context, id string) (VolumeHead, string, error) {
	prefix := d.prefix(id)
	data, etag, err := d.get(ctx, prefix+"head.json", 4096)
	if err != nil {
		return VolumeHead{}, "", err
	}
	var head VolumeHead
	if json.Unmarshal(data, &head) != nil || etag == "" || head.Version != 1 || head.VolumeID != id || head.Generation == 0 ||
		head.SizeBytes%mib != 0 || ValidateSizeMiB(head.SizeBytes/mib) != nil ||
		!objectDigest(head.ManifestSHA256) || !objectDigest(head.ImageSHA256) ||
		head.ManifestKey != manifestKey(prefix, head.FenceToken, head.Generation) {
		return VolumeHead{}, "", fmt.Errorf("%w: invalid head", ErrCorrupt)
	}
	if head.Deleted {
		return VolumeHead{}, "", ErrNotFound
	}
	return head, etag, nil
}

func (d *ObjectStoreDriver) readManifest(ctx context.Context, head VolumeHead) (*VolumeManifest, error) {
	data, _, err := d.get(ctx, head.ManifestKey, manifestByteLimit(head.SizeBytes))
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("%w: missing manifest", ErrCorrupt)
	}
	if err != nil {
		return nil, err
	}
	var m VolumeManifest
	if shaHex(data) != head.ManifestSHA256 || json.Unmarshal(data, &m) != nil || m.Version != 1 ||
		m.VolumeID != head.VolumeID || m.FenceToken != head.FenceToken || m.Generation != head.Generation ||
		m.SizeBytes != head.SizeBytes || m.ImageSHA256 != head.ImageSHA256 || !validChunkSize(m.ChunkSize) {
		return nil, fmt.Errorf("%w: invalid manifest", ErrCorrupt)
	}
	// Validate even on the broker, which never downloads chunk data. Check
	// bounds before multiplying and never accept an arbitrary object key.
	prefix := d.prefix(m.VolumeID) + "chunks/"
	previous := int64(-1)
	for _, c := range m.Chunks {
		if c.Index <= previous || c.Index > (m.SizeBytes-1)/m.ChunkSize || !objectDigest(c.RawSHA256) ||
			c.BlobKey != prefix+c.RawSHA256+".zst" || c.RawBytes != min(m.ChunkSize, m.SizeBytes-c.Index*m.ChunkSize) ||
			c.CompressedBytes <= 0 || c.CompressedBytes > c.RawBytes*2+1024 {
			return nil, ErrCorrupt
		}
		previous = c.Index
	}
	return &m, nil
}

func (d *ObjectStoreDriver) Provision(ctx context.Context, v Volume) error {
	_, err := d.provision(ctx, v, nil)
	return err
}

// A conditional conflict without readable evidence grants no deletion rights.
var errUnverifiedProvision = errors.New("initial volume publication ownership unverified")

// Record actual attempts across the parallel chunk uploaders as well as the
// manifest and head writes. An error from a started PUT never proves absence.
type provisioningObjects struct {
	ObjectClient
	putStarted atomic.Bool
}

func (c *provisioningObjects) PutObject(ctx context.Context, key string, body io.Reader, size int64, opts PutOptions) (ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return ObjectInfo{}, err
	}
	c.putStarted.Store(true)
	return c.ObjectClient.PutObject(ctx, key, body, size, opts)
}

func (d *ObjectStoreDriver) provision(ctx context.Context, v Volume, attempted *ObjectManifestRef) (bool, error) {
	size, err := imageSize(v)
	if err != nil {
		return false, err
	}
	if _, err := d.cfg.Client.StatObject(ctx, d.prefix(v.ID)+"head.json"); err == nil {
		return false, ErrAlreadyExists
	} else if !errors.Is(err, ErrNotFound) {
		return false, err
	}
	dir, err := openHostDir(d.cfg.ScratchDir, false)
	if err != nil {
		return false, err
	}
	defer dir.Close()
	image, err := tempFile(dir)
	if err != nil {
		return false, err
	}
	defer discardTemp(dir, image)
	if err := formatImage(ctx, image, size, d.cfg.SkipFormat, d.cfg.MkfsBinary); err != nil {
		return false, err
	}
	writes := &provisioningObjects{ObjectClient: d.cfg.Client}
	provisioner := *d
	provisioner.cfg.Client = writes
	m := VolumeManifest{Version: 1, VolumeID: v.ID, Generation: 1, SizeBytes: size, ChunkSize: d.cfg.ChunkSize}
	if d.autoChunkSize {
		m.ChunkSize = defaultObjectChunkSize(size)
	}
	publication, err := provisioner.preparePublication(ctx, image, m, nil)
	if err != nil {
		return writes.putStarted.Load(), err
	}
	if err := provisioner.putManifest(ctx, publication, false); err != nil {
		if errors.Is(err, ErrPreconditionFailed) {
			// Chunks may have been written, but they do not give us
			// authority to delete a prefix with a conflicting manifest.
			return false, ErrAlreadyExists
		}
		return writes.putStarted.Load(), err
	}
	if attempted != nil {
		*attempted = publication.head.objectRef()
	}
	err = provisioner.putHead(ctx, publication.head, "")
	if errors.Is(err, ErrPreconditionFailed) {
		// An SDK retry after a lost reply can conflict with our own PUT.
		current, _, readErr := d.readHead(ctx, v.ID)
		if readErr != nil {
			return true, errors.Join(errUnverifiedProvision, readErr)
		}
		if current.objectRef() == publication.head.objectRef() {
			return true, nil
		}
		// Without a match we cannot take deletion custody of the prefix.
		return false, ErrAlreadyExists
	}
	return writes.putStarted.Load(), err
}

func (d *ObjectStoreDriver) Stage(ctx context.Context, v Volume, token uint64, targetDir string) (*StagedVolume, error) {
	return d.stage(ctx, v, token, targetDir, nil)
}

func (d *ObjectStoreDriver) StagePinned(ctx context.Context, v Volume, token uint64, targetDir string, pin PinnedObjectManifest) (*StagedVolume, error) {
	if !strings.HasPrefix(pin.ManifestKey, d.prefix(v.ID)+"manifests/") ||
		pin.ManifestKey != path.Clean(pin.ManifestKey) || strings.ContainsRune(pin.ManifestKey, '\\') ||
		strings.IndexFunc(pin.ManifestKey, unicode.IsControl) >= 0 ||
		!objectDigest(pin.ManifestSHA256) || !objectDigest(pin.ImageSHA256) || pin.SizeBytes <= 0 || pin.SizeBytes%mib != 0 {
		return nil, invalid("object manifest pin")
	}
	return d.stage(ctx, v, token, targetDir, &pin)
}

func (d *ObjectStoreDriver) stage(ctx context.Context, v Volume, token uint64, targetDir string, pin *PinnedObjectManifest) (*StagedVolume, error) {
	dir, err := stageDir(v.ID, token, targetDir)
	if err != nil {
		return nil, err
	}
	defer func() {
		if dir != nil {
			dir.Close()
		}
	}()
	head, etag, err := d.readHead(ctx, v.ID)
	if err != nil {
		return nil, err
	}
	if token < head.FenceToken {
		return nil, ErrStaleFenceToken
	}
	if v.SizeMiB != 0 && v.SizeMiB != head.SizeBytes/mib {
		return nil, ErrCorrupt
	}
	if pin != nil && (head.ManifestKey != pin.ManifestKey || head.ManifestSHA256 != pin.ManifestSHA256 ||
		head.ImageSHA256 != pin.ImageSHA256 || head.SizeBytes != pin.SizeBytes) {
		return nil, ErrPreconditionFailed
	}
	m, err := d.readManifest(ctx, head)
	if err != nil {
		return nil, err
	}
	if pin != nil {
		staged, err := d.restorePinned(ctx, dir, head, etag, m, token)
		if err == nil {
			dir = nil // owned by staged
		}
		return staged, err
	}
	staged, err := openStage(d, dir, v.ID, token, head.SizeBytes, os.O_CREATE|os.O_EXCL)
	if err != nil {
		return nil, err
	}
	dir = nil // owned by staged
	h := staged.stage
	h.setObjectBase(m, etag)
	staged.setObjectRef(head.objectRef())
	if err := d.restore(ctx, h); err != nil {
		return nil, errors.Join(err, staged.Release())
	}
	return staged, nil
}

// restorePinned never exposes an incomplete image under the name recovery uses.
// It takes ownership of dir and the renamed file only on success.
func (d *ObjectStoreDriver) restorePinned(ctx context.Context, dir *os.File, head VolumeHead, etag string, m *VolumeManifest, token uint64) (*StagedVolume, error) {
	temp := pinnedStagePrefix + stageStem(m.VolumeID, token) + "-" + rand.Text()
	f, err := openRegular(dir, temp, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	fd := int(dir.Fd())
	keep := false
	defer func() {
		if !keep {
			discardTemp(dir, f)
		}
	}()
	name := stagedImageName(m.VolumeID, token)
	staged := newStage(d, dir, f, m.VolumeID, name, token, m.SizeBytes)
	staged.stage.setObjectBase(m, etag)
	staged.setObjectRef(head.objectRef())
	if err := d.restore(ctx, staged.stage); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := renameStageNoReplace(fd, temp, name); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, ErrVolumeBusy
		}
		return nil, err
	}
	if err := dir.Sync(); err != nil {
		return nil, errors.Join(err, unix.Unlinkat(fd, name, 0))
	}
	keep = true
	return staged, nil
}

func renameStageNoReplace(fd int, from, to string) error {
	err := unix.Renameat2(fd, from, fd, to, unix.RENAME_NOREPLACE)
	if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EOPNOTSUPP) {
		return err
	}
	if err := unix.Linkat(fd, from, fd, to, 0); err != nil {
		return err
	}
	if err := unix.Unlinkat(fd, from, 0); err != nil {
		return errors.Join(err, unix.Unlinkat(fd, to, 0))
	}
	return nil
}

func (d *ObjectStoreDriver) recoverStage(ctx context.Context, v Volume, a Attachment, targetDir string) (*StagedVolume, error) {
	target, err := stageDir(v.ID, a.FenceToken, targetDir)
	if err != nil {
		return nil, err
	}
	staged, err := openStage(d, target, v.ID, a.FenceToken, v.SizeMiB*mib, 0)
	if err != nil {
		target.Close()
		return nil, err
	}
	head, etag, err := d.readHead(ctx, v.ID)
	if err != nil {
		return nil, errors.Join(err, staged.Close())
	}
	if a.FenceToken < head.FenceToken {
		return nil, errors.Join(ErrStaleFenceToken, staged.Close())
	}
	if v.SizeMiB != 0 && v.SizeMiB != head.SizeBytes/mib {
		return nil, errors.Join(ErrCorrupt, staged.Close())
	}
	m, err := d.readManifest(ctx, head)
	if err != nil {
		return nil, errors.Join(err, staged.Close())
	}
	h := staged.stage
	if h.size == 0 {
		h.size = head.SizeBytes
	}
	// A partially initialized attaching stage will only be aborted.
	if a.State != AttachmentStateAttaching {
		info, err := h.file.Stat()
		if err != nil {
			return nil, errors.Join(err, staged.Close())
		}
		if info.Size() != h.size || info.Size() != head.SizeBytes {
			return nil, errors.Join(ErrCorrupt, staged.Close())
		}
	}

	// Rebuild the index without overwriting dirty guest data.
	h.setObjectBase(m, etag)
	h.recovered = true
	staged.setObjectRef(head.objectRef())
	return staged, nil
}

func (h *workingImage) setObjectBase(m *VolumeManifest, etag string) {
	h.base, h.headETag = m, etag
	h.chunks = make(map[string]ChunkDescriptor, len(m.Chunks))
	for _, c := range m.Chunks {
		h.chunks[c.RawSHA256] = c
	}
}

func (d *ObjectStoreDriver) restore(ctx context.Context, h *workingImage) error {
	m := h.base
	if err := h.file.Truncate(m.SizeBytes); err != nil {
		return err
	}

	// Each worker owns one slot. Hand its buffer to the ordered hasher and
	// wait for it back before decoding the next chunk into the same storage.
	g, ctx := errgroup.WithContext(ctx)
	slots := make([]chan []byte, min(objectChunkConcurrency, len(m.Chunks)))
	for i := range slots {
		slot := make(chan []byte)
		slots[i] = slot
		g.Go(func() error {
			var raw []byte
			for j := i; j < len(m.Chunks); j += len(slots) {
				c := m.Chunks[j]
				var err error
				raw, err = d.downloadChunk(ctx, c, raw)
				if err != nil {
					return err
				}
				if _, err := h.file.WriteAt(raw, c.Index*m.ChunkSize); err != nil {
					return err
				}
				select {
				case slot <- raw:
					raw = <-slot
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		})
	}
	g.Go(func() error {
		hash := sha256.New()
		var zeros []byte
		next := 0
		for off := int64(0); off < m.SizeBytes; off += m.ChunkSize {
			if err := ctx.Err(); err != nil {
				return err
			}
			if next == len(m.Chunks) || off != m.Chunks[next].Index*m.ChunkSize {
				if zeros == nil {
					zeros = make([]byte, min(m.ChunkSize, m.SizeBytes))
				}
				hash.Write(zeros[:min(m.ChunkSize, m.SizeBytes-off)])
				continue
			}
			slot := slots[next%len(slots)]
			select {
			case raw := <-slot:
				hash.Write(raw)
				slot <- raw
			case <-ctx.Done():
				return ctx.Err()
			}
			next++
		}
		if hex.EncodeToString(hash.Sum(nil)) != m.ImageSHA256 {
			return fmt.Errorf("%w: reconstructed image digest", ErrCorrupt)
		}
		return nil
	})
	return g.Wait()
}

func (d *ObjectStoreDriver) downloadChunk(ctx context.Context, c ChunkDescriptor, raw []byte) ([]byte, error) {
	encoded, _, err := d.get(ctx, c.BlobKey, c.CompressedBytes)
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("%w: missing chunk %d", ErrCorrupt, c.Index)
	}
	if err != nil {
		return nil, err
	}
	if int64(len(encoded)) != c.CompressedBytes {
		return nil, ErrCorrupt
	}
	if int64(cap(raw)) < c.RawBytes {
		raw = make([]byte, 0, c.RawBytes)
	}
	raw, err = d.decoder.DecodeAll(encoded, raw[:0:c.RawBytes])
	if err != nil || int64(len(raw)) != c.RawBytes || shaHex(raw) != c.RawSHA256 {
		return nil, fmt.Errorf("%w: invalid chunk %d", ErrCorrupt, c.Index)
	}
	return raw, nil
}

func (d *ObjectStoreDriver) SyncAndRelease(ctx context.Context, staged *StagedVolume) error {
	_, err := d.commitStage(ctx, staged, false, nil, d.putHead)
	if err == nil || errors.Is(err, ErrStaleFenceToken) {
		return errors.Join(err, staged.Release())
	}
	return err
}

func (d *ObjectStoreDriver) commitStage(ctx context.Context, staged *StagedVolume, readOnly bool, onPrepared func(ObjectManifestRef) error, publish func(context.Context, VolumeHead, string) error) (ObjectManifestRef, error) {
	if staged == nil || staged.stage == nil || staged.stage.owner != d {
		return ObjectManifestRef{}, invalid("stage owner")
	}
	h := staged.stage
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return ObjectManifestRef{}, err
	}
	if h.file == nil {
		return ObjectManifestRef{}, ErrUnsupportedState
	}
	if staged.VolumeID != h.id || staged.FenceToken != h.token {
		return ObjectManifestRef{}, ErrStaleFenceToken
	}
	if readOnly || staged.ReadOnly || h.committed {
		return h.objectRef, nil
	}
	ref, err := d.publishStage(ctx, h, onPrepared, publish)
	if err != nil {
		return ObjectManifestRef{}, err
	}
	h.committed, h.pending = true, nil
	staged.setObjectRef(ref)
	return ref, nil
}

func (d *ObjectStoreDriver) publishStage(ctx context.Context, h *workingImage, onPrepared func(ObjectManifestRef) error, publish func(context.Context, VolumeHead, string) error) (ObjectManifestRef, error) {
	head, etag, err := d.readHead(ctx, h.id)
	if err != nil {
		return ObjectManifestRef{}, err
	}
	if head.FenceToken > h.token {
		return ObjectManifestRef{}, ErrStaleFenceToken
	}
	// A previous conditional PUT may have succeeded despite a lost response.
	if h.pending != nil && head.objectRef() == h.pending.head.objectRef() {
		return head.objectRef(), nil
	}
	// Two copies of the same lease must not silently overwrite each other.
	if etag != h.headETag || head.Generation != h.base.Generation {
		return ObjectManifestRef{}, ErrPreconditionFailed
	}
	if h.pending == nil {
		// Keep the stopped guest's image recoverable across a crash before CAS.
		if err := h.file.Sync(); err != nil {
			return ObjectManifestRef{}, err
		}
		if err := h.dir.Sync(); err != nil {
			return ObjectManifestRef{}, err
		}
		m := VolumeManifest{
			Version: 1, VolumeID: h.id, FenceToken: h.token, Generation: head.Generation + 1,
			ParentManifestKey: head.ManifestKey, SizeBytes: h.size, ChunkSize: h.base.ChunkSize,
		}
		known := h.chunks
		if promoted := defaultObjectChunkSize(h.size); d.autoChunkSize && promoted > m.ChunkSize {
			legacyPending := false
			if h.recovered {
				// A prior version may have prepared this generation before a
				// restart. Probe before scanning a large image in the wrong layout.
				legacyPending, err = d.hasLegacyPreparation(ctx, m)
				if err != nil {
					return ObjectManifestRef{}, err
				}
			}
			if !legacyPending {
				m.ChunkSize = promoted
				known = nil // Chunk descriptors belong to the old layout.
			}
		}
		h.pending, err = d.preparePublication(ctx, h.file, m, known)
		if err != nil {
			return ObjectManifestRef{}, err
		}
	}
	err = d.putManifest(ctx, h.pending, true)
	ref := h.pending.head.objectRef()
	if err == nil {
		if onPrepared != nil {
			if err := onPrepared(ref); err != nil {
				return ObjectManifestRef{}, err
			}
		}
		err = publish(ctx, h.pending.head, etag)
	}
	if err == nil {
		return ref, nil
	}
	if errors.Is(err, ErrPreconditionFailed) {
		current, _, readErr := d.readHead(ctx, h.id)
		if readErr != nil {
			return ObjectManifestRef{}, errors.Join(err, readErr)
		}
		if current.FenceToken > h.token {
			return ObjectManifestRef{}, ErrStaleFenceToken
		}
		if current.objectRef() == ref {
			return ref, nil
		}
	}
	return ObjectManifestRef{}, err
}

// hasLegacyPreparation only chooses the layout for a recovered publication.
// putManifest still requires an exact match against the recomputed manifest.
func (d *ObjectStoreDriver) hasLegacyPreparation(ctx context.Context, m VolumeManifest) (bool, error) {
	key := manifestKey(d.prefix(m.VolumeID), m.FenceToken, m.Generation)
	data, _, err := d.get(ctx, key, manifestByteLimit(m.SizeBytes))
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var candidate struct {
		ChunkSize int64 `json:"chunk_size"`
	}
	if err := json.Unmarshal(data, &candidate); err != nil {
		return false, fmt.Errorf("%w: invalid prepared manifest", ErrCorrupt)
	}
	return candidate.ChunkSize == m.ChunkSize, nil
}

type objectPublication struct {
	head     VolumeHead
	manifest []byte
}

type chunkUpload struct {
	pos             int
	raw, compressed []byte
}

func (d *ObjectStoreDriver) uploadChunk(ctx context.Context, prefix, digest string, u *chunkUpload) (ChunkDescriptor, error) {
	key := prefix + "chunks/" + digest + ".zst"
	u.compressed = d.encoder.EncodeAll(u.raw, u.compressed[:0])
	info, err := d.cfg.Client.PutObject(ctx, key, bytes.NewReader(u.compressed), int64(len(u.compressed)), PutOptions{ContentType: "application/zstd", IfNoneMatch: "*"})
	if errors.Is(err, ErrPreconditionFailed) {
		info, err = d.cfg.Client.StatObject(ctx, key)
	}
	if err != nil {
		return ChunkDescriptor{}, err
	}
	return ChunkDescriptor{RawSHA256: digest, RawBytes: int64(len(u.raw)), CompressedBytes: info.Size, BlobKey: key}, nil
}

// preparePublication uploads immutable chunks and builds one publication
// attempt. Keep the exact manifest for retry if its PUT result is uncertain.
func (d *ObjectStoreDriver) preparePublication(ctx context.Context, f imageReader, m VolumeManifest, known map[string]ChunkDescriptor) (*objectPublication, error) {
	prefix := d.prefix(m.VolumeID)
	m.Chunks = make([]ChunkDescriptor, 0, len(known))
	var mu sync.Mutex
	var uploads singleflight.Group
	g, ctx := errgroup.WithContext(ctx)
	free := make(chan *chunkUpload, objectChunkConcurrency)
	jobs := make(chan *chunkUpload, objectChunkConcurrency)
	for range objectChunkConcurrency {
		free <- new(chunkUpload)
		g.Go(func() error {
			for u := range jobs {
				if err := ctx.Err(); err != nil {
					return err
				}
				digest := shaHex(u.raw)
				c, ok := known[digest]
				if !ok {
					result, err, _ := uploads.Do(digest, func() (any, error) {
						return d.uploadChunk(ctx, prefix, digest, u)
					})
					if err != nil {
						return err
					}
					c = result.(ChunkDescriptor)
				}
				mu.Lock()
				c.Index = m.Chunks[u.pos].Index
				m.Chunks[u.pos] = c
				mu.Unlock()
				free <- u
			}
			return nil
		})
	}
	var hash string
	g.Go(func() error {
		defer close(jobs)
		var err error
		hash, err = walkImage(ctx, f, m.SizeBytes, m.ChunkSize, func(index int64, raw []byte) error {
			select {
			case u := <-free:
				// walkImage reuses raw. Reserve the manifest position in scan
				// order so workers can finish in any order without a sort.
				u.raw = append(u.raw[:0], raw...)
				mu.Lock()
				u.pos = len(m.Chunks)
				m.Chunks = append(m.Chunks, ChunkDescriptor{Index: index})
				mu.Unlock()
				jobs <- u
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		return err
	})
	if err := g.Wait(); err != nil {
		return nil, err
	}
	m.ImageSHA256, m.CreatedAt = hash, time.Now().UTC()
	data, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	head := VolumeHead{
		Version: 1, VolumeID: m.VolumeID, FenceToken: m.FenceToken, Generation: m.Generation,
		ManifestKey: manifestKey(prefix, m.FenceToken, m.Generation), ManifestSHA256: shaHex(data),
		SizeBytes: m.SizeBytes, ImageSHA256: hash, UpdatedAt: m.CreatedAt,
	}
	return &objectPublication{head: head, manifest: data}, nil
}

func (d *ObjectStoreDriver) putManifest(ctx context.Context, p *objectPublication, allowPreviousPreparation bool) error {
	if p.manifest == nil {
		return nil
	}
	limit := manifestByteLimit(p.head.SizeBytes)
	if int64(len(p.manifest)) > limit {
		return fmt.Errorf("%w: oversized manifest", ErrCorrupt)
	}
	create := PutOptions{ContentType: "application/json", IfNoneMatch: "*"}
	key := p.head.ManifestKey
	_, err := d.cfg.Client.PutObject(ctx, key, bytes.NewReader(p.manifest), int64(len(p.manifest)), create)
	if err != nil {
		if !errors.Is(err, ErrPreconditionFailed) {
			return err
		}
		existing, _, readErr := d.get(ctx, key, limit)
		if readErr != nil {
			if !allowPreviousPreparation {
				return errors.Join(errUnverifiedProvision, readErr)
			}
			return readErr
		}
		if !bytes.Equal(existing, p.manifest) {
			if !allowPreviousPreparation {
				return err
			}
			// After a crash the same immutable image has a new preparation
			// time. Rebuild with the stored time, requiring every other byte
			// (including parent, chunk descriptors and hashes) to match.
			var stamp struct {
				CreatedAt time.Time `json:"created_at"`
			}
			var candidate VolumeManifest
			if json.Unmarshal(existing, &stamp) != nil || stamp.CreatedAt.IsZero() || json.Unmarshal(p.manifest, &candidate) != nil {
				return err
			}
			candidate.CreatedAt = stamp.CreatedAt
			retry, marshalErr := json.Marshal(candidate)
			if marshalErr != nil || !bytes.Equal(existing, retry) {
				return err
			}
			p.head.ManifestSHA256, p.head.UpdatedAt = shaHex(existing), stamp.CreatedAt
		}
	}
	p.manifest = nil
	return nil
}

// Only the conditional head PUT makes a snapshot visible.
func (d *ObjectStoreDriver) putHead(ctx context.Context, head VolumeHead, etag string) error {
	data, err := json.Marshal(head)
	if err != nil {
		return err
	}
	opts := PutOptions{ContentType: "application/json", IfMatch: etag}
	if etag == "" {
		opts.IfNoneMatch = "*"
	}
	_, err = d.cfg.Client.PutObject(ctx, d.prefix(head.VolumeID)+"head.json", bytes.NewReader(data), int64(len(data)), opts)
	return err
}

func (d *ObjectStoreDriver) AbortStage(_ context.Context, staged *StagedVolume) error {
	return staged.Release()
}

func (d *ObjectStoreDriver) Delete(ctx context.Context, v Volume) error {
	if err := ValidateVolumeID(v.ID); err != nil {
		return err
	}
	prefix := d.prefix(v.ID)
	// Remove the CAS target first. An old writer cannot replace that head.
	if err := d.deleteObject(ctx, prefix+"head.json"); err != nil {
		return err
	}
	pager, ok := d.cfg.Client.(objectPager)
	if !ok {
		// Compatibility for custom clients without a bounded listing.
		objects, err := d.cfg.Client.ListObjects(ctx, prefix)
		if err != nil {
			return err
		}
		for _, obj := range objects {
			if !strings.HasPrefix(obj.Key, prefix) {
				return ErrCorrupt
			}
		}
		return d.deleteObjects(ctx, objects)
	}
	for after := ""; ; {
		objects, next, err := pager.ListObjectsPage(ctx, prefix, after, objectDeletePageSize)
		if err != nil {
			return err
		}
		last := after
		for _, obj := range objects {
			if !strings.HasPrefix(obj.Key, prefix) || obj.Key <= last {
				return ErrCorrupt
			}
			last = obj.Key
		}
		if next != "" && (last == after || next != last) {
			return ErrCorrupt
		}
		if err := d.deleteObjects(ctx, objects); err != nil {
			return err
		}
		if next == "" {
			return nil
		}
		after = next
	}
}

func (d *ObjectStoreDriver) deleteObjects(ctx context.Context, objects []ObjectInfo) error {
	if batch, ok := d.cfg.Client.(objectBatchDeleter); ok {
		for page := range slices.Chunk(objects, objectDeletePageSize) {
			if err := ctx.Err(); err != nil {
				return err
			}
			keys := make([]string, len(page))
			for i, obj := range page {
				keys[i] = obj.Key
			}
			if err := batch.DeleteObjects(ctx, keys); err != nil {
				return err
			}
		}
		return nil
	}
	for _, obj := range objects {
		if err := d.deleteObject(ctx, obj.Key); err != nil {
			return err
		}
	}
	return nil
}

func (d *ObjectStoreDriver) deleteObject(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := d.cfg.Client.DeleteObject(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}
