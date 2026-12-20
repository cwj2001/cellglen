package volumes

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
)

const objectChunkConcurrency = 8

type ObjectStoreDriverConfig struct {
	Client     ObjectClient
	Prefix     string
	ChunkSize  int64
	SkipFormat bool
	MkfsBinary string
	ScratchDir string
}

type ObjectStoreDriver struct {
	cfg     ObjectStoreDriverConfig
	encoder *zstd.Encoder
	decoder *zstd.Decoder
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
	return size > 0 && (size&(size-1) == 0 || size%4096 == 0)
}

func NewObjectStoreDriver(cfg ObjectStoreDriverConfig) (*ObjectStoreDriver, error) {
	if cfg.Client == nil {
		return nil, invalid("object client required")
	}
	cfg.Prefix = strings.Trim(cfg.Prefix, "/")
	if cfg.Prefix != "" && (path.Clean(cfg.Prefix) != cfg.Prefix || cfg.Prefix == "." || cfg.Prefix == ".." || strings.HasPrefix(cfg.Prefix, "../") || strings.ContainsAny(cfg.Prefix, "\\\x00")) {
		return nil, invalid("object prefix")
	}
	cfg.ChunkSize = cmp.Or(cfg.ChunkSize, 256*1024)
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
	return &ObjectStoreDriver{cfg: cfg, encoder: enc, decoder: dec}, nil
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
		head.SizeBytes%mib != 0 || ValidateSizeMiB(head.SizeBytes/mib) != nil || len(head.ImageSHA256) != 64 ||
		head.ManifestKey != manifestKey(prefix, head.FenceToken, head.Generation) {
		return VolumeHead{}, "", fmt.Errorf("%w: invalid head", ErrCorrupt)
	}
	if head.Deleted {
		return VolumeHead{}, "", ErrNotFound
	}
	return head, etag, nil
}

func (d *ObjectStoreDriver) readManifest(ctx context.Context, head VolumeHead) (*VolumeManifest, error) {
	data, _, err := d.get(ctx, head.ManifestKey, max(mib, head.SizeBytes))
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
	return &m, nil
}

func (d *ObjectStoreDriver) Provision(ctx context.Context, v Volume) error {
	size, err := imageSize(v)
	if err != nil {
		return err
	}
	if _, err := d.cfg.Client.StatObject(ctx, d.prefix(v.ID)+"head.json"); err == nil {
		return ErrAlreadyExists
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	dir, err := openHostDir(d.cfg.ScratchDir, false)
	if err != nil {
		return err
	}
	defer dir.Close()
	image, err := tempFile(dir)
	if err != nil {
		return err
	}
	defer discardTemp(dir, image)
	if err := formatImage(ctx, image, size, d.cfg.SkipFormat, d.cfg.MkfsBinary); err != nil {
		return err
	}
	m := VolumeManifest{Version: 1, VolumeID: v.ID, Generation: 1, SizeBytes: size, ChunkSize: d.cfg.ChunkSize}
	publication, err := d.preparePublication(ctx, image, m, nil)
	if err != nil {
		return err
	}
	err = d.publish(ctx, publication, "")
	if errors.Is(err, ErrPreconditionFailed) {
		return ErrAlreadyExists
	}
	return err
}

func (d *ObjectStoreDriver) Stage(ctx context.Context, v Volume, token uint64, targetDir string) (*StagedVolume, error) {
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
	m, err := d.readManifest(ctx, head)
	if err != nil {
		return nil, err
	}
	staged, err := openStage(d, dir, v.ID, token, head.SizeBytes, os.O_CREATE|os.O_EXCL)
	if err != nil {
		return nil, err
	}
	dir = nil // owned by staged
	h := staged.stage
	h.base, h.headETag = m, etag
	staged.Generation, staged.ImageSHA256 = m.Generation, m.ImageSHA256
	if err := d.restore(ctx, h); err != nil {
		return nil, errors.Join(err, staged.Release())
	}
	return staged, nil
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
		h.size, staged.SizeBytes = head.SizeBytes, head.SizeBytes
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

	// Validate the base as in restore, but never overwrite dirty guest data.
	prefix := d.prefix(m.VolumeID) + "chunks/"
	h.chunks = make(map[string]ChunkDescriptor, len(m.Chunks))
	previous := int64(-1)
	for _, c := range m.Chunks {
		if c.Index <= previous || c.Index > (m.SizeBytes-1)/m.ChunkSize || len(c.RawSHA256) != 64 ||
			c.BlobKey != prefix+c.RawSHA256+".zst" || strings.ContainsAny(c.RawSHA256, "/\\") {
			return nil, errors.Join(ErrCorrupt, staged.Close())
		}
		previous = c.Index
		offset := c.Index * m.ChunkSize
		if c.RawBytes != min(m.ChunkSize, m.SizeBytes-offset) || c.CompressedBytes <= 0 || c.CompressedBytes > c.RawBytes*2+1024 {
			return nil, errors.Join(ErrCorrupt, staged.Close())
		}
		h.chunks[c.RawSHA256] = c
	}
	h.base, h.headETag = m, etag
	staged.Generation, staged.ImageSHA256 = m.Generation, m.ImageSHA256
	return staged, nil
}

func (d *ObjectStoreDriver) restore(ctx context.Context, h *workingImage) error {
	m := h.base
	if err := h.file.Truncate(m.SizeBytes); err != nil {
		return err
	}
	prefix := d.prefix(m.VolumeID) + "chunks/"
	h.chunks = make(map[string]ChunkDescriptor, len(m.Chunks))
	previous := int64(-1)
	for _, c := range m.Chunks {
		// Check the index before multiplying, and never fetch an arbitrary key
		// supplied by a manifest, even if its digest matched the head.
		if c.Index <= previous || c.Index > (m.SizeBytes-1)/m.ChunkSize || len(c.RawSHA256) != 64 ||
			c.BlobKey != prefix+c.RawSHA256+".zst" || strings.ContainsAny(c.RawSHA256, "/\\") {
			return ErrCorrupt
		}
		previous = c.Index
		offset := c.Index * m.ChunkSize
		if c.RawBytes != min(m.ChunkSize, m.SizeBytes-offset) || c.CompressedBytes <= 0 || c.CompressedBytes > c.RawBytes*2+1024 {
			return ErrCorrupt
		}
		h.chunks[c.RawSHA256] = c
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
	return staged.consume(d, func(h *workingImage) error {
		head, etag, err := d.readHead(ctx, h.id)
		if err != nil {
			return err
		}
		if head.FenceToken > h.token {
			return ErrStaleFenceToken
		}
		// The previous conditional PUT may have succeeded despite a lost response.
		if h.pending != nil && head.ManifestSHA256 == h.pending.head.ManifestSHA256 {
			return nil
		}
		// Two copies of the same lease must not silently overwrite each other.
		if etag != h.headETag || head.Generation != h.base.Generation {
			return ErrPreconditionFailed
		}
		if h.pending == nil {
			m := VolumeManifest{
				Version: 1, VolumeID: h.id, FenceToken: h.token, Generation: head.Generation + 1,
				ParentManifestKey: head.ManifestKey, SizeBytes: h.size, ChunkSize: h.base.ChunkSize,
			}
			h.pending, err = d.preparePublication(ctx, h.file, m, h.chunks)
			if err != nil {
				return err
			}
		}
		err = d.publish(ctx, h.pending, etag)
		if errors.Is(err, ErrPreconditionFailed) {
			current, _, readErr := d.readHead(ctx, h.id)
			if readErr != nil {
				return errors.Join(err, readErr)
			}
			if current.FenceToken > h.token {
				return ErrStaleFenceToken
			}
		}
		return err
	})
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
	info, err := d.cfg.Client.StatObject(ctx, key)
	if errors.Is(err, ErrNotFound) {
		u.compressed = d.encoder.EncodeAll(u.raw, u.compressed[:0])
		info, err = d.cfg.Client.PutObject(ctx, key, bytes.NewReader(u.compressed), int64(len(u.compressed)), PutOptions{ContentType: "application/zstd", IfNoneMatch: "*"})
		if errors.Is(err, ErrPreconditionFailed) {
			info, err = d.cfg.Client.StatObject(ctx, key)
		}
	}
	if err != nil {
		return ChunkDescriptor{}, err
	}
	return ChunkDescriptor{RawSHA256: digest, RawBytes: int64(len(u.raw)), CompressedBytes: info.Size, BlobKey: key}, nil
}

// preparePublication uploads immutable chunks and builds one publication
// attempt. Keep the exact manifest for retry if its PUT result is uncertain.
func (d *ObjectStoreDriver) preparePublication(ctx context.Context, f *os.File, m VolumeManifest, known map[string]ChunkDescriptor) (*objectPublication, error) {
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

// Only the conditional head PUT makes a snapshot visible. A competing
// commit's manifest or head must never be replaced.
func (d *ObjectStoreDriver) publish(ctx context.Context, p *objectPublication, etag string) error {
	create := PutOptions{ContentType: "application/json", IfNoneMatch: "*"}
	if data := p.manifest; data != nil {
		key := p.head.ManifestKey
		if _, err := d.cfg.Client.PutObject(ctx, key, bytes.NewReader(data), int64(len(data)), create); err != nil {
			if !errors.Is(err, ErrPreconditionFailed) {
				return err
			}
			existing, _, readErr := d.get(ctx, key, max(mib, p.head.SizeBytes))
			if !bytes.Equal(existing, data) {
				return errors.Join(err, readErr)
			}
		}
		p.manifest = nil
	}
	data, err := json.Marshal(p.head)
	if err != nil {
		return err
	}
	opts := create
	if etag != "" {
		opts = PutOptions{ContentType: "application/json", IfMatch: etag}
	}
	_, err = d.cfg.Client.PutObject(ctx, d.prefix(p.head.VolumeID)+"head.json", bytes.NewReader(data), int64(len(data)), opts)
	return err
}

func (d *ObjectStoreDriver) AbortStage(_ context.Context, staged *StagedVolume) error {
	return staged.Release()
}

// SweepOrphanedObjects removes old objects outside the active volumes' current
// images. The grace period must cover an in-flight publication.
func (d *ObjectStoreDriver) SweepOrphanedObjects(ctx context.Context, activeVolumeIDs []string, gracePeriod time.Duration) (int, error) {
	if gracePeriod < 0 {
		return 0, invalid("grace period")
	}
	active := make(map[string]bool, len(activeVolumeIDs))
	for _, id := range activeVolumeIDs {
		if err := ValidateVolumeID(id); err != nil {
			return 0, err
		}
		active[id] = true
	}
	cutoff := time.Now().Add(-gracePeriod)
	prefix := d.prefix("")
	objects, err := d.cfg.Client.ListObjects(ctx, prefix)
	if err != nil {
		return 0, err
	}
	old := make(map[string]map[string]struct{})
	youngManifest := make(map[string]string)
	for _, obj := range objects {
		relative, ok := strings.CutPrefix(obj.Key, prefix)
		if !ok {
			return 0, ErrCorrupt
		}
		id, name, ok := strings.Cut(relative, "/")
		if !ok || name == "" || ValidateVolumeID(id) != nil {
			continue
		}
		if obj.LastModified.IsZero() || !obj.LastModified.Before(cutoff) {
			if strings.HasPrefix(name, "manifests/") {
				youngManifest[id] = max(youngManifest[id], obj.Key)
			}
			continue
		}
		if old[id] == nil {
			old[id] = make(map[string]struct{})
		}
		old[id][obj.Key] = struct{}{}
	}

	deleted := 0
	for id, keys := range old {
		head, _, err := d.readHead(ctx, id)
		if err != nil && !errors.Is(err, ErrNotFound) {
			continue
		}
		// Manifest keys sort by fence and generation. A pending head CAS
		// may publish a young manifest that reuses older chunks.
		if youngManifest[id] > head.ManifestKey {
			continue
		}
		if active[id] && err == nil {
			m, err := d.readManifest(ctx, head)
			if err != nil {
				continue
			}
			delete(keys, d.prefix(id)+"head.json")
			delete(keys, head.ManifestKey)
			for i := range m.Chunks {
				delete(keys, m.Chunks[i].BlobKey)
			}
		}
		for key := range keys {
			if err := d.cfg.Client.DeleteObject(ctx, key); errors.Is(err, ErrNotFound) {
				continue
			} else if err != nil {
				return deleted, err
			}
			deleted++
		}
	}
	return deleted, ctx.Err()
}

func (d *ObjectStoreDriver) Delete(ctx context.Context, v Volume) error {
	if err := ValidateVolumeID(v.ID); err != nil {
		return err
	}
	prefix := d.prefix(v.ID)
	// Remove the CAS target first. A writer racing the sweep cannot republish it.
	if err := d.cfg.Client.DeleteObject(ctx, prefix+"head.json"); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	objects, err := d.cfg.Client.ListObjects(ctx, prefix)
	if err != nil {
		return err
	}
	for _, obj := range objects {
		if !strings.HasPrefix(obj.Key, prefix) {
			return ErrCorrupt
		}
		if err := d.cfg.Client.DeleteObject(ctx, obj.Key); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return nil
}
