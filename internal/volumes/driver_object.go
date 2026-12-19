package volumes

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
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
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecodeAllCapLimit(true))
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

func (d *ObjectStoreDriver) restore(ctx context.Context, h *workingImage) error {
	m := h.base
	if err := h.file.Truncate(m.SizeBytes); err != nil {
		return err
	}
	prefix := d.prefix(m.VolumeID) + "chunks/"
	h.chunks = make(map[string]ChunkDescriptor, len(m.Chunks))
	var raw []byte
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
		encoded, _, err := d.get(ctx, c.BlobKey, c.CompressedBytes)
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%w: missing chunk %d", ErrCorrupt, c.Index)
		}
		if err != nil {
			return err
		}
		if int64(len(encoded)) != c.CompressedBytes {
			return ErrCorrupt
		}
		if int64(cap(raw)) < c.RawBytes {
			raw = make([]byte, 0, c.RawBytes)
		}
		raw, err = d.decoder.DecodeAll(encoded, raw[:0:c.RawBytes])
		if err != nil || int64(len(raw)) != c.RawBytes || shaHex(raw) != c.RawSHA256 {
			return fmt.Errorf("%w: invalid chunk %d", ErrCorrupt, c.Index)
		}
		if _, err := h.file.WriteAt(raw, offset); err != nil {
			return err
		}
		h.chunks[c.RawSHA256] = c
	}
	hash, err := walkImage(ctx, h.file, m.SizeBytes, mib, nil)
	if err != nil {
		return err
	}
	if hash != m.ImageSHA256 {
		return fmt.Errorf("%w: reconstructed image digest", ErrCorrupt)
	}
	return nil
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

// preparePublication uploads immutable chunks and builds one publication
// attempt. Keep the exact manifest for retry if its PUT result is uncertain.
func (d *ObjectStoreDriver) preparePublication(ctx context.Context, f *os.File, m VolumeManifest, known map[string]ChunkDescriptor) (*objectPublication, error) {
	prefix := d.prefix(m.VolumeID)
	var compressed []byte
	m.Chunks = make([]ChunkDescriptor, 0, len(known))
	hash, err := walkImage(ctx, f, m.SizeBytes, m.ChunkSize, func(index int64, raw []byte) error {
		digest := shaHex(raw)
		if c, ok := known[digest]; ok {
			// Content can also move between offsets without a stat or upload.
			c.Index = index
			m.Chunks = append(m.Chunks, c)
			return nil
		}
		key := prefix + "chunks/" + digest + ".zst"
		info, err := d.cfg.Client.StatObject(ctx, key)
		if errors.Is(err, ErrNotFound) {
			compressed = d.encoder.EncodeAll(raw, compressed[:0])
			info, err = d.cfg.Client.PutObject(ctx, key, bytes.NewReader(compressed), int64(len(compressed)), PutOptions{ContentType: "application/zstd", IfNoneMatch: "*"})
			if errors.Is(err, ErrPreconditionFailed) {
				info, err = d.cfg.Client.StatObject(ctx, key)
			}
		}
		if err != nil {
			return err
		}
		m.Chunks = append(m.Chunks, ChunkDescriptor{Index: index, RawSHA256: digest, RawBytes: int64(len(raw)), CompressedBytes: info.Size, BlobKey: key})
		return nil
	})
	if err != nil {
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
