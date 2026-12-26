// Package fctemplate owns the pristine Firecracker restore identity shared by
// the offline producer and worker. Disk sizes are raw device bytes, not usable
// filesystem space or a host disk quota.
package fctemplate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/oci"
	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const Schema = "firecracker.template/2"
const MiB = int64(1 << 20)

const OCIInit = "/" + oci.EnvdInitFile
const OCIBootArgs = "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=" + OCIInit + " quiet"

// Manifest is the complete supported restore artifact and machine identity.
// Required fields (including those missing in pre-v2 manifests) are never inferred.
type Manifest struct {
	Schema            string `json:"schema"`
	VCPUs             int    `json:"vcpus"`
	MemMiB            int    `json:"memMiB"`
	DiskSizeMB        int    `json:"diskSizeMB"`
	DrivePath         string `json:"drivePath"`
	VolumeSlots       int    `json:"volumeSlots,omitempty"`
	Vsock             bool   `json:"vsock,omitempty"` // CID 3, no network interface in the snapshot.
	FirecrackerSHA256 string `json:"firecrackerSHA256"`
	KernelSHA256      string `json:"kernelSHA256"`
	EnvdSHA256        string `json:"envdSHA256"`
	// Restore pins are flat SHA-256 in v2 and canonical tree roots in v3.
	RootfsSHA256        string                `json:"rootfsSHA256"`
	RootfsBytes         int64                 `json:"rootfsBytes"`
	BaseImageSHA256     string                `json:"baseImageSHA256,omitempty"`
	SnapshotMemSHA256   string                `json:"snapshotMemSHA256"`
	SnapshotMemBytes    int64                 `json:"snapshotMemBytes"`
	SnapshotStateSHA256 string                `json:"snapshotStateSHA256"`
	SnapshotStateBytes  int64                 `json:"snapshotStateBytes"`
	LifecycleHooks      LifecycleHooksJSON    `json:"lifecycleHooks,omitempty"`
	ChunkSize           int64                 `json:"chunkSize,omitempty"`
	RootfsChunks        string                `json:"rootfsChunks,omitempty"`
	SnapshotMemChunks   string                `json:"snapshotMemChunks,omitempty"`
	SnapshotStateChunks string                `json:"snapshotStateChunks,omitempty"`
	Bootstrap           BootstrapCapabilities `json:"bootstrap,omitzero"`
	Init                string                `json:"init,omitempty"`
}

// BootArgs selects the kernel arguments for a fresh boot of this rootfs.
func (m Manifest) BootArgs() string {
	if m.Init == OCIInit {
		return OCIBootArgs
	}
	return BootArgs
}

// BootstrapCapabilities records the bootstrap support observed on the pristine
// guest's health endpoint before it was paused for capture.
type BootstrapCapabilities struct {
	GuestNetwork   string `json:"guestNetwork"`
	ProcessEnvMode string `json:"processEnvMode"`
	InitReady      string `json:"initReady"`
	EnvdVersion    string `json:"envdVersion"`
}

// DirectInit reports whether the recorded capabilities support going straight
// to /init. The runtime must still acknowledge initialization itself.
func (b BootstrapCapabilities) DirectInit() bool {
	return b.GuestNetwork == "native-v1" && b.ProcessEnvMode == "explicit-v1" &&
		b.InitReady == "init-ready-v1" && core.ValidEnvdVersion(b.EnvdVersion)
}

// LifecycleHooksJSON preserves the optional guest policy as part of the pinned
// template identity. Unlike json.RawMessage it keeps Manifest comparable for
// cache verification. The worker validates both commands before capture.
type LifecycleHooksJSON string

func (h *LifecycleHooksJSON) UnmarshalJSON(b []byte) error {
	if len(b) == 0 || b[0] != '{' {
		return errors.New("lifecycleHooks must be an object")
	}
	// Use the same compact, escaped representation as Manifest.Identity.
	data, err := json.Marshal(json.RawMessage(b))
	if err == nil {
		*h = LifecycleHooksJSON(data)
	}
	return err
}

func (h LifecycleHooksJSON) MarshalJSON() ([]byte, error) {
	return []byte(h), nil
}

var errManifestTooLarge = errors.New("Firecracker template manifest too large")

func (m Manifest) Validate() error {
	_, err := m.canonicalJSON()
	return err
}

// The worker publishes the compact identity bytes followed by a newline.
// Reserve that byte even when the source JSON has no trailing newline.
func (m Manifest) canonicalJSON() ([]byte, error) {
	if err := m.validateFields(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if int64(len(b))+1 > m.ManifestLimit() {
		return nil, errManifestTooLarge
	}
	return b, nil
}

func (m Manifest) validateFields() error {
	if (m.Schema != Schema && m.Schema != SchemaV3) || m.VCPUs < 1 || m.VCPUs > 32 || m.MemMiB < 128 || m.MemMiB > 1048576 || m.DiskSizeMB < 1 || int64(m.DiskSizeMB) > math.MaxInt64/MiB || m.RootfsBytes != int64(m.DiskSizeMB)*MiB || m.SnapshotMemBytes < 1 || m.SnapshotStateBytes < 1 || m.DrivePath != firecracker.JailDisk {
		return errors.New("invalid Firecracker template schema or geometry; rebuild template with cellglen template build")
	}
	if m.VolumeSlots < 0 || m.VolumeSlots > firecracker.MaxVolumeSlots {
		return errors.New("invalid Firecracker template volume slot count")
	}
	if m.Init != "" && m.Init != OCIInit {
		return errors.New("invalid Firecracker template init")
	}
	digests := []string{m.FirecrackerSHA256, m.KernelSHA256, m.EnvdSHA256, m.RootfsSHA256, m.SnapshotMemSHA256, m.SnapshotStateSHA256}
	if m.BaseImageSHA256 != "" {
		digests = append(digests, m.BaseImageSHA256)
	}
	for _, digest := range digests {
		b, err := hex.DecodeString(digest)
		if err != nil || len(b) != sha256.Size || hex.EncodeToString(b) != digest {
			return errors.New("invalid Firecracker template SHA256")
		}
	}
	if m.Schema == Schema {
		if m.ChunkSize != 0 || m.RootfsChunks != "" || m.SnapshotMemChunks != "" || m.SnapshotStateChunks != "" {
			return errors.New("unexpected chunk table in v2 template")
		}
		return nil
	}
	// Reject oversized combined tables before decoding records or marshaling.
	if len(m.RootfsChunks)+len(m.SnapshotMemChunks)+len(m.SnapshotStateChunks) > MaxManifestBytes {
		return errManifestTooLarge
	}
	for _, a := range m.artifacts() {
		d := a.v3(m.ChunkSize)
		root, err := d.root()
		if err != nil || root != d.RootSHA256 {
			return fmt.Errorf("invalid Firecracker template %s chunk table or SHA256 root", a.name)
		}
	}
	return nil
}

// ManifestLimit bounds both incoming JSON and the worker's metadata reservation.
func (m Manifest) ManifestLimit() int64 {
	if m.Schema == SchemaV3 {
		return MaxManifestBytes
	}
	return 1 << 16
}

// Identity hashes one canonical encoding, independent of source JSON formatting.
// All v3-only fields are omitted from the original v2 encoding.
func (m Manifest) Identity() (string, error) {
	b, err := m.canonicalJSON()
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

func Read(dir string) (Manifest, error) {
	var m Manifest
	file, err := os.OpenFile(filepath.Join(dir, "template.json"), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return m, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return m, err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > MaxManifestBytes {
		return m, errors.New("invalid Firecracker template manifest file")
	}
	b, err := io.ReadAll(io.LimitReader(file, MaxManifestBytes+1))
	if err != nil {
		return m, err
	}
	if err = json.Unmarshal(b, &m); err != nil {
		return m, err
	}
	if int64(len(b)) > m.ManifestLimit() {
		return m, errManifestTooLarge
	}
	return m, m.Validate()
}

// Measure records the actual produced bytes. The requested geometry must match
// the raw rootfs length; the builder does not silently resize a captured disk.
func (m Manifest) Measure(dir string) (Manifest, error) {
	return m.MeasureContext(context.Background(), dir)
}

// MeasureContext is Measure with cancellation between artifact reads.
func (m Manifest) MeasureContext(ctx context.Context, dir string) (Manifest, error) {
	measured, err := m.measure(ctx, dir, false)
	return measured.Manifest, err
}

const artifactCount = 3

// MeasuredTemplate binds a build's manifest to the files that were hashed.
// The stamps are only for the immediate handoff, never a persistent cache.
type MeasuredTemplate struct {
	Manifest Manifest
	stamps   [artifactCount]artifactStamp
}

// MeasureForBuild also records settled stamps for checking publication.
func (m Manifest) MeasureForBuild(ctx context.Context, dir string) (MeasuredTemplate, error) {
	return m.measure(ctx, dir, true)
}

func (m Manifest) measure(ctx context.Context, dir string, settle bool) (MeasuredTemplate, error) {
	return m.measureArtifacts(dir, func(path string) (artifactStamp, string, error) {
		return measureFile(ctx, path, settle, nil, m.Schema == SchemaV3)
	})
}

// Each pass returns the file stamp and its integrity evidence: a flat SHA-256
// for v2, or the canonical nonempty stripe records for v3.
func (m Manifest) measureArtifacts(dir string, measure func(string) (artifactStamp, string, error)) (MeasuredTemplate, error) {
	if m.Schema == SchemaV3 {
		m.ChunkSize = ChunkSizeV3
	} else {
		m.ChunkSize = 0
		m.RootfsChunks, m.SnapshotMemChunks, m.SnapshotStateChunks = "", "", ""
	}
	result := MeasuredTemplate{Manifest: m}
	artifacts := result.Manifest.artifacts()
	err := startup.Check(len(artifacts), len(artifacts), func(i int) error {
		a := artifacts[i]
		stamp, evidence, err := measure(filepath.Join(dir, a.name))
		if err != nil {
			return err
		}
		result.stamps[i] = stamp
		*a.size = stamp.size
		if m.Schema == SchemaV3 {
			*a.chunks = evidence
			*a.digest, err = a.v3(m.ChunkSize).root()
			return err
		}
		*a.digest = evidence
		return nil
	})
	if err != nil {
		return result, err
	}
	return result, result.Manifest.Validate()
}

// ArtifactsUnchanged checks the paths without following a replacement symlink.
func (m *MeasuredTemplate) ArtifactsUnchanged(dir string) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	for i, a := range m.Manifest.artifacts() {
		if !m.stamps[i].matches(filepath.Join(dir, a.name)) {
			return false
		}
	}
	return true
}

type artifact struct {
	name   string
	size   *int64
	digest *string
	chunks *string
}

func (a artifact) v3(chunkSize int64) ArtifactDigestV3 {
	return ArtifactDigestV3{Bytes: *a.size, ChunkSize: chunkSize, Chunks: *a.chunks, RootSHA256: *a.digest}
}

func (m *Manifest) artifacts() [artifactCount]artifact {
	return [artifactCount]artifact{
		{"rootfs.ext4", &m.RootfsBytes, &m.RootfsSHA256, &m.RootfsChunks},
		{"snapshot.mem", &m.SnapshotMemBytes, &m.SnapshotMemSHA256, &m.SnapshotMemChunks},
		{"snapshot.state", &m.SnapshotStateBytes, &m.SnapshotStateSHA256, &m.SnapshotStateChunks},
	}
}

// ValidateArtifacts checks every restore input, including byte lengths. A cache
// directory's existence is not evidence that it is complete or intact.
func (m Manifest) ValidateArtifacts(dir string) error {
	return m.ValidateArtifactsContext(context.Background(), dir)
}

// ValidateArtifactsContext is ValidateArtifacts with cancellation between reads.
func (m Manifest) ValidateArtifactsContext(ctx context.Context, dir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.Validate(); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("Firecracker template is not a directory")
	}
	if m.Schema == SchemaV3 {
		artifacts := m.artifacts()
		return startup.Check(len(artifacts), len(artifacts), func(i int) error {
			a := artifacts[i]
			f, err := openArtifact(filepath.Join(dir, a.name))
			if err != nil {
				return err
			}
			defer f.Close()
			if err := verifyV3(ctx, f, *a.size, *a.digest, a.chunks); err != nil {
				return fmt.Errorf("Firecracker template %s: %w", a.name, err)
			}
			return nil
		})
	}
	return m.validateArtifacts(dir, func(path string) (int64, string, error) {
		return measureContext(ctx, path)
	})
}

func (m *Manifest) validateArtifacts(dir string, measure func(string) (int64, string, error)) error {
	artifacts := m.artifacts()
	return startup.Check(len(artifacts), len(artifacts), func(i int) error {
		a := artifacts[i]
		size, digest, err := measure(filepath.Join(dir, a.name))
		if err != nil {
			return err
		}
		if size != *a.size || digest != *a.digest {
			return fmt.Errorf("Firecracker template %s size or SHA256 mismatch", a.name)
		}
		return nil
	})
}

func measureContext(ctx context.Context, path string) (int64, string, error) {
	stamp, digest, err := measureFile(ctx, path, false, nil, false)
	return stamp.size, digest, err
}

func openArtifact(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
}

// If dst is a fresh file, sparsify the source into it during measurement.
func measureFile(ctx context.Context, path string, settle bool, dst *os.File, chunked bool) (artifactStamp, string, error) {
	if err := ctx.Err(); err != nil {
		return artifactStamp{}, "", err
	}
	f, err := openArtifact(path)
	if err != nil {
		return artifactStamp{}, "", err
	}
	defer f.Close()
	before, err := statArtifact(f)
	if err != nil {
		return artifactStamp{}, "", err
	}
	stamp := before
	if settle {
		if err := stamp.settle(ctx); err != nil {
			return artifactStamp{}, "", err
		}
	}
	var evidence string
	n := before.size
	if chunked {
		evidence, err = measureChunksV3(ctx, f, before.size, dst)
	} else {
		h := sha256.New()
		n, err = hashArtifact(ctx, h, f, before.size, dst)
		evidence = hex.EncodeToString(h.Sum(nil))
	}
	if err != nil {
		return artifactStamp{}, "", err
	}
	after, err := statArtifact(f)
	if err != nil {
		return artifactStamp{}, "", err
	}
	if n != before.size || after != before {
		if dst != nil {
			return artifactStamp{}, "", fmt.Errorf("%w: %s", ErrArtifactsChanged, path)
		}
		return artifactStamp{}, "", errors.New("template artifact changed during validation")
	}
	return stamp, evidence, nil
}

var hashBuffers = sync.Pool{New: func() any { return new([MiB]byte) }}
var zeroBlock [MiB]byte // read-only; never used as a read buffer

type artifactReader interface {
	io.ReaderAt
	io.Seeker
}

// ReadAt is independent of the file offset changed by sparse seeks. If a
// filesystem stops supporting them, read the unprocessed suffix exactly once.
func hashArtifact(ctx context.Context, h hash.Hash, f artifactReader, size int64, dst *os.File) (int64, error) {
	if dst != nil {
		// Preserve trailing holes and avoid speculative allocation past EOF
		// when writing disjoint data runs on XFS.
		if err := dst.Truncate(size); err != nil {
			return 0, err
		}
	}
	var buf *[MiB]byte
	var pos int64
	for pos < size {
		if err := ctx.Err(); err != nil {
			return pos, err
		}
		data, end, err := nextDataRange(f, pos, size)
		if err != nil {
			return pos, err
		}
		for pos < end {
			if err := ctx.Err(); err != nil {
				return pos, err
			}
			var chunk []byte
			if pos < data {
				chunk = zeroBlock[:min(MiB, data-pos)]
			} else {
				if buf == nil {
					buf = hashBuffers.Get().(*[MiB]byte)
					defer hashBuffers.Put(buf)
				}
				chunk = buf[:min(MiB, end-pos)]
				if _, err := f.ReadAt(chunk, pos); err != nil {
					return pos, err
				}
			}
			if dst != nil && pos >= data {
				if err := copySparseChunk(dst, h, chunk, pos); err != nil {
					return pos, err
				}
			} else {
				h.Write(chunk)
			}
			pos += int64(len(chunk))
		}
	}
	return pos, ctx.Err()
}

// CreateSnapshot can allocate every zero page. Coalesce adjacent pages so
// dense data still takes just one positional write per MiB. WriteAt skips
// both the source holes and the zero runs without changing the logical hash.
func copySparseChunk(dst *os.File, h hash.Hash, chunk []byte, off int64) error {
	const page = 4 << 10
	end := min(len(chunk), page-int(off%page))
	zero := zeroPage(chunk[:end])
	for start := 0; start < len(chunk); {
		for end < len(chunk) {
			next := min(end+page, len(chunk))
			if zeroPage(chunk[end:next]) != zero {
				break
			}
			end = next
		}
		run := chunk[start:end]
		if zero {
			run = zeroBlock[:len(run)]
		} else if _, err := dst.WriteAt(run, off+int64(start)); err != nil {
			return err
		}
		h.Write(run)
		start, end, zero = end, min(end+page, len(chunk)), !zero
	}
	return nil
}

func zeroPage(p []byte) bool {
	return bytes.Equal(p, zeroBlock[:len(p)])
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(buf []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(buf)
}
