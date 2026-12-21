// Package fctemplate owns the pristine Firecracker restore identity shared by
// the offline producer and worker. Disk sizes are raw device bytes, not usable
// filesystem space or a host disk quota.
package fctemplate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const Schema = "firecracker.template/2"
const MiB = int64(1 << 20)

// Manifest is the complete supported restore artifact and machine identity.
// Missing fields (including pre-v2 manifests) are refused, never inferred.
type Manifest struct {
	Schema              string             `json:"schema"`
	VCPUs               int                `json:"vcpus"`
	MemMiB              int                `json:"memMiB"`
	DiskSizeMB          int                `json:"diskSizeMB"`
	DrivePath           string             `json:"drivePath"`
	VolumeSlots         int                `json:"volumeSlots,omitempty"`
	Vsock               bool               `json:"vsock,omitempty"` // CID 3, no network interface in the snapshot.
	FirecrackerSHA256   string             `json:"firecrackerSHA256"`
	KernelSHA256        string             `json:"kernelSHA256"`
	EnvdSHA256          string             `json:"envdSHA256"`
	RootfsSHA256        string             `json:"rootfsSHA256"`
	RootfsBytes         int64              `json:"rootfsBytes"`
	BaseImageSHA256     string             `json:"baseImageSHA256,omitempty"`
	SnapshotMemSHA256   string             `json:"snapshotMemSHA256"`
	SnapshotMemBytes    int64              `json:"snapshotMemBytes"`
	SnapshotStateSHA256 string             `json:"snapshotStateSHA256"`
	SnapshotStateBytes  int64              `json:"snapshotStateBytes"`
	LifecycleHooks      LifecycleHooksJSON `json:"lifecycleHooks,omitempty"`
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

func (m Manifest) Validate() error {
	if m.Schema != Schema || m.VCPUs < 1 || m.VCPUs > 32 || m.MemMiB < 128 || m.MemMiB > 1048576 || m.DiskSizeMB < 1 || int64(m.DiskSizeMB) > math.MaxInt64/MiB || m.RootfsBytes != int64(m.DiskSizeMB)*MiB || m.SnapshotMemBytes < 1 || m.SnapshotStateBytes < 1 || m.DrivePath != firecracker.JailDisk {
		return errors.New("invalid Firecracker template schema or geometry; rebuild template with cellglen template build")
	}
	if m.VolumeSlots < 0 || m.VolumeSlots > firecracker.MaxVolumeSlots {
		return errors.New("invalid Firecracker template volume slot count")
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
	return nil
}

// Identity hashes one canonical encoding, independent of source JSON formatting.
func (m Manifest) Identity() (string, error) {
	if err := m.Validate(); err != nil {
		return "", err
	}
	b, err := json.Marshal(m)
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
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 1<<16 {
		return m, errors.New("invalid Firecracker template manifest file")
	}
	b, err := io.ReadAll(io.LimitReader(file, 1<<16+1))
	if err != nil {
		return m, err
	}
	if len(b) > 1<<16 {
		return m, errors.New("Firecracker template manifest too large")
	}
	if err = json.Unmarshal(b, &m); err != nil {
		return m, err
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
	for _, a := range m.artifacts() {
		size, digest, err := measureContext(ctx, filepath.Join(dir, a.name))
		if err != nil {
			return m, err
		}
		*a.size, *a.digest = size, digest
	}
	return m, m.Validate()
}

type artifact struct {
	name   string
	size   *int64
	digest *string
}

func (m *Manifest) artifacts() []artifact {
	return []artifact{{"rootfs.ext4", &m.RootfsBytes, &m.RootfsSHA256}, {"snapshot.mem", &m.SnapshotMemBytes, &m.SnapshotMemSHA256}, {"snapshot.state", &m.SnapshotStateBytes, &m.SnapshotStateSHA256}}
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
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return 0, "", err
	}
	if !before.Mode().IsRegular() || before.Size() < 1 {
		return 0, "", fmt.Errorf("invalid template artifact %s", path)
	}
	h := sha256.New()
	n, err := io.Copy(h, contextReader{ctx: ctx, reader: f})
	if err != nil {
		return 0, "", err
	}
	after, err := f.Stat()
	if err != nil {
		return 0, "", err
	}
	if n != before.Size() || after.Size() != before.Size() || after.ModTime() != before.ModTime() {
		return 0, "", errors.New("template artifact changed during validation")
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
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
