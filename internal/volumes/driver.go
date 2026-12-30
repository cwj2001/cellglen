package volumes

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

// Driver stages an isolated working image, never the committed backing file.
// Stop guest I/O before calling SyncAndRelease. Release discards a stage.
type Driver interface {
	Provision(ctx context.Context, vol Volume) error
	Stage(ctx context.Context, vol Volume, fenceToken uint64, targetDir string) (*StagedVolume, error)
	SyncAndRelease(ctx context.Context, staged *StagedVolume) error
	Delete(ctx context.Context, vol Volume) error
}

// ObjectManifestRef identifies one committed object-backed generation.
type ObjectManifestRef struct {
	ManifestKey    string `json:"manifestKey"`
	ManifestSHA256 string `json:"manifestSHA256"`
	ImageSHA256    string `json:"imageSHA256"`
	SizeBytes      int64  `json:"sizeBytes"`
	Generation     uint64 `json:"generation"`
}

// PinnedObjectManifest describes the exact head required to stage a volume.
type PinnedObjectManifest struct {
	ManifestKey    string
	ManifestSHA256 string
	ImageSHA256    string
	SizeBytes      int64
}

type StagedVolume struct {
	VolumeID       string
	FenceToken     uint64
	HostPath       string
	SizeBytes      int64
	ReadOnly       bool
	Generation     uint64
	ManifestKey    string
	ManifestSHA256 string
	ImageSHA256    string

	stage *workingImage
}

// File and directory descriptors pin the original objects, even across a
// rename. Public fields are informational, never authority to open a path.
type workingImage struct {
	mu                    sync.Mutex
	owner                 Driver
	dir                   *os.File
	file                  *os.File
	lock                  *os.File
	name                  string
	id                    string
	token                 uint64
	size                  int64
	base                  *VolumeManifest
	headETag              string
	objectRef             ObjectManifestRef
	chunks                map[string]ChunkDescriptor // verified descriptors by raw digest
	pending               *objectPublication
	recovered             bool
	localCommitGeneration uint64
	committed             bool
}

func imageSize(v Volume) (int64, error) {
	if err := ValidateVolumeID(v.ID); err != nil {
		return 0, err
	}
	if err := ValidateSizeMiB(v.SizeMiB); err != nil {
		return 0, err
	}
	if v.Filesystem != "" {
		if err := ValidateFilesystem(v.Filesystem); err != nil {
			return 0, err
		}
	}
	return v.SizeMiB * mib, nil
}

func stageDir(id string, token uint64, target string) (*os.File, error) {
	if err := ValidateVolumeID(id); err != nil {
		return nil, err
	}
	if token == 0 {
		return nil, invalid("fence token")
	}
	return openHostDir(target, false)
}

const (
	stageFenceMarker  = "-fence-"
	stageSuffix       = ".ext4"
	pinnedStagePrefix = ".tmp-"
)

func stageStem(id string, token uint64) string {
	return id + stageFenceMarker + strconv.FormatUint(token, 10)
}

func stagedImageName(id string, token uint64) string {
	return stageStem(id, token) + stageSuffix
}

// openStage takes ownership of the directory on success.
func openStage(owner Driver, dir *os.File, id string, token uint64, size int64, flags int) (*StagedVolume, error) {
	name := stagedImageName(id, token)
	f, err := openRegular(dir, name, os.O_RDWR|flags)
	if errors.Is(err, os.ErrExist) {
		return nil, ErrVolumeBusy
	}
	if err != nil {
		return nil, err
	}
	return newStage(owner, dir, f, id, name, token, size), nil
}

func newStage(owner Driver, dir, f *os.File, id, name string, token uint64, size int64) *StagedVolume {
	h := &workingImage{owner: owner, dir: dir, file: f, name: name, id: id, token: token, size: size}
	return &StagedVolume{VolumeID: id, FenceToken: token, HostPath: filepath.Join(dir.Name(), name), SizeBytes: size, stage: h}
}

func (s *StagedVolume) setObjectRef(ref ObjectManifestRef) {
	s.stage.objectRef = ref
	s.Generation, s.SizeBytes = ref.Generation, ref.SizeBytes
	s.ManifestKey, s.ManifestSHA256, s.ImageSHA256 = ref.ManifestKey, ref.ManifestSHA256, ref.ImageSHA256
}

// Release is idempotent. It never publishes a generation.
func (s *StagedVolume) Release() error {
	if s == nil || s.stage == nil {
		return invalid("stage")
	}
	h := s.stage
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.release()
}

// Close closes the host descriptors without deleting the working image. A
// replacement agent can recover it using the persistent lease.
func (s *StagedVolume) Close() error {
	if s == nil || s.stage == nil {
		return invalid("stage")
	}
	h := s.stage
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.close()
}

func (h *workingImage) release() error {
	if h.file == nil {
		return nil
	}
	err := unix.Unlinkat(int(h.dir.Fd()), h.name, 0)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return h.close()
}

func (h *workingImage) close() error {
	if h.file == nil {
		return nil
	}
	err := errors.Join(h.file.Close(), h.dir.Close())
	h.file = nil
	if h.lock != nil {
		err = errors.Join(err, h.lock.Close())
	}
	return err
}

func (s *StagedVolume) consume(owner Driver, commit func(*workingImage) error) error {
	if s == nil || s.stage == nil || s.stage.owner != owner {
		return invalid("stage owner")
	}
	h := s.stage
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.file == nil {
		return ErrUnsupportedState
	}
	if s.FenceToken != h.token || s.VolumeID != h.id {
		return errors.Join(ErrStaleFenceToken, h.release())
	}
	if !s.ReadOnly && !h.committed {
		if err := commit(h); err != nil {
			if errors.Is(err, ErrStaleFenceToken) {
				return errors.Join(err, h.release())
			}
			return err
		}
		h.committed = true
	}
	return h.release()
}
