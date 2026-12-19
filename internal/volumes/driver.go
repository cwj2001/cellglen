package volumes

import (
	"context"
	"errors"
	"fmt"
	"os"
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

type StagedVolume struct {
	VolumeID    string
	FenceToken  uint64
	HostPath    string
	SizeBytes   int64
	ReadOnly    bool
	Generation  uint64
	ImageSHA256 string

	stage *workingImage
}

// File and directory descriptors pin the original objects, even across a
// rename. Public fields are informational, never authority to open a path.
type workingImage struct {
	mu       sync.Mutex
	owner    Driver
	dir      *os.File
	file     *os.File
	lock     *os.File
	name     string
	id       string
	token    uint64
	size     int64
	base     *VolumeManifest
	headETag string
	chunks   map[string]ChunkDescriptor // verified descriptors by raw digest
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

// newStage takes ownership of the directory on success.
func newStage(owner Driver, dir *os.File, id string, token uint64, size int64) (*StagedVolume, error) {
	name := fmt.Sprintf("%s-fence-%d.ext4", id, token)
	f, err := openRegular(dir, name, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if errors.Is(err, os.ErrExist) {
		return nil, ErrVolumeBusy
	}
	if err != nil {
		return nil, err
	}
	h := &workingImage{owner: owner, dir: dir, file: f, name: name, id: id, token: token, size: size}
	return &StagedVolume{VolumeID: id, FenceToken: token, HostPath: f.Name(), SizeBytes: size, stage: h}, nil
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

func (h *workingImage) release() error {
	if h.file == nil {
		return nil
	}
	err := unix.Unlinkat(int(h.dir.Fd()), h.name, 0)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	err = errors.Join(err, h.file.Close(), h.dir.Close())
	h.file = nil
	if h.lock != nil {
		err = errors.Join(err, h.lock.Close())
	}
	return err
}

func (s *StagedVolume) consume(owner Driver, commit func(*workingImage) error) (err error) {
	if s == nil || s.stage == nil || s.stage.owner != owner {
		return invalid("stage owner")
	}
	h := s.stage
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.file == nil {
		return ErrUnsupportedState
	}
	defer func() { err = errors.Join(err, h.release()) }()
	if s.FenceToken != h.token || s.VolumeID != h.id {
		return ErrStaleFenceToken
	}
	if s.ReadOnly {
		return nil
	}
	return commit(h)
}
