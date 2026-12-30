package volumes

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const localDeletingPrefix = ".deleting-"

type LocalDriverConfig struct {
	RootDir       string
	MaxTotalBytes int64
	SkipFormat    bool
	MkfsBinary    string
}

type LocalDriver struct {
	cfg       LocalDriverConfig
	volumes   string
	mu        sync.Mutex
	allocated int64
	pending   int64
}

var _ Driver = (*LocalDriver)(nil)

type localMeta struct {
	VolumeID    string         `json:"volume_id"`
	SizeBytes   int64          `json:"size_bytes"`
	Filesystem  FilesystemType `json:"filesystem"`
	FenceToken  uint64         `json:"fence_token"`
	Generation  uint64         `json:"generation"`
	ImageSHA256 string         `json:"image_sha256"`
	UpdatedAt   time.Time      `json:"updated_at"`
}

func NewLocalDriver(cfg LocalDriverConfig) (*LocalDriver, error) {
	if cfg.MaxTotalBytes < 0 || cfg.RootDir == "/" {
		return nil, invalid("local driver configuration")
	}
	root, err := openHostDir(cfg.RootDir, true)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(root.Fd()), &st); err != nil {
		return nil, err
	}
	if st.Uid != uint32(os.Geteuid()) {
		return nil, invalid("local root owner")
	}
	if st.Mode&07777 != 0700 {
		// Only tighten a caller-supplied directory if it is empty.
		if _, err := root.ReadDir(1); !errors.Is(err, io.EOF) {
			return nil, invalid("local root must be private (0700)")
		}
		if err := root.Chmod(0700); err != nil {
			return nil, err
		}
	}
	dir, err := openDirAt(root, "volumes", true)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	d := &LocalDriver{cfg: cfg, volumes: dir.Name()}
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX); err != nil {
		return nil, err
	}
	if err := d.scanQuota(dir, true); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *LocalDriver) scanQuota(parent *os.File, recoverDeletes bool) error {
	// Provision scans the same pinned directory at reservation and publication.
	if _, err := parent.Seek(0, io.SeekStart); err != nil {
		return err
	}
	entries, err := parent.ReadDir(-1)
	if err != nil {
		return err
	}
	var used int64
	for _, entry := range entries {
		name := entry.Name()
		if ValidateVolumeID(name) != nil {
			// A provision may still be formatting a .create-* directory
			// outside the quota lock. Only reclaim directories hidden by Delete.
			if recoverDeletes && entry.IsDir() && strings.HasPrefix(name, localDeletingPrefix) {
				dir, err := openDirAt(parent, name, false)
				if err != nil {
					return err
				}
				err = removeVolumeDir(parent, dir, name)
				dir.Close()
				if err != nil {
					return fmt.Errorf("finish deleting local volume %s: %w", name, err)
				}
			}
			continue
		}
		dir, err := openDirAt(parent, name, false)
		if err != nil {
			return err
		}
		meta, err := readMeta(dir, name)
		dir.Close()
		if err != nil {
			return err
		}
		used += meta.SizeBytes
	}
	d.allocated = used
	return nil
}

// The directory flock also serializes quota decisions by independent driver
// instances. Refresh before a bounded reservation to account for their writes.
func (d *LocalDriver) withQuota(ctx context.Context, parent *os.File, fn func() error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	fd := int(parent.Fd())
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		return err
	}
	defer unix.Flock(fd, unix.LOCK_UN)
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.cfg.MaxTotalBytes > 0 {
		if err := d.scanQuota(parent, false); err != nil {
			return err
		}
	}
	return fn()
}

func readMeta(dir *os.File, id string) (localMeta, error) {
	f, err := openRegular(dir, "meta.json", os.O_RDONLY)
	if err != nil {
		return localMeta{}, err
	}
	defer f.Close()
	data, err := readBounded(f, 4096)
	if err != nil {
		return localMeta{}, err
	}
	var m localMeta
	if json.Unmarshal(data, &m) != nil || m.VolumeID != id || m.Filesystem != FilesystemExt4 || m.Generation == 0 ||
		m.SizeBytes%mib != 0 || ValidateSizeMiB(m.SizeBytes/mib) != nil || len(m.ImageSHA256) != 64 {
		return localMeta{}, ErrCorrupt
	}
	return m, nil
}

func publishFile(dir, f *os.File, name string) error {
	if err := f.Sync(); err != nil {
		return err
	}
	fd := int(dir.Fd())
	if err := unix.Renameat(fd, filepath.Base(f.Name()), fd, name); err != nil {
		return err
	}
	return dir.Sync()
}

func writeMeta(dir *os.File, name string, meta localMeta) error {
	f, err := tempFile(dir)
	if err != nil {
		return err
	}
	defer discardTemp(dir, f)
	if err := json.NewEncoder(f).Encode(meta); err != nil {
		return err
	}
	return publishFile(dir, f, name)
}

// meta.next is a durable commit record. If a process dies between the two
// renames, the next holder finishes the publication before using either file.
func finishCommit(dir *os.File) error {
	fd := int(dir.Fd())
	var stat unix.Stat_t
	err := unix.Fstatat(fd, "meta.next", &stat, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := unix.Renameat(fd, "image.next", fd, "image.ext4"); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	if err := dir.Sync(); err != nil {
		return err
	}
	if err := unix.Renameat(fd, "meta.next", fd, "meta.json"); err != nil {
		return err
	}
	return dir.Sync()
}

func removeVolumeDir(parent, dir *os.File, name string) error {
	parentFD := int(parent.Fd())
	if !strings.HasPrefix(name, ".") {
		hidden := localDeletingPrefix + rand.Text()
		if err := unix.Renameat(parentFD, name, parentFD, hidden); err != nil {
			return err
		}
		name = hidden
		// A crash must not restore a visible directory with missing files.
		if err := parent.Sync(); err != nil {
			return err
		}
	}
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	dirFD := int(dir.Fd())
	for _, e := range entries {
		if err := unix.Unlinkat(dirFD, e.Name(), 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return parent.Sync()
}

func (d *LocalDriver) Provision(ctx context.Context, v Volume) (err error) {
	size, err := imageSize(v)
	if err != nil {
		return err
	}
	parent, err := openHostDir(d.volumes, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	fd := int(parent.Fd())
	check := func(used int64) error {
		var st unix.Stat_t
		if err := unix.Fstatat(fd, v.ID, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			return ErrAlreadyExists
		} else if !errors.Is(err, unix.ENOENT) {
			return err
		}
		if limit := d.cfg.MaxTotalBytes; limit > 0 && size > limit-used {
			return ErrQuotaExceeded
		}
		return nil
	}

	name := ".create-" + rand.Text()
	var dir *os.File
	err = d.withQuota(ctx, parent, func() error {
		if err := check(d.allocated + d.pending); err != nil {
			return err
		}
		if err := unix.Mkdirat(fd, name, 0700); err != nil {
			return err
		}
		dir, err = openDirAt(parent, name, false)
		if err != nil {
			return errors.Join(err, unix.Unlinkat(fd, name, unix.AT_REMOVEDIR))
		}
		d.pending += size
		return nil
	})
	if err != nil {
		return err
	}
	defer dir.Close()
	reserved := true
	defer func() {
		if reserved {
			d.mu.Lock()
			d.pending -= size
			d.mu.Unlock()
		}
		if err != nil && name != "" {
			err = errors.Join(err, removeVolumeDir(parent, dir, name))
		}
	}()

	// Only this call can see the staged image. No quota locks during mkfs or sync.
	lock, err := openRegular(dir, "volume.lock", os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	lock.Close()
	f, err := tempFile(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := formatImage(ctx, f, size, d.cfg.SkipFormat, d.cfg.MkfsBinary); err != nil {
		return err
	}
	hash, err := walkImage(ctx, f, size, mib, nil)
	if err != nil {
		return err
	}
	if err := publishFile(dir, f, "image.ext4"); err != nil {
		return err
	}
	meta := localMeta{VolumeID: v.ID, SizeBytes: size, Filesystem: FilesystemExt4, Generation: 1, ImageSHA256: hash, UpdatedAt: time.Now().UTC()}
	if err := writeMeta(dir, "meta.json", meta); err != nil {
		return err
	}

	return d.withQuota(ctx, parent, func() error {
		d.pending -= size
		reserved = false
		if err := check(d.allocated); err != nil {
			return err
		}
		if err := unix.Renameat(fd, name, fd, v.ID); err != nil {
			return err
		}
		name = ""
		d.allocated += size
		if err := parent.Sync(); err != nil {
			// Roll back the visible name before unlocking, not in the staging cleanup.
			d.allocated -= size
			return errors.Join(err, removeVolumeDir(parent, dir, v.ID))
		}
		return nil
	})
}

func lockFile(dir *os.File, name string, nonblock bool) (*os.File, error) {
	flags, op := os.O_RDWR, unix.LOCK_EX
	if nonblock {
		flags |= os.O_CREATE
		op |= unix.LOCK_NB
	}
	f, err := openRegular(dir, name, flags)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), op); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrVolumeBusy
		}
		return nil, err
	}
	return f, nil
}

func (d *LocalDriver) locked(ctx context.Context, id string, fn func(*os.File, localMeta) error) error {
	dir, err := openHostDir(filepath.Join(d.volumes, id), false)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	lock, err := lockFile(dir, "volume.lock", false)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := finishCommit(dir); err != nil {
		return err
	}
	m, err := readMeta(dir, id)
	if err != nil {
		return err
	}
	return fn(dir, m)
}

func fenceLockName(token uint64) string { return fmt.Sprintf("active-%d.lock", token) }

func (d *LocalDriver) Stage(ctx context.Context, v Volume, token uint64, targetDir string) (*StagedVolume, error) {
	target, err := stageDir(v.ID, token, targetDir)
	if err != nil {
		return nil, err
	}
	var staged *StagedVolume
	err = d.locked(ctx, v.ID, func(dir *os.File, m localMeta) error {
		if token < m.FenceToken {
			return ErrStaleFenceToken
		}
		if v.SizeMiB != 0 && v.SizeMiB != m.SizeBytes/mib {
			return ErrCorrupt
		}
		// Hold only this epoch's lock for the lifetime of the stage. A new
		// epoch can preempt it without waiting for a paused writer to return.
		active, err := lockFile(dir, fenceLockName(token), true)
		if err != nil {
			return err
		}
		staged, err = openStage(d, target, v.ID, token, m.SizeBytes, os.O_CREATE|os.O_EXCL)
		if err != nil {
			active.Close()
			return err
		}
		staged.stage.lock = active
		image, err := openRegular(dir, "image.ext4", os.O_RDONLY)
		if err != nil {
			return err
		}
		defer image.Close()
		hash, err := cloneImage(ctx, staged.stage.file, image, m.SizeBytes)
		if err != nil {
			return err
		}
		if hash != m.ImageSHA256 {
			return ErrCorrupt
		}
		if token > m.FenceToken {
			old := m.FenceToken
			m.FenceToken, m.UpdatedAt = token, time.Now().UTC()
			if err := writeMeta(dir, "meta.json", m); err != nil {
				return err
			}
			if old > 0 {
				unix.Unlinkat(int(dir.Fd()), fenceLockName(old), 0)
			}
		}
		staged.Generation, staged.ImageSHA256 = m.Generation, hash
		return nil
	})
	if err != nil {
		if staged != nil {
			return nil, errors.Join(err, staged.Release())
		}
		target.Close()
		return nil, err
	}
	return staged, nil
}

func (d *LocalDriver) recoverStage(ctx context.Context, v Volume, a Attachment, targetDir string) (*StagedVolume, error) {
	target, err := stageDir(v.ID, a.FenceToken, targetDir)
	if err != nil {
		return nil, err
	}
	staged, err := openStage(d, target, v.ID, a.FenceToken, v.SizeMiB*mib, 0)
	if err != nil {
		target.Close()
		return nil, err
	}
	h := staged.stage
	err = d.locked(ctx, v.ID, func(dir *os.File, m localMeta) error {
		// An attaching lease may have crashed before initializing the file
		// or after a live mount. It will only be aborted, never published.
		if a.State != AttachmentStateAttaching {
			info, err := h.file.Stat()
			if err != nil {
				return err
			}
			if info.Size() != h.size || info.Size() != m.SizeBytes {
				return ErrCorrupt
			}
		}
		active, err := lockFile(dir, fenceLockName(a.FenceToken), true)
		if err != nil {
			return err
		}
		h.lock = active
		staged.Generation, staged.ImageSHA256 = m.Generation, m.ImageSHA256
		return nil
	})
	if err != nil {
		return nil, errors.Join(err, staged.Close())
	}
	return staged, nil
}

func (d *LocalDriver) SyncAndRelease(ctx context.Context, staged *StagedVolume) error {
	return staged.consume(d, func(h *workingImage) error {
		return d.locked(ctx, h.id, func(dir *os.File, m localMeta) error {
			if m.FenceToken != h.token {
				return ErrStaleFenceToken
			}
			// locked finished any durable meta.next left by a previous attempt.
			if m.Generation == h.localCommitGeneration {
				return nil
			}
			if err := h.file.Sync(); err != nil {
				return err
			}
			f, err := tempFile(dir)
			if err != nil {
				return err
			}
			defer discardTemp(dir, f)
			m.ImageSHA256, err = cloneImage(ctx, f, h.file, m.SizeBytes)
			if err != nil {
				return err
			}
			if err := publishFile(dir, f, "image.next"); err != nil {
				return err
			}
			m.Generation++
			m.UpdatedAt = time.Now().UTC()
			h.localCommitGeneration = m.Generation
			if err := writeMeta(dir, "meta.next", m); err != nil {
				return err
			}
			return finishCommit(dir)
		})
	})
}

func (d *LocalDriver) AbortStage(_ context.Context, staged *StagedVolume) error {
	return staged.Release()
}

func (d *LocalDriver) Delete(ctx context.Context, v Volume) error {
	if err := ValidateVolumeID(v.ID); err != nil {
		return err
	}
	parent, err := openHostDir(d.volumes, false)
	if err != nil {
		return err
	}
	defer parent.Close()
	return d.withQuota(ctx, parent, func() error {
		err := d.locked(ctx, v.ID, func(dir *os.File, m localMeta) error {
			if err := removeVolumeDir(parent, dir, v.ID); err != nil {
				return err
			}
			d.allocated -= m.SizeBytes
			return nil
		})
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	})
}
