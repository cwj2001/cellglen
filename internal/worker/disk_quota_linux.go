package worker

import (
	"errors"
	"math"
	"path/filepath"

	"golang.org/x/sys/unix"
)

type diskDomainMonitor struct {
	rootFD  int
	stateFD int
	rootID  diskFSIdentity
	stateID diskFSIdentity
	sameFS  bool
}

// SupportedDiskFilesystem reports whether the node can enforce disk quotas
// on this statfs filesystem type.
func SupportedDiskFilesystem(fsType int64) bool {
	switch fsType {
	case unix.XFS_SUPER_MAGIC, unix.EXT4_SUPER_MAGIC, unix.TMPFS_MAGIC:
		return true
	}
	return false
}

func sameBackingFilesystem(a, b diskFSIdentity) bool {
	if a.Dev == b.Dev {
		return true
	}
	if a.FSType == b.FSType && (a.FSID0 != 0 || a.FSID1 != 0) && a.FSID0 == b.FSID0 && a.FSID1 == b.FSID1 {
		return true
	}
	return false
}

func inspectPinnedDir(fd int, path string) (diskFSIdentity, int64, int64, int64, int64, error) {
	var id diskFSIdentity
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return id, 0, 0, 0, 0, errors.New("cannot stat backing storage directory")
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return id, 0, 0, 0, 0, errors.New("backing storage root must be a directory")
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return id, 0, 0, 0, 0, errors.New("cannot statfs backing storage directory")
	}
	fsType := int64(fs.Type)
	if !SupportedDiskFilesystem(fsType) {
		return id, 0, 0, 0, 0, errors.New("unsupported backing filesystem for physical disk/inode quota")
	}
	unit := fs.Frsize
	if unit <= 0 {
		unit = fs.Bsize
	}
	if unit <= 0 || fs.Blocks == 0 || fs.Bavail > fs.Blocks || fs.Files == 0 || fs.Ffree > fs.Files {
		return id, 0, 0, 0, 0, errors.New("backing filesystem lacks finite byte or inode accounting")
	}
	if fs.Blocks > uint64(math.MaxInt64)/uint64(unit) || fs.Files > math.MaxInt64 || fs.Ffree > math.MaxInt64 {
		return id, 0, 0, 0, 0, errors.New("backing filesystem byte or inode counters overflow int64")
	}
	id = diskFSIdentity{
		Path:   path,
		Dev:    uint64(st.Dev),
		Ino:    uint64(st.Ino),
		FSID0:  fs.Fsid.Val[0],
		FSID1:  fs.Fsid.Val[1],
		FSType: fsType,
	}
	return id, int64(fs.Blocks * uint64(unit)), int64(fs.Bavail * uint64(unit)), int64(fs.Files), int64(fs.Ffree), nil
}

func openPinnedDir(path string) (int, diskFSIdentity, int64, int64, int64, int64, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, diskFSIdentity{}, 0, 0, 0, 0, errors.New("storage path must be canonical absolute")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, diskFSIdentity{}, 0, 0, 0, 0, errors.New("cannot open backing storage directory without following symlinks")
	}
	id, totalB, availB, totalI, freeI, err := inspectPinnedDir(fd, path)
	if err != nil {
		unix.Close(fd)
		return -1, diskFSIdentity{}, 0, 0, 0, 0, err
	}
	return fd, id, totalB, availB, totalI, freeI, nil
}

func openDiskDomainMonitor(rootPath, statePath string) (*diskDomainMonitor, diskFrame, error) {
	rootFD, rootID, totalB, availB, totalI, freeI, err := openPinnedDir(rootPath)
	if err != nil {
		return nil, diskFrame{}, err
	}
	stateFD, stateID, stateTotalB, stateAvailB, stateTotalI, stateFreeI, err := openPinnedDir(statePath)
	if err != nil {
		unix.Close(rootFD)
		return nil, diskFrame{}, err
	}
	same := sameBackingFilesystem(rootID, stateID)
	m := &diskDomainMonitor{
		rootFD:  rootFD,
		stateFD: stateFD,
		rootID:  rootID,
		stateID: stateID,
		sameFS:  same,
	}
	frame := diskFrame{
		observed:         true,
		totalBytes:       totalB,
		availBytes:       availB,
		totalInodes:      totalI,
		freeInodes:       freeI,
		sameFS:           same,
		stateTotalBytes:  stateTotalB,
		stateAvailBytes:  stateAvailB,
		stateTotalInodes: stateTotalI,
		stateFreeInodes:  stateFreeI,
	}
	return m, frame, nil
}

func verifyPathUnchanged(expected diskFSIdentity) error {
	var st unix.Stat_t
	if err := unix.Lstat(expected.Path, &st); err != nil {
		return errors.New("backing storage path unavailable")
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(st.Dev) != expected.Dev || uint64(st.Ino) != expected.Ino {
		return errors.New("backing storage directory or mount replaced")
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(expected.Path, &fs); err != nil {
		return errors.New("backing storage statfs unavailable")
	}
	if fs.Fsid.Val[0] != expected.FSID0 || fs.Fsid.Val[1] != expected.FSID1 || int64(fs.Type) != expected.FSType {
		return errors.New("backing storage filesystem epoch replaced")
	}
	return nil
}

func (m *diskDomainMonitor) sample() (diskFrame, error) {
	if err := verifyPathUnchanged(m.rootID); err != nil {
		return diskFrame{}, err
	}
	if err := verifyPathUnchanged(m.stateID); err != nil {
		return diskFrame{}, err
	}
	rootID, totalB, availB, totalI, freeI, err := inspectPinnedDir(m.rootFD, m.rootID.Path)
	if err != nil || rootID != m.rootID {
		return diskFrame{}, errors.New("backing storage root identity changed")
	}
	stateID, stateTotalB, stateAvailB, stateTotalI, stateFreeI, err := inspectPinnedDir(m.stateFD, m.stateID.Path)
	if err != nil || stateID != m.stateID {
		return diskFrame{}, errors.New("state directory storage identity changed")
	}
	return diskFrame{
		observed:         true,
		totalBytes:       totalB,
		availBytes:       availB,
		totalInodes:      totalI,
		freeInodes:       freeI,
		sameFS:           m.sameFS,
		stateTotalBytes:  stateTotalB,
		stateAvailBytes:  stateAvailB,
		stateTotalInodes: stateTotalI,
		stateFreeInodes:  stateFreeI,
	}, nil
}

// AllocatedFileBytes returns the actually allocated physical bytes (st_blocks *
// 512, capped to logical st_size) of a non-symlink regular file. Sparse holes
// do not consume statfs.Bavail and must never be credited as consumed.
func AllocatedFileBytes(path string) int64 {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return 0
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size <= 0 || st.Blocks <= 0 {
		return 0
	}
	allocated := st.Size
	if st.Blocks <= math.MaxInt64/512 {
		if blocksBytes := st.Blocks * 512; blocksBytes < allocated {
			allocated = blocksBytes
		}
	}
	return allocated
}

func (m *diskDomainMonitor) matchesRoot(path string) error {
	fd, id, _, _, _, _, err := openPinnedDir(path)
	if err != nil {
		return err
	}
	unix.Close(fd)
	if !sameBackingFilesystem(m.rootID, id) {
		return errors.New("storage path is not on the backing filesystem protected by nodeResources.disk.root")
	}
	return nil
}

func (m *diskDomainMonitor) close() error {
	var err error
	if m.rootFD >= 0 {
		err = errors.Join(err, unix.Close(m.rootFD))
		m.rootFD = -1
	}
	if m.stateFD >= 0 {
		err = errors.Join(err, unix.Close(m.stateFD))
		m.stateFD = -1
	}
	return err
}
