package checkpointstore

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// OpenStagingRoot pins an existing private directory without following links
// in any component. A missing root is not evidence of an empty staging area.
func OpenStagingRoot(path string) (*os.File, error) {
	return openPath(path, true)
}

func stagingName(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name && !filepath.IsAbs(name)
}

// OpenStagingDir opens one private child of a pinned parent. Only ENOENT
// distinguishes an absent child from an inaccessible or substituted one.
func OpenStagingDir(parent *os.File, name string) (*os.File, error) {
	if !stagingName(name) {
		return nil, ErrPrivatePath
	}
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_DIRECTORY | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), name)
	if !privateFile(dir, true) {
		dir.Close()
		return nil, ErrPrivatePath
	}
	return dir, nil
}

// StagingEntryAbsent never follows the last component, even a dangling link.
func StagingEntryAbsent(parent *os.File, name string) bool {
	var st unix.Stat_t
	return stagingName(name) && errors.Is(unix.Fstatat(int(parent.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT)
}

// RemoveStagingDir consumes an exclusively owned scratch tree, not a directory
// that can contain published artifacts. Stay on the pinned filesystem and
// refuse unexpected links, devices and foreign ownership.
func RemoveStagingDir(parent, dir *os.File) error {
	if !stagingName(dir.Name()) {
		return ErrPrivatePath
	}
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		var st unix.Stat_t
		fd := int(dir.Fd())
		if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || int(st.Uid) != os.Geteuid() {
			return ErrPrivatePath
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFREG:
			if st.Nlink != 1 || unix.Unlinkat(fd, name, 0) != nil {
				return ErrPrivatePath
			}
		case unix.S_IFDIR:
			child, err := OpenStagingDir(dir, name)
			if err != nil {
				return err
			}
			err = RemoveStagingDir(dir, child)
			child.Close()
			if err != nil {
				return err
			}
		default:
			return ErrPrivatePath
		}
	}
	if err := unlinkHeld(parent, dir.Name(), dir, unix.AT_REMOVEDIR); err != nil {
		return err
	}
	if !StagingEntryAbsent(parent, dir.Name()) {
		return ErrPrivatePath
	}
	return parent.Sync()
}
