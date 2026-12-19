package templatebuild

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func bundleFDPath(fd uintptr) string { return fmt.Sprintf("/proc/self/fd/%d", fd) }

// Walk held directories rather than validating a path and reopening it by
// name. No filesystem operation is redirected by a parent symlink.
func openBundleDirectory(path string, create bool, trusted func(int) bool) (*os.File, error) {
	if path == "" {
		return nil, os.ErrInvalid
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	current, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	if trusted != nil && !trusted(int(current.Fd())) {
		current.Close()
		return nil, os.ErrPermission
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			continue
		}
		next, err := openBundleDirectoryAt(current, part, create)
		current.Close()
		if err != nil {
			return nil, err
		}
		if trusted != nil && !trusted(int(next.Fd())) {
			next.Close()
			return nil, os.ErrPermission
		}
		current = next
	}
	return current, nil
}

func openBundleDirectoryAt(parent *os.File, name string, create bool) (*os.File, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat(int(parent.Fd()), name, flags, 0)
	if err == unix.ENOENT && create {
		err = unix.Mkdirat(int(parent.Fd()), name, 0700)
		if err == nil {
			if err := parent.Sync(); err != nil {
				return nil, err
			}
		} else if err != unix.EEXIST {
			return nil, err
		}
		fd, err = unix.Openat(int(parent.Fd()), name, flags, 0)
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func openBundleRegularPath(path string) (*os.File, error) {
	dir, err := openBundleDirectory(filepath.Dir(path), false, nil)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return openBundleRegularAt(int(dir.Fd()), filepath.Base(path))
}

func openBundleRegularAt(dir int, name string) (*os.File, error) {
	// O_PATH selects the inode without opening a FIFO or device. Only an
	// inspected regular, single-link inode is then opened for reading.
	fd, err := unix.Openat(dir, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		return nil, fmt.Errorf("%q is not a single-link regular file", name)
	}
	readFD, err := unix.Open(bundleFDPath(uintptr(fd)), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(readFD), name), nil
}

func createBundleFileAt(dir int, name string) (*os.File, error) {
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}
