package observability

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// openTelemetryDir pins a private output directory. Resolve (and, for the
// outbox, create) one component at a time under the already checked parent.
func openTelemetryDir(path string, create bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("telemetry requires a canonical absolute directory path")
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, err
	}
	uid := uint32(os.Geteuid())
	var st unix.Stat_t
	for component := range strings.SplitSeq(path[1:], "/") {
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 && st.Uid != uid || st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0 {
			unix.Close(fd)
			return nil, errors.New("telemetry requires trusted ancestor directory ownership and permissions")
		}
		next, err := unix.Openat(fd, component, flags, 0)
		if create && errors.Is(err, unix.ENOENT) {
			if err = unix.Mkdirat(fd, component, 0o700); err == nil || errors.Is(err, unix.EEXIST) {
				next, err = unix.Openat(fd, component, flags, 0)
			}
		}
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	if unix.Fstat(fd, &st) != nil || st.Mode&0o777 != 0o700 || st.Uid != uid {
		unix.Close(fd)
		return nil, errors.New("telemetry requires an owned private directory with mode 0700")
	}
	return os.NewFile(uintptr(fd), path), nil
}
