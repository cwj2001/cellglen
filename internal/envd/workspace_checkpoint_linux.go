// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package envd

import (
	"bufio"
	"errors"
	"io/fs"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var ficlone = unix.IoctlFileClone

func cloneFile(dst, src *os.File) error {
	return ficlone(int(dst.Fd()), int(src.Fd()))
}

func requireCheckpointDir(path string, forbidden fs.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&forbidden != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return fs.ErrPermission
	}
	return nil
}

func chownLike(path string, info fs.FileInfo) error {
	if os.Geteuid() != 0 {
		return nil
	}
	st := info.Sys().(*syscall.Stat_t)
	return os.Lchown(path, int(st.Uid), int(st.Gid))
}

func exchangeCheckpointDirs(a, b string) error {
	return unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE)
}

func sameDevice(a, b string) (bool, error) {
	// Bind mounts on the same device can still produce EXDEV on rename.
	var x, y unix.Statx_t
	for _, entry := range []struct {
		path string
		st   *unix.Statx_t
	}{{a, &x}, {b, &y}} {
		if err := unix.Statx(unix.AT_FDCWD, entry.path, 0, unix.STATX_MNT_ID, entry.st); err != nil {
			return false, err
		}
		if entry.st.Mask&unix.STATX_MNT_ID == 0 {
			return false, errors.ErrUnsupported
		}
	}
	return x.Mnt_id == y.Mnt_id, nil
}

var openCheckpointMountInfo = func() (*os.File, error) { return os.Open("/proc/self/mountinfo") }

func checkpointMounts() ([]string, error) {
	f, err := openCheckpointMountInfo()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var mounts []string
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 10 {
			return nil, errors.New("invalid mountinfo record")
		}
		mounts = append(mounts, unescape.Replace(fields[4]))
	}
	return mounts, s.Err()
}

func openCheckpointSource(root *os.Root, path string) (*os.File, error) {
	return root.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
}

const checkpointUsageAttr = "user.cellglen.checkpoint-copy-bytes"

var setCheckpointXattr = unix.Setxattr

func checkpointUsageXattr(path string) (checkpointCopyUsage, bool, error) {
	var buf [32]byte
	n, err := unix.Getxattr(path, checkpointUsageAttr, buf[:])
	if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.ERANGE) {
		return checkpointCopyUsage{}, false, nil
	}
	if err != nil {
		return checkpointCopyUsage{}, false, err
	}
	if n == 1 && buf[0] == 'r' {
		return checkpointCopyUsage{CopyMode: checkpointModeReflink}, true, nil
	}
	if n > 1 && buf[0] == 'f' {
		n, err := strconv.ParseInt(string(buf[1:n]), 10, 64)
		if err == nil && n >= 0 {
			return checkpointCopyUsage{checkpointModeFullCopy, n}, true, nil
		}
	}
	return checkpointCopyUsage{}, false, nil
}

func setCheckpointUsage(path string, stats checkpointCopyUsage) error {
	var data [32]byte
	buf := append(data[:0], 'r')
	if stats.CopyMode == checkpointModeFullCopy {
		buf[0] = 'f'
		buf = strconv.AppendInt(buf, stats.ApproxBytesUsed, 10)
	}
	err := setCheckpointXattr(path, checkpointUsageAttr, buf, 0)
	if errors.Is(err, unix.ENOTSUP) {
		return nil // List and budget accounting conservatively charge the tree.
	}
	return err
}

var statCheckpointFS = unix.Statfs

func checkpointFreeBytes(path string) (int64, error) {
	var st unix.Statfs_t
	if err := statCheckpointFS(path, &st); err != nil {
		return 0, err
	}
	blockSize := uint64(st.Bsize)
	// Reserve 1/16 of the filesystem, capped at 64 MiB. In particular, a
	// small separately mounted state directory still has usable space.
	headroom := min(st.Blocks/16, uint64(checkpointFreeSpaceHeadroom)/blockSize)
	usable := st.Bavail - min(st.Bavail, headroom)
	return int64(min(usable, uint64(math.MaxInt64)/blockSize) * blockSize), nil
}
