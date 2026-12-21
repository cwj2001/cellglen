// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package envd

import (
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

var ficlone = unix.IoctlFileClone

func cloneFile(dst, src *os.File) error {
	return ficlone(int(dst.Fd()), int(src.Fd()))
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
	x, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	y, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return x.Sys().(*syscall.Stat_t).Dev == y.Sys().(*syscall.Stat_t).Dev, nil
}
