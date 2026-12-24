// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package envd

import (
	"errors"
	"io/fs"
	"os"
)

var ficlone = func(dst, src int) error { return errors.ErrUnsupported }

func cloneFile(dst, src *os.File) error {
	return ficlone(int(dst.Fd()), int(src.Fd()))
}

func requireCheckpointDir(string, fs.FileMode) error { return errors.ErrUnsupported }
func chownLike(path string, info fs.FileInfo) error  { return nil }
func sameDevice(a, b string) (bool, error)           { return true, nil }
func exchangeCheckpointDirs(a, b string) error       { return errors.ErrUnsupported }
func checkpointMounts() ([]string, error)            { return nil, errors.ErrUnsupported }
func checkpointFreeBytes(string) (int64, error)      { return 0, errors.ErrUnsupported }
func openCheckpointSource(root *os.Root, path string) (*os.File, error) {
	return root.Open(path)
}
func checkpointUsageXattr(string) (checkpointCopyUsage, bool, error) {
	return checkpointCopyUsage{}, false, nil
}
func setCheckpointUsage(string, checkpointCopyUsage) error { return nil }
