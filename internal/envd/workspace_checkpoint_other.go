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

func chownLike(path string, info fs.FileInfo) error { return nil }
func sameDevice(a, b string) (bool, error)          { return true, nil }
func exchangeCheckpointDirs(a, b string) error      { return errors.ErrUnsupported }
