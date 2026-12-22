// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package envd

import (
	"context"
	"io"
	"syscall"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func mountSharedFS(context.Context, firecracker.SharedDirMountSpec) (io.Closer, error) {
	return nil, syscall.ENOSYS
}
