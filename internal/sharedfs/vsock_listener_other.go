//go:build !linux

package sharedfs

import (
	"context"
	"syscall"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func (*Manager) ServeSandbox(context.Context, string, string, []firecracker.SharedDirMountSpec) (*Server, error) {
	return nil, syscall.ENOSYS
}
