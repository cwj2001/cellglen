//go:build !linux

package worker

import (
	"context"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func (f *Firecracker) HasLiveSharedMemfd(string) bool { return false }

func (f *Firecracker) invalidateSharedMemfdOrigin(string) {}

func (f *Firecracker) closeSharedMemfd(string) error { return nil }

func (f *Firecracker) resolveSharedMemfdMode(context.Context) (bool, error) {
	return firecracker.ResolveSharedMemfd(f.w.config.sharedMemfdSetting(), nil)
}

func (f *Firecracker) captureSharedMemfdHibernation(ctx context.Context, _ string, _ string, _ fcHibernationSource, _ fcVMOrigin) (*fcHibernationMetadata, error) {
	_, err := f.resolveSharedMemfdMode(ctx)
	return nil, err
}
