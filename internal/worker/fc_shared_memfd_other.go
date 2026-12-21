//go:build !linux

package worker

import (
	"context"
	"os"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func (f *Firecracker) captureSharedMemfdHibernation(context.Context, string, string, fcHibernationSource, fcVMOrigin) (*fcHibernationMetadata, error) {
	_, err := firecracker.ResolveSharedMemfd(os.Getenv(firecracker.SharedMemfdEnv), nil)
	return nil, err
}
