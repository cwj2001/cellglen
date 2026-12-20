//go:build !linux

package firecracker

import (
	"errors"
	"os"
)

// CreateSealedMemfd is unsupported outside Linux.
func CreateSealedMemfd(name string, sizeBytes int64) (*os.File, error) {
	return nil, errors.ErrUnsupported
}
