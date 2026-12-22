//go:build !linux

package firecracker

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
)

const SharedMemfdEnv = "CELLGLEN_FC_SHARED_MEMFD"

func ProbeFirecrackerVersion(context.Context, string) (string, error) {
	return "", errors.ErrUnsupported
}

func ResolveSharedMemfd(raw string, _ func() (string, error)) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "off", "auto":
		return false, nil
	default:
		return false, errors.ErrUnsupported
	}
}

func ResolveSharedMemfdWithSafety(raw string, probe func() (string, error), _ func() error) (bool, error) {
	return ResolveSharedMemfd(raw, probe)
}

func CheckSharedMemfdHostTHPSafety() error { return errors.ErrUnsupported }

func ValidateSharedMemfd(*os.File, int64) error { return errors.ErrUnsupported }

func StreamDirtyRangesFromMemfd(io.ReaderAt, []byte, int, func(int64, []byte) error) error {
	return errors.ErrUnsupported
}

// CreateSealedMemfd is unsupported outside Linux.
func CreateSealedMemfd(name string, sizeBytes int64) (*os.File, error) {
	return nil, errors.ErrUnsupported
}
