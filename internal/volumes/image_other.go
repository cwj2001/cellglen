//go:build !linux

package volumes

import "io"

func nextImageExtent(_ io.Seeker, off, size int64) (int64, int64, error) {
	return off, size, nil
}
