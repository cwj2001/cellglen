package volumes

import (
	"bytes"
	"os"
	"testing"
	"testing/synctest"

	"golang.org/x/sys/unix"
)

type measuredImage struct {
	*os.File
	unsupported int
	read        int
}

func (f *measuredImage) ReadAt(p []byte, off int64) (int, error) {
	n, err := f.File.ReadAt(p, off)
	f.read += n
	return n, err
}

func (f *measuredImage) Seek(off int64, whence int) (int64, error) {
	if whence == f.unsupported {
		if whence == unix.SEEK_DATA {
			return -1, unix.EINVAL
		}
		return -1, unix.EOPNOTSUPP
	}
	return f.File.Seek(off, whence)
}

func TestSparsePublicationMatchesSequential(t *testing.T) {
	// Freeze CreatedAt too, so the entire serialized manifest must match.
	synctest.Test(t, func(t *testing.T) {
		const chunk = 3 * 4096
		const size = 9*chunk + 127
		f, err := os.CreateTemp(t.TempDir(), "image")
		requireOK(t, err)
		defer f.Close()
		requireOK(t, f.Truncate(size))
		// An interior extent, a write spanning a chunk boundary, then a
		// trailing hole ending in a partial block. Repeat with data at EOF.
		for _, off := range []int64{chunk + 4097, 5*chunk - 2} {
			_, err = f.WriteAt([]byte("data"), off)
			requireOK(t, err)
		}
		d := objectForTest(t, NewMemoryObjectClient())
		m := VolumeManifest{Version: 1, VolumeID: "sparse", Generation: 1, SizeBytes: size, ChunkSize: chunk}
		for _, tail := range []bool{false, true} {
			if tail {
				_, err = f.WriteAt([]byte{1}, size-1)
				requireOK(t, err)
			}
			requireOK(t, f.Sync())
			logical, err := os.ReadFile(f.Name())
			requireOK(t, err)
			first, seekErr := f.Seek(0, unix.SEEK_DATA)
			var want *objectPublication
			for _, unsupported := range []int{unix.SEEK_DATA, unix.SEEK_HOLE, 0} {
				image := &measuredImage{File: f, unsupported: unsupported}
				got, err := d.preparePublication(t.Context(), image, m, nil)
				requireOK(t, err)
				if unsupported != 0 && image.read != size {
					t.Fatalf("unsupported seek %d: read %d of %d bytes", unsupported, image.read, size)
				}
				if unsupported == 0 && seekErr == nil && first >= chunk && image.read > size-chunk {
					t.Fatalf("read the leading hole: %d bytes", image.read)
				}
				if want == nil {
					want = got
				}
				if got.head.ImageSHA256 != shaHex(logical) || got.head != want.head || !bytes.Equal(got.manifest, want.manifest) {
					t.Fatalf("tail=%t unsupported=%d: manifest or hash differs from sequential scan", tail, unsupported)
				}
			}
		}
	})
}
