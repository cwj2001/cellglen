package fctemplate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

func TestArtifactStampWithFutureCTimeDoesNotMatch(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "artifact-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("artifact"); err != nil {
		t.Fatal(err)
	}
	stamp, err := statArtifact(f)
	if err != nil {
		t.Fatal(err)
	}
	if !stamp.matches(f.Name()) {
		t.Fatal("stamp should match the unchanged artifact before settling")
	}
	// synctest's clock is in the past, while fstat uses the filesystem clock.
	synctest.Test(t, func(t *testing.T) {
		if !time.Unix(stamp.ctime.Unix()).After(time.Now()) {
			t.Fatal("expected the artifact ctime to be in the future")
		}
		if err := stamp.settle(t.Context()); err != nil {
			t.Fatalf("settling a future ctime: %v", err)
		}
		if !stamp.unsettled || stamp.matches(f.Name()) {
			t.Fatal("future ctime should leave an unsettled, non-matching stamp")
		}
	})
}

type seekResult struct {
	offset int64
	err    error
}

// Supply deterministic extents even on filesystems that report every file as
// dense. Count real reads separately from the logical bytes fed to SHA-256.
type extentReader struct {
	data  *bytes.Reader
	seeks []seekResult
	read  int
}

func (r *extentReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.data.ReadAt(p, off)
	r.read += n
	return n, err
}

func (r *extentReader) Seek(int64, int) (int64, error) {
	if len(r.seeks) == 0 {
		return -1, errors.New("unexpected seek")
	}
	s := r.seeks[0]
	r.seeks = r.seeks[1:]
	if s.err != nil {
		return -1, &os.PathError{Op: "seek", Err: s.err}
	}
	return s.offset, nil
}

func TestHashArtifactExtentAccounting(t *testing.T) {
	data := []byte("\x00\x00abc\x00\x00d\x00")
	sum := sha256.Sum256(data)
	for _, tc := range []struct {
		name  string
		seeks []seekResult
		read  int
	}{
		{"trailing ENXIO", []seekResult{{2, nil}, {5, nil}, {7, nil}, {8, nil}, {-1, unix.ENXIO}}, 4},
		{"implicit EOF hole", []seekResult{{0, nil}, {9, nil}}, 9},
		{"unsupported data", []seekResult{{-1, unix.EINVAL}}, 9},
		{"unsupported hole after prefix", []seekResult{{2, nil}, {5, nil}, {7, nil}, {-1, unix.EOPNOTSUPP}}, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &extentReader{data: bytes.NewReader(data), seeks: tc.seeks}
			h := sha256.New()
			n, err := hashArtifact(t.Context(), h, r, int64(len(data)))
			if err != nil || n != int64(len(data)) || !bytes.Equal(h.Sum(nil), sum[:]) || r.read != tc.read {
				t.Fatalf("logical=%d read=%d digest=%x err=%v, want %d %d %x", n, r.read, h.Sum(nil), err, len(data), tc.read, sum)
			}
		})
	}
	for name, seeks := range map[string][]seekResult{
		"non-advancing": {{2, nil}, {2, nil}},
		"past EOF":      {{0, nil}, {10, nil}},
		"backwards":     {{2, nil}, {5, nil}, {4, nil}, {9, nil}},
		"ENXIO on hole": {{2, nil}, {-1, unix.ENXIO}},
	} {
		t.Run(name, func(t *testing.T) {
			r := &extentReader{data: bytes.NewReader(data), seeks: seeks}
			if _, err := hashArtifact(t.Context(), sha256.New(), r, int64(len(data))); err == nil {
				t.Fatal("accepted invalid extent")
			}
		})
	}
	r := &extentReader{data: bytes.NewReader(data[:8]), seeks: []seekResult{{0, nil}, {9, nil}}}
	if _, err := hashArtifact(t.Context(), sha256.New(), r, int64(len(data))); !errors.Is(err, io.EOF) {
		t.Fatalf("short data extent: %v", err)
	}
}

type cancelHash struct {
	hash.Hash
	cancel context.CancelFunc
}

func (h cancelHash) Write(p []byte) (int, error) {
	n, err := h.Hash.Write(p)
	h.cancel()
	return n, err
}

func TestHashArtifactCancellationDuringHole(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := &extentReader{data: bytes.NewReader(nil), seeks: []seekResult{{-1, unix.ENXIO}}}
	n, err := hashArtifact(ctx, cancelHash{sha256.New(), cancel}, r, 3*MiB)
	if !errors.Is(err, context.Canceled) || n == 0 || n >= 3*MiB || r.read != 0 {
		t.Fatalf("canceled hole: logical=%d read=%d err=%v", n, r.read, err)
	}
}
