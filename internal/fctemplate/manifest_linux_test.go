package fctemplate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestCopyArtifactSparseDenseMemory(t *testing.T) {
	const size = 16 * MiB
	const page = 4 << 10
	for _, allZero := range []bool{false, true} {
		name := "mixed"
		if allZero {
			name = "all zero"
		}
		t.Run(name, func(t *testing.T) {
			src := filepath.Join(t.TempDir(), "snapshot.mem")
			data := make([]byte, size)
			if !allZero {
				for i, off := range []int64{0, page, size/2 - page, size / 2, size - page} {
					data[off+page-1] = byte(i + 1)
				}
			}
			// Write every byte, just as CreateSnapshot does, not a sparse fixture.
			if err := os.WriteFile(src, data, 0600); err != nil {
				t.Fatal(err)
			}
			dst := checkSparseCopy(t, src, firecracker.RestoreInputMode)
			var st unix.Stat_t
			if err := unix.Stat(dst, &st); err != nil {
				t.Fatal(err)
			}
			if st.Size != size || st.Blocks*512 >= st.Size/4 || allZero && st.Blocks != 0 {
				t.Fatalf("size=%d allocated=%d (all zero=%t)", st.Size, st.Blocks*512, allZero)
			}
			f, err := os.Open(dst)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			start, end, err := nextDataRange(f, 0, size)
			if allZero {
				if err != nil || start != size || end != size {
					t.Fatalf("expected a single hole, got [%d,%d), %v", start, end, err)
				}
				return
			}
			if err != nil || start != 0 || end < 2*page || end >= size/2-page {
				t.Fatalf("expected a hole after the first pages, got [%d,%d), %v", start, end, err)
			}
			next, _, err := nextDataRange(f, end, size)
			if err != nil || next <= end || next > size/2-page {
				t.Fatalf("missing hole before middle pages: end=%d next=%d err=%v", end, next, err)
			}
		})
	}
}

// Schedule the interruption after the destination has been sized, so the
// source descriptor and its initial stamp are already pinned.
type interruptCopy struct {
	context.Context
	dst  string
	once func()
}

func (c *interruptCopy) Err() error {
	if c.once != nil {
		if info, err := os.Stat(c.dst); err == nil && info.Size() > 0 {
			c.once()
			c.once = nil
		}
	}
	return c.Context.Err()
}

func TestCopyArtifactSparseInterrupted(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"cancel", context.Canceled},
		{"rewrite source", ErrArtifactsChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "source"), filepath.Join(dir, "snapshot.mem")
			if err := os.WriteFile(src, []byte("before"), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			interrupt := &interruptCopy{Context: ctx, dst: dst, once: func() {
				if tc.want == context.Canceled {
					cancel()
				} else if err := os.WriteFile(src, []byte("change"), 0600); err != nil {
					t.Fatal(err)
				}
			}}
			if _, _, err := copyArtifactSparse(interrupt, src, dst, 0444); !errors.Is(err, tc.want) {
				t.Fatalf("copy: %v, want %v", err, tc.want)
			}
			if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("partial destination left behind: %v", err)
			}
		})
	}
}

func TestCopyArtifactsRetryAfterFailure(t *testing.T) {
	src, meta := templateArtifacts(t)
	out := t.TempDir()
	state := filepath.Join(src, "snapshot.state")
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if _, err := meta.copyArtifacts(t.Context(), out, src, src); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("copy with missing state: %v", err)
	}
	if err := os.WriteFile(state, []byte{2}, 0600); err != nil {
		t.Fatal(err)
	}
	measured, err := meta.copyArtifacts(t.Context(), out, src, src)
	if err != nil {
		t.Fatal(err)
	}
	if err := measured.publish(t.Context(), BuildOptions{Out: out}); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(out); err != nil || got != measured.Manifest {
		t.Fatalf("published manifest = %+v, %v, want %+v", got, err, measured.Manifest)
	}
}

func TestCopiedTemplateStamps(t *testing.T) {
	src, meta := templateArtifacts(t)
	out := t.TempDir()
	measured, err := meta.copyArtifacts(t.Context(), out, src, src)
	if err != nil {
		t.Fatal(err)
	}
	if !measured.ArtifactsUnchanged(out) {
		t.Fatal("fresh copy should not require rehashing")
	}
	state := filepath.Join(out, "snapshot.state")
	info, err := os.Stat(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte{3}, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(state, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if measured.ArtifactsUnchanged(out) {
		t.Fatal("reused a stamp after a same-size rewrite with restored mtime")
	}
	if err := measured.publish(t.Context(), BuildOptions{Out: out}); !errors.Is(err, ErrArtifactsChanged) {
		t.Fatalf("published rewritten snapshot: %v", err)
	}
}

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
			n, err := hashArtifact(t.Context(), h, r, int64(len(data)), nil)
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
			if _, err := hashArtifact(t.Context(), sha256.New(), r, int64(len(data)), nil); err == nil {
				t.Fatal("accepted invalid extent")
			}
		})
	}
	r := &extentReader{data: bytes.NewReader(data[:8]), seeks: []seekResult{{0, nil}, {9, nil}}}
	if _, err := hashArtifact(t.Context(), sha256.New(), r, int64(len(data)), nil); !errors.Is(err, io.EOF) {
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
	n, err := hashArtifact(ctx, cancelHash{sha256.New(), cancel}, r, 3*MiB, nil)
	if !errors.Is(err, context.Canceled) || n == 0 || n >= 3*MiB || r.read != 0 {
		t.Fatalf("canceled hole: logical=%d read=%d err=%v", n, r.read, err)
	}
}
