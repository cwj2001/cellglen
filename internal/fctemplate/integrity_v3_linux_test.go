package fctemplate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestVerifyStreamV3ReplacesPopulatedFile(t *testing.T) {
	dir, meta := templateArtifacts(t)
	meta.Schema = SchemaV3
	data := make([]byte, 2*MiB+17)
	data[MiB+1] = 42
	requireV3(t, os.WriteFile(filepath.Join(dir, "snapshot.mem"), data, 0600))
	m, err := meta.Measure(dir)
	requireV3(t, err)
	dst, err := os.CreateTemp(t.TempDir(), "snapshot-*")
	requireV3(t, err)
	defer dst.Close()
	_, err = dst.Write(bytes.Repeat([]byte{0xff}, len(data)))
	requireV3(t, err)
	requireV3(t, VerifyStreamV3(t.Context(), bytes.NewReader(data), dst, m.SnapshotMemBytes, m.SnapshotMemSHA256))
	got, err := os.ReadFile(dst.Name())
	requireV3(t, err)
	if !bytes.Equal(got, data) {
		t.Fatal("stale bytes survived in a restored hole")
	}
	var st unix.Stat_t
	requireV3(t, unix.Fstat(int(dst.Fd()), &st))
	if st.Blocks*512 >= st.Size/2 {
		t.Fatalf("restored file not sparse: allocated=%d size=%d", st.Blocks*512, st.Size)
	}
}

func TestV3SparseCaptureAndTamper(t *testing.T) {
	for _, tc := range []struct {
		name           string
		size           int64
		dense, allZero bool
	}{
		{"dense", 64 * MiB, true, false},
		{"all zero", 64 * MiB, true, true},
		{"sparse", 256 * MiB, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, meta := templateArtifacts(t)
			meta.Schema = SchemaV3
			f, err := os.Create(filepath.Join(src, "snapshot.mem"))
			requireV3(t, err)
			requireV3(t, f.Truncate(tc.size))
			if tc.dense {
				for off := int64(0); off < tc.size; off += MiB {
					_, err := f.WriteAt(zeroBlock[:], off)
					requireV3(t, err)
				}
			}
			const first = 2*ChunkSizeV3 + 7
			if !tc.allZero {
				for _, off := range []int64{first, first + 8192, tc.size/2 - 1, tc.size / 2, tc.size/2 + 4096} {
					_, err := f.WriteAt([]byte{42}, off)
					requireV3(t, err)
				}
			}
			requireV3(t, f.Close())
			out := t.TempDir()
			made, err := meta.copyArtifacts(t.Context(), out, src, src)
			requireV3(t, err)
			requireV3(t, made.publish(t.Context(), BuildOptions{Out: out}))
			m, err := Read(out)
			requireV3(t, err)
			requireV3(t, m.ValidateArtifactsContext(t.Context(), out))
			// The dense source materializes every gap in the sparse output.
			requireV3(t, m.ValidateArtifactsContext(t.Context(), src))
			remeasured, err := m.Measure(out)
			requireV3(t, err)
			if remeasured != m || m != made.Manifest || (m.SnapshotMemChunks == "") != tc.allZero {
				t.Fatal("allocation-dependent or incomplete stripe table")
			}
			mem := filepath.Join(out, "snapshot.mem")
			var st unix.Stat_t
			requireV3(t, unix.Stat(mem, &st))
			if st.Size != tc.size || st.Blocks*512 >= tc.size/16 || tc.allZero && st.Blocks != 0 {
				t.Fatalf("logical=%d allocated=%d", st.Size, st.Blocks*512)
			}
			requireV3(t, os.Chmod(mem, 0600))
			file, err := os.OpenFile(mem, os.O_RDWR, 0)
			requireV3(t, err)
			defer file.Close()
			for _, off := range []int64{0, first, first + 4096, tc.size / 4, tc.size - 1} {
				var original [1]byte
				_, err := file.ReadAt(original[:], off)
				requireV3(t, err)
				_, err = file.WriteAt([]byte{original[0] ^ 1}, off)
				requireV3(t, err)
				if err := m.ValidateArtifacts(out); !errors.Is(err, errMismatchV3) {
					t.Fatalf("modified byte at %d: %v", off, err)
				}
				_, err = file.WriteAt(original[:], off)
				requireV3(t, err)
			}
			requireV3(t, m.ValidateArtifacts(out))
			if !tc.allZero {
				requireV3(t, file.Truncate(0))
				requireV3(t, file.Truncate(tc.size))
				if err := m.ValidateArtifacts(out); !errors.Is(err, errMismatchV3) {
					t.Fatalf("erased all nonempty stripes: %v", err)
				}
			}
		})
	}
}

func TestV3ExtentFallback(t *testing.T) {
	data := make([]byte, 8195)
	data[3], data[8194] = 'a', 'b'
	measure := func(seeks ...seekResult) (string, error) {
		r := &extentReader{data: bytes.NewReader(data), seeks: seeks}
		return measureChunksV3(t.Context(), r, int64(len(data)), nil)
	}
	table, err := measure(seekResult{-1, unix.EINVAL})
	requireV3(t, err)
	if len(table) != recordCharsV3 {
		t.Fatalf("missing fallback data: %q", table)
	}
	for _, seeks := range [][]seekResult{
		{{3, nil}, {4, nil}, {8194, nil}, {8195, nil}},
		{{3, nil}, {4, nil}, {8194, nil}, {-1, unix.EOPNOTSUPP}},
	} {
		got, err := measure(seeks...)
		requireV3(t, err)
		if got != table {
			t.Fatal("unaligned extents or fallback changed the sparse digest")
		}
	}
	if _, err := measure(seekResult{0, nil}, seekResult{-1, unix.ENXIO}); err == nil {
		t.Fatal("ignored failure to locate the end of allocated data")
	}
}

func TestV3InterruptedCapture(t *testing.T) {
	for _, want := range []error{context.Canceled, ErrArtifactsChanged} {
		t.Run(want.Error(), func(t *testing.T) {
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "source"), filepath.Join(dir, "copy")
			requireV3(t, os.WriteFile(src, []byte("before"), 0600))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			interrupt := &interruptCopy{Context: ctx, dst: dst, once: func() {
				if want == context.Canceled {
					cancel()
				} else {
					requireV3(t, os.WriteFile(src, []byte("change"), 0600))
				}
			}}
			if _, _, err := copyMeasuredArtifact(interrupt, src, dst, 0444, true); !errors.Is(err, want) {
				t.Fatalf("copy: %v, want %v", err, want)
			}
			if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("interrupted capture left output: %v", err)
			}
		})
	}
}
