package checkpointstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"slices"
	"testing"
)

func unlinkedRangeFile(t *testing.T) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "range-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if err := os.Remove(f.Name()); err != nil {
		t.Fatal(err)
	}
	return f
}

func rangeWriterPages() [][]byte {
	pages := rangeTestPages(5)
	clear(pages[0])
	clear(pages[2])
	rand.NewChaCha8([32]byte{42}).Read(pages[3])
	pages[4] = pages[4][:73]
	return pages
}

func TestEncodeRangeChunkedToFile(t *testing.T) {
	mixed := bytes.Join(rangeWriterPages(), nil)
	for _, tc := range []struct {
		name string
		data []byte
		opts EncodeRangeChunkOptions
	}{
		{"short raw tail", []byte("tail"), EncodeRangeChunkOptions{}},
		{"all sparse", make([]byte, 2*rangePage), EncodeRangeChunkOptions{SparseZeros: true}},
		{"compressible and random", mixed, EncodeRangeChunkOptions{Zstd: true}},
		{"sparse gaps", mixed, EncodeRangeChunkOptions{SparseZeros: true, GapBytes: 7}},
		{"compressed sparse gaps", mixed, EncodeRangeChunkOptions{SparseZeros: true, Zstd: true, GapBytes: 64<<10 + 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			size := int64(len(tc.data))
			want, err := referenceRangeObject(slices.Collect(slices.Chunk(tc.data, rangePage)), rangePage, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			f := unlinkedRangeFile(t)
			// Start beyond the expected end to exercise both seek and truncation.
			if _, err := f.Write(append(want, 0xff)); err != nil {
				t.Fatal(err)
			}
			input := bytes.NewReader(append(tc.data, 0xff))
			n, sha, err := EncodeRangeChunkedToFile(ctx, input, f, size, rangePage, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(io.NewSectionReader(f, 0, math.MaxInt64))
			if err != nil || !bytes.Equal(got, want) || n != int64(len(want)) || sha != digest(want) || input.Len() != 1 {
				t.Fatalf("encoded %d bytes (file %d), sha=%s, unread=%d, err=%v; want %d bytes, sha=%s, unread=1", n, len(got), sha, input.Len(), err, len(want), digest(want))
			}
		})
	}
}

func TestEncodeRangeChunkedWriterInvalid(t *testing.T) {
	ctx := t.Context()
	r := bytes.NewReader([]byte{1, 2})
	for _, tc := range []struct {
		name  string
		r     io.Reader
		w     io.Writer
		size  int64
		chunk uint32
		gap   int
	}{
		{"nil reader", nil, io.Discard, 1, 1, 0},
		{"nil writer", r, nil, 1, 1, 0},
		{"empty", r, io.Discard, 0, 1, 0},
		{"negative size", r, io.Discard, -1, 1, 0},
		{"zero chunk", r, io.Discard, 1, 0, 0},
		{"negative gap", r, io.Discard, 1, 1, -1},
		{"count overflow", r, io.Discard, math.MaxUint32 + 1, 1, 0},
		{"gap overflow", r, io.Discard, 2, 1, math.MaxInt},
	} {
		if _, _, err := EncodeRangeChunkedWriter(ctx, tc.r, tc.w, tc.size, tc.chunk, EncodeRangeChunkOptions{GapBytes: tc.gap}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if _, _, err := EncodeRangeChunkedToFile(ctx, r, nil, 1, 1, EncodeRangeChunkOptions{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("nil file: %v", err)
	}
}

type cancelRangeWrite context.CancelFunc

func (cancel cancelRangeWrite) Write(p []byte) (int, error) {
	cancel()
	return len(p), nil
}

func TestEncodeRangeChunkedWriterErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opts := EncodeRangeChunkOptions{}
	if _, _, err := EncodeRangeChunkedWriter(ctx, bytes.NewReader([]byte{1}), io.Discard, 2, 2, opts); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short input: %v", err)
	}
	pr, pw := io.Pipe()
	pr.Close()
	defer pw.Close()
	input := bytes.NewReader(make([]byte, 256<<10))
	if _, _, err := EncodeRangeChunkedWriter(ctx, input, pw, input.Size(), rangePage, opts); !errors.Is(err, io.ErrClosedPipe) || input.Len() == 0 {
		t.Fatalf("failed sink: err=%v, unread=%d; expected failure before consuming all input", err, input.Len())
	}
	if _, _, err := EncodeRangeChunkedWriter(ctx, bytes.NewReader([]byte{1}), cancelRangeWrite(cancel), 1, 1, opts); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation during flush: %v", err)
	}
}

func TestStorePutRangeChunkFile(t *testing.T) {
	ctx := t.Context()
	fixture := newS3Fixture(t)
	s := fixture.open(t)
	pages := rangeWriterPages()
	input := bytes.NewReader(bytes.Join(pages, nil))
	file := unlinkedRangeFile(t)
	n, sha, err := EncodeRangeChunkedToFile(ctx, input, file, input.Size(), rangePage, EncodeRangeChunkOptions{Zstd: true, SparseZeros: true, GapBytes: 17})
	if err != nil {
		t.Fatal(err)
	}
	archive := digest([]byte("archive identity"))
	for range 2 {
		if err := s.PutRangeChunkFile(ctx, archive, file, n, sha); err != nil {
			t.Fatal(err)
		}
	}
	key, err := s.RangeChunkKey(archive)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := OpenRangeChunkReader(ctx, s.RangeClient(), key, RangeChunkReaderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	order := []int{0, 1, 2, 3, 4}
	got, err := reader.ReadChunks(ctx, order)
	if err != nil {
		t.Fatal(err)
	}
	checkRangeChunks(t, got, pages, order)
	fixture.mu.Lock()
	puts := fixture.puts[key]
	fixture.putObject(key, fixture.objects[key][:n-1])
	fixture.mu.Unlock()
	if puts != 1 {
		t.Fatalf("duplicate upload wrote %d times", puts)
	}
	if err := s.PutRangeChunkFile(ctx, archive, file, n, sha); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong-sized existing object: %v", err)
	}
}

func TestStorePutRangeChunkFileMultipart(t *testing.T) {
	ctx := t.Context()
	s := newMultipartFixture(t, false).base.open(t)
	src, dst := unlinkedRangeFile(t), unlinkedRangeFile(t)
	if err := src.Truncate(archivePartBytes); err != nil {
		t.Fatal(err)
	}
	// The index and footer push this uncompressed payload over the part limit.
	n, sha, err := EncodeRangeChunkedToFile(ctx, src, dst, archivePartBytes, 1<<20, EncodeRangeChunkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	archive := digest([]byte("multipart archive"))
	if err := s.PutRangeChunkFile(ctx, archive, dst, n, sha); err != nil {
		t.Fatal(err)
	}
	if err := s.PutRangeChunkFile(ctx, archive, dst, n, archive); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("existing object masked multipart content digest mismatch: %v", err)
	}
}

func TestStorePutRangeChunkFileValidation(t *testing.T) {
	ctx := t.Context()
	file := unlinkedRangeFile(t)
	data := make([]byte, RangeChunkFooterSize)
	if _, err := file.Write(data); err != nil {
		t.Fatal(err)
	}
	archive, sha := digest([]byte("archive")), digest(data)
	s := &Store{}
	s.SetRangeClient(&rangeTestClient{key: "v1/uffd/" + archive, data: data, etag: rangeTestETag})
	if err := s.PutRangeChunkFile(ctx, archive, file, RangeChunkFooterSize, sha); err != nil {
		t.Fatalf("verify existing object without upload client: %v", err)
	}
	if err := s.PutRangeChunkFile(ctx, archive, file, RangeChunkFooterSize, archive); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong stored digest without upload client: %v", err)
	}
	if err := s.PutRangeChunkFile(ctx, digest(nil), file, RangeChunkFooterSize, sha); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing object: %v", err)
	}
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	for _, tc := range []struct {
		archive string
		file    *os.File
		size    int64
		sha     string
	}{
		{"bad", file, RangeChunkFooterSize, sha},
		{archive, nil, RangeChunkFooterSize, sha},
		{archive, file, RangeChunkFooterSize - 1, sha},
		{archive, file, RangeChunkFooterSize, "bad"},
		{archive, file, RangeChunkFooterSize + 1, sha},
		{archive, dir, RangeChunkFooterSize, sha},
	} {
		if err := s.PutRangeChunkFile(ctx, tc.archive, tc.file, tc.size, tc.sha); !errors.Is(err, ErrInvalid) {
			t.Errorf("invalid file arguments %+v: %v", tc, err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.PutRangeChunkFile(ctx, archive, file, RangeChunkFooterSize, sha); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed file stat: %v", err)
	}
}
