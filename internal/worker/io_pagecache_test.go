package worker

import (
	"bytes"
	"errors"
	"io"
	"math"
	"os"
	"runtime"
	"sync"
	"testing"
)

const pageCacheLinux = runtime.GOOS == "linux" || runtime.GOOS == "android"

func pageCacheFile(t *testing.T) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stream")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func pageCacheWrite(t *testing.T, w io.Writer, p []byte) {
	t.Helper()
	if n, err := w.Write(p); n != len(p) || err != nil {
		t.Fatalf("write %d/%d: %v", n, len(p), err)
	}
}

func pageCacheSupported(t *testing.T, st PageCacheStats) bool {
	t.Helper()
	if !pageCacheLinux {
		want := PageCacheStats{BytesRead: st.BytesRead, BytesWritten: st.BytesWritten, Unsupported: true}
		if st != want {
			t.Fatalf("unexpected cache hints outside Linux: %+v", st)
		}
	} else if st.Unsupported && st.Errors == 0 {
		t.Fatalf("unsupported without a hint error: %+v", st)
	}
	return !st.Unsupported
}

func pageCacheClose(t *testing.T, s *StreamPageCacheIsolator) PageCacheStats {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	st := s.Stats()
	if err := errors.Join(s.Finish(), s.Close()); err != nil || s.Stats() != st {
		t.Fatalf("repeated finish: %+v -> %+v, %v", st, s.Stats(), err)
	}
	return st
}

func TestPageCacheWriter(t *testing.T) {
	page := os.Getpagesize()
	want := bytes.Repeat([]byte("diff"), page+16)
	data := want[5 : len(want)-1]
	f := pageCacheFile(t)
	pageCacheWrite(t, f, want[:5])
	w, err := NewPageCacheDropWriter(f, PageCacheIsolatorOptions{ChunkBytes: int64(page)})
	if err != nil {
		t.Fatal(err)
	}
	pageCacheWrite(t, w, data[:page-1])
	if st := w.Stats(); st.FlushCalls != 0 || st.DropCalls != 0 {
		t.Fatalf("partial chunk submitted: %+v", st)
	}
	pageCacheWrite(t, w, data[page-1:page])
	if st := w.Stats(); pageCacheSupported(t, st) && (st.FlushCalls != 1 || st.DropCalls != 0 || st.BytesFlushed != 0) {
		t.Fatalf("first chunk must only start writeback: %+v", st)
	}
	pageCacheWrite(t, w, data[page:])
	prev := int64(3 * page)
	if st := w.Stats(); pageCacheSupported(t, st) && (st.BytesFlushed != prev || st.BytesDropped != prev || st.DropCalls != 3 || st.FlushCalls != 7) {
		t.Fatalf("expected one outstanding window: %+v", st)
	}
	st := pageCacheClose(t, w)
	total := int64(len(data))
	if st.BytesWritten != total || st.BytesRead != 0 || pageCacheSupported(t, st) && (st.BytesFlushed != total || st.BytesDropped != total) {
		t.Fatalf("finished writer: %+v, want %d bytes", st, total)
	}
	pageCacheWrite(t, f, want[len(want)-1:])
	got, err := os.ReadFile(f.Name())
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("writer changed file contents: %v", err)
	}
}

func TestPageCacheWriterMinDropBytes(t *testing.T) {
	page := make([]byte, os.Getpagesize())
	limit := int64(3 * len(page))
	for _, reach := range []bool{false, true} {
		f := pageCacheFile(t)
		pageCacheWrite(t, f, page) // The starting offset doesn't count toward the limit.
		w, err := NewPageCacheDropWriter(f, PageCacheIsolatorOptions{ChunkBytes: int64(len(page)), MinDropBytes: limit})
		if err != nil {
			t.Fatal(err)
		}
		pageCacheWrite(t, w, page)
		pageCacheWrite(t, w, page)
		if st := w.Stats(); st.FlushCalls != 0 || st.DropCalls != 0 {
			t.Fatalf("submitted hints before threshold: %+v", st)
		}
		if reach {
			pageCacheWrite(t, w, page)
		}
		st := pageCacheClose(t, w)
		if !reach && (st.FlushCalls != 0 || st.DropCalls != 0) {
			t.Fatalf("dropped short stream at finish: %+v", st)
		}
		if reach && pageCacheSupported(t, st) && (st.BytesFlushed != limit || st.BytesDropped != limit) {
			t.Fatalf("skipped the deferred prefix: %+v", st)
		}
	}
}

func TestPageCacheShortWriteback(t *testing.T) {
	w, err := NewPageCacheDropWriter(pageCacheFile(t), PageCacheIsolatorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pageCacheWrite(t, w, []byte("tail"))
	if st := pageCacheClose(t, w); pageCacheSupported(t, st) && (st.FlushCalls != 1 || st.BytesFlushed != 4 || st.Errors != 0) {
		t.Fatalf("short final range: %+v", st)
	}
}

func TestPageCacheReader(t *testing.T) {
	page := os.Getpagesize()
	data := bytes.Repeat([]byte("dump"), page+16)
	for _, offset := range []int{0, 17} {
		f := pageCacheFile(t)
		pageCacheWrite(t, f, data)
		if _, err := f.Seek(int64(offset), io.SeekStart); err != nil {
			t.Fatal(err)
		}
		r, err := NewPageCacheOneShotReader(f, PageCacheIsolatorOptions{ChunkBytes: int64(page)})
		if err != nil {
			t.Fatal(err)
		}
		want := data[offset : len(data)-9]
		got := make([]byte, len(want))
		if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("read from %d: %v", offset, err)
		}
		// Only pages wholly inside the consumed range can be advised yet.
		aligned := int64(4 * page)
		if offset != 0 {
			aligned -= int64(page)
		}
		if st := r.Stats(); pageCacheSupported(t, st) && st.BytesDropped != aligned {
			t.Fatalf("offset %d: %+v, want %d dropped", offset, st, aligned)
		}
		if err := r.Finish(); err != nil {
			t.Fatal(err)
		}
		st := r.Stats()
		if st.BytesRead != int64(len(want)) || st.FlushCalls != 0 || st.BytesWritten != 0 || pageCacheSupported(t, st) && st.BytesDropped != st.BytesRead {
			t.Fatalf("finished reader at %d: %+v", offset, st)
		}
		tail, err := io.ReadAll(f)
		if err != nil || !bytes.Equal(tail, data[len(data)-9:]) {
			t.Fatalf("reader consumed the tail: %v", err)
		}
	}
}

func TestPageCachePassThrough(t *testing.T) {
	data := bytes.Repeat([]byte("base"), os.Getpagesize())
	for _, opts := range []PageCacheIsolatorOptions{{SharedReadOnlyBase: true, ChunkBytes: 1}, {Disabled: true, ChunkBytes: 1}} {
		f := pageCacheFile(t)
		w, err := NewPageCacheDropWriter(f, opts)
		if err != nil {
			t.Fatal(err)
		}
		pageCacheWrite(t, w, data)
		if st := pageCacheClose(t, w); st != (PageCacheStats{BytesWritten: int64(len(data)), Unsupported: !pageCacheLinux}) {
			t.Fatalf("writer %+v: %+v", opts, st)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		r, err := NewPageCacheOneShotReader(f, opts)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("pass-through %+v changed data: %v", opts, err)
		}
		if st := pageCacheClose(t, r); st != (PageCacheStats{BytesRead: int64(len(data)), Unsupported: !pageCacheLinux}) {
			t.Fatalf("reader %+v: %+v", opts, st)
		}
	}
}

func TestPageCacheChunkBytes(t *testing.T) {
	page := int64(os.Getpagesize())
	for _, tc := range []struct{ option, boundary int64 }{
		{0, 4 << 20}, {-1, page}, {1, page}, {page, page}, {page + 1, 2 * page}, {math.MaxInt64, 4 << 20},
	} {
		f := pageCacheFile(t)
		if err := f.Truncate(tc.boundary); err != nil {
			t.Fatal(err)
		}
		r, err := NewPageCacheOneShotReader(f, PageCacheIsolatorOptions{ChunkBytes: tc.option})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.CopyN(io.Discard, r, tc.boundary-1); err != nil {
			t.Fatal(err)
		}
		if st := r.Stats(); st.DropCalls != 0 {
			t.Fatalf("chunk %d dropped early: %+v", tc.option, st)
		}
		if _, err := io.CopyN(io.Discard, r, 1); err != nil {
			t.Fatal(err)
		}
		want := tc.boundary
		if tc.option == math.MaxInt64 {
			want = 0 // an overflowing round-up must not select a small window
		}
		if st := r.Stats(); pageCacheSupported(t, st) && st.BytesDropped != want {
			t.Fatalf("chunk %d: %+v, want %d dropped", tc.option, st, want)
		}
		if st := pageCacheClose(t, r); pageCacheSupported(t, st) && st.BytesDropped != tc.boundary {
			t.Fatalf("chunk %d after close: %+v", tc.option, st)
		}
	}
}

func TestPageCacheNilFile(t *testing.T) {
	if _, err := NewPageCacheDropWriter(nil, PageCacheIsolatorOptions{}); err == nil {
		t.Fatal("writer accepted nil file")
	}
	if _, err := NewPageCacheOneShotReader(nil, PageCacheIsolatorOptions{}); err == nil {
		t.Fatal("reader accepted nil file")
	}
}

func TestPageCachePipe(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	// A pipe exposes even an accidental SEQUENTIAL hint in pass-through mode.
	for _, opts := range []PageCacheIsolatorOptions{{SharedReadOnlyBase: true}, {Disabled: true}} {
		r, err := NewPageCacheOneShotReader(pr, opts)
		if err != nil {
			t.Fatal(err)
		}
		if st := pageCacheClose(t, r); st != (PageCacheStats{Unsupported: !pageCacheLinux}) {
			t.Fatalf("pass-through pipe %+v: %+v", opts, st)
		}
	}
	opts := PageCacheIsolatorOptions{ChunkBytes: 1}
	r, err := NewPageCacheOneShotReader(pr, opts)
	if err != nil {
		t.Fatal(err)
	}
	if st := r.Stats(); !st.Unsupported || pageCacheLinux && st.Errors != 1 {
		t.Fatalf("sequential advice did not latch on pipe: %+v", st)
	}
	w, err := NewPageCacheDropWriter(pw, opts)
	if err != nil {
		t.Fatal(err)
	}
	// Drain each short write so the test never depends on pipe capacity.
	data := bytes.Repeat([]byte("pipe"), 64)
	got := make([]byte, len(data))
	total := 2 * os.Getpagesize()
	for off := 0; off < total; off += len(data) {
		pageCacheWrite(t, w, data)
		if _, err := io.ReadFull(r, got); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("pipe at %d: %v", off, err)
		}
	}
	ws, rs := pageCacheClose(t, w), pageCacheClose(t, r)
	if pageCacheSupported(t, ws) || ws.BytesWritten != int64(total) || ws.BytesFlushed != 0 || ws.DropCalls != 0 || pageCacheLinux && (ws.Errors != 1 || ws.FlushCalls != 1) {
		t.Fatalf("pipe writeback not latched: %+v", ws)
	}
	if pageCacheSupported(t, rs) || rs.BytesRead != int64(total) || rs.DropCalls != 0 || pageCacheLinux && rs.Errors != 1 {
		t.Fatalf("pipe advice not latched: %+v", rs)
	}
}

func TestPageCacheFileErrors(t *testing.T) {
	for _, op := range []string{"read", "write"} {
		f := pageCacheFile(t)
		open := NewPageCacheDropWriter
		if op == "read" {
			open = NewPageCacheOneShotReader
		}
		s, err := open(f, PageCacheIsolatorOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		transfer := s.Write
		if op == "read" {
			transfer = s.Read
		}
		n, err := transfer([]byte{1})
		if pe, ok := err.(*os.PathError); !ok || pe.Op != op || pe.Path != f.Name() || !errors.Is(pe, os.ErrClosed) || n != 0 {
			t.Fatalf("%s lost file error: %d, %v", op, n, err)
		}
		if st := pageCacheClose(t, s); st.BytesWritten != 0 || st.BytesRead != 0 || st.FlushCalls != 0 || st.DropCalls != 0 {
			t.Fatalf("%s advanced on failure: %+v", op, st)
		}
	}
}

func TestPageCacheConcurrentStats(t *testing.T) {
	page := os.Getpagesize()
	w, err := NewPageCacheDropWriter(pageCacheFile(t), PageCacheIsolatorOptions{ChunkBytes: int64(page)})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		var last int64
		for range 256 {
			st := w.Stats()
			if st.BytesWritten < last || st.BytesDropped > st.BytesWritten || st.BytesFlushed > st.BytesWritten {
				t.Errorf("inconsistent stats after %d bytes: %+v", last, st)
				return
			}
			last = st.BytesWritten
		}
	})
	defer wg.Wait()
	buf := make([]byte, page/4)
	for range 128 {
		pageCacheWrite(t, w, buf)
	}
	if st := pageCacheClose(t, w); st.BytesWritten != int64(128*len(buf)) {
		t.Fatalf("lost write: %+v", st)
	}
}
