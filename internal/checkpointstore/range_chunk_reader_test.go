package checkpointstore

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/minio/minio-go/v7"
)

const (
	rangeTestKey  = "memory"
	rangeTestETag = "version-1"
	rangePage     = 4096
)

type rangeTestCall struct {
	offset, length int64
	etag           string
}

type rangeTestClient struct {
	mu   sync.Mutex
	data []byte
	key  string
	etag string

	heads, changeOnGET int
	calls              []rangeTestCall
	headErrors         []error
	getErrors          []error
	lengthDelta        int
}

func (c *rangeTestClient) HeadObject(ctx context.Context, key string) (int64, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.heads++
	if key != cmp.Or(c.key, rangeTestKey) {
		return 0, "", ErrNotFound
	}
	if len(c.headErrors) != 0 {
		err := c.headErrors[0]
		c.headErrors = c.headErrors[1:]
		return 0, "", err
	}
	return int64(len(c.data)), c.etag, ctx.Err()
}

func (c *rangeTestClient) GetObjectRange(ctx context.Context, key string, offset, length int64, etag string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, rangeTestCall{offset, length, etag})
	if key != cmp.Or(c.key, rangeTestKey) {
		return nil, ErrNotFound
	}
	if len(c.calls) == c.changeOnGET {
		c.etag = "version-2"
	}
	if etag == "" || etag != c.etag {
		return nil, &RangeStatusError{StatusCode: 412, Message: "PreconditionFailed"}
	}
	if len(c.getErrors) != 0 {
		err := c.getErrors[0]
		c.getErrors = c.getErrors[1:]
		if err != nil {
			return nil, err
		}
	}
	if offset < 0 || length <= 0 || offset > int64(len(c.data))-length {
		return nil, ErrInvalid
	}
	data := bytes.Clone(c.data[offset : offset+length])
	switch c.lengthDelta {
	case -1:
		data = data[:len(data)-1]
	case 1:
		data = append(data, 0)
	}
	return data, ctx.Err()
}

func (c *rangeTestClient) takeCalls() []rangeTestCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	calls := c.calls
	c.calls = nil
	return calls
}

func rangeTestPages(n int) [][]byte {
	pages := make([][]byte, n)
	for i := range pages {
		pages[i] = bytes.Repeat([]byte{byte(i + 1)}, rangePage)
	}
	return pages
}

// referenceRangeObject is the independent v1 encoder for wire parity tests.
// Unlike the streaming writer, it can also construct short interior chunks.
func referenceRangeObject(chunks [][]byte, chunkSize uint32, opts EncodeRangeChunkOptions) ([]byte, error) {
	count := len(chunks)
	if chunkSize == 0 || count == 0 || uint64(count) > math.MaxUint32 || opts.GapBytes < 0 {
		return nil, ErrInvalid
	}
	var encoder *zstd.Encoder
	if opts.Zstd {
		var err error
		encoder, err = zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
		if err != nil {
			return nil, err
		}
		defer encoder.Close()
	}
	footer := rangeChunkFooter{Version: rangeChunkVersion, ChunkSize: chunkSize, ChunkCount: uint32(count)}
	copy(footer.Magic[:], rangeChunkMagic)
	entries := make([]RangeChunkIndexEntry, count)
	var data []byte
	for i, chunk := range chunks {
		if len(chunk) == 0 || uint64(len(chunk)) > uint64(chunkSize) {
			return nil, ErrInvalid
		}
		entry := &entries[i]
		entry.LogicalLength = uint32(len(chunk))
		entry.CRC32C = crc32.Checksum(chunk, rangeChunkCRC)
		footer.LogicalSize += uint64(len(chunk))
		if opts.SparseZeros && len(bytes.Trim(chunk, "\x00")) == 0 {
			entry.Offset = uint64(len(data))
			entry.Flags = RangeChunkFlagZero
			continue
		}
		if len(data) != 0 {
			if opts.GapBytes > math.MaxInt-len(data)-len(chunk) {
				return nil, ErrInvalid
			}
			data = append(data, make([]byte, opts.GapBytes)...)
		}
		start := len(data)
		entry.Offset = uint64(start)
		if encoder != nil {
			data = encoder.EncodeAll(chunk, data)
		}
		if encoder != nil && len(data)-start < len(chunk) {
			entry.Flags = RangeChunkFlagZstd
		} else {
			data = append(data[:start], chunk...)
		}
		entry.StoredLength = uint32(len(data) - start)
	}
	if count > (math.MaxInt-RangeChunkFooterSize-len(data))/RangeChunkIndexEntrySize {
		return nil, ErrInvalid
	}
	footer.IndexOffset = uint64(len(data))
	var err error
	data, err = binary.Append(data, binary.LittleEndian, entries)
	if err != nil {
		return nil, err
	}
	index := data[footer.IndexOffset:]
	footer.IndexLength = uint64(len(index))
	footer.IndexCRC32C = crc32.Checksum(index, rangeChunkCRC)
	start := len(data)
	data, err = binary.Append(data, binary.LittleEndian, footer)
	if err != nil {
		return nil, err
	}
	checksum := len(data) - 4
	binary.LittleEndian.PutUint32(data[checksum:], crc32.Checksum(data[start:checksum], rangeChunkCRC))
	return data, nil
}

func newRangeTestClient(t *testing.T, chunks [][]byte, opts EncodeRangeChunkOptions) *rangeTestClient {
	t.Helper()
	data, err := referenceRangeObject(chunks, rangePage, opts)
	if err != nil {
		t.Fatal(err)
	}
	return &rangeTestClient{data: data, etag: rangeTestETag}
}

func openRangeTestReader(t *testing.T, c *rangeTestClient, opts RangeChunkReaderOptions) *RangeChunkReader {
	t.Helper()
	r, err := OpenRangeChunkReader(t.Context(), c, rangeTestKey, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	c.takeCalls()
	return r
}

func checkRangeChunks(t *testing.T, got, pages [][]byte, order []int) {
	t.Helper()
	if len(got) != len(order) {
		t.Fatalf("got %d chunks, want %d", len(got), len(order))
	}
	for i, idx := range order {
		if !bytes.Equal(got[i], pages[idx]) {
			t.Fatalf("result %d: wrong bytes for chunk %d", i, idx)
		}
	}
}

func TestRangeChunkReaderOpenReadsOnlyTailAndIndex(t *testing.T) {
	for _, tc := range []struct {
		name          string
		count, suffix int
	}{
		{"compact", 4, 4 * RangeChunkIndexEntrySize},
		{"large", 80, 4 * RangeChunkIndexEntrySize},
		{"split entry", 5, 13},
		{"footer only", 3, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newRangeTestClient(t, rangeTestPages(tc.count), EncodeRangeChunkOptions{})
			tail := int64(RangeChunkFooterSize + tc.suffix)
			payload := int64(tc.count * rangePage)
			r, err := OpenRangeChunkReader(t.Context(), c, rangeTestKey, RangeChunkReaderOptions{InitialTailReadBytes: tail})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if r.ChunkCount() != tc.count || r.ChunkSize() != rangePage || r.LogicalSize() != uint64(payload) || r.Key() != rangeTestKey || r.ETag() != rangeTestETag {
				t.Fatalf("bad metadata: count=%d chunk=%d size=%d key=%q etag=%q", r.ChunkCount(), r.ChunkSize(), r.LogicalSize(), r.Key(), r.ETag())
			}
			tailOffset := int64(len(c.data)) - tail
			want := []rangeTestCall{{tailOffset, tail, rangeTestETag}}
			if tc.suffix < tc.count*RangeChunkIndexEntrySize {
				want = append(want, rangeTestCall{payload, tailOffset - payload, rangeTestETag})
			}
			if calls := c.takeCalls(); c.heads != 1 || !slices.Equal(calls, want) {
				t.Fatalf("HEADs=%d GETs=%v, want 1 HEAD and %v", c.heads, calls, want)
			}
			if s := r.Stats(); s.RangeRequests != int64(len(want)) || s.BytesFetched != int64(len(c.data))-payload {
				t.Fatalf("unexpected open stats: %+v", s)
			}
		})
	}
}

func TestStoreOpenRangeChunkForReceipt(t *testing.T) {
	ctx := t.Context()
	f := newS3Fixture(t)
	s := f.open(t)
	archive := []byte("legacy checkpoint archive")
	spec := forkSpec()
	receipt, err := s.Publish(ctx, "range-fork", privateArchive(t, archive), spec)
	if err != nil {
		t.Fatal(err)
	}
	want, err := s.Inspect(ctx, receipt)
	if err != nil {
		t.Fatal(err)
	}

	pages := rangeTestPages(2)
	c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{})
	if err := s.PutRangeChunkObject(ctx, digest(archive), c.data); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	manifests, specs, archives := f.manifestGets, f.specGets, f.archiveGets
	f.mu.Unlock()

	tail := RangeChunkFooterSize + len(pages)*RangeChunkIndexEntrySize
	reader, descriptor, gotSpec, err := s.OpenRangeChunkForReceipt(ctx, receipt, RangeChunkReaderOptions{InitialTailReadBytes: int64(tail)})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if !reflect.DeepEqual(descriptor, want) || !reflect.DeepEqual(gotSpec, spec) {
		t.Fatal("range open did not return the committed descriptor and fork spec")
	}
	key := "operator/v1/uffd/" + digest(archive)
	if reader.Key() != key {
		t.Fatalf("range object key: %q, want %q", reader.Key(), key)
	}
	if stats := reader.Stats(); stats.RangeRequests != 1 || stats.BytesFetched != int64(tail) {
		t.Fatalf("range open did not read only metadata: %+v", stats)
	}
	f.mu.Lock()
	gotManifests, gotSpecs, gotArchives, conditional := f.manifestGets-manifests, f.specGets-specs, f.archiveGets-archives, f.ifMatches[key]
	f.mu.Unlock()
	if gotManifests != 1 || gotSpecs != 1 || gotArchives != 0 || conditional != 1 {
		t.Fatalf("range open: %d manifest GETs, %d spec GETs, %d archive GETs, %d conditional range GETs", gotManifests, gotSpecs, gotArchives, conditional)
	}
	chunk, err := reader.ReadChunk(ctx, 1)
	if err != nil || !bytes.Equal(chunk, pages[1]) {
		t.Fatalf("reading committed companion chunk: %v", err)
	}

	if _, err := s.Delete(ctx, receipt.ID); err != nil {
		t.Fatal(err)
	}
	if reader, _, _, err := s.OpenRangeChunkForReceipt(ctx, receipt, RangeChunkReaderOptions{}); reader != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("open tombstoned checkpoint: reader=%p err=%v", reader, err)
	}
}

func TestStoreOpenRangeChunkForLegacyReceipt(t *testing.T) {
	ctx := t.Context()
	f := newS3Fixture(t)
	s := f.open(t)
	archive := []byte("legacy checkpoint archive")
	receipt, err := s.Publish(ctx, "legacy-range-fork", privateArchive(t, archive), forkSpec())
	if err != nil {
		t.Fatal(err)
	}

	opts := RangeChunkReaderOptions{InitialTailReadBytes: RangeChunkFooterSize}
	if reader, _, _, err := s.OpenRangeChunkForReceipt(ctx, receipt, opts); reader != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("open missing companion: reader=%p err=%v", reader, err)
	}

	c := newRangeTestClient(t, rangeTestPages(1), EncodeRangeChunkOptions{})
	c.key = "operator/v1/uffd/" + digest(archive)
	s.SetRangeClient(c)
	reader, _, _, err := s.OpenRangeChunkForReceipt(ctx, receipt, opts)
	if err != nil {
		t.Fatalf("open companion through override: %v", err)
	}
	reader.Close()
	s.SetRangeClient(nil)

	if err := s.PutRangeChunkObject(ctx, digest(archive), bytes.Repeat([]byte("legacy"), RangeChunkFooterSize)); err != nil {
		t.Fatal(err)
	}
	if reader, _, _, err := s.OpenRangeChunkForReceipt(ctx, receipt, opts); reader != nil || !errors.Is(err, ErrCorrupt) {
		t.Fatalf("open non-range companion: reader=%p err=%v", reader, err)
	}
	if reader, _, _, err := s.OpenRangeChunkForReceipt(ctx, receipt, RangeChunkReaderOptions{InitialTailReadBytes: 1}); reader != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("open with invalid range options: reader=%p err=%v", reader, err)
	}
}

func TestStoreRangeChunkInvalidInputs(t *testing.T) {
	s := &Store{}
	ctx := t.Context()
	if reader, _, _, err := s.OpenRangeChunkForReceipt(ctx, Receipt{}, RangeChunkReaderOptions{}); reader != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("open invalid receipt: reader=%p err=%v", reader, err)
	}
	for _, sha := range []string{"", "../archive", strings.Repeat("A", 64)} {
		if key, err := s.RangeChunkKey(sha); key != "" || !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid digest %q: key=%q err=%v", sha, key, err)
		}
		if err := s.PutRangeChunkObject(ctx, sha, make([]byte, RangeChunkFooterSize)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("put with invalid digest %q: %v", sha, err)
		}
	}
	if err := s.PutRangeChunkObject(ctx, digest(nil), make([]byte, RangeChunkFooterSize-1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("put truncated object: %v", err)
	}
}

func TestStorePutRangeChunkObjectIsImmutable(t *testing.T) {
	ctx := t.Context()
	f := newS3Fixture(t)
	s := f.open(t)
	sha := digest([]byte("archive identity"))
	c := newRangeTestClient(t, rangeTestPages(1), EncodeRangeChunkOptions{})
	if err := s.PutRangeChunkObject(ctx, sha, c.data); err != nil {
		t.Fatal(err)
	}
	different := bytes.Clone(c.data)
	different[0] ^= 1
	if err := s.PutRangeChunkObject(ctx, sha, different); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("existing same-sized object with different contents: %v", err)
	}
	if err := s.PutRangeChunkObject(ctx, sha, different[:len(different)-1]); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("existing wrong-sized object: %v", err)
	}
	key, err := s.RangeChunkKey(sha)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	unchanged, puts := bytes.Equal(f.objects[key], c.data), f.puts[key]
	f.mu.Unlock()
	if !unchanged || puts != 1 {
		t.Fatalf("immutable upload: unchanged=%t writes=%d", unchanged, puts)
	}
}

func TestStorePutRangeChunkObjectWithReadOnlyClient(t *testing.T) {
	ctx := t.Context()
	s := &Store{}
	sha := digest([]byte("archive identity"))
	data := newRangeTestClient(t, rangeTestPages(1), EncodeRangeChunkOptions{}).data
	c := &rangeTestClient{key: "v1/uffd/" + sha, data: data, etag: rangeTestETag}
	s.SetRangeClient(c)
	if err := s.PutRangeChunkObject(ctx, sha, data); err != nil {
		t.Fatalf("verify pre-existing companion with range client: %v", err)
	}
	different := bytes.Clone(data)
	different[0] ^= 1
	if err := s.PutRangeChunkObject(ctx, sha, different); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("verify conflicting companion with range client: %v", err)
	}
	if err := s.PutRangeChunkObject(ctx, digest(nil), data); !errors.Is(err, ErrNotFound) {
		t.Fatalf("verify missing companion with range client: %v", err)
	}
}

func TestRangeChunkReaderAdjacentChunkCoalescing(t *testing.T) {
	pages := rangeTestPages(4)
	all := []int{0, 1, 2, 3}
	one := []rangeTestCall{{0, 4 * rangePage, rangeTestETag}}
	for _, tc := range []struct {
		name     string
		order    []int
		gap      int
		maxGap   int64
		maxRange int64
		want     []rangeTestCall
	}{
		{"adjacent", all, 0, 0, 0, one},
		{"reordered duplicates", []int{3, 1, 0, 1, 2}, 0, 0, 0, one},
		{"gap below limit", []int{1, 0}, 7, 8, 0, []rangeTestCall{{0, 2*rangePage + 7, rangeTestETag}}},
		{"gap at limit", []int{0, 1}, 8, 8, 0, []rangeTestCall{{0, 2*rangePage + 8, rangeTestETag}}},
		{"gap above limit", []int{1, 0}, 9, 8, 0, []rangeTestCall{{0, rangePage, rangeTestETag}, {rangePage + 9, rangePage, rangeTestETag}}},
		{"range limit", all, 0, 0, 2 * rangePage, []rangeTestCall{{0, 2 * rangePage, rangeTestETag}, {2 * rangePage, 2 * rangePage, rangeTestETag}}},
		{"gap counts toward limit", []int{0, 1}, 1, 1, 2 * rangePage, []rangeTestCall{{0, rangePage, rangeTestETag}, {rangePage + 1, rangePage, rangeTestETag}}},
		{"skip unrequested", []int{2, 0}, 0, rangePage, 0, []rangeTestCall{{0, 3 * rangePage, rangeTestETag}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{GapBytes: tc.gap})
			r := openRangeTestReader(t, c, RangeChunkReaderOptions{MaxCoalesceGapBytes: tc.maxGap, MaxRangeBytes: tc.maxRange})
			before := r.Stats()
			got, err := r.ReadChunks(t.Context(), tc.order)
			if err != nil {
				t.Fatal(err)
			}
			checkRangeChunks(t, got, pages, tc.order)
			if calls := c.takeCalls(); !slices.Equal(calls, tc.want) {
				t.Fatalf("GETs=%v, want %v", calls, tc.want)
			}
			s := r.Stats()
			if s.RangeRequests-before.RangeRequests != int64(len(tc.want)) || s.CoalescedChunks != s.CacheMisses-int64(len(tc.want)) {
				t.Fatalf("unexpected coalescing stats: %+v", s)
			}
			if len(tc.order) == 5 {
				got[1][0] ^= 1
				if !bytes.Equal(got[3], pages[1]) {
					t.Fatal("duplicate results alias each other")
				}
			}
		})
	}
}

func TestRangeChunkReaderETagMismatchFailClosed(t *testing.T) {
	pages := rangeTestPages(2)
	opts := RangeChunkReaderOptions{InitialTailReadBytes: RangeChunkFooterSize, Sleep: func(context.Context, time.Duration) error {
		t.Fatal("ETag failure must not sleep")
		return nil
	}}
	for _, batch := range []bool{false, true} {
		t.Run(fmt.Sprintf("after open batch=%t", batch), func(t *testing.T) {
			c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{})
			r := openRangeTestReader(t, c, opts)
			before := r.Stats()
			c.etag = "version-2"
			var err error
			if batch {
				_, err = r.ReadChunks(t.Context(), []int{0, 1})
			} else {
				_, err = r.ReadChunk(t.Context(), 0)
			}
			if !errors.Is(err, ErrETagMismatch) || !IsETagMismatch(err) || IsRetryableRangeError(err) {
				t.Fatalf("expected permanent ETag failure, got %v", err)
			}
			s := r.Stats()
			if calls := c.takeCalls(); len(calls) != 1 || calls[0].etag != rangeTestETag || c.heads != 1 || s.RangeRequests != before.RangeRequests+1 || s.Retries != 0 || s.CacheBytes != 0 {
				t.Fatalf("GETs=%v HEADs=%d stats=%+v", calls, c.heads, s)
			}
		})
	}
	for _, get := range []int{1, 2} {
		t.Run(fmt.Sprintf("open GET %d", get), func(t *testing.T) {
			c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{})
			c.changeOnGET = get
			r, err := OpenRangeChunkReader(t.Context(), c, rangeTestKey, opts)
			if !errors.Is(err, ErrETagMismatch) || r != nil || len(c.calls) != get || c.heads != 1 {
				t.Fatalf("open: %v, HEADs=%d GETs=%v", err, c.heads, c.calls)
			}
		})
	}
	c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{})
	c.etag = ""
	if r, err := OpenRangeChunkReader(t.Context(), c, rangeTestKey, opts); r != nil || !errors.Is(err, ErrCorrupt) || len(c.calls) != 0 {
		t.Fatalf("empty ETag: %v, GETs=%v", err, c.calls)
	}
}

func TestRangeChunkReaderCRC32CCorruptionRejected(t *testing.T) {
	pages := rangeTestPages(2)
	c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{})
	r := openRangeTestReader(t, c, RangeChunkReaderOptions{})
	c.data[17] ^= 1
	if got, err := r.ReadChunk(t.Context(), 0); !errors.Is(err, ErrCorrupt) || got != nil {
		t.Fatalf("single corrupted chunk: %v", err)
	}
	if got, err := r.ReadChunks(t.Context(), []int{1, 0}); !errors.Is(err, ErrCorrupt) || got != nil {
		t.Fatalf("corrupted batch: %v", err)
	}
	if s := r.Stats(); s.CacheBytes != 0 || s.Retries != 0 || len(c.takeCalls()) != 2 {
		t.Fatalf("corruption was cached or retried: %+v", s)
	}
	c.data[17] ^= 1
	if got, err := r.ReadChunk(t.Context(), 0); err != nil || !bytes.Equal(got, pages[0]) || len(c.takeCalls()) != 1 {
		t.Fatalf("corrected chunk was not fetched: %v", err)
	}
	for _, part := range []string{"index", "footer"} {
		t.Run(part, func(t *testing.T) {
			c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{})
			at := len(c.data) - 1
			if part == "index" {
				at = 2*rangePage + 16 // entry CRC, not an offset or length
			}
			c.data[at] ^= 1
			if _, err := OpenRangeChunkReader(t.Context(), c, rangeTestKey, RangeChunkReaderOptions{}); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("corrupted %s: %v", part, err)
			}
		})
	}
}

// Recompute both wire checksums so malformed metadata exercises the structure
// checks independently of the producer and the checksum rejection path.
func editRangeTestIndex(data []byte, count int, edit func(index, footer []byte)) {
	start := len(data) - RangeChunkFooterSize
	index := data[start-count*RangeChunkIndexEntrySize : start]
	footer := data[start:]
	edit(index, footer)
	table := crc32.MakeTable(crc32.Castagnoli)
	binary.LittleEndian.PutUint32(footer[48:], crc32.Checksum(index, table))
	binary.LittleEndian.PutUint32(footer[52:], crc32.Checksum(footer[:52], table))
}

func TestRangeChunkReaderInvalidMetadata(t *testing.T) {
	le := binary.LittleEndian
	for _, tc := range []struct {
		name string
		edit func(index, footer []byte)
	}{
		{"magic", func(_, f []byte) { f[0] ^= 1 }},
		{"version", func(_, f []byte) { le.PutUint32(f[8:], 2) }},
		{"footer flags", func(_, f []byte) { le.PutUint32(f[12:], 1) }},
		{"chunk size", func(_, f []byte) { le.PutUint32(f[16:], rangePage-1) }},
		{"count", func(_, f []byte) { le.PutUint32(f[20:], math.MaxUint32) }},
		{"total", func(_, f []byte) { le.PutUint64(f[24:], 1) }},
		{"index offset overflow", func(_, f []byte) { le.PutUint64(f[32:], math.MaxUint64) }},
		{"index length", func(_, f []byte) { le.PutUint64(f[40:], math.MaxUint64) }},
		{"overlap", func(i, _ []byte) { le.PutUint64(i[24:], rangePage-1) }},
		{"past payload", func(i, _ []byte) { le.PutUint64(i[24:], rangePage+1) }},
		{"chunk offset overflow", func(i, _ []byte) { le.PutUint64(i, math.MaxUint64) }},
		{"short raw", func(i, _ []byte) { le.PutUint32(i[8:], rangePage-1) }},
		{"empty logical", func(i, _ []byte) { le.PutUint32(i[12:], 0) }},
		{"unknown flag", func(i, _ []byte) { le.PutUint32(i[20:], 4) }},
		{"conflicting flags", func(i, _ []byte) { le.PutUint32(i[20:], RangeChunkFlagZero|RangeChunkFlagZstd) }},
		{"stored zero", func(i, _ []byte) { le.PutUint32(i[20:], RangeChunkFlagZero) }},
		{"missing zstd", func(i, _ []byte) { le.PutUint32(i[8:], 0); le.PutUint32(i[20:], RangeChunkFlagZstd) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newRangeTestClient(t, rangeTestPages(2), EncodeRangeChunkOptions{})
			editRangeTestIndex(c.data, 2, tc.edit)
			if _, err := OpenRangeChunkReader(t.Context(), c, rangeTestKey, RangeChunkReaderOptions{}); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("open: %v", err)
			}
		})
	}
	c := newRangeTestClient(t, rangeTestPages(2), EncodeRangeChunkOptions{})
	opts := RangeChunkReaderOptions{InitialTailReadBytes: RangeChunkFooterSize, MaxIndexBytes: 2*RangeChunkIndexEntrySize - 1}
	if _, err := OpenRangeChunkReader(t.Context(), c, rangeTestKey, opts); !errors.Is(err, ErrCorrupt) || len(c.takeCalls()) != 1 {
		t.Fatalf("oversized index was not rejected before fetching prefix: %v", err)
	}
	c.data = c.data[:RangeChunkFooterSize-1]
	if _, err := OpenRangeChunkReader(t.Context(), c, rangeTestKey, opts); !errors.Is(err, ErrCorrupt) || len(c.calls) != 0 {
		t.Fatalf("truncated footer: %v, GETs=%v", err, c.calls)
	}
}

func TestRangeChunkReaderExactLengths(t *testing.T) {
	for _, delta := range []int{-1, 1} {
		c := newRangeTestClient(t, rangeTestPages(2), EncodeRangeChunkOptions{})
		r := openRangeTestReader(t, c, RangeChunkReaderOptions{})
		c.lengthDelta = delta
		if _, err := r.ReadChunks(t.Context(), []int{0, 1}); !errors.Is(err, ErrCorrupt) || r.Stats().CacheBytes != 0 || len(c.takeCalls()) != 1 {
			t.Fatalf("payload length delta %d: %v", delta, err)
		}
		if _, err := OpenRangeChunkReader(t.Context(), c, rangeTestKey, RangeChunkReaderOptions{}); !errors.Is(err, ErrCorrupt) || len(c.takeCalls()) != 1 {
			t.Fatalf("tail length delta %d: %v", delta, err)
		}
	}
}

func TestRangeChunkReaderRetryTransient503(t *testing.T) {
	pages := rangeTestPages(1)
	busy := &RangeStatusError{StatusCode: 503, Message: "SlowDown", Err: ErrRangeTransient}
	var delays []time.Duration
	withinJitter := func(d, limit time.Duration) bool {
		return d > 0 && d >= limit/2 && d <= limit
	}
	record := func(ctx context.Context, d time.Duration) error {
		delays = append(delays, d)
		return ctx.Err()
	}
	t.Run("recover", func(t *testing.T) {
		delays = nil
		c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{})
		r := openRangeTestReader(t, c, RangeChunkReaderOptions{Sleep: record, MaxRetries: 4, RetryMaxBackoff: 75 * time.Millisecond})
		c.getErrors = []error{busy, busy, busy, busy}
		got, err := r.ReadChunk(t.Context(), 0)
		if err != nil || !bytes.Equal(got, pages[0]) {
			t.Fatalf("retried read: %v", err)
		}
		want := []time.Duration{25 * time.Millisecond, 50 * time.Millisecond, 75 * time.Millisecond, 75 * time.Millisecond}
		if !slices.EqualFunc(delays, want, withinJitter) || r.Stats().Retries != 4 || len(c.calls) != 5 {
			t.Fatalf("delays=%v GETs=%v stats=%+v", delays, c.calls, r.Stats())
		}
	})
	t.Run("exhaustion and cap", func(t *testing.T) {
		delays = nil
		c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{})
		opts := RangeChunkReaderOptions{Sleep: record, MaxRetries: 3, RetryBaseBackoff: 10 * time.Millisecond, RetryMaxBackoff: 25 * time.Millisecond}
		r := openRangeTestReader(t, c, opts)
		c.getErrors = []error{busy, busy, busy, busy, busy}
		_, err := r.ReadChunk(t.Context(), 0)
		want := []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 25 * time.Millisecond}
		if !errors.Is(err, ErrRangeTransient) || !slices.EqualFunc(delays, want, withinJitter) || len(c.calls) != opts.MaxRetries+1 || r.Stats().Retries != 3 {
			t.Fatalf("error=%v delays=%v GETs=%v stats=%+v", err, delays, c.calls, r.Stats())
		}
	})
	t.Run("cancel during backoff", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{})
		r := openRangeTestReader(t, c, RangeChunkReaderOptions{Sleep: func(ctx context.Context, _ time.Duration) error {
			cancel()
			return ctx.Err()
		}})
		c.getErrors = []error{busy}
		if _, err := r.ReadChunk(ctx, 0); !errors.Is(err, context.Canceled) || len(c.calls) != 1 || r.Stats().Retries != 0 {
			t.Fatalf("read after cancellation: %v, GETs=%v stats=%+v", err, c.calls, r.Stats())
		}
	})
	t.Run("HEAD tail and prefix", func(t *testing.T) {
		delays = nil
		c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{})
		c.headErrors = []error{busy}
		c.getErrors = []error{busy, nil, busy}
		opts := RangeChunkReaderOptions{Sleep: record, MaxRetries: 1, RetryBaseBackoff: time.Nanosecond, InitialTailReadBytes: RangeChunkFooterSize}
		r := openRangeTestReader(t, c, opts)
		if s := r.Stats(); s.Retries != 3 || s.RangeRequests != 4 || c.heads != 2 || !slices.EqualFunc(delays, []time.Duration{1, 1, 1}, withinJitter) {
			t.Fatalf("HEADs=%d delays=%v stats=%+v", c.heads, delays, s)
		}
	})
}

func TestRangeChunkReaderErrorClassification(t *testing.T) {
	for _, status := range []int{429, 500, 502, 503, 504} {
		if !IsRetryableRangeError(fmt.Errorf("GET: %w", RangeStatusError{StatusCode: status})) {
			t.Errorf("HTTP %d was not classified as retryable", status)
		}
	}
	if !IsRetryableRangeError(&net.DNSError{IsTemporary: true}) || IsRetryableRangeError(nil) || IsRetryableRangeError(ErrUnavailable) {
		t.Fatal("unexpected network error classification")
	}
	c := newRangeTestClient(t, rangeTestPages(1), EncodeRangeChunkOptions{})
	r := openRangeTestReader(t, c, RangeChunkReaderOptions{Sleep: func(context.Context, time.Duration) error {
		t.Fatal("unexpected retry of permanent error")
		return nil
	}})
	for _, cause := range []error{ErrETagMismatch, ErrCorrupt, ErrNotFound, ErrInvalid, context.Canceled, context.DeadlineExceeded} {
		err := RangeStatusError{StatusCode: 503, Err: cause}
		c.getErrors = []error{err}
		if _, got := r.ReadChunk(t.Context(), 0); !errors.Is(got, cause) || IsRetryableRangeError(got) || len(c.takeCalls()) != 1 {
			t.Fatalf("permanent cause %v: %v", cause, got)
		}
	}
	if err := (RangeStatusError{StatusCode: 412, Err: ErrRangeTransient}); !IsETagMismatch(err) || IsRetryableRangeError(err) {
		t.Fatalf("HTTP 412 lost precedence: %v", err)
	}
}

func TestRangeChunkReaderBoundedLRUCacheAndClose(t *testing.T) {
	pages := rangeTestPages(4)
	c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{})
	r := openRangeTestReader(t, c, RangeChunkReaderOptions{CacheMaxBytes: 2 * rangePage})
	for _, step := range []struct{ idx, gets int }{{0, 1}, {1, 1}, {0, 0}, {2, 1}, {0, 0}, {1, 1}, {0, 0}} {
		got, err := r.ReadChunk(t.Context(), step.idx)
		if err != nil || !bytes.Equal(got, pages[step.idx]) {
			t.Fatalf("chunk %d: bad bytes or error %v", step.idx, err)
		}
		if calls := c.takeCalls(); len(calls) != step.gets || r.Stats().CacheBytes > 2*rangePage {
			t.Fatalf("chunk %d: GETs=%v want %d, stats=%+v", step.idx, calls, step.gets, r.Stats())
		}
		got[0] ^= 1 // mutate both fresh results and cache hits
	}
	if s := r.Stats(); s.CacheHits != 3 || s.CacheMisses != 4 || s.CacheBytes != 2*rangePage || s.CacheEvictions != 2 {
		t.Fatalf("wrong LRU stats: %+v", s)
	}
	for range 2 {
		if err := r.Close(); err != nil || r.Stats().CacheBytes != 0 {
			t.Fatalf("close: %v, stats=%+v", err, r.Stats())
		}
	}
	if _, err := r.ReadChunk(t.Context(), 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed single read: %v", err)
	}
	if _, err := r.ReadChunks(t.Context(), nil); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed batch read: %v", err)
	}
	for _, opts := range []RangeChunkReaderOptions{{DisableCache: true}, {CacheMaxBytes: rangePage - 1}} {
		r := openRangeTestReader(t, c, opts)
		for range 2 {
			if data, err := r.ReadChunk(t.Context(), 0); err != nil || !bytes.Equal(data, pages[0]) {
				t.Fatalf("uncached read: %v", err)
			}
		}
		if len(c.takeCalls()) != 2 || r.Stats().CacheBytes != 0 {
			t.Fatalf("unexpected cache fill: %+v", r.Stats())
		}
	}
}

func TestRangeChunkReaderUncachedPreservesDemandLRU(t *testing.T) {
	pages := rangeTestPages(5)
	pages[4] = make([]byte, rangePage)
	c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{SparseZeros: true})
	r := openRangeTestReader(t, c, RangeChunkReaderOptions{CacheMaxBytes: 2 * rangePage})
	read := func(idx, gets int) {
		t.Helper()
		got, err := r.ReadChunk(t.Context(), idx)
		if calls := c.takeCalls(); err != nil || !bytes.Equal(got, pages[idx]) || len(calls) != gets {
			t.Fatalf("demand chunk %d: GETs=%v, want %d; err=%v", idx, calls, gets, err)
		}
	}
	read(0, 1)
	read(1, 1)

	order := []int{4, 0, 3, 2, 3}
	got, err := r.ReadChunksUncached(t.Context(), order)
	if err != nil {
		t.Fatal(err)
	}
	checkRangeChunks(t, got, pages, order)
	if calls := c.takeCalls(); !slices.Equal(calls, []rangeTestCall{{2 * rangePage, 2 * rangePage, rangeTestETag}}) {
		t.Fatalf("uncached GETs = %v; want one coalesced GET for the two nonzero misses", calls)
	}
	if s := r.Stats(); s.CacheBytes != 2*rangePage || s.CacheEvictions != 0 {
		t.Fatalf("background batch changed demand-cache capacity: %+v", s)
	}
	got[1][0] ^= 1
	got[2][0] ^= 1
	if !bytes.Equal(got[4], pages[3]) {
		t.Fatal("uncached duplicate outputs alias")
	}

	read(2, 1) // The background result was not inserted; this evicts 0, not 1.
	read(1, 0)
	read(0, 1)

	c.data[3*rangePage] ^= 1
	got, err = r.ReadChunksUncached(t.Context(), []int{1, 3})
	if !errors.Is(err, ErrCorrupt) || got != nil || len(c.takeCalls()) != 1 {
		t.Fatalf("uncached read returned partial or corrupt data: %v", err)
	}
	read(1, 0)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadChunksUncached(t.Context(), []int{0}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("uncached read after close: %v", err)
	}
}

func TestRangeChunkReaderZstdSparseAndConcurrency(t *testing.T) {
	pages := rangeTestPages(3)
	pages[1] = make([]byte, rangePage)
	pages[2] = pages[2][:701]
	c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{Zstd: true, SparseZeros: true})
	payload := len(c.data) - RangeChunkFooterSize - 3*RangeChunkIndexEntrySize
	index := c.data[payload:]
	for i, want := range []uint32{RangeChunkFlagZstd, RangeChunkFlagZero, RangeChunkFlagZstd} {
		if got := binary.LittleEndian.Uint32(index[i*RangeChunkIndexEntrySize+20:]); got != want {
			t.Fatalf("chunk %d flag=%d want %d", i, got, want)
		}
	}
	r := openRangeTestReader(t, c, RangeChunkReaderOptions{CacheMaxBytes: rangePage})
	if b, err := r.ReadChunk(t.Context(), 1); err != nil || !bytes.Equal(b, pages[1]) || len(c.takeCalls()) != 0 {
		t.Fatalf("sparse chunk was wrong or required a GET: %v", err)
	}
	order := []int{2, 1, 0, 2}
	got, err := r.ReadChunks(t.Context(), order)
	if err != nil {
		t.Fatal(err)
	}
	checkRangeChunks(t, got, pages, order)
	if calls := c.takeCalls(); !slices.Equal(calls, []rangeTestCall{{0, int64(payload), rangeTestETag}}) {
		t.Fatalf("compressed GETs=%v", calls)
	}
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for iteration := range 12 {
				idx := (worker + iteration) % len(pages)
				chunk, err := r.ReadChunk(t.Context(), idx)
				if err != nil || !bytes.Equal(chunk, pages[idx]) {
					t.Errorf("worker %d single %d: bad data or error %v", worker, idx, err)
					return
				}
				chunk[0] ^= 1
				batch, err := r.ReadChunks(t.Context(), order)
				if err != nil || len(batch) != len(order) {
					t.Errorf("worker %d batch: %v, length=%d", worker, err, len(batch))
					return
				}
				for i, j := range order {
					if !bytes.Equal(batch[i], pages[j]) {
						t.Errorf("worker %d: wrong chunk %d", worker, j)
						return
					}
				}
				batch[0][0] ^= 1
				if s := r.Stats(); s.CacheBytes > rangePage {
					t.Errorf("cache exceeded bound: %+v", s)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestRangeChunkReaderChunkEntry(t *testing.T) {
	pages := [][]byte{make([]byte, rangePage), {1, 2}, make([]byte, 701), make([]byte, 701)}
	c := newRangeTestClient(t, pages, EncodeRangeChunkOptions{SparseZeros: true})
	r := openRangeTestReader(t, c, RangeChunkReaderOptions{})
	want := []RangeChunkIndexEntry{
		{LogicalLength: rangePage, CRC32C: crc32.Checksum(pages[0], rangeChunkCRC), Flags: RangeChunkFlagZero},
		{StoredLength: 2, LogicalLength: 2, CRC32C: crc32.Checksum(pages[1], rangeChunkCRC)},
		{Offset: 2, LogicalLength: 701, CRC32C: crc32.Checksum(pages[2], rangeChunkCRC), Flags: RangeChunkFlagZero},
		{Offset: 2, LogicalLength: 701, CRC32C: crc32.Checksum(pages[3], rangeChunkCRC), Flags: RangeChunkFlagZero},
	}
	for i, expect := range want {
		entry, ok := r.ChunkEntry(i)
		if !ok || entry != expect {
			t.Fatalf("entry %d: %+v, %t; want %+v", i, entry, ok, expect)
		}
		entry.Flags ^= RangeChunkFlagZero
		if again, ok := r.ChunkEntry(i); !ok || again == entry {
			t.Fatalf("mutating entry %d changed the reader's index", i)
		}
	}
	for _, idx := range []int{-1, len(want)} {
		if _, ok := r.ChunkEntry(idx); ok {
			t.Fatalf("out-of-bounds entry %d reported present", idx)
		}
	}
	if calls := c.takeCalls(); len(calls) != 0 {
		t.Fatalf("entry lookup fetched payloads: %v", calls)
	}
}

func TestRangeChunkReaderRejectsSparseCorruptionBeforeUse(t *testing.T) {
	c := newRangeTestClient(t, [][]byte{make([]byte, rangePage-1)}, EncodeRangeChunkOptions{SparseZeros: true})
	editRangeTestIndex(c.data, 1, func(index, _ []byte) {
		index[16] ^= 1 // Replace the chunk CRC while keeping index and footer valid.
	})
	if reader, err := OpenRangeChunkReader(t.Context(), c, rangeTestKey, RangeChunkReaderOptions{}); reader != nil || !errors.Is(err, ErrCorrupt) {
		t.Fatalf("opened corrupt sparse chunk: reader=%p err=%v", reader, err)
	}
}

func TestRangeChunkReaderZstdCorruption(t *testing.T) {
	for _, kind := range []string{"zstd frame", "zstd CRC", "decoded too large", "decoded too short"} {
		t.Run(kind, func(t *testing.T) {
			page := bytes.Repeat([]byte{7}, rangePage-1)
			c := newRangeTestClient(t, [][]byte{page}, EncodeRangeChunkOptions{Zstd: true})
			editRangeTestIndex(c.data, 1, func(index, footer []byte) {
				switch kind {
				case "zstd frame":
					c.data[0] ^= 1
				case "decoded too large", "decoded too short":
					length := len(page) - 1
					if kind == "decoded too short" {
						length = len(page) + 1
					}
					binary.LittleEndian.PutUint32(index[12:], uint32(length))
					binary.LittleEndian.PutUint64(footer[24:], uint64(length))
				default:
					index[16] ^= 1
				}
			})
			r := openRangeTestReader(t, c, RangeChunkReaderOptions{})
			if got, err := r.ReadChunk(t.Context(), 0); !errors.Is(err, ErrCorrupt) || got != nil || r.Stats().CacheBytes != 0 {
				t.Fatalf("bad chunk: %v, stats=%+v", err, r.Stats())
			}
		})
	}
}

// Block the first page without blocking unrelated requests or Close.
type blockedRangeClient struct {
	*rangeTestClient
	started, release chan struct{}
	once             sync.Once
}

func (c *blockedRangeClient) GetObjectRange(ctx context.Context, key string, off, n int64, etag string) ([]byte, error) {
	if off == 0 && n == rangePage {
		c.once.Do(func() { close(c.started) })
		select {
		case <-c.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return c.rangeTestClient.GetObjectRange(ctx, key, off, n, etag)
}

func openBlockedRangeReader(t *testing.T, pages [][]byte, opts RangeChunkReaderOptions) (*RangeChunkReader, *blockedRangeClient) {
	t.Helper()
	c := &blockedRangeClient{
		rangeTestClient: newRangeTestClient(t, pages, EncodeRangeChunkOptions{}),
		started:         make(chan struct{}),
		release:         make(chan struct{}),
	}
	r, err := OpenRangeChunkReader(t.Context(), c, rangeTestKey, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	c.takeCalls()
	return r, c
}

func TestRangeChunkReaderSharedMiss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pages := rangeTestPages(1)
		r, c := openBlockedRangeReader(t, pages, RangeChunkReaderOptions{DisableCache: true})
		before := r.Stats()
		var got [16][]byte
		var wg sync.WaitGroup
		for i := range got {
			wg.Go(func() {
				data, err := r.ReadChunk(t.Context(), 0)
				if err != nil {
					t.Error(err)
				}
				got[i] = data
			})
		}
		synctest.Wait() // All readers are blocked on the GET or its result.
		close(c.release)
		wg.Wait()
		if calls, stats := c.takeCalls(), r.Stats(); len(calls) != 1 || stats.RangeRequests-before.RangeRequests != 1 || stats.CacheMisses != 1 {
			t.Fatalf("GETs=%v stats=%+v", calls, stats)
		}
		for i, data := range got {
			if !bytes.Equal(data, pages[0]) {
				t.Fatalf("reader %d received incorrect or shared bytes", i)
			}
			data[0] ^= 1
		}
	})
}

func TestRangeChunkReaderUncachedMissDoesNotBlockDemand(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pages := rangeTestPages(2)
		r, c := openBlockedRangeReader(t, pages, RangeChunkReaderOptions{})
		defer close(c.release)
		background := make(chan error, 1)
		go func() {
			_, err := r.ReadChunksUncached(t.Context(), []int{0})
			background <- err
		}()
		<-c.started
		demand := make(chan error, 1)
		go func() {
			got, err := r.ReadChunks(t.Context(), []int{0, 1})
			if err == nil && (!bytes.Equal(got[0], pages[0]) || !bytes.Equal(got[1], pages[1])) {
				err = errors.New("incorrect demand bytes")
			}
			demand <- err
		}()
		synctest.Wait()
		select {
		case err := <-demand:
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("demand waited on an in-flight uncached GET")
		}
		if calls := c.takeCalls(); !slices.Equal(calls, []rangeTestCall{{0, 2 * rangePage, rangeTestETag}}) {
			t.Fatalf("demand did not fetch its own coalesced span: %v", calls)
		}
		select {
		case err := <-background:
			t.Fatalf("background GET completed without release: %v", err)
		default:
		}
	})
}

func TestRangeChunkReaderFailedLeader(t *testing.T) {
	for _, failure := range []error{ErrUnavailable, context.Canceled, context.DeadlineExceeded} {
		t.Run(failure.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pages := rangeTestPages(2)
				r, c := openBlockedRangeReader(t, pages, RangeChunkReaderOptions{MaxRangeBytes: rangePage})
				c.getErrors = []error{failure}
				leader := make(chan error, 1)
				go func() {
					_, err := r.ReadChunks(t.Context(), []int{0, 1})
					leader <- err
				}()
				<-c.started
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				canceled := make(chan error, 1)
				go func() {
					_, err := r.ReadChunk(ctx, 0)
					canceled <- err
				}()
				// The leader will fail before it can start the second span.
				var got []byte
				var err error
				go func() { got, err = r.ReadChunk(t.Context(), 1) }()
				synctest.Wait()
				cancel()
				if err := <-canceled; !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled waiter: %v", err)
				}
				close(c.release)
				if err := <-leader; !errors.Is(err, failure) {
					t.Fatalf("leader: %v", err)
				}
				synctest.Wait()
				if failure == ErrUnavailable {
					if !errors.Is(err, failure) || len(c.takeCalls()) != 1 {
						t.Fatalf("waiter did not share failure: %v", err)
					}
				} else if err != nil || !bytes.Equal(got, pages[1]) || len(c.takeCalls()) != 2 {
					t.Fatalf("waiter did not recover from leader cancellation: %v", err)
				}
			})
		})
	}
}

func TestRangeChunkReaderCloseDuringGET(t *testing.T) {
	pages := rangeTestPages(2)
	r, c := openBlockedRangeReader(t, pages, RangeChunkReaderOptions{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := r.ReadChunk(ctx, 0)
		done <- err
	}()
	select {
	case <-c.started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if other, err := r.ReadChunk(ctx, 1); err != nil || !bytes.Equal(other, pages[1]) {
		t.Fatalf("independent read blocked or failed: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	close(c.release)
	if err := <-done; err != nil && !errors.Is(err, os.ErrClosed) {
		t.Fatalf("in-flight read: %v", err)
	}
	if r.Stats().CacheBytes != 0 {
		t.Fatal("in-flight read refilled the closed cache")
	}
}

func TestRangeChunkReaderInvalidInputs(t *testing.T) {
	c := newRangeTestClient(t, rangeTestPages(2), EncodeRangeChunkOptions{})
	ctx := t.Context()
	if _, err := OpenRangeChunkReader(ctx, nil, rangeTestKey, RangeChunkReaderOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil client: %v", err)
	}
	if _, err := OpenRangeChunkReader(ctx, c, "", RangeChunkReaderOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty key: %v", err)
	}
	for _, opts := range []RangeChunkReaderOptions{
		{MaxCoalesceGapBytes: -1}, {MaxRangeBytes: -1}, {InitialTailReadBytes: RangeChunkFooterSize - 1},
		{MaxIndexBytes: -1}, {CacheMaxBytes: -1}, {MaxRetries: -1}, {RetryBaseBackoff: -1},
		{RetryMaxBackoff: -1}, {RetryBaseBackoff: time.Second, RetryMaxBackoff: time.Millisecond},
	} {
		if _, err := OpenRangeChunkReader(ctx, c, rangeTestKey, opts); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid options %+v: %v", opts, err)
		}
	}
	if c.heads != 0 {
		t.Fatalf("HEADs on invalid input: %d", c.heads)
	}
	r := openRangeTestReader(t, c, RangeChunkReaderOptions{})
	for _, ids := range [][]int{{-1}, {0, 2}} {
		if _, err := r.ReadChunks(ctx, ids); !errors.Is(err, ErrInvalid) {
			t.Fatalf("indices %v: %v", ids, err)
		}
	}
	if got, err := r.ReadChunks(ctx, nil); err != nil || len(got) != 0 || len(c.calls) != 0 {
		t.Fatalf("empty or invalid reads: %v, chunks=%d GETs=%v", err, len(got), c.calls)
	}
}

func TestRangeChunkReaderMinIOAdapter(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		key := strings.TrimPrefix(req.URL.Path, "/checkpoints/")
		w.Header().Set("Last-Modified", time.Unix(0, 0).UTC().Format(http.TimeFormat))
		w.Header().Set("ETag", `"version-1"`)
		if req.Method == http.MethodHead {
			if key != rangeTestKey {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", "10")
			return
		}
		if req.Method != http.MethodGet || req.Header.Get("Range") != "bytes=2-5" || req.Header.Get("If-Match") != `"version-1"` {
			t.Errorf("unexpected request: %s Range=%q If-Match=%q", req.Method, req.Header.Get("Range"), req.Header.Get("If-Match"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if code, err := strconv.Atoi(key); err == nil {
			w.WriteHeader(code)
			return
		}
		body := "2345"
		switch key {
		case "short":
			body = "234"
		case "long":
			body = "23456"
		case "changed":
			w.Header().Set("ETag", `"version-2"`)
		}
		w.Header().Set("Content-Range", "bytes 2-5/10")
		w.WriteHeader(http.StatusPartialContent)
		if key == "short" || key == "long" {
			w.(http.Flusher).Flush() // chunked response: no declared length to trust
		}
		io.WriteString(w, body)
	}))
	defer server.Close()
	client, err := minio.New(strings.TrimPrefix(server.URL, "http://"), &minio.Options{Region: "us-east-1", MaxRetries: 1, BucketLookup: minio.BucketLookupPath})
	if err != nil {
		t.Fatal(err)
	}
	adapter := MinIORangeObjectClient{Client: client, Bucket: "checkpoints"}
	ctx := t.Context()
	size, etag, err := adapter.HeadObject(ctx, rangeTestKey)
	if err != nil || size != 10 || etag != rangeTestETag {
		t.Fatalf("HEAD: size=%d ETag=%q err=%v", size, etag, err)
	}
	if _, _, err := adapter.HeadObject(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("HEAD 404: %v", err)
	}
	if got, err := adapter.GetObjectRange(ctx, rangeTestKey, 2, 4, etag); err != nil || string(got) != "2345" {
		t.Fatalf("GET: %q, %v", got, err)
	}
	for _, tc := range []struct {
		key  string
		want error
	}{
		{"412", ErrETagMismatch}, {"404", ErrNotFound}, {"403", ErrUnavailable}, {"416", ErrCorrupt},
		{"429", ErrRangeTransient}, {"500", ErrRangeTransient}, {"502", ErrRangeTransient}, {"503", ErrRangeTransient}, {"504", ErrRangeTransient},
		{"short", ErrCorrupt}, {"long", ErrCorrupt}, {"changed", ErrETagMismatch},
	} {
		_, err := adapter.GetObjectRange(ctx, tc.key, 2, 4, etag)
		if !errors.Is(err, tc.want) || IsRetryableRangeError(err) != (tc.want == ErrRangeTransient) {
			t.Errorf("GET %s: %v, want %v", tc.key, err, tc.want)
		}
		if tc.want == ErrRangeTransient {
			var status *RangeStatusError
			if !errors.As(err, &status) || strconv.Itoa(status.StatusCode) != tc.key || !errors.Is(errors.Unwrap(status), ErrRangeTransient) {
				t.Errorf("GET %s lost HTTP status or transient cause: %v", tc.key, err)
			}
		}
	}
	if _, err := adapter.GetObjectRange(ctx, rangeTestKey, 2, 4, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unconditional GET: %v", err)
	}
	if _, err := adapter.GetObjectRange(ctx, rangeTestKey, math.MaxInt64, 2, etag); !errors.Is(err, ErrInvalid) {
		t.Fatalf("overflowing GET: %v", err)
	}
}
