package checkpointstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"slices"
	"testing"
	"testing/synctest"
)

func encodeRangeV2TestObject(t *testing.T, pages [][]byte, opts EncodeRangeChunkOptions) (*rangeTestClient, RangeRestoreRef, int64) {
	t.Helper()
	input := bytes.NewReader(bytes.Join(pages, nil))
	dst := unlinkedRangeFile(t)
	n, sha, indexSHA, err := EncodeRangeChunkedV2ToFile(t.Context(), input, dst, input.Size(), rangePage, opts)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(io.NewSectionReader(dst, 0, n))
	if err != nil {
		t.Fatal(err)
	}
	st, err := dst.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if n != st.Size() || sha != digest(data) {
		t.Fatalf("incorrect object size or digest: size=%d file=%d", n, st.Size())
	}
	return &rangeTestClient{data: data, etag: rangeTestETag}, RangeRestoreRef{
		FormatVersion: 2, RangeObject: objectRef{SHA256: sha, Bytes: n}, IndexSHA256: indexSHA,
	}, input.Size()
}

func rangeV2TestMetadata(data []byte) (index, table, footer []byte) {
	end := len(data) - RangeChunkFooterSize
	footer = data[end:]
	start := binary.LittleEndian.Uint64(footer[32:])
	tableOffset := start + binary.LittleEndian.Uint64(footer[40:])
	return data[start:tableOffset], data[tableOffset:end], footer
}

func sealRangeV2TestFooter(footer []byte) {
	binary.LittleEndian.PutUint32(footer[52:], crc32.Checksum(footer[:52], rangeChunkCRC))
}

func TestRangeChunkV2DeterministicWireAndRoundTrip(t *testing.T) {
	pages := rangeWriterPages()
	clear(pages[len(pages)-1]) // Also exercise a short sparse chunk.
	opts := EncodeRangeChunkOptions{Zstd: true, SparseZeros: true, GapBytes: 17}
	c, ref, logicalSize := encodeRangeV2TestObject(t, pages, opts)
	again, againRef, _ := encodeRangeV2TestObject(t, pages, opts)
	if againRef != ref || !bytes.Equal(c.data, again.data) {
		t.Fatal("encoding the same RAM image changed its bytes or digests")
	}

	// The wire payload and index match the independent legacy encoder; only
	// the digest table and the versioned footer are new.
	legacy, err := referenceRangeObject(pages, rangePage, opts)
	if err != nil {
		t.Fatal(err)
	}
	legacyFooterAt := len(legacy) - RangeChunkFooterSize
	footer := bytes.Clone(legacy[legacyFooterAt:])
	copy(footer, "CGUFFD2\x00")
	binary.LittleEndian.PutUint32(footer[8:], 2)
	sealRangeV2TestFooter(footer)
	want := legacy[:legacyFooterAt:legacyFooterAt]
	for _, page := range pages {
		sum := sha256.Sum256(page)
		want = append(want, sum[:]...)
	}
	want = append(want, footer...)
	indexAt := int64(binary.LittleEndian.Uint64(footer[32:]))
	if !bytes.Equal(c.data, want) || ref.IndexSHA256 != digest(want[indexAt:]) {
		t.Fatal("wire layout or whole metadata digest does not match CGUFFD2")
	}

	for _, tc := range []struct {
		name string
		tail int64
	}{
		{"split index table", RangeChunkFooterSize + 1},
		{"single read", int64(len(c.data))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := OpenRangeChunkV2(t.Context(), c, rangeTestKey, RangeChunkReaderOptions{InitialTailReadBytes: tc.tail}, &ref, logicalSize)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			calls := c.takeCalls()
			if tc.tail < int64(len(c.data)) && !slices.Equal(calls, []rangeTestCall{
				{int64(len(c.data)) - tc.tail, tc.tail, rangeTestETag},
				{indexAt, int64(len(c.data)) - tc.tail - indexAt, rangeTestETag},
			}) {
				t.Fatalf("metadata GETs crossed into the payload: %v", calls)
			}
			order := []int{3, 1, 2, 0, 4, 3}
			got, err := r.ReadChunks(t.Context(), order)
			if err != nil {
				t.Fatal(err)
			}
			checkRangeChunks(t, got, pages, order)
			if calls := c.takeCalls(); len(calls) != 1 {
				t.Fatalf("non-sparse payloads did not coalesce: %v", calls)
			}
			got[0][0] ^= 1
			checkRangeChunks(t, got[1:], pages, order[1:])
			for _, read := range []func(ctx context.Context, chunks []int) ([][]byte, error){r.ReadChunks, r.ReadChunksUncached} {
				got, err := read(t.Context(), order)
				if err != nil {
					t.Fatal(err)
				}
				checkRangeChunks(t, got, pages, order)
			}
			if calls := c.takeCalls(); len(calls) != 0 {
				t.Fatalf("verified cache hits and sparse chunks made GETs: %v", calls)
			}
		})
	}

	if r, err := OpenRangeChunkReader(t.Context(), c, rangeTestKey, RangeChunkReaderOptions{}); r != nil || !errors.Is(err, ErrCorrupt) {
		t.Fatalf("legacy opener accepted v2: reader=%p err=%v", r, err)
	}
	v1 := &rangeTestClient{data: legacy, etag: rangeTestETag}
	ref.RangeObject.Bytes = int64(len(legacy))
	if r, err := OpenRangeChunkV2(t.Context(), v1, rangeTestKey, RangeChunkReaderOptions{}, &ref, logicalSize); r != nil || !errors.Is(err, ErrCorrupt) {
		t.Fatalf("authenticated opener accepted v1: reader=%p err=%v", r, err)
	}
}

func TestRangeChunkV2RejectsInvalidMetadata(t *testing.T) {
	pages := [][]byte{make([]byte, rangePage), bytes.Repeat([]byte{7}, rangePage)}
	c, ref, logicalSize := encodeRangeV2TestObject(t, pages, EncodeRangeChunkOptions{SparseZeros: true})
	for _, tc := range []struct {
		name string
		edit func(data []byte, ref *RangeRestoreRef, size *int64)
		gets int
	}{
		{"object size differs", func(_ []byte, ref *RangeRestoreRef, _ *int64) { ref.RangeObject.Bytes-- }, 0},
		{"logical size differs", func(_ []byte, _ *RangeRestoreRef, size *int64) { *size += 1 }, 1},
		{"digest table differs", func(data []byte, _ *RangeRestoreRef, _ *int64) {
			_, table, _ := rangeV2TestMetadata(data)
			table[sha256.Size] ^= 1 // Leaves both CRCs valid.
		}, 2},
		{"index differs despite valid CRCs", func(data []byte, _ *RangeRestoreRef, _ *int64) {
			index, _, footer := rangeV2TestMetadata(data)
			index[RangeChunkIndexEntrySize+16] ^= 1
			binary.LittleEndian.PutUint32(footer[48:], crc32.Checksum(index, rangeChunkCRC))
			sealRangeV2TestFooter(footer)
		}, 2},
		{"footer differs despite valid CRCs", func(data []byte, _ *RangeRestoreRef, _ *int64) {
			_, _, footer := rangeV2TestMetadata(data)
			binary.LittleEndian.PutUint32(footer[16:], rangePage+1)
			sealRangeV2TestFooter(footer)
		}, 2},
		{"authenticated logical size differs from chunk total", func(data []byte, ref *RangeRestoreRef, size *int64) {
			_, _, footer := rangeV2TestMetadata(data)
			*size += 1
			binary.LittleEndian.PutUint64(footer[24:], uint64(*size))
			sealRangeV2TestFooter(footer)
			ref.IndexSHA256 = digest(data[binary.LittleEndian.Uint64(footer[32:]):])
		}, 2},
		{"authenticated sparse digest invalid", func(data []byte, ref *RangeRestoreRef, _ *int64) {
			_, table, footer := rangeV2TestMetadata(data)
			table[0] ^= 1
			ref.IndexSHA256 = digest(data[binary.LittleEndian.Uint64(footer[32:]):])
		}, 2},
		{"oversized metadata", func(data []byte, _ *RangeRestoreRef, _ *int64) {
			_, _, footer := rangeV2TestMetadata(data)
			binary.LittleEndian.PutUint32(footer[20:], math.MaxUint32)
			binary.LittleEndian.PutUint64(footer[40:], uint64(math.MaxUint32)*RangeChunkIndexEntrySize)
			sealRangeV2TestFooter(footer)
		}, 1},
		{"oversized authenticated sparse chunk", func(data []byte, ref *RangeRestoreRef, _ *int64) {
			index, _, footer := rangeV2TestMetadata(data)
			binary.LittleEndian.PutUint32(index[12:], math.MaxUint32)
			binary.LittleEndian.PutUint32(footer[16:], math.MaxUint32)
			binary.LittleEndian.PutUint32(footer[48:], crc32.Checksum(index, rangeChunkCRC))
			sealRangeV2TestFooter(footer)
			ref.IndexSHA256 = digest(data[binary.LittleEndian.Uint64(footer[32:]):])
		}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := &rangeTestClient{data: bytes.Clone(c.data), etag: rangeTestETag}
			wantRef, wantSize := ref, logicalSize
			tc.edit(candidate.data, &wantRef, &wantSize)
			r, err := OpenRangeChunkV2(t.Context(), candidate, rangeTestKey, RangeChunkReaderOptions{InitialTailReadBytes: RangeChunkFooterSize}, &wantRef, wantSize)
			if r != nil || !errors.Is(err, ErrCorrupt) {
				t.Fatalf("opened invalid object: reader=%p err=%v", r, err)
			}
			if got := candidate.takeCalls(); len(got) != tc.gets {
				t.Fatalf("expected %d bounded metadata GETs, got %v", tc.gets, got)
			}
		})
	}
}

type rangeV2FooterClient struct {
	size   int64
	footer []byte
	calls  []rangeTestCall
}

func (c *rangeV2FooterClient) HeadObject(context.Context, string) (int64, string, error) {
	return c.size, rangeTestETag, nil
}

func (c *rangeV2FooterClient) GetObjectRange(_ context.Context, _ string, offset, length int64, etag string) ([]byte, error) {
	c.calls = append(c.calls, rangeTestCall{offset, length, etag})
	if offset == c.size-RangeChunkFooterSize && length == RangeChunkFooterSize {
		return bytes.Clone(c.footer), nil
	}
	return nil, ErrUnavailable // Stop at the large index GET; no large allocation needed.
}

func TestRangeChunkV2IndexByteLimit(t *testing.T) {
	const (
		chunkSize     = 1 << 20
		bytesPerChunk = RangeChunkIndexEntrySize + sha256.Size
		defaultChunks = (64 << 20) / bytesPerChunk
	)
	for _, tc := range []struct {
		name       string
		chunks     int64
		limit      int64
		wantPrefix bool
	}{
		{"512 GiB with defaults", 512 << 10, 0, true},
		{"last chunk under default cap", defaultChunks, 0, true},
		{"first chunk over default cap", defaultChunks + 1, 0, false},
		{"explicit lower cap", 512 << 10, (512<<10)*bytesPerChunk - 1, false},
		{"explicit higher cap", defaultChunks + 1, (defaultChunks + 1) * bytesPerChunk, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			indexBytes := tc.chunks * bytesPerChunk
			logicalSize := tc.chunks * chunkSize
			f := rangeChunkFooter{
				Magic: [8]byte([]byte(RangeChunkMagicV2)), Version: 2, ChunkSize: chunkSize,
				ChunkCount: uint32(tc.chunks), LogicalSize: uint64(logicalSize),
				IndexLength: uint64(tc.chunks * RangeChunkIndexEntrySize),
			}
			footer, err := binary.Append(nil, binary.LittleEndian, f)
			if err != nil {
				t.Fatal(err)
			}
			sealRangeV2TestFooter(footer)
			c := &rangeV2FooterClient{size: indexBytes + RangeChunkFooterSize, footer: footer}
			ref := RangeRestoreRef{FormatVersion: 2, RangeObject: objectRef{Bytes: c.size}, IndexSHA256: digest(nil)}
			wantCalls := []rangeTestCall{{indexBytes, RangeChunkFooterSize, rangeTestETag}}
			wantErr := ErrCorrupt
			if tc.wantPrefix {
				wantCalls = append(wantCalls, rangeTestCall{0, indexBytes, rangeTestETag})
				wantErr = ErrUnavailable
			}
			opts := RangeChunkReaderOptions{InitialTailReadBytes: RangeChunkFooterSize, MaxIndexBytes: tc.limit}
			if r, err := OpenRangeChunkV2(t.Context(), c, rangeTestKey, opts, &ref, logicalSize); r != nil || !errors.Is(err, wantErr) {
				t.Fatalf("open: reader=%p, err=%v, want %v", r, err, wantErr)
			}
			if !slices.Equal(c.calls, wantCalls) {
				t.Fatalf("metadata GETs=%v, want %v", c.calls, wantCalls)
			}
		})
	}
}

const refreshedRangeTestETag = "version-2"

type rangeV2BeforeGetClient struct {
	*rangeTestClient
	before func(offset int64, etag string)
}

func (c rangeV2BeforeGetClient) GetObjectRange(ctx context.Context, key string, offset, length int64, etag string) ([]byte, error) {
	c.before(offset, etag)
	return c.rangeTestClient.GetObjectRange(ctx, key, offset, length, etag)
}

func TestRangeChunkV2RefreshDuringOpen(t *testing.T) {
	pages := rangeTestPages(2)
	for _, get := range []int{1, 2} {
		name := []string{"tail", "prefix"}[get-1]
		t.Run(name, func(t *testing.T) {
			c, ref, logicalSize := encodeRangeV2TestObject(t, pages, EncodeRangeChunkOptions{})
			c.changeOnGET = get
			opts := RangeChunkReaderOptions{InitialTailReadBytes: RangeChunkFooterSize}
			r, err := OpenRangeChunkV2(t.Context(), c, rangeTestKey, opts, &ref, logicalSize)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()

			footerAt := ref.RangeObject.Bytes - RangeChunkFooterSize
			indexBytes := footerAt - logicalSize
			want := []rangeTestCall{
				{footerAt, RangeChunkFooterSize, rangeTestETag},
				{logicalSize, indexBytes, rangeTestETag},
			}[:get:get]
			want = append(want,
				rangeTestCall{footerAt, RangeChunkFooterSize, refreshedRangeTestETag},
				rangeTestCall{logicalSize, indexBytes, refreshedRangeTestETag},
			)
			if calls := c.takeCalls(); !slices.Equal(calls, want) || c.heads != 2 || r.ETag() != refreshedRangeTestETag {
				t.Fatalf("open did not restart metadata reads on the new pin: HEADs=%d GETs=%v ETag=%q", c.heads, calls, r.ETag())
			}
			if got, err := r.ReadChunk(t.Context(), 1); err != nil || !bytes.Equal(got, pages[1]) {
				t.Fatalf("read with refreshed pin: %v", err)
			}
		})
	}
}

func TestRangeChunkV2RefreshRejectsChangedObject(t *testing.T) {
	pages := rangeTestPages(2)
	for _, tc := range []struct {
		name          string
		edit          func([]byte) []byte
		metadataGETs  int
		metadataValid bool
	}{
		{"object size", func(data []byte) []byte { return append(data, 0) }, 0, false},
		{"index", func(data []byte) []byte {
			index, _, footer := rangeV2TestMetadata(data)
			index[RangeChunkIndexEntrySize+16] ^= 1
			binary.LittleEndian.PutUint32(footer[48:], crc32.Checksum(index, rangeChunkCRC))
			sealRangeV2TestFooter(footer)
			return data
		}, 2, false},
		{"digest table", func(data []byte) []byte {
			_, table, _ := rangeV2TestMetadata(data)
			table[sha256.Size] ^= 1
			return data
		}, 2, false},
		{"footer", func(data []byte) []byte {
			_, _, footer := rangeV2TestMetadata(data)
			binary.LittleEndian.PutUint32(footer[16:], rangePage+1)
			sealRangeV2TestFooter(footer)
			return data
		}, 2, false},
		{"payload", func(data []byte) []byte {
			data[rangePage] ^= 1
			return data
		}, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ref, logicalSize := encodeRangeV2TestObject(t, pages, EncodeRangeChunkOptions{})
			opts := RangeChunkReaderOptions{InitialTailReadBytes: RangeChunkFooterSize}
			r, err := OpenRangeChunkV2(t.Context(), c, rangeTestKey, opts, &ref, logicalSize)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()

			if got, err := r.ReadChunk(t.Context(), 0); err != nil || !bytes.Equal(got, pages[0]) {
				t.Fatalf("seed cache: %v", err)
			}
			c.takeCalls()
			original := c.data
			c.data, c.etag = tc.edit(bytes.Clone(original)), refreshedRangeTestETag
			if got, err := r.ReadChunk(t.Context(), 1); got != nil || !errors.Is(err, ErrCorrupt) || !IsPermanentRangeError(err) {
				t.Fatalf("accepted changed %s: %v", tc.name, err)
			}

			wantETag, wantGETs := rangeTestETag, 1+tc.metadataGETs
			if tc.metadataValid {
				wantETag, wantGETs = refreshedRangeTestETag, wantGETs+1
			}
			if calls := c.takeCalls(); len(calls) != wantGETs || calls[0].etag != rangeTestETag ||
				c.heads != 2 || r.ETag() != wantETag {
				t.Fatalf("HEADs=%d GETs=%v ETag=%q, want %d GETs and ETag %q", c.heads, calls, r.ETag(), wantGETs, wantETag)
			}

			c.data = original
			if tc.metadataValid {
				// Bad payloads aren't cached or treated as authentication failures.
				if got, err := r.ReadChunk(t.Context(), 1); err != nil || !bytes.Equal(got, pages[1]) {
					t.Fatalf("corrected payload was not fetched: %v", err)
				}
			} else if got, err := r.ReadChunk(t.Context(), 0); got != nil || !errors.Is(err, ErrCorrupt) ||
				len(c.takeCalls()) != 0 || c.heads != 2 {
				t.Fatalf("permanent authentication failure was not retained: %v", err)
			}
		})
	}
}

func TestRangeChunkV2RefreshDoesNotChain(t *testing.T) {
	for _, phase := range []string{"open", "refresh metadata", "retry payload"} {
		t.Run(phase, func(t *testing.T) {
			c, ref, logicalSize := encodeRangeV2TestObject(t, rangeTestPages(1), EncodeRangeChunkOptions{})
			footerAt := ref.RangeObject.Bytes - RangeChunkFooterSize
			changeAt := logicalSize
			if phase == "retry payload" {
				changeAt = 0
			}
			client := rangeV2BeforeGetClient{c, func(offset int64, etag string) {
				if offset == changeAt && etag == refreshedRangeTestETag {
					c.etag = "version-3"
				}
			}}
			opts := RangeChunkReaderOptions{InitialTailReadBytes: RangeChunkFooterSize}
			if phase == "open" {
				c.changeOnGET = 1
				r, err := OpenRangeChunkV2(t.Context(), client, rangeTestKey, opts, &ref, logicalSize)
				if r != nil || !errors.Is(err, ErrETagMismatch) || c.heads != 2 || len(c.calls) != 3 {
					t.Fatalf("open on a second refresh: reader=%p err=%v HEADs=%d GETs=%v", r, err, c.heads, c.calls)
				}
				return
			}

			r, err := OpenRangeChunkV2(t.Context(), client, rangeTestKey, opts, &ref, logicalSize)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			c.takeCalls()
			c.etag = refreshedRangeTestETag
			if got, err := r.ReadChunk(t.Context(), 0); got != nil || !errors.Is(err, ErrETagMismatch) {
				t.Fatalf("read on a second refresh: %v", err)
			}
			want := []rangeTestCall{
				{0, rangePage, rangeTestETag},
				{footerAt, RangeChunkFooterSize, refreshedRangeTestETag},
				{logicalSize, footerAt - logicalSize, refreshedRangeTestETag},
			}
			if phase == "retry payload" {
				want = append(want, rangeTestCall{0, rangePage, refreshedRangeTestETag})
			}
			if calls := c.takeCalls(); !slices.Equal(calls, want) || c.heads != 2 {
				t.Fatalf("bounded refresh: HEADs=%d GETs=%v, want %v", c.heads, calls, want)
			}
		})
	}
}

func TestRangeChunkV2ConcurrentRefresh(t *testing.T) {
	pages := rangeTestPages(3)
	c, ref, logicalSize := encodeRangeV2TestObject(t, pages, EncodeRangeChunkOptions{})
	synctest.Test(t, func(t *testing.T) {
		validating, lateMismatch := make(chan struct{}), make(chan struct{})
		client := rangeV2BeforeGetClient{c, func(offset int64, etag string) {
			switch {
			case offset == logicalSize && etag == refreshedRangeTestETag:
				<-validating
			case offset == 2*rangePage && etag == rangeTestETag:
				<-lateMismatch
			}
		}}
		opts := RangeChunkReaderOptions{InitialTailReadBytes: RangeChunkFooterSize}
		r, err := OpenRangeChunkV2(t.Context(), client, rangeTestKey, opts, &ref, logicalSize)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		c.takeCalls()
		c.etag = refreshedRangeTestETag

		done := make(chan struct{}, 4)
		read := func(idx int, hydrate bool) {
			defer func() { done <- struct{}{} }()
			read := r.ReadChunks
			if hydrate {
				read = r.ReadChunksUncached
			}
			got, err := read(t.Context(), []int{idx})
			if err != nil || len(got) != 1 || !bytes.Equal(got[0], pages[idx]) {
				t.Errorf("read chunk %d after refresh: %v", idx, err)
			}
		}
		go read(0, true)
		synctest.Wait()
		go read(1, false)
		go read(2, false)
		synctest.Wait()
		if etag := r.ETag(); etag != rangeTestETag || c.heads != 2 {
			t.Errorf("published early or duplicated refresh: ETag=%q HEADs=%d", etag, c.heads)
		}
		go func() {
			defer func() { done <- struct{}{} }()
			for range 100 {
				if etag := r.ETag(); etag != rangeTestETag && etag != refreshedRangeTestETag {
					t.Errorf("invalid concurrent ETag %q", etag)
				}
			}
		}()
		close(validating)
		synctest.Wait()
		if etag := r.ETag(); etag != refreshedRangeTestETag {
			t.Errorf("verified pin was not published: %q", etag)
		}
		close(lateMismatch)
		for range 4 {
			<-done
		}

		calls := c.takeCalls()
		footerAt := ref.RangeObject.Bytes - RangeChunkFooterSize
		want := []rangeTestCall{
			{footerAt, RangeChunkFooterSize, refreshedRangeTestETag},
			{logicalSize, footerAt - logicalSize, refreshedRangeTestETag},
		}
		for idx := range pages {
			offset := int64(idx * rangePage)
			want = append(want, rangeTestCall{offset, rangePage, rangeTestETag}, rangeTestCall{offset, rangePage, refreshedRangeTestETag})
		}
		if c.heads != 2 || len(calls) != len(want) {
			t.Fatalf("expected both stale and retried payloads and one authentication: HEADs=%d GETs=%v", c.heads, calls)
		}
		for _, call := range want {
			if !slices.Contains(calls, call) {
				t.Errorf("missing GET %v in %v", call, calls)
			}
		}
	})
}

func TestRangeChunkV2DemandSurvivesCanceledHydrationRefresh(t *testing.T) {
	pages := rangeTestPages(2)
	c, ref, logicalSize := encodeRangeV2TestObject(t, pages, EncodeRangeChunkOptions{})
	synctest.Test(t, func(t *testing.T) {
		unblock := make(chan struct{})
		blockFirst := true
		client := rangeV2BeforeGetClient{c, func(offset int64, etag string) {
			if offset == logicalSize && etag == refreshedRangeTestETag && blockFirst {
				blockFirst = false
				<-unblock
			}
		}}
		opts := RangeChunkReaderOptions{InitialTailReadBytes: RangeChunkFooterSize}
		r, err := OpenRangeChunkV2(t.Context(), client, rangeTestKey, opts, &ref, logicalSize)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		c.etag = refreshedRangeTestETag

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		hydrated := make(chan error, 1)
		go func() {
			_, err := r.ReadChunksUncached(ctx, []int{0})
			hydrated <- err
		}()
		synctest.Wait()

		demand := make(chan struct{})
		go func() {
			defer close(demand)
			got, err := r.ReadChunk(t.Context(), 1)
			if err != nil || !bytes.Equal(got, pages[1]) {
				t.Errorf("demand read inherited hydration cancellation: %v", err)
			}
		}()
		synctest.Wait()
		cancel()
		close(unblock)
		if err := <-hydrated; !errors.Is(err, context.Canceled) {
			t.Errorf("canceled hydration: %v", err)
		}
		<-demand
		if etag := r.ETag(); etag != refreshedRangeTestETag || c.heads != 3 {
			t.Fatalf("demand did not finish re-authentication: ETag=%q HEADs=%d", etag, c.heads)
		}
	})
}

func TestRangeChunkV2RejectsPayloadWithValidCRCs(t *testing.T) {
	for _, tc := range []struct {
		name string
		zstd bool
	}{
		{"raw", false},
		{"zstd", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pages := rangeTestPages(2)
			c, ref, logicalSize := encodeRangeV2TestObject(t, pages, EncodeRangeChunkOptions{Zstd: tc.zstd})
			_, table, footer := rangeV2TestMetadata(c.data)
			// The payload, index, and footer CRCs are still valid. The
			// authenticated table describes different logical chunk bytes.
			copy(table[sha256.Size:], table[:sha256.Size])
			ref.IndexSHA256 = digest(c.data[binary.LittleEndian.Uint64(footer[32:]):])
			r, err := OpenRangeChunkV2(t.Context(), c, rangeTestKey, RangeChunkReaderOptions{}, &ref, logicalSize)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			c.takeCalls()
			if chunks, err := r.ReadChunksUncached(t.Context(), []int{0, 1}); chunks != nil || !errors.Is(err, ErrCorrupt) {
				t.Fatalf("background batch accepted bad bytes: %v", err)
			}
			if chunks, err := r.ReadChunks(t.Context(), []int{0, 1}); chunks != nil || !errors.Is(err, ErrCorrupt) {
				t.Fatalf("demand batch accepted bad bytes: %v", err)
			}
			if calls := c.takeCalls(); len(calls) != 2 {
				t.Fatalf("expected one coalesced GET per rejected read, got %v", calls)
			}
			if got, err := r.ReadChunk(t.Context(), 0); !bytes.Equal(got, pages[0]) || err != nil || len(c.takeCalls()) != 0 {
				t.Fatalf("authenticated sibling wasn't cached: %v", err)
			}
			if got, err := r.ReadChunk(t.Context(), 1); got != nil || !errors.Is(err, ErrCorrupt) || len(c.takeCalls()) != 1 {
				t.Fatalf("unauthenticated chunk was cached or served: %v", err)
			}
		})
	}
}

func TestRangeChunkV2CorruptSharedMissFailsAllReaders(t *testing.T) {
	c, ref, logicalSize := encodeRangeV2TestObject(t, rangeTestPages(1), EncodeRangeChunkOptions{})
	_, table, footer := rangeV2TestMetadata(c.data)
	table[0] ^= 1
	ref.IndexSHA256 = digest(c.data[binary.LittleEndian.Uint64(footer[32:]):])
	synctest.Test(t, func(t *testing.T) {
		blocked := &blockedRangeClient{rangeTestClient: c, started: make(chan struct{}), release: make(chan struct{})}
		r, err := OpenRangeChunkV2(t.Context(), blocked, rangeTestKey, RangeChunkReaderOptions{InitialTailReadBytes: RangeChunkFooterSize}, &ref, logicalSize)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		c.takeCalls()
		done := make(chan struct{}, 2)
		for range 2 {
			go func() {
				defer func() { done <- struct{}{} }()
				if data, err := r.ReadChunk(t.Context(), 0); data != nil || !errors.Is(err, ErrCorrupt) {
					t.Errorf("shared miss accepted corrupt bytes: %v", err)
				}
			}()
		}
		synctest.Wait()
		close(blocked.release)
		<-done
		<-done
		if calls := c.takeCalls(); len(calls) != 1 {
			t.Fatalf("shared corrupt read should issue a single GET, got %v", calls)
		}
	})
}
