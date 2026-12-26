package checkpointstore

import (
	"bytes"
	"cmp"
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"math/bits"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/minio/minio-go/v7"
)

var (
	ErrETagMismatch   = errors.New("checkpoint object ETag changed")
	ErrRangeTransient = errors.New("transient checkpoint range request failure")
)

// RangeStatusError preserves an adapter's cause while allowing classification
// by HTTP status alone. Message should not contain private object details.
type RangeStatusError struct {
	StatusCode int
	Message    string
	Err        error
}

func (e RangeStatusError) Error() string {
	msg := fmt.Sprintf("checkpoint range: HTTP %d %s", e.StatusCode, cmp.Or(e.Message, http.StatusText(e.StatusCode)))
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e RangeStatusError) Unwrap() error       { return e.Err }
func (e RangeStatusError) HTTPStatusCode() int { return e.StatusCode }

func (e RangeStatusError) Is(target error) bool {
	switch target {
	case ErrETagMismatch:
		return e.StatusCode == http.StatusPreconditionFailed
	case ErrNotFound:
		return e.StatusCode == http.StatusNotFound
	case ErrRangeTransient:
		return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500 && e.StatusCode < 600
	}
	return false
}

func IsETagMismatch(err error) bool { return errors.Is(err, ErrETagMismatch) }

// IsPermanentRangeError identifies failures that take precedence over a
// wrapped timeout or transient transport error, including a changed ETag.
func IsPermanentRangeError(err error) bool {
	if IsETagMismatch(err) || errors.Is(err, ErrCorrupt) || errors.Is(err, ErrNotFound) ||
		errors.Is(err, ErrInvalid) || errors.Is(err, context.Canceled) {
		return true
	}
	type statusError interface {
		error
		HTTPStatusCode() int
	}
	if status, ok := errors.AsType[statusError](err); ok {
		code := status.HTTPStatusCode()
		return code >= 400 && code < 500 && code != http.StatusTooManyRequests
	}
	return false
}

// IsRetryableRangeError permits retrying only known transient failures
// within the current request's deadline.
func IsRetryableRangeError(err error) bool {
	if err == nil || IsPermanentRangeError(err) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var network net.Error
	return errors.Is(err, ErrRangeTransient) || errors.As(err, &network) && (network.Timeout() || network.Temporary())
}

// RangeObjectClient returns caller-owned bytes for exactly the requested
// interval. It must enforce If-Match and support concurrent calls.
type RangeObjectClient interface {
	HeadObject(ctx context.Context, key string) (size int64, etag string, err error)
	GetObjectRange(ctx context.Context, key string, offset, length int64, ifMatchETag string) ([]byte, error)
}

// MinIORangeObjectClient borrows Client. Set minio.Options.MaxRetries to 1
// when constructing it to leave the entire retry budget to RangeChunkReader.
type MinIORangeObjectClient struct {
	Client *minio.Client
	Bucket string
}

func (c MinIORangeObjectClient) HeadObject(ctx context.Context, key string) (int64, string, error) {
	if c.Client == nil || c.Bucket == "" || key == "" {
		return 0, "", ErrInvalid
	}
	info, err := c.Client.StatObject(ctx, c.Bucket, key, minio.StatObjectOptions{})
	if err != nil {
		return 0, "", minioRangeError(ctx, err)
	}
	return info.Size, info.ETag, nil
}

func (c MinIORangeObjectClient) GetObjectRange(ctx context.Context, key string, offset, length int64, ifMatchETag string) ([]byte, error) {
	if c.Client == nil || c.Bucket == "" || key == "" || offset < 0 || length <= 0 || length > math.MaxInt || offset > math.MaxInt64-length {
		return nil, ErrInvalid
	}
	var opts minio.GetObjectOptions
	if opts.SetRange(offset, offset+length-1) != nil || opts.SetMatchETag(ifMatchETag) != nil {
		return nil, ErrInvalid
	}
	// Core.GetObject issues the conditional GET directly, without a lazy
	// object's additional stat/seek operations.
	body, info, _, err := (minio.Core{Client: c.Client}).GetObject(ctx, c.Bucket, key, opts)
	if err != nil {
		return nil, minioRangeError(ctx, err)
	}
	defer body.Close()
	if info.ETag != "" && info.ETag != ifMatchETag {
		return nil, ErrETagMismatch
	}
	if info.Size >= 0 && info.Size != length {
		return nil, ErrCorrupt
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(body, data); err != nil {
		return nil, minioRangeError(ctx, err)
	}
	var extra [1]byte
	if _, err := io.ReadFull(body, extra[:]); err != io.EOF {
		if err != nil {
			return nil, minioRangeError(ctx, err)
		}
		return nil, ErrCorrupt
	}
	return data, nil
}

func minioRangeError(ctx context.Context, err error) error {
	resp := minio.ToErrorResponse(err)
	switch {
	case resp.StatusCode == http.StatusPreconditionFailed || resp.Code == "PreconditionFailed":
		return ErrETagMismatch
	case resp.StatusCode == http.StatusNotFound || resp.Code == "NoSuchKey" || resp.Code == "NoSuchObject":
		return ErrNotFound
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
		return ErrCorrupt
	case resp.Code == "AccessDenied" || resp.Code == "NoSuchBucket" ||
		resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests:
		return ErrUnavailable
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return ErrCorrupt
	}
	status := &RangeStatusError{StatusCode: resp.StatusCode}
	if IsRetryableRangeError(status) || resp.Code == "SlowDown" || resp.Code == "ServiceUnavailable" {
		status.Err = ErrRangeTransient
		return status
	}
	if IsRetryableRangeError(err) {
		return ErrRangeTransient
	}
	return ErrUnavailable
}

const (
	RangeChunkFooterSize            = 56
	RangeChunkIndexEntrySize        = 24
	RangeChunkFlagZstd       uint32 = 1 << 0
	RangeChunkFlagZero       uint32 = 1 << 1

	rangeChunkMagic   = "CGUFFD1\n"
	rangeChunkVersion = 1
)

var rangeChunkCRC = crc32.MakeTable(crc32.Castagnoli)

// The v1 wire layout is stored chunks (with optional gaps), a dense index,
// then this footer. Both structs are encoded field-by-field in little endian.
// FooterCRC32C covers all preceding footer bytes, including IndexCRC32C.
type rangeChunkFooter struct {
	Magic        [8]byte
	Version      uint32
	Flags        uint32
	ChunkSize    uint32
	ChunkCount   uint32
	LogicalSize  uint64
	IndexOffset  uint64
	IndexLength  uint64
	IndexCRC32C  uint32
	FooterCRC32C uint32
}

// RangeChunkIndexEntry describes one logical chunk. CRC32C always covers the
// logical bytes, including decompressed data and implicit sparse zeros.
type RangeChunkIndexEntry struct {
	Offset        uint64
	StoredLength  uint32
	LogicalLength uint32
	CRC32C        uint32
	Flags         uint32
}

// EncodeRangeChunkOptions controls storage, not the logical chunk contents.
type EncodeRangeChunkOptions struct {
	Zstd        bool // compress each chunk independently when it saves space
	SparseZeros bool // omit the payload of all-zero chunks
	GapBytes    int  // zero padding between stored chunks, outside their CRCs
}

// EncodeRangeChunkedObject builds a v1 object from nonempty logical chunks.
func EncodeRangeChunkedObject(chunks [][]byte, chunkSize uint32, opts EncodeRangeChunkOptions) ([]byte, error) {
	return encodeRangeChunks(len(chunks), chunkSize, opts, func(i int) ([]byte, error) {
		return chunks[i], nil
	})
}

// EncodeRangeChunkedReader reads exactly logicalSize bytes in order, reusing
// the input buffer across chunks. It does not close r or read beyond that size.
func EncodeRangeChunkedReader(ctx context.Context, r io.Reader, logicalSize int64, chunkSize uint32, opts EncodeRangeChunkOptions) ([]byte, error) {
	if r == nil || logicalSize <= 0 || chunkSize == 0 {
		return nil, ErrInvalid
	}
	count := (logicalSize-1)/int64(chunkSize) + 1
	bufferSize := min(logicalSize, int64(chunkSize))
	if count > math.MaxUint32 || count > (math.MaxInt-RangeChunkFooterSize)/RangeChunkIndexEntrySize || bufferSize > math.MaxInt {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var buf []byte
	source := contextReader{ctx, r}
	remaining := logicalSize
	encoded, err := encodeRangeChunks(int(count), chunkSize, opts, func(_ int) ([]byte, error) {
		if buf == nil {
			buf = make([]byte, int(bufferSize))
		}
		chunk := buf[:min(remaining, bufferSize)]
		if _, err := io.ReadFull(source, chunk); err != nil {
			return nil, err
		}
		remaining -= int64(len(chunk))
		return chunk, nil
	})
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return encoded, nil
}

func encodeRangeChunks(count int, chunkSize uint32, opts EncodeRangeChunkOptions, next func(int) ([]byte, error)) ([]byte, error) {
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
	for i := range entries {
		chunk, err := next(i)
		if err != nil {
			return nil, err
		}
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

// RangeChunkReaderOptions uses the documented defaults for zero values.
// MaxRangeBytes bounds a payload GET and an individual decoded chunk; the
// separate tail and index limits govern metadata reads.
type RangeChunkReaderOptions struct {
	MaxCoalesceGapBytes  int64 // 64 KiB
	MaxRangeBytes        int64 // 4 MiB
	InitialTailReadBytes int64 // 64 KiB
	MaxIndexBytes        int64 // 16 MiB
	CacheMaxBytes        int64 // 64 MiB
	DisableCache         bool
	MaxRetries           int           // 3 retries after the first attempt
	RetryBaseBackoff     time.Duration // 25 ms
	RetryMaxBackoff      time.Duration // 1 s
	Sleep                func(context.Context, time.Duration) error
}

func (o *RangeChunkReaderOptions) defaults() error {
	o.MaxCoalesceGapBytes = cmp.Or(o.MaxCoalesceGapBytes, 64<<10)
	o.MaxRangeBytes = cmp.Or(o.MaxRangeBytes, 4<<20)
	o.InitialTailReadBytes = cmp.Or(o.InitialTailReadBytes, 64<<10)
	o.MaxIndexBytes = cmp.Or(o.MaxIndexBytes, 16<<20)
	o.CacheMaxBytes = cmp.Or(o.CacheMaxBytes, 64<<20)
	o.MaxRetries = cmp.Or(o.MaxRetries, 3)
	o.RetryBaseBackoff = cmp.Or(o.RetryBaseBackoff, 25*time.Millisecond)
	o.RetryMaxBackoff = cmp.Or(o.RetryMaxBackoff, time.Second)
	if o.MaxCoalesceGapBytes < 0 || o.MaxRangeBytes <= 0 || o.MaxRangeBytes > math.MaxInt ||
		o.InitialTailReadBytes < RangeChunkFooterSize || o.InitialTailReadBytes > math.MaxInt ||
		o.MaxIndexBytes <= 0 || o.MaxIndexBytes > math.MaxInt || o.CacheMaxBytes < 0 || o.MaxRetries < 0 ||
		o.RetryBaseBackoff <= 0 || o.RetryMaxBackoff < o.RetryBaseBackoff {
		return ErrInvalid
	}
	if o.Sleep == nil {
		o.Sleep = sleepRangeRetry
	}
	return nil
}

func sleepRangeRetry(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// RangeChunkReaderStats includes metadata GETs and counts each GET attempt.
// CoalescedChunks counts the additional chunks served without separate GETs.
type RangeChunkReaderStats struct {
	CacheHits, CacheMisses, CacheEvictions, CacheBytes    int64
	RangeRequests, CoalescedChunks, BytesFetched, Retries int64
}

type cachedRangeChunk struct {
	index int
	data  []byte
}

type rangeChunkCall struct {
	index int
	done  chan struct{}
	data  []byte
	err   error
}

// RangeChunkReader is pinned to one immutable object version. Its index is
// read-only after open. The mutex protects lifecycle, cache, calls and stats.
type RangeChunkReader struct {
	client  RangeObjectClient
	key     string
	etag    string
	opts    RangeChunkReaderOptions
	footer  rangeChunkFooter
	entries []RangeChunkIndexEntry

	mu       sync.Mutex
	closed   bool
	cache    map[int]*list.Element
	inflight map[int]*rangeChunkCall // nil entry until a second reader joins
	lru      list.List
	stats    RangeChunkReaderStats
}

func (r *RangeChunkReader) ChunkCount() int     { return len(r.entries) }
func (r *RangeChunkReader) ChunkSize() uint32   { return r.footer.ChunkSize }
func (r *RangeChunkReader) LogicalSize() uint64 { return r.footer.LogicalSize }
func (r *RangeChunkReader) ETag() string        { return r.etag }
func (r *RangeChunkReader) Key() string         { return r.key }

// ChunkEntry returns a copy of the immutable index entry at idx. Sparse entries
// have already passed their logical CRC check. It returns false out of bounds.
func (r *RangeChunkReader) ChunkEntry(idx int) (RangeChunkIndexEntry, bool) {
	if idx < 0 || idx >= len(r.entries) {
		return RangeChunkIndexEntry{}, false
	}
	return r.entries[idx], true
}

func (r *RangeChunkReader) Stats() RangeChunkReaderStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

// OpenRangeChunkReader pins the HEAD result before reading any metadata. The
// second GET, when necessary, ends exactly where the first tail GET started.
func OpenRangeChunkReader(ctx context.Context, client RangeObjectClient, key string, opts RangeChunkReaderOptions) (*RangeChunkReader, error) {
	if client == nil || key == "" || opts.defaults() != nil {
		return nil, ErrInvalid
	}
	r := &RangeChunkReader{client: client, key: key, opts: opts}
	var size int64
	err := r.request(ctx, false, func() error {
		var err error
		size, r.etag, err = client.HeadObject(ctx, key)
		return err
	})
	if err != nil {
		return nil, err
	}
	if size < RangeChunkFooterSize || r.etag == "" {
		return nil, fmt.Errorf("%w: missing range footer or ETag", ErrCorrupt)
	}
	if err := r.readIndex(ctx, size); err != nil {
		return nil, err
	}
	r.inflight = make(map[int]*rangeChunkCall)
	if !opts.DisableCache {
		r.cache = make(map[int]*list.Element)
	}
	return r, nil
}

func (r *RangeChunkReader) readIndex(ctx context.Context, size int64) error {
	tailLen := min(size, r.opts.InitialTailReadBytes)
	tail, err := r.getRange(ctx, size-tailLen, tailLen)
	if err != nil {
		return err
	}
	cut := len(tail) - RangeChunkFooterSize
	buf := tail[cut:]
	f := &r.footer
	if _, err := binary.Decode(buf, binary.LittleEndian, f); err != nil ||
		string(f.Magic[:]) != rangeChunkMagic || f.Version != rangeChunkVersion || f.Flags != 0 ||
		f.FooterCRC32C != crc32.Checksum(buf[:len(buf)-4], rangeChunkCRC) {
		return fmt.Errorf("%w: invalid range footer", ErrCorrupt)
	}
	// Check by subtraction before converting any untrusted offsets to int64.
	end := uint64(size - RangeChunkFooterSize)
	if f.ChunkSize == 0 || f.ChunkCount == 0 || f.IndexLength != uint64(f.ChunkCount)*RangeChunkIndexEntrySize ||
		f.IndexLength > uint64(r.opts.MaxIndexBytes) || f.IndexLength > end || f.IndexOffset != end-f.IndexLength {
		return fmt.Errorf("%w: invalid range index bounds", ErrCorrupt)
	}
	index := tail[:cut]
	if missing := int(f.IndexLength) - len(index); missing > 0 {
		prefix, err := r.getRange(ctx, int64(f.IndexOffset), int64(missing))
		if err != nil {
			return err
		}
		index = append(prefix, index...)
	} else {
		index = index[-missing:]
	}
	if crc32.Checksum(index, rangeChunkCRC) != f.IndexCRC32C {
		return fmt.Errorf("%w: range index checksum", ErrCorrupt)
	}
	r.entries = make([]RangeChunkIndexEntry, f.ChunkCount)
	if _, err := binary.Decode(index, binary.LittleEndian, r.entries); err != nil {
		return ErrCorrupt
	}
	var previousEnd, logicalSize uint64
	var zeroLength, zeroCRC uint32
	for i, e := range r.entries {
		if e.Offset < previousEnd || e.Offset > f.IndexOffset || uint64(e.StoredLength) > f.IndexOffset-e.Offset ||
			e.LogicalLength == 0 || e.LogicalLength > f.ChunkSize || int64(max(e.StoredLength, e.LogicalLength)) > r.opts.MaxRangeBytes {
			return fmt.Errorf("%w: invalid range chunk %d bounds", ErrCorrupt, i)
		}
		switch {
		case e.Flags == 0 && e.StoredLength == e.LogicalLength:
		case e.Flags == RangeChunkFlagZstd && e.StoredLength != 0:
		case e.Flags == RangeChunkFlagZero && e.StoredLength == 0:
			// Fault handlers can trust the zero flag without materializing
			// or rehashing the chunk. Most zero entries share one length.
			if e.LogicalLength != zeroLength {
				zeroLength = e.LogicalLength
				zeroCRC = rangeZeroCRC32C(zeroLength)
			}
			if e.CRC32C != zeroCRC {
				return fmt.Errorf("%w: range chunk %d checksum", ErrCorrupt, i)
			}
		default:
			return fmt.Errorf("%w: invalid range chunk %d encoding", ErrCorrupt, i)
		}
		previousEnd = e.Offset + uint64(e.StoredLength)
		logicalSize += uint64(e.LogicalLength)
	}
	if logicalSize != f.LogicalSize {
		return fmt.Errorf("%w: inconsistent logical size", ErrCorrupt)
	}
	return nil
}

// zeroCRCShift[k] maps a raw CRC state to its value after appending 2^k
// zero bytes. Each row stores the images of the 32 basis vectors.
var zeroCRCShift = sync.OnceValue(func() *[32][32]uint32 {
	shifts := new([32][32]uint32)
	for bit := range shifts[0] {
		crc := uint32(1) << bit
		shifts[0][bit] = crc>>8 ^ rangeChunkCRC[byte(crc)]
	}
	for k := 1; k < len(shifts); k++ {
		for bit, crc := range shifts[k-1] {
			shifts[k][bit] = shiftZeroCRC(&shifts[k-1], crc)
		}
	}
	return shifts
})

func shiftZeroCRC(shift *[32]uint32, crc uint32) uint32 {
	var result uint32
	for crc != 0 {
		result ^= shift[bits.TrailingZeros32(crc)]
		crc &= crc - 1
	}
	return result
}

// Check even unusually large sparse lengths in logarithmic time without
// allocating a zero buffer or doing work proportional to the logical size.
func rangeZeroCRC32C(length uint32) uint32 {
	shifts := zeroCRCShift()
	crc := ^uint32(0)
	for length != 0 {
		crc = shiftZeroCRC(&shifts[bits.TrailingZeros32(length)], crc)
		length &= length - 1
	}
	return ^crc
}

func (r *RangeChunkReader) request(ctx context.Context, rangeGET bool, do func() error) error {
	delay := r.opts.RetryBaseBackoff
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return os.ErrClosed
		}
		if rangeGET {
			r.stats.RangeRequests++
		}
		if attempt > 0 {
			r.stats.Retries++
		}
		r.mu.Unlock()

		err := do()
		if err == nil || attempt >= r.opts.MaxRetries || !IsRetryableRangeError(err) {
			return err
		}
		if err := r.opts.Sleep(ctx, delay-rand.N(delay/2+1)); err != nil {
			return err
		}
		// Saturate without overflowing time.Duration.
		delay += min(delay, r.opts.RetryMaxBackoff-delay)
	}
}

func (r *RangeChunkReader) getRange(ctx context.Context, offset, length int64) ([]byte, error) {
	var data []byte
	err := r.request(ctx, true, func() error {
		var err error
		data, err = r.client.GetObjectRange(ctx, r.key, offset, length, r.etag)
		return err
	})
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.stats.BytesFetched += int64(len(data))
	r.mu.Unlock()
	if int64(len(data)) != length {
		return nil, fmt.Errorf("%w: unexpected range length", ErrCorrupt)
	}
	return data, nil
}

// DecodeAll is concurrency-safe and reuses a bounded pool of decoders. The
// destination capacity, not the frame's advertised size, limits each decode.
var rangeChunkDecoder = sync.OnceValues(func() (*zstd.Decoder, error) {
	return zstd.NewReader(nil, zstd.WithDecodeAllCapLimit(true))
})

func (e RangeChunkIndexEntry) decode(data []byte) ([]byte, error) {
	if e.Flags == RangeChunkFlagZstd {
		decoder, err := rangeChunkDecoder()
		if err != nil {
			return nil, err
		}
		data, err = decoder.DecodeAll(data, make([]byte, 0, e.LogicalLength))
		if err != nil {
			return nil, fmt.Errorf("%w: invalid zstd range chunk: %v", ErrCorrupt, err)
		}
	}
	if len(data) != int(e.LogicalLength) || crc32.Checksum(data, rangeChunkCRC) != e.CRC32C {
		return nil, fmt.Errorf("%w: range chunk length or checksum", ErrCorrupt)
	}
	return data, nil
}

// ReadChunks returns independent, caller-owned buffers in request order,
// including duplicates. No cache lock is held during I/O or decoding.
func (r *RangeChunkReader) ReadChunks(ctx context.Context, chunkIndices []int) ([][]byte, error) {
	return r.readChunks(ctx, chunkIndices, true)
}

// ReadChunksUncached fetches and verifies chunkIndices without inserting into or
// evicting hot demand entries from the LRU. Existing hits do not require GETs
// or change recency. Demand misses never wait on background GETs.
func (r *RangeChunkReader) ReadChunksUncached(ctx context.Context, chunkIndices []int) ([][]byte, error) {
	return r.readChunks(ctx, chunkIndices, false)
}

func (r *RangeChunkReader) readChunks(ctx context.Context, chunkIndices []int, demand bool) (out [][]byte, err error) {
	r.mu.Lock()
	closed := r.closed
	r.mu.Unlock()
	if closed {
		return nil, os.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, idx := range chunkIndices {
		if idx < 0 || idx >= len(r.entries) {
			return nil, ErrInvalid
		}
	}
	out = make([][]byte, len(chunkIndices))
	first := make(map[int]int, len(chunkIndices))
	var missing []int
	var joined []*rangeChunkCall
	for pos, idx := range chunkIndices {
		if _, seen := first[idx]; seen {
			continue
		}
		first[idx] = pos
		if cached, call := r.lookup(idx, demand); cached != nil {
			out[pos] = bytes.Clone(cached)
		} else if call != nil {
			joined = append(joined, call)
		} else if e := r.entries[idx]; e.Flags == RangeChunkFlagZero {
			// Open already verified the checksum; zeros do not need caching.
			out[pos] = make([]byte, e.LogicalLength)
		} else {
			missing = append(missing, idx)
		}
	}

	if demand {
		// A failed span must also wake waiters on later, unstarted spans.
		defer func() {
			for _, idx := range missing {
				r.finish(idx, nil, err)
			}
		}()
	}
	// Open validated monotonic, non-overlapping offsets, so sorting the
	// non-sparse indices is equivalent to sorting by physical offset.
	slices.Sort(missing)
	for len(missing) > 0 {
		start, end, n := r.span(missing)
		span, err := r.getRange(ctx, int64(start), int64(end-start))
		if err != nil {
			return nil, err
		}
		for _, idx := range missing[:n] {
			e := r.entries[idx]
			lo := e.Offset - start
			hi := lo + uint64(e.StoredLength)
			// Cap raw slices so appending cannot modify a neighboring result.
			data, err := e.decode(span[lo:hi:hi])
			if err != nil {
				return nil, err
			}
			if demand {
				data = r.finish(idx, data, nil)
			}
			out[first[idx]] = data
			missing = missing[1:]
		}
		if n > 1 {
			r.mu.Lock()
			r.stats.CoalescedChunks += int64(n - 1)
			r.mu.Unlock()
		}
	}
	// Finish all owned chunks before waiting, even for overlapping batches.
	for _, call := range joined {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-call.done:
		}
		pos := first[call.index]
		if call.err == nil {
			out[pos] = bytes.Clone(call.data)
		} else if errors.Is(call.err, context.Canceled) || errors.Is(call.err, context.DeadlineExceeded) {
			out[pos], err = r.ReadChunk(ctx, call.index)
			if err != nil {
				return nil, err
			}
		} else {
			return nil, call.err
		}
	}
	for pos, idx := range chunkIndices {
		if out[pos] == nil {
			out[pos] = bytes.Clone(out[first[idx]])
		}
	}
	return out, nil
}

// span takes the longest prefix that fits both the gap and range limits.
func (r *RangeChunkReader) span(indices []int) (start, end uint64, count int) {
	first := r.entries[indices[0]]
	start, end = first.Offset, first.Offset+uint64(first.StoredLength)
	for count = 1; count < len(indices); count++ {
		next := r.entries[indices[count]]
		nextEnd := next.Offset + uint64(next.StoredLength)
		if next.Offset-end > uint64(r.opts.MaxCoalesceGapBytes) || nextEnd-start > uint64(r.opts.MaxRangeBytes) {
			break
		}
		end = nextEnd
	}
	return start, end, count
}

func (r *RangeChunkReader) ReadChunk(ctx context.Context, idx int) ([]byte, error) {
	chunks, err := r.ReadChunks(ctx, []int{idx})
	if err != nil {
		return nil, err
	}
	return chunks[0], nil
}

// Claim a demand miss under the same lock as the cache lookup.
func (r *RangeChunkReader) lookup(idx int, demand bool) ([]byte, *rangeChunkCall) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if elem := r.cache[idx]; elem != nil {
		if demand {
			r.lru.MoveToFront(elem)
		}
		r.stats.CacheHits++
		return elem.Value.(cachedRangeChunk).data, nil
	}
	if demand {
		if call, ok := r.inflight[idx]; ok {
			if call == nil {
				call = &rangeChunkCall{index: idx, done: make(chan struct{})}
				r.inflight[idx] = call
			}
			return nil, call
		}
		if r.entries[idx].Flags != RangeChunkFlagZero {
			r.inflight[idx] = nil
		}
	}
	r.stats.CacheMisses++
	return nil, nil
}

func (r *RangeChunkReader) finish(idx int, data []byte, err error) []byte {
	cache := err == nil && !r.opts.DisableCache && int64(len(data)) <= r.opts.CacheMaxBytes
	shared := data
	if cache {
		// Never retain a whole coalesced span for one cache entry.
		shared = bytes.Clone(data)
	}
	r.mu.Lock()
	if cache && !r.closed {
		r.remember(idx, shared)
	}
	call := r.inflight[idx]
	delete(r.inflight, idx)
	if call != nil {
		call.data, call.err = shared, err
		close(call.done)
	}
	r.mu.Unlock()
	if call != nil && !cache {
		return bytes.Clone(data) // Waiters still read the original.
	}
	return data
}

// Called with mu held. Cached data is immutable, even after eviction.
func (r *RangeChunkReader) remember(idx int, data []byte) {
	entry := cachedRangeChunk{index: idx, data: data}
	for r.stats.CacheBytes > r.opts.CacheMaxBytes-int64(len(data)) {
		victim := r.lru.Remove(r.lru.Back()).(cachedRangeChunk)
		delete(r.cache, victim.index)
		r.stats.CacheBytes -= int64(len(victim.data))
		r.stats.CacheEvictions++
	}
	r.cache[idx] = r.lru.PushFront(entry)
	r.stats.CacheBytes += int64(len(data))
}

// Close drops cached data. In-flight requests may finish, but cannot refill it.
func (r *RangeChunkReader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.cache = nil
	r.lru.Init()
	r.stats.CacheBytes = 0
	return nil
}
