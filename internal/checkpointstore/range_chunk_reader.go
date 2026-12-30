package checkpointstore

import (
	"bytes"
	"cmp"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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

	RangeChunkMagicV2 = "CGUFFD2\x00"
	rangeChunkMagic   = "CGUFFD1\n"

	rangeChunkVersion   = 1
	rangeChunkVersionV2 = 2
)

var rangeChunkCRC = crc32.MakeTable(crc32.Castagnoli)

// The wire layout is stored chunks (with optional gaps), a dense index, the
// v2-only SHA-256 table, then this footer. IndexLength and IndexCRC32C cover
// only the entries. The structs are encoded field-by-field in little endian.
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

// RangeChunkReaderOptions uses the documented defaults for zero values.
// MaxRangeBytes bounds a payload GET and an individual decoded chunk; the
// separate tail and index limits govern metadata reads.
type RangeChunkReaderOptions struct {
	MaxCoalesceGapBytes  int64 // 64 KiB
	MaxRangeBytes        int64 // 4 MiB
	InitialTailReadBytes int64 // 64 KiB
	MaxIndexBytes        int64 // 16 MiB for v1; 64 MiB for v2, including the SHA-256 table
	CacheMaxBytes        int64 // 64 MiB
	DisableCache         bool
	MaxRetries           int           // 3 retries after the first attempt
	RetryBaseBackoff     time.Duration // 25 ms
	RetryMaxBackoff      time.Duration // 1 s
	Sleep                func(context.Context, time.Duration) error
}

func (o *RangeChunkReaderOptions) defaults(authenticated bool) error {
	o.MaxCoalesceGapBytes = cmp.Or(o.MaxCoalesceGapBytes, 64<<10)
	o.MaxRangeBytes = cmp.Or(o.MaxRangeBytes, 4<<20)
	o.InitialTailReadBytes = cmp.Or(o.InitialTailReadBytes, 64<<10)
	if o.MaxIndexBytes == 0 {
		o.MaxIndexBytes = 16 << 20
		if authenticated {
			o.MaxIndexBytes = 64 << 20
		}
	}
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

type rangeChunkPin struct {
	etag       string
	generation uint64 // distinguishes successive pins even if an ETag repeats
}

type rangeChunkRepin struct {
	done chan struct{}
	err  error
}

// RangeChunkReader is pinned to one authenticated index (v2) or object
// version (v1). The index is read-only after open. The mutex protects the
// version pin, lifecycle, cache, calls and stats.
type RangeChunkReader struct {
	client      RangeObjectClient
	key         string
	opts        RangeChunkReaderOptions
	auth        *rangeChunkAuthentication
	footer      rangeChunkFooter
	entries     []RangeChunkIndexEntry
	chunkSHA256 []byte // authenticated v2 digests in logical chunk order

	mu       sync.Mutex
	pin      rangeChunkPin
	repin    *rangeChunkRepin
	repinErr error // permanent authentication failure
	closed   bool
	cache    map[int]*list.Element
	inflight map[int]*rangeChunkCall // nil entry until a second reader joins
	lru      list.List
	stats    RangeChunkReaderStats
}

func (r *RangeChunkReader) ChunkCount() int     { return len(r.entries) }
func (r *RangeChunkReader) ChunkSize() uint32   { return r.footer.ChunkSize }
func (r *RangeChunkReader) LogicalSize() uint64 { return r.footer.LogicalSize }
func (r *RangeChunkReader) ETag() string        { return r.currentPin().etag }
func (r *RangeChunkReader) Key() string         { return r.key }

// Authenticated reports whether this reader verifies CGUFFD2 metadata and chunks.
func (r *RangeChunkReader) Authenticated() bool { return r.auth != nil }

func (r *RangeChunkReader) currentPin() rangeChunkPin {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pin
}

// Called with mu held.
func (r *RangeChunkReader) stateError() error {
	if r.closed {
		return os.ErrClosed
	}
	return r.repinErr
}

// ChunkEntry returns a copy of the immutable index entry at idx. Sparse entries
// have already passed all logical checksum checks. It returns false out of bounds.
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
	return openRangeChunkReader(ctx, client, key, opts, nil)
}

type rangeChunkAuthentication struct {
	objectSize, logicalSize int64
	indexSHA256             [sha256.Size]byte
}

// OpenRangeChunkV2 opens a CGUFFD2 object using the size and metadata digest
// from an authenticated capture spec. Payloads are authenticated as read.
func OpenRangeChunkV2(ctx context.Context, client RangeObjectClient, key string, opts RangeChunkReaderOptions, ref *RangeRestoreRef, logicalSize int64) (*RangeChunkReader, error) {
	if ref == nil || ref.FormatVersion != rangeChunkVersionV2 || ref.RangeObject.Bytes <= 0 || logicalSize <= 0 ||
		!sha256Hex.MatchString(ref.IndexSHA256) {
		return nil, ErrInvalid
	}
	auth := rangeChunkAuthentication{objectSize: ref.RangeObject.Bytes, logicalSize: logicalSize}
	if _, err := hex.Decode(auth.indexSHA256[:], []byte(ref.IndexSHA256)); err != nil {
		return nil, ErrInvalid
	}
	return openRangeChunkReader(ctx, client, key, opts, &auth)
}

func openRangeChunkReader(ctx context.Context, client RangeObjectClient, key string, opts RangeChunkReaderOptions, auth *rangeChunkAuthentication) (*RangeChunkReader, error) {
	if client == nil || key == "" || opts.defaults(auth != nil) != nil {
		return nil, ErrInvalid
	}
	r := &RangeChunkReader{client: client, key: key, opts: opts, auth: auth}
	size, etag, err := r.headRange(ctx)
	if err != nil {
		return nil, err
	}
	metadata, err := r.readMetadata(ctx, size, etag)
	if auth != nil && IsETagMismatch(err) {
		// Restart from HEAD; never combine a tail and prefix from different pins.
		etag, metadata, err = r.readRefreshedMetadata(ctx)
	}
	if err != nil {
		return nil, err
	}
	if err := r.decodeIndex(metadata); err != nil {
		return nil, err
	}
	r.pin.etag = etag
	r.inflight = make(map[int]*rangeChunkCall)
	if !opts.DisableCache {
		r.cache = make(map[int]*list.Element)
	}
	return r, nil
}

func (r *RangeChunkReader) headRange(ctx context.Context) (size int64, etag string, err error) {
	err = r.request(ctx, false, func() error {
		var err error
		size, etag, err = r.client.HeadObject(ctx, r.key)
		return err
	})
	if err != nil {
		return 0, "", err
	}
	if size < RangeChunkFooterSize || etag == "" {
		return 0, "", fmt.Errorf("%w: missing range footer or ETag", ErrCorrupt)
	}
	if r.auth != nil && size != r.auth.objectSize {
		return 0, "", fmt.Errorf("%w: unexpected range object size", ErrCorrupt)
	}
	return size, etag, nil
}

type rangeChunkMetadata struct {
	footer       rangeChunkFooter
	prefix, tail []byte // unjoined wire bytes, including the footer
}

func (r *RangeChunkReader) readRefreshedMetadata(ctx context.Context) (string, rangeChunkMetadata, error) {
	size, etag, err := r.headRange(ctx)
	if err != nil {
		return "", rangeChunkMetadata{}, err
	}
	metadata, err := r.readMetadata(ctx, size, etag)
	return etag, metadata, err
}

func (r *RangeChunkReader) readMetadata(ctx context.Context, size int64, etag string) (rangeChunkMetadata, error) {
	tailLen := min(size, r.opts.InitialTailReadBytes)
	tail, err := r.getPinnedRange(ctx, size-tailLen, tailLen, etag)
	if err != nil {
		return rangeChunkMetadata{}, err
	}
	buf := tail[len(tail)-RangeChunkFooterSize:]
	var m rangeChunkMetadata
	f := &m.footer
	magic, version := rangeChunkMagic, uint32(rangeChunkVersion)
	if r.auth != nil {
		magic, version = RangeChunkMagicV2, rangeChunkVersionV2
	}
	if _, err := binary.Decode(buf, binary.LittleEndian, f); err != nil ||
		string(f.Magic[:]) != magic || f.Version != version || f.Flags != 0 ||
		f.FooterCRC32C != crc32.Checksum(buf[:len(buf)-4], rangeChunkCRC) {
		return rangeChunkMetadata{}, fmt.Errorf("%w: invalid range footer", ErrCorrupt)
	}
	// Derive sizes from ChunkCount and check by subtraction before converting
	// any untrusted offsets to int64 or requesting the remainder of the index.
	indexLen := uint64(f.ChunkCount) * RangeChunkIndexEntrySize
	metadataLen := indexLen
	if r.auth != nil {
		if f.LogicalSize != uint64(r.auth.logicalSize) {
			return rangeChunkMetadata{}, fmt.Errorf("%w: unexpected range logical size", ErrCorrupt)
		}
		metadataLen += uint64(f.ChunkCount) * sha256.Size
	}
	if end := uint64(size - RangeChunkFooterSize); f.ChunkSize == 0 || f.ChunkCount == 0 || f.IndexLength != indexLen ||
		metadataLen > uint64(r.opts.MaxIndexBytes) || metadataLen > math.MaxInt-RangeChunkFooterSize ||
		metadataLen > end || f.IndexOffset != end-metadataLen {
		return rangeChunkMetadata{}, fmt.Errorf("%w: invalid range index bounds", ErrCorrupt)
	}
	if missing := int64(metadataLen) + RangeChunkFooterSize - tailLen; missing > 0 {
		m.prefix, err = r.getPinnedRange(ctx, int64(f.IndexOffset), missing, etag)
		if err != nil {
			return rangeChunkMetadata{}, err
		}
	} else {
		tail = tail[-missing:]
	}
	m.tail = tail
	if r.auth != nil {
		// Re-pinning needs only authentication, not another decoded index or
		// a copy joining the two metadata ranges.
		h := sha256.New()
		h.Write(m.prefix)
		h.Write(m.tail)
		var sum [sha256.Size]byte
		if [sha256.Size]byte(h.Sum(sum[:0])) != r.auth.indexSHA256 {
			return rangeChunkMetadata{}, fmt.Errorf("%w: range index SHA-256 mismatch", ErrCorrupt)
		}
	}
	return m, nil
}

func (r *RangeChunkReader) decodeIndex(m rangeChunkMetadata) error {
	r.footer = m.footer
	f := &r.footer
	wire := m.tail
	if len(m.prefix) != 0 {
		wire = append(m.prefix, wire...)
	}
	index := wire[:f.IndexLength]
	digests := wire[f.IndexLength : len(wire)-RangeChunkFooterSize]
	if crc32.Checksum(index, rangeChunkCRC) != f.IndexCRC32C {
		return fmt.Errorf("%w: range index checksum", ErrCorrupt)
	}
	r.entries = make([]RangeChunkIndexEntry, f.ChunkCount)
	if _, err := binary.Decode(index, binary.LittleEndian, r.entries); err != nil {
		return ErrCorrupt
	}
	var previousEnd, logicalSize uint64
	var zeroLength, zeroCRC uint32
	var zeroSHA256 [sha256.Size]byte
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
				if r.auth != nil {
					zeroSHA256 = rangeZeroSHA256(zeroLength)
				}
			}
			if e.CRC32C != zeroCRC {
				return fmt.Errorf("%w: range chunk %d checksum", ErrCorrupt, i)
			}
			if r.auth != nil && zeroSHA256 != chunkSHA256At(digests, i) {
				return fmt.Errorf("%w: range chunk %d SHA-256 mismatch", ErrCorrupt, i)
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
	if r.auth != nil {
		// Retain just the digest table, not the decoded index's wire bytes.
		r.chunkSHA256 = bytes.Clone(digests)
	}
	return nil
}

func chunkSHA256At(table []byte, idx int) [sha256.Size]byte {
	return [sha256.Size]byte(table[idx*sha256.Size:])
}

var rangeZeroBytes [32 << 10]byte

func rangeZeroSHA256(length uint32) (sum [sha256.Size]byte) {
	h := sha256.New()
	for length != 0 {
		n := min(length, uint32(len(rangeZeroBytes)))
		h.Write(rangeZeroBytes[:n])
		length -= n
	}
	return [sha256.Size]byte(h.Sum(sum[:0]))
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
		if err := r.stateError(); err != nil {
			r.mu.Unlock()
			return err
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
	pin := r.currentPin()
	data, err := r.getPinnedRange(ctx, offset, length, pin.etag)
	if r.auth == nil || !IsETagMismatch(err) {
		return data, err
	}
	if err := r.refreshPin(ctx, pin); err != nil {
		return nil, err
	}
	return r.getPinnedRange(ctx, offset, length, r.ETag())
}

// Refreshes the pin only if no caller has already replaced the failed pin.
// Metadata GETs never trigger a refresh themselves.
func (r *RangeChunkReader) refreshPin(ctx context.Context, stale rangeChunkPin) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		r.mu.Lock()
		if err := r.stateError(); err != nil || r.pin != stale {
			r.mu.Unlock()
			return err
		}
		if call := r.repin; call != nil {
			r.mu.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-call.done:
			}
			if errors.Is(call.err, context.Canceled) || errors.Is(call.err, context.DeadlineExceeded) {
				// A hydrator or another fault may have lost its own deadline.
				continue
			}
			return call.err
		}
		call := &rangeChunkRepin{done: make(chan struct{})}
		r.repin = call
		r.mu.Unlock()

		etag, _, err := r.readRefreshedMetadata(ctx)
		r.mu.Lock()
		switch {
		case r.closed:
			err = os.ErrClosed
		case err == nil:
			r.pin = rangeChunkPin{etag: etag, generation: stale.generation + 1}
		case errors.Is(err, ErrCorrupt):
			r.repinErr = err
		}
		call.err = err
		r.repin = nil
		close(call.done)
		r.mu.Unlock()
		return err
	}
}

func (r *RangeChunkReader) getPinnedRange(ctx context.Context, offset, length int64, etag string) ([]byte, error) {
	var data []byte
	err := r.request(ctx, true, func() error {
		var err error
		data, err = r.client.GetObjectRange(ctx, r.key, offset, length, etag)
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

func (r *RangeChunkReader) verifyChunk(idx int, data []byte) error {
	if r.chunkSHA256 != nil && sha256.Sum256(data) != chunkSHA256At(r.chunkSHA256, idx) {
		return fmt.Errorf("%w: range chunk %d SHA-256 mismatch", ErrCorrupt, idx)
	}
	return nil
}

// ReadChunks returns independent, caller-owned buffers in request order,
// including duplicates. No cache lock is held during I/O or decoding.
func (r *RangeChunkReader) ReadChunks(ctx context.Context, chunkIndices []int) ([][]byte, error) {
	return r.readChunks(ctx, chunkIndices, true)
}

// ReadChunksUncached fetches and verifies chunkIndices without inserting into or
// evicting hot demand entries from the LRU. Existing hits do not require GETs
// or change recency. Demand misses don't wait on background payload GETs.
func (r *RangeChunkReader) ReadChunksUncached(ctx context.Context, chunkIndices []int) ([][]byte, error) {
	return r.readChunks(ctx, chunkIndices, false)
}

func (r *RangeChunkReader) readChunks(ctx context.Context, chunkIndices []int, demand bool) (out [][]byte, err error) {
	r.mu.Lock()
	stateErr := r.stateError()
	r.mu.Unlock()
	if stateErr != nil {
		return nil, stateErr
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
	if demand {
		// A failed cache check or span must wake waiters on all owned misses.
		defer func() {
			for _, idx := range missing {
				r.finish(idx, nil, err)
			}
		}()
	}
	for pos, idx := range chunkIndices {
		if _, seen := first[idx]; seen {
			continue
		}
		first[idx] = pos
		if cached, call := r.lookup(idx, demand); cached != nil {
			if err := r.verifyChunk(idx, cached); err != nil {
				return nil, err
			}
			out[pos] = bytes.Clone(cached)
		} else if call != nil {
			joined = append(joined, call)
		} else if e := r.entries[idx]; e.Flags == RangeChunkFlagZero {
			// Open already verified sparse chunks; zeros do not need caching.
			out[pos] = make([]byte, e.LogicalLength)
		} else {
			missing = append(missing, idx)
		}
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
			if err := r.verifyChunk(idx, data); err != nil {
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
			if err := r.verifyChunk(call.index, call.data); err != nil {
				return nil, err
			}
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
	if cache && r.stateError() == nil {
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
