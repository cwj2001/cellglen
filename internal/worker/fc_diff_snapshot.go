package worker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
)

const (
	fcHibernationMetaName = "hibernation.json"
	fcHibernationSchema   = "firecracker.hibernation/1"
	fcHibernationModeDiff = "diff"
	fcHibernationModeFull = "full"
	fcDiffStreamMagic     = "FCSDF1\n\x00"
	fcDiffStreamEnd       = uint64(0x31444e4546444346)
	fcDiffMaxStateBytes   = 64 << 20
	fcDiffMaxLogicalBytes = 1 << 40
	fcDiffMaxMetaBytes    = 64 << 10
	fcDiffIOBufferSize    = 256 << 10
	fcParentMemName       = "parent-mem.diff.zst"
)

func fcDiffZstdConcurrency() int { return min(4, max(1, runtime.GOMAXPROCS(0))) }

func fcNewBufferPool(size int) sync.Pool {
	return sync.Pool{New: func() any {
		buf := make([]byte, size)
		return &buf
	}}
}

var (
	fcDiffEncoderPool sync.Pool // *zstd.Encoder
	fcDiffDecoderPool sync.Pool // *zstd.Decoder
	fcDiffBufferPool  = fcNewBufferPool(fcArchiveBufferSize)
	fcHashChunkPool   = fcNewBufferPool(fcDiffIOBufferSize)
	fcDiffReaderPool  = sync.Pool{New: func() any { return bufio.NewReaderSize(nil, fcDiffIOBufferSize) }}
	fcDiffWriterPool  = sync.Pool{New: func() any { return bufio.NewWriterSize(nil, fcDiffIOBufferSize) }}
	fcZeroChunk       [fcArchiveBufferSize]byte // read-only
)

func fcDiffWriter(dst io.Writer) *bufio.Writer {
	w := fcDiffWriterPool.Get().(*bufio.Writer)
	w.Reset(dst)
	return w
}

func fcFlushDiffWriter(w *bufio.Writer) error {
	err := w.Flush()
	w.Reset(nil)
	fcDiffWriterPool.Put(w)
	return err
}

// fcCopyN keeps io.CopyN's short-read check while borrowing a buffer separate
// from any live extent data the caller still needs.
func fcCopyN(dst io.Writer, src io.Reader, size int64) error {
	copyBuf := fcDiffBufferPool.Get().(*[]byte)
	defer fcDiffBufferPool.Put(copyBuf)
	n, err := io.CopyBuffer(dst, io.LimitReader(src, size), *copyBuf)
	if err == nil && n != size {
		return io.EOF
	}
	return err
}

// fcAsyncHasher has one producer. Sending a chunk transfers exclusive
// ownership to the hash goroutine, so the producer can reuse its input.
type fcAsyncHasher struct {
	chunks chan *[]byte
	buf    *[]byte
	used   int
	done   chan struct{}
	sum    string
}

func newFCAsyncHasher() *fcAsyncHasher {
	h := &fcAsyncHasher{chunks: make(chan *[]byte, 8), done: make(chan struct{})}
	go func() {
		digest := sha256.New()
		for chunk := range h.chunks {
			digest.Write(*chunk)
			*chunk = (*chunk)[:fcDiffIOBufferSize]
			fcHashChunkPool.Put(chunk)
		}
		h.sum = hex.EncodeToString(digest.Sum(nil))
		close(h.done)
	}()
	return h
}

func (h *fcAsyncHasher) Write(p []byte) (int, error) {
	if h.chunks == nil {
		return 0, io.ErrClosedPipe
	}
	total := len(p)
	for len(p) > 0 {
		if h.buf == nil {
			h.buf = fcHashChunkPool.Get().(*[]byte)
		}
		n := copy((*h.buf)[h.used:], p)
		p = p[n:]
		h.used += n
		if h.used == len(*h.buf) {
			h.chunks <- h.buf
			h.buf, h.used = nil, 0
		}
	}
	return total, nil
}

func (h *fcAsyncHasher) Close() {
	if h.chunks == nil {
		return
	}
	if h.buf != nil {
		*h.buf = (*h.buf)[:h.used]
		h.chunks <- h.buf
		h.buf = nil
	}
	close(h.chunks)
	<-h.done
	h.chunks = nil
}

func (h *fcAsyncHasher) SumHex() string {
	h.Close()
	return h.sum
}

type fcSnapshotBase struct {
	BaseSnapshotID   string `json:"baseSnapshotID,omitempty"`
	BaseMemSHA256    string `json:"baseMemSHA256,omitempty"`
	BaseMemBytes     int64  `json:"baseMemBytes,omitempty"`
	BaseRootfsSHA256 string `json:"baseRootfsSHA256,omitempty"`
	BaseRootfsBytes  int64  `json:"baseRootfsBytes,omitempty"`
}

type fcHibernationMetadata struct {
	Schema     string `json:"schema"`
	Mode       string `json:"mode"`
	TemplateID string `json:"templateID,omitempty"`
	fcSnapshotBase
	MemLogicalBytes    int64                `json:"memLogicalBytes"`
	RootfsLogicalBytes int64                `json:"rootfsLogicalBytes"`
	StateLogicalBytes  int64                `json:"stateLogicalBytes"`
	RootfsInodes       uint32               `json:"rootfsInodes,omitempty"`
	MemPayload         fcHibernationPayload `json:"memPayload"`
	RootfsPayload      fcHibernationPayload `json:"rootfsPayload"`
	StatePayload       fcHibernationPayload `json:"statePayload"`
}

type fcHibernationPayload struct {
	File             string `json:"file"`
	CompressedBytes  int64  `json:"compressedBytes"`
	CompressedSHA256 string `json:"compressedSHA256"`
	DataBytes        int64  `json:"dataBytes"`
	ExtentCount      int64  `json:"extentCount"`
	PayloadSHA256    string `json:"payloadSHA256"` // entire uncompressed stream, including framing
}

func fcLogicalSize(size int64) bool { return size > 0 && size <= fcDiffMaxLogicalBytes }

func (b fcSnapshotBase) valid() bool {
	return firecracker.ValidSnapshotID(b.BaseSnapshotID) && fcLogicalSize(b.BaseMemBytes) && fcLogicalSize(b.BaseRootfsBytes) &&
		validSHA256(b.BaseMemSHA256) && validSHA256(b.BaseRootfsSHA256)
}

func fcMaxExtents(size int64) int64 { return (size + fcSparsePageSize - 1) / fcSparsePageSize }

// Include the sparse header, every record header, and the terminal pair.
func fcStreamSize(data, count int64) int64 { return 16 + count*16 + data + 16 }

// Bound even streams of empty zstd blocks. The encoder emits 128 KiB blocks;
// allow more than its worst-case framing overhead on incompressible input.
func fcCompressedLimit(raw int64) int64 { return raw + raw/128 + 64<<10 }

func (p fcHibernationPayload) valid(name string, size int64) bool {
	if p.File != name || p.CompressedBytes <= 0 || !validSHA256(p.CompressedSHA256) || !validSHA256(p.PayloadSHA256) {
		return false
	}
	if name == "snapshot.state.zst" {
		return size > 0 && size <= fcDiffMaxStateBytes && p.DataBytes == size && p.ExtentCount == 0 && p.CompressedBytes <= fcCompressedLimit(size)
	}
	return fcLogicalSize(size) && p.DataBytes >= 0 && p.DataBytes <= size && p.ExtentCount >= 0 && p.ExtentCount <= fcMaxExtents(size) &&
		(p.ExtentCount == 0) == (p.DataBytes == 0) && p.ExtentCount <= fcMaxExtents(p.DataBytes) &&
		p.CompressedBytes <= fcCompressedLimit(fcStreamSize(p.DataBytes, p.ExtentCount))
}

func (m *fcHibernationMetadata) validate() error {
	if m.Schema != fcHibernationSchema || m.TemplateID != "" && !identifier.MatchString(m.TemplateID) {
		return errors.New("invalid Firecracker hibernation identity")
	}
	switch m.Mode {
	case fcHibernationModeDiff:
		if !m.fcSnapshotBase.valid() || m.BaseMemBytes != m.MemLogicalBytes || m.BaseRootfsBytes != m.RootfsLogicalBytes {
			return errors.New("invalid Firecracker hibernation base")
		}
	case fcHibernationModeFull:
		if m.fcSnapshotBase != (fcSnapshotBase{}) {
			return errors.New("standalone hibernation cannot name a base")
		}
	default:
		return errors.New("invalid Firecracker hibernation mode")
	}
	if !m.MemPayload.valid("mem."+m.Mode+".zst", m.MemLogicalBytes) || !m.RootfsPayload.valid("rootfs."+m.Mode+".zst", m.RootfsLogicalBytes) ||
		!m.StatePayload.valid("snapshot.state.zst", m.StateLogicalBytes) {
		return errors.New("invalid Firecracker hibernation payload metadata")
	}
	return nil
}

func readFCJSON(path string, dst any) error {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > fcDiffMaxMetaBytes {
		return errors.New("invalid Firecracker metadata file")
	}
	r := &io.LimitedReader{R: file, N: fcDiffMaxMetaBytes + 1}
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF || r.N == 0 {
		return errors.New("invalid Firecracker metadata JSON")
	}
	return nil
}

// Only absence, never a malformed or inaccessible manifest, selects v0.1.
func readFCHibernation(dir string) (*fcHibernationMetadata, error) {
	var m fcHibernationMetadata
	if err := readFCJSON(filepath.Join(dir, fcHibernationMetaName), &m); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return &m, m.validate()
}

func (m *fcHibernationMetadata) sizes() map[string]int64 {
	return map[string]int64{"snapshot.mem": m.MemLogicalBytes, "rootfs.ext4": m.RootfsLogicalBytes, "snapshot.state": m.StateLogicalBytes}
}

func fcFileHasSize(path string, size int64) bool {
	s, err := os.Lstat(path)
	return err == nil && s.Mode().IsRegular() && s.Size() == size
}

func fcVerifyFileSHA256(ctx context.Context, path string, expectedSize int64, expectedSHA256 string) error {
	in, err := openFCImage(path, os.O_RDONLY, expectedSize)
	if err != nil {
		return err
	}
	defer in.Close()
	if in.before.Size != expectedSize {
		return errors.New("Firecracker image size mismatch")
	}
	h := sha256.New()
	if err = fcCopyN(h, archiveContextReader{ctx, in}, expectedSize); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != expectedSHA256 {
		return errors.New("Firecracker image digest mismatch")
	}
	return in.unchanged()
}

func (m *fcHibernationMetadata) provePayloads(ctx context.Context, dir string) error {
	marker, err := openFCImage(filepath.Join(dir, "complete"), os.O_RDONLY, 2)
	if err != nil {
		return err
	}
	var contents [2]byte
	_, err = io.ReadFull(marker, contents[:])
	marker.Close()
	if err != nil || string(contents[:]) != "1\n" {
		return errors.New("Firecracker hibernation publication incomplete")
	}
	d, _, err := readFCDescriptor(dir)
	if err != nil || !m.matches(d) {
		return errors.New("Firecracker hibernation descriptor mismatch")
	}
	g, ctx := errgroup.WithContext(ctx)
	for _, p := range [...]fcHibernationPayload{m.MemPayload, m.RootfsPayload, m.StatePayload} {
		g.Go(func() error {
			return fcVerifyFileSHA256(ctx, filepath.Join(dir, p.File), p.CompressedBytes, p.CompressedSHA256)
		})
	}
	if err := g.Wait(); err != nil {
		return errors.New("Firecracker hibernation payload unavailable or changed")
	}
	return nil
}

func (m *fcHibernationMetadata) prove(ctx context.Context, dir string) error {
	if m.Mode != fcHibernationModeDiff {
		return m.provePayloads(ctx, dir)
	}
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return m.provePayloads(ctx, dir) })
	g.Go(func() error {
		base, err := m.fcSnapshotBase.open(ctx, filepath.Join(filepath.Dir(dir), m.BaseSnapshotID))
		if err != nil {
			return errors.New("Firecracker hibernation base unavailable or changed")
		}
		base.close()
		return nil
	})
	return g.Wait()
}

var fcSparse4KCache sync.Map // uint64(Stat_t.Dev) -> bool

// fcSupportsExact4KSparse reports whether dir's filesystem preserves exact
// 4 KiB SEEK_DATA/SEEK_HOLE boundaries without coarse folio/cluster padding.
func fcSupportsExact4KSparse(dir string) bool {
	if os.Getpagesize() != fcSparsePageSize {
		return false
	}
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		return false
	}
	if cached, ok := fcSparse4KCache.Load(st.Dev); ok {
		return cached.(bool)
	}
	ok := fcProbeExact4KSparse(dir)
	fcSparse4KCache.Store(st.Dev, ok)
	return ok
}

func fcProbeExact4KSparse(dir string) bool {
	f, err := os.CreateTemp(dir, ".fc-sparse-probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if err := f.Truncate(4 << 20); err != nil {
		return false
	}
	page := bytes.Repeat([]byte{0x5a}, fcSparsePageSize)
	if _, err := f.WriteAt(page, fcSparsePageSize); err != nil {
		return false
	}
	if _, err := f.WriteAt(page, 3*fcSparsePageSize); err != nil {
		return false
	}
	if err := f.Sync(); err != nil {
		return false
	}
	fd := int(f.Fd())
	d1, err := unix.Seek(fd, 0, unix.SEEK_DATA)
	if err != nil || d1 != fcSparsePageSize {
		return false
	}
	h1, err := unix.Seek(fd, d1, unix.SEEK_HOLE)
	if err != nil || h1 != 2*fcSparsePageSize {
		return false
	}
	d2, err := unix.Seek(fd, h1, unix.SEEK_DATA)
	if err != nil || d2 != 3*fcSparsePageSize {
		return false
	}
	h2, err := unix.Seek(fd, d2, unix.SEEK_HOLE)
	if err != nil || h2 != 4*fcSparsePageSize {
		return false
	}
	_, err = unix.Seek(fd, h2, unix.SEEK_DATA)
	return errors.Is(err, unix.ENXIO)
}

type fcFileStamp struct {
	dev, ino        uint64
	size            int64
	mtimSec, mtimNs int64
	ctimSec, ctimNs int64
	mode, uid, gid  uint32
}

func fcStampFromStat(s *unix.Stat_t) (fcFileStamp, bool) {
	if s.Mode&unix.S_IFMT != unix.S_IFREG || s.Nlink != 1 || s.Size <= 0 {
		return fcFileStamp{}, false
	}
	return fcFileStamp{
		dev: s.Dev, ino: s.Ino, size: s.Size, mode: s.Mode, uid: s.Uid, gid: s.Gid,
		mtimSec: s.Mtim.Sec, mtimNs: s.Mtim.Nsec, ctimSec: s.Ctim.Sec, ctimNs: s.Ctim.Nsec,
	}, true
}

// Don't remember a digest while a later write could still get the same
// coarse kernel timestamp. Future timestamps are not settled either.
var fcDigestCacheMinAge = 25 * time.Millisecond

func fcStampSettled(stamp fcFileStamp, now time.Time) bool {
	return now.Sub(time.Unix(stamp.mtimSec, stamp.mtimNs)) >= fcDigestCacheMinAge &&
		now.Sub(time.Unix(stamp.ctimSec, stamp.ctimNs)) >= fcDigestCacheMinAge
}

type fcDigestCache struct {
	mu      sync.RWMutex
	entries map[fcFileStamp]string
}

func (c *fcDigestCache) load(stamp fcFileStamp) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	digest, ok := c.entries[stamp]
	return digest, ok
}

func (c *fcDigestCache) store(stamp fcFileStamp, digest string) {
	const maxEntries = 256
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[fcFileStamp]string)
	} else if len(c.entries) >= maxEntries {
		clear(c.entries)
	}
	c.entries[stamp] = digest
}

var fcVerifiedDigestCache fcDigestCache
var fcBaseHashCalls atomic.Int64

// Pin verified inodes across admission and clone. In particular, never reopen a
// pathname to copy a different image than the one whose digest we checked.
type fcImage struct {
	*os.File
	before unix.Stat_t
}

func openFCImage(path string, access int, limit int64) (*fcImage, error) {
	file, err := os.OpenFile(path, access|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	image := &fcImage{File: file}
	s := &image.before
	if err := unix.Fstat(int(file.Fd()), s); err != nil || s.Mode&unix.S_IFMT != unix.S_IFREG || s.Size < 1 || s.Size > limit {
		file.Close()
		return nil, errors.New("invalid Firecracker image type or length")
	}
	return image, nil
}

func (f *fcImage) unchanged() error {
	var s unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &s); err != nil {
		return err
	}
	if s.Size != f.before.Size || s.Mtim != f.before.Mtim || s.Ctim != f.before.Ctim ||
		s.Mode != f.before.Mode || s.Nlink != f.before.Nlink {
		return errors.New("Firecracker image changed while in use")
	}
	return nil
}

type fcVerifiedBase struct {
	fcSnapshotBase
	mem, rootfs *fcImage
}

func (b *fcVerifiedBase) close() {
	if b != nil {
		b.mem.Close()
		b.rootfs.Close()
	}
}

func (b *fcVerifiedBase) unchanged() error {
	if b == nil {
		return nil
	}
	return errors.Join(b.mem.unchanged(), b.rootfs.unchanged())
}

func (b fcSnapshotBase) open(ctx context.Context, dir string) (*fcVerifiedBase, error) {
	if b == (fcSnapshotBase{}) {
		return nil, nil
	}
	if s, err := os.Lstat(dir); err != nil || !s.IsDir() || !b.valid() {
		return nil, errors.New("invalid Firecracker base directory or identity")
	}
	verify := func(name string, size int64, digest string) (*fcImage, error) {
		in, err := openFCImage(filepath.Join(dir, name), os.O_RDONLY, size)
		if err != nil {
			return nil, err
		}
		if in.before.Size != size {
			in.Close()
			return nil, errors.New("Firecracker base size mismatch")
		}
		stamp, cacheable := fcStampFromStat(&in.before)
		if cacheable {
			if cached, ok := fcVerifiedDigestCache.load(stamp); ok {
				if err := ctx.Err(); err != nil {
					in.Close()
					return nil, err
				}
				if cached != digest {
					in.Close()
					return nil, errors.New("Firecracker base digest mismatch")
				}
				return in, nil
			}
		}
		h := sha256.New()
		fcBaseHashCalls.Add(1)
		if err = fcCopyN(h, archiveContextReader{ctx, in}, size); err != nil {
			in.Close()
			return nil, err
		}
		actual := hex.EncodeToString(h.Sum(nil))
		if actual != digest {
			in.Close()
			return nil, errors.New("Firecracker base digest mismatch")
		}
		if err = in.unchanged(); err != nil {
			in.Close()
			return nil, err
		}
		if cacheable && fcStampSettled(stamp, time.Now()) {
			fcVerifiedDigestCache.store(stamp, actual)
		}
		return in, nil
	}
	mem, err := verify("snapshot.mem", b.BaseMemBytes, b.BaseMemSHA256)
	if err != nil {
		return nil, err
	}
	rootfs, err := verify("rootfs.ext4", b.BaseRootfsBytes, b.BaseRootfsSHA256)
	if err != nil {
		mem.Close()
		return nil, err
	}
	verified := &fcVerifiedBase{b, mem, rootfs}
	if err = verified.unchanged(); err != nil {
		verified.close()
		return nil, err
	}
	return verified, nil
}

// fcNextData returns a page-aligned interval containing the next data extent.
// EOF (including a file consisting entirely of holes) is represented by [size,size).
func fcNextData(file *os.File, pos, size int64) (int64, int64, error) {
	data, err := unix.Seek(int(file.Fd()), pos, unix.SEEK_DATA)
	if errors.Is(err, unix.ENXIO) {
		return size, size, nil
	}
	if err != nil {
		return 0, 0, err
	}
	hole, err := unix.Seek(int(file.Fd()), data, unix.SEEK_HOLE)
	if err != nil || data < pos || data >= size || hole <= data || hole > size {
		return 0, 0, errors.New("invalid Firecracker sparse image layout")
	}
	return data - data%fcSparsePageSize, min(size, fcMaxExtents(hole)*fcSparsePageSize), nil
}

func cloneFileCoWWith(ctx context.Context, src, dst *os.File, size int64, clone func(int, *unix.FileCloneRange) error) error {
	return checkpointstore.CloneFileCoWWith(ctx, src, dst, size, clone)
}

func encodeFCPayload(dir, name string, encode func(io.Writer, *fcHibernationPayload) error) (fcHibernationPayload, error) {
	p := fcHibernationPayload{File: name}
	out, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return p, err
	}
	defer out.Close()
	enc, _ := fcDiffEncoderPool.Get().(*zstd.Encoder)
	if enc == nil {
		enc, err = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest),
			zstd.WithEncoderConcurrency(fcDiffZstdConcurrency()), zstd.WithEncoderCRC(false))
		if err != nil {
			return p, err
		}
	}
	compressed, plain := newFCAsyncHasher(), newFCAsyncHasher()
	defer compressed.Close()
	defer plain.Close()
	bw := fcDiffWriter(out)
	enc.Reset(io.MultiWriter(bw, compressed))
	err = encode(io.MultiWriter(enc, plain), &p)
	closeErr := enc.Close()
	enc.Reset(nil)
	fcDiffEncoderPool.Put(enc)
	if err = errors.Join(err, closeErr, fcFlushDiffWriter(bw)); err != nil {
		return p, err
	}
	if err = out.Sync(); err != nil {
		return p, err
	}
	stat, err := out.Stat()
	if err != nil {
		return p, err
	}
	p.CompressedBytes = stat.Size()
	p.CompressedSHA256 = compressed.SumHex()
	p.PayloadSHA256 = plain.SumHex()
	return p, nil
}

// Dirty RAM holes mean unchanged (not zero). For complete images, on the
// other hand, a hole over data in the base is a change to zero. Visit the
// union of the two sparse layouts in that case, never the shared holes.
func encodeDiffFile(ctx context.Context, w io.Writer, p *fcHibernationPayload, current, base *fcImage, dirtyRAM bool) error {
	return encodeDiffFileWithFiemap(ctx, w, p, current, base, dirtyRAM, true)
}

func encodeDiffFileWithFiemap(ctx context.Context, w io.Writer, p *fcHibernationPayload, current, base *fcImage, dirtyRAM, allowFiemap bool) error {
	size := current.before.Size
	if base != nil && base.before.Size != size {
		return errors.New("Firecracker image and base differ in size")
	}
	if _, err := io.WriteString(w, fcDiffStreamMagic); err != nil {
		return err
	}
	if err := fcWriteUint64(w, uint64(size)); err != nil {
		return err
	}
	var ranges []fcLogicalRange
	var mapped bool
	if allowFiemap && base != nil && !dirtyRAM && current.before.Dev == base.before.Dev {
		ranges, mapped = fcFiemapDiffRanges(ctx, current.File, base.File, size)
	}
	// Reuse the next base interval across scattered dirty pages. A coarse
	// SEEK_DATA can cause extra reads, but only a known hole can skip one.
	var baseData, baseHole int64
	nextBase := func(pos int64) error {
		if pos < baseHole {
			return nil
		}
		var err error
		baseData, baseHole, err = fcNextData(base.File, pos, size)
		return err
	}
	var buf, ref []byte
	// Keep just the offsets of a contiguous run. Most runs fit in the
	// current buffer; only reread the prefix of a run spanning chunks.
	var start, end, chunk int64
	flush := func() error {
		if start == end {
			return nil
		}
		if err := fcWriteUint64(w, uint64(start)); err != nil {
			return err
		}
		if err := fcWriteUint64(w, uint64(end-start)); err != nil {
			return err
		}
		p.DataBytes += end - start
		p.ExtentCount++
		if start < chunk {
			n := min(chunk, end) - start
			if err := fcCopyN(w, archiveContextReader{ctx, io.NewSectionReader(current, start, n)}, n); err != nil {
				return err
			}
			start += n
		}
		if start < end {
			if _, err := w.Write(buf[start-chunk : end-chunk]); err != nil {
				return err
			}
		}
		start = end
		return nil
	}
	for pos := int64(0); pos < size; {
		var data, hole int64
		var err error
		if mapped {
			if len(ranges) == 0 {
				break
			}
			data, hole = ranges[0].start, ranges[0].end
			ranges = ranges[1:]
		} else {
			data, hole, err = fcNextData(current.File, pos, size)
			if err != nil {
				return err
			}
			if base != nil && !dirtyRAM {
				if err = nextBase(pos); err != nil {
					return err
				}
				if other := max(pos, baseData); other < data {
					data, hole = other, baseHole
				}
			}
		}
		if data != end {
			if err = flush(); err != nil {
				return err
			}
		}
		for pos = data; pos < hole; {
			if err = ctx.Err(); err != nil {
				return err
			}
			if buf == nil {
				b := fcDiffBufferPool.Get().(*[]byte)
				defer fcDiffBufferPool.Put(b)
				buf = *b
			}
			chunk = pos
			n := min(int64(len(buf)), hole-pos)
			if _, err = current.ReadAt(buf[:n], pos); err != nil {
				return err
			}
			compare := fcZeroChunk[:n]
			if base != nil {
				if err = nextBase(pos); err != nil {
					return err
				}
				if pos+n > baseData {
					if ref == nil {
						b := fcDiffBufferPool.Get().(*[]byte)
						defer fcDiffBufferPool.Put(b)
						ref = *b
					}
					if _, err = base.ReadAt(ref[:n], pos); err != nil {
						return err
					}
					compare = ref[:n]
				}
			}
			for j := int64(0); j < n; j += fcSparsePageSize {
				next := min(j+fcSparsePageSize, n)
				if bytes.Equal(buf[j:next], compare[j:next]) {
					if err = flush(); err != nil {
						return err
					}
					continue
				}
				if start == end {
					start = pos + j
				}
				end = pos + next
			}
			pos += n
		}
	}
	if err := flush(); err != nil {
		return err
	}
	return errors.Join(fcWriteUint64(w, fcDiffStreamEnd), fcWriteUint64(w, 0), current.unchanged())
}

// A parent is a validated, independent copy of the previous memory stream.
// Fold it into the disposable, node-owned staging inode, *only* where KVM
// reported holes. Written zeroes in either generation must remain data.
func mergeFCParent(ctx context.Context, path string, p fcHibernationPayload, mem *fcImage) error {
	size := mem.before.Size
	err := decodeFCPayload(ctx, path, p, size, nil, func(pos int64, data []byte) error {
		end := pos + int64(len(data))
		for off := pos; off < end; {
			start, hole, err := fcNextData(mem.File, off, size)
			if err != nil {
				return err
			}
			if off < start {
				if _, err = mem.WriteAt(data[off-pos:min(end, start)-pos], off); err != nil {
					return err
				}
			}
			off = hole
		}
		return nil
	})
	if err != nil {
		return err
	}
	return unix.Fstat(int(mem.Fd()), &mem.before)
}

type fcHibernationSource struct {
	rootfs, templateID string
	inodes             uint32
	base               *fcVerifiedBase
	dirtyRAM           bool
	parentMemDiffPath  string
	parent             *fcHibernationPayload
}

// encode consumes the helper's raw memory and state staging files. The paused
// VM's disk is read directly; no raw rootfs copy is needed in the bundle.
func (s fcHibernationSource) encode(ctx context.Context, dir string) (*fcHibernationMetadata, error) {
	access := os.O_RDONLY
	if s.parentMemDiffPath != "" {
		access = os.O_RDWR
	}
	mem, err := openFCImage(filepath.Join(dir, "snapshot.mem"), access, fcDiffMaxLogicalBytes)
	if err != nil {
		return nil, err
	}
	defer mem.Close()
	root, err := openFCImage(s.rootfs, os.O_RDONLY, fcDiffMaxLogicalBytes)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	state, err := openFCImage(filepath.Join(dir, "snapshot.state"), os.O_RDONLY, fcDiffMaxStateBytes)
	if err != nil {
		return nil, err
	}
	defer state.Close()
	m := &fcHibernationMetadata{Schema: fcHibernationSchema, Mode: fcHibernationModeFull, TemplateID: s.templateID,
		MemLogicalBytes: mem.before.Size, RootfsLogicalBytes: root.before.Size, StateLogicalBytes: state.before.Size, RootfsInodes: s.inodes}
	var baseMem, baseRoot *fcImage
	if s.base != nil {
		m.Mode, m.fcSnapshotBase = fcHibernationModeDiff, s.base.fcSnapshotBase
		baseMem, baseRoot = s.base.mem, s.base.rootfs
	} else if s.dirtyRAM {
		return nil, errors.New("Firecracker dirty memory requires a base")
	}
	if s.parentMemDiffPath != "" {
		if !s.dirtyRAM || s.parent == nil || m.MemLogicalBytes != m.BaseMemBytes {
			return nil, errors.New("invalid Firecracker parent memory source")
		}
		if !s.parent.valid("mem.diff.zst", m.MemLogicalBytes) {
			return nil, errors.New("invalid Firecracker parent memory metadata")
		}
	}
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		if s.parentMemDiffPath != "" {
			if err := mergeFCParent(ctx, s.parentMemDiffPath, *s.parent, mem); err != nil {
				return err
			}
		}
		var err error
		m.MemPayload, err = encodeFCPayload(dir, "mem."+m.Mode+".zst", func(w io.Writer, p *fcHibernationPayload) error {
			return encodeDiffFile(ctx, w, p, mem, baseMem, s.dirtyRAM)
		})
		return err
	})
	g.Go(func() error {
		var err error
		m.RootfsPayload, err = encodeFCPayload(dir, "rootfs."+m.Mode+".zst", func(w io.Writer, p *fcHibernationPayload) error {
			return encodeDiffFile(ctx, w, p, root, baseRoot, false)
		})
		return err
	})
	g.Go(func() error {
		var err error
		m.StatePayload, err = encodeFCPayload(dir, "snapshot.state.zst", func(w io.Writer, p *fcHibernationPayload) error {
			p.DataBytes = m.StateLogicalBytes
			return errors.Join(fcCopyN(w, archiveContextReader{ctx, state}, p.DataBytes), state.unchanged())
		})
		return err
	})
	if err = g.Wait(); err != nil {
		return nil, err
	}
	if err = errors.Join(m.validate(), s.base.unchanged()); err != nil {
		return nil, err
	}
	if err = writeFCJSON(filepath.Join(dir, fcHibernationMetaName), m); err != nil {
		return nil, err
	}
	return m, nil
}

func writeFCJSON(path string, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(body)
	return errors.Join(err, file.Sync(), file.Close())
}

// Read from the decoder only while live, and check again before the caller
// can apply the result. Compressed read-ahead can bypass the disk-level check.
func readFCDecodedChunk(ctx context.Context, r io.Reader, chunk []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := io.ReadFull(r, chunk)
	if err != nil {
		return err
	}
	return ctx.Err()
}

func readFCExtentStream(ctx context.Context, r io.Reader, p fcHibernationPayload, size int64, apply func(int64, []byte) error) error {
	var magic [8]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil || string(magic[:]) != fcDiffStreamMagic {
		return errors.New("invalid Firecracker sparse stream magic")
	}
	logical, err := fcReadUint64(r)
	if err != nil || logical != uint64(size) {
		return errors.New("invalid Firecracker sparse stream size")
	}
	var buf []byte
	if p.DataBytes > 0 {
		b := fcDiffBufferPool.Get().(*[]byte)
		defer fcDiffBufferPool.Put(b)
		buf = *b
	}
	var end uint64
	var count, data int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		off, err := fcReadUint64(r)
		if err != nil {
			return err
		}
		n, err := fcReadUint64(r)
		if err != nil {
			return err
		}
		if off == fcDiffStreamEnd && n == 0 {
			if count != p.ExtentCount || data != p.DataBytes {
				return errors.New("Firecracker sparse stream totals mismatch")
			}
			return nil
		}
		// Reject every invalid header before reading or writing its data.
		if count >= p.ExtentCount || off < end || off >= logical || off%fcSparsePageSize != 0 || n == 0 || n > logical-off ||
			n%fcSparsePageSize != 0 && off+n != logical || n > uint64(p.DataBytes-data) {
			return errors.New("invalid Firecracker sparse extent")
		}
		count++
		data += int64(n)
		end = off + n
		for off < end {
			chunk := buf[:min(uint64(len(buf)), end-off)]
			if err = readFCDecodedChunk(ctx, r, chunk); err != nil {
				return err
			}
			if err = apply(int64(off), chunk); err != nil {
				return err
			}
			off += uint64(len(chunk))
		}
	}
}

// All callers use validated metadata. When retaining a parent, tee the exact
// verified compressed bytes into VM custody rather than reopening the path.
func decodeFCPayload(ctx context.Context, path string, p fcHibernationPayload, size int64, retain *os.File, apply func(int64, []byte) error) (err error) {
	if err = ctx.Err(); err != nil {
		return err
	}
	in, err := openFCImage(path, os.O_RDONLY, p.CompressedBytes)
	if err != nil {
		return err
	}
	defer in.Close()
	if in.before.Size != p.CompressedBytes {
		return errors.New("Firecracker compressed payload size changed")
	}
	compressed, plain := newFCAsyncHasher(), newFCAsyncHasher()
	defer compressed.Close()
	defer plain.Close()
	// Bound disk read-ahead, but count only bytes consumed by the frame.
	br := fcDiffReaderPool.Get().(*bufio.Reader)
	br.Reset(io.LimitReader(archiveContextReader{ctx, in}, p.CompressedBytes+1))
	defer func() {
		br.Reset(nil)
		fcDiffReaderPool.Put(br)
	}()
	limited := &io.LimitedReader{R: br, N: p.CompressedBytes + 1}
	source := io.TeeReader(limited, compressed)
	if retain != nil {
		bw := fcDiffWriter(retain)
		defer func() { err = errors.Join(err, fcFlushDiffWriter(bw)) }()
		source = io.TeeReader(source, bw)
	}
	frame := &checkpointstore.SingleZstdFrameReader{Source: source}
	dec, _ := fcDiffDecoderPool.Get().(*zstd.Decoder)
	if dec == nil {
		dec, err = zstd.NewReader(nil, zstd.WithDecoderConcurrency(fcDiffZstdConcurrency()),
			zstd.WithDecoderMaxMemory(64<<20), zstd.WithDecoderMaxWindow(64<<20))
		if err != nil {
			return err
		}
	}
	// Until Reset(nil) drains the decoder, its goroutines own the frame,
	// compressed hasher and retain writer, including on early returns.
	release := func() {
		if dec != nil {
			dec.Reset(nil)
			fcDiffDecoderPool.Put(dec)
			dec = nil
		}
	}
	defer release()
	if err = dec.Reset(frame); err != nil {
		return err
	}
	bound := fcStreamSize(p.DataBytes, p.ExtentCount)
	state := p.File == "snapshot.state.zst"
	if state {
		bound = size
	}
	r := io.TeeReader(io.LimitReader(dec, bound+1), plain)
	if state {
		b := fcDiffBufferPool.Get().(*[]byte)
		defer fcDiffBufferPool.Put(b)
		buf := *b
		for pos := int64(0); pos < size; {
			chunk := buf[:min(int64(len(buf)), size-pos)]
			if err = readFCDecodedChunk(ctx, r, chunk); err != nil {
				return err
			}
			if err = apply(pos, chunk); err != nil {
				return err
			}
			pos += int64(len(chunk))
		}
	} else if err = readFCExtentStream(ctx, r, p, size, apply); err != nil {
		return err
	}
	var extra [1]byte
	_, err = io.ReadFull(r, extra[:])
	release()
	if cancelErr := ctx.Err(); cancelErr != nil {
		return cancelErr
	}
	if err != io.EOF || !frame.Done() || limited.N != 1 {
		return errors.New("invalid Firecracker payload termination")
	}
	if compressed.SumHex() != p.CompressedSHA256 || plain.SumHex() != p.PayloadSHA256 {
		return errors.New("Firecracker hibernation checksum mismatch")
	}
	return in.unchanged()
}

type fcMaterialization struct {
	memDir, rootfsDir string
	keepParent        bool
}

func finishFCOutput(out *os.File, mode os.FileMode, size int64) error {
	if err := out.Chmod(mode); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	var s unix.Stat_t
	if err := unix.Fstat(int(out.Fd()), &s); err != nil || s.Size != size || s.Mode&0777 != uint32(mode) {
		return errors.New("Firecracker restore file size or permissions changed")
	}
	return nil
}

func (m *fcHibernationMetadata) materialize(ctx context.Context, dir string, base *fcVerifiedBase, dest fcMaterialization) (err error) {
	if err = m.validate(); err != nil {
		return err
	}
	if (base != nil) != (m.Mode == fcHibernationModeDiff) || base != nil && base.fcSnapshotBase != m.fcSnapshotBase {
		return errors.New("Firecracker restore base mismatch")
	}
	if err = base.unchanged(); err != nil {
		return err
	}
	var createdMu sync.Mutex
	created := make([]string, 0, 4)
	defer func() {
		if err != nil {
			for _, path := range created {
				err = errors.Join(err, os.Remove(path))
			}
		}
	}()
	create := func(path string) (*os.File, error) {
		out, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0600)
		if e == nil {
			createdMu.Lock()
			created = append(created, path)
			createdMu.Unlock()
		}
		return out, e
	}
	var mem, root *fcImage
	if base != nil {
		mem, root = base.mem, base.rootfs
	}
	g, ctx := errgroup.WithContext(ctx)
	for _, item := range []struct {
		dir, name string
		mode      os.FileMode
		size      int64
		p         fcHibernationPayload
		src       *fcImage
	}{
		{dest.memDir, "snapshot.mem", firecracker.RestoreInputMode, m.MemLogicalBytes, m.MemPayload, mem},
		{dest.rootfsDir, "rootfs.ext4", 0600, m.RootfsLogicalBytes, m.RootfsPayload, root},
		{dest.memDir, "snapshot.state", firecracker.RestoreInputMode, m.StateLogicalBytes, m.StatePayload, nil},
	} {
		g.Go(func() (err error) {
			out, err := create(filepath.Join(item.dir, item.name))
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, out.Close()) }()
			if item.src != nil {
				if err = checkpointstore.CloneFileCoW(ctx, item.src.File, out, item.size); err != nil {
					return err
				}
			} else if err = out.Truncate(item.size); err != nil {
				// Pre-size before streaming sparse extents so filesystems like XFS
				// do not speculatively preallocate blocks into subsequent holes.
				return err
			}
			var parent *os.File
			if dest.keepParent && base != nil && item.name == "snapshot.mem" {
				parent, err = create(filepath.Join(dest.rootfsDir, fcParentMemName))
				if err != nil {
					return err
				}
				defer func() { err = errors.Join(err, parent.Close()) }()
			}
			err = decodeFCPayload(ctx, filepath.Join(dir, item.p.File), item.p, item.size, parent, func(off int64, data []byte) error {
				_, err := out.WriteAt(data, off)
				return err
			})
			if err != nil {
				return fmt.Errorf("decode %s: %w", item.name, err)
			}
			if parent != nil {
				if err = finishFCOutput(parent, 0600, item.p.CompressedBytes); err != nil {
					return err
				}
			}
			if err = out.Truncate(item.size); err != nil {
				return err
			}
			return finishFCOutput(out, item.mode, item.size)
		})
	}
	if err = g.Wait(); err != nil {
		return err
	}
	return base.unchanged()
}
