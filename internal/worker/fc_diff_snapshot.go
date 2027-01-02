package worker

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
)

const (
	fcHibernationMetaName      = "hibernation.json"
	fcHibernationSchema        = "firecracker.hibernation/1"
	fcHibernationModeDiff      = "diff"
	fcHibernationModeFull      = "full"
	fcDiffStreamMagic          = "FCSDF1\n\x00"
	fcDiffStreamEnd            = uint64(0x31444e4546444346)
	fcChunkStreamMagic         = "FCSDC1\n\x00"
	fcChunkFooterMagic         = "1CDCSFCF"
	fcChunkHeaderSize          = 32
	fcChunkEntrySize           = 32
	fcChunkFooterSize          = 88
	fcDiffChunkSize            = firecracker.UFFDHotChunkSize
	fcMaxChunkSize             = 256 << 10
	fcMaxZeroRun               = 1 << 30
	fcDiffMaxStateBytes        = 64 << 20
	fcDiffMaxLogicalBytes      = 1 << 40
	fcDiffMaxMetaBytes         = 64 << 10
	fcDiffIOBufferSize         = 256 << 10
	fcDiffMinDropBytes         = 32 << 20
	fcDiffLocalMemMinDropBytes = 256 << 20
	fcParentMemName            = "parent-mem.diff.zst"
	fcMaxUFFDDiffLayers        = 4
)

const (
	fcChunkKindZero = iota
	fcChunkKindZstd
	fcChunkKindRaw
)

func fcDiffZstdConcurrency() int { return min(4, max(1, runtime.GOMAXPROCS(0))) }

func fcNewBufferPool(size int) sync.Pool {
	return sync.Pool{New: func() any {
		buf := make([]byte, size)
		return &buf
	}}
}

var (
	fcDiffEncoderPool  sync.Pool // *zstd.Encoder
	fcDiffDecoderPool  sync.Pool // *zstd.Decoder
	fcChunkEncoderPool sync.Pool // single-threaded *zstd.Encoder
	fcChunkDecoderPool sync.Pool // single-threaded *zstd.Decoder
	fcChunkBuffers     [fcMaxChunkSize / fcSparsePageSize]sync.Pool
	fcChunkCRC         = crc32.MakeTable(crc32.Castagnoli)
	fcDiffBufferPool   = fcNewBufferPool(fcArchiveBufferSize)
	fcHashChunkPool    = fcNewBufferPool(fcDiffIOBufferSize)
	fcDiffReaderPool   = sync.Pool{New: func() any { return bufio.NewReaderSize(nil, fcDiffIOBufferSize) }}
	fcDiffWriterPool   = sync.Pool{New: func() any { return bufio.NewWriterSize(nil, fcDiffIOBufferSize) }}
	fcZeroChunk        [fcArchiveBufferSize]byte // read-only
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
	BaseChunkedV3    bool   `json:"baseChunkedV3,omitempty"` // Absent on flat SHA-256 bases.
}

type fcHibernationMetadata struct {
	Schema           string `json:"schema"`
	Mode             string `json:"mode"`
	TemplateID       string `json:"templateID,omitempty"`
	ParentSnapshotID string `json:"parentSnapshotID,omitempty"`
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
	PayloadSHA256    string `json:"payloadSHA256"` // FCSDC1 header + index, or entire uncompressed legacy stream
}

// LayeredDiffSource names one memory diff and its integrity evidence.
type LayeredDiffSource struct {
	Path    string
	Payload fcHibernationPayload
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
	if m.Schema != fcHibernationSchema || m.TemplateID != "" && !validTemplateID(m.TemplateID) {
		return errors.New("invalid Firecracker hibernation identity")
	}
	if m.ParentSnapshotID != "" && (m.Mode != fcHibernationModeDiff || !identifier.MatchString(m.ParentSnapshotID) || m.ParentSnapshotID == m.BaseSnapshotID) {
		return errors.New("invalid Firecracker hibernation parent")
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
	return readFCJSONLimit(path, dst, fcDiffMaxMetaBytes)
}

func readFCJSONLimit(path string, dst any, limit int64) error {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return errors.New("invalid Firecracker metadata file")
	}
	r := &io.LimitedReader{R: file, N: limit + 1}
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
	return in.verifyCachedSHA256(ctx, expectedSize, expectedSHA256)
}

func (in *fcImage) verifyCachedSHA256(ctx context.Context, expectedSize int64, expectedSHA256 string) error {
	if err := in.unchanged(); err != nil {
		return err
	}
	stamp, cacheable := fcStampFromStat(&in.before)
	if cacheable && stamp.size == expectedSize {
		digest, ok := fcVerifiedDigestCache.load(stamp, false)
		if !ok && stamp.mode&0777 == 0400 {
			// fcStampFromStat also requires exactly one link. Only exclusive
			// capture writers can seed this cache, never a verifier.
			digest, ok = fcSealedCaptureCache.load(stamp, false)
		}
		if ok && digest == expectedSHA256 {
			return errors.Join(ctx.Err(), in.unchanged())
		}
	}
	if err := in.verifySHA256(ctx, expectedSize, expectedSHA256); err != nil {
		return err
	}
	if cacheable && fcStampSettled(stamp, time.Now()) {
		fcVerifiedDigestCache.store(stamp, false, expectedSHA256)
	}
	return nil
}

// Verify the opened inode, so a pager can retain it without a second lookup.
func (in *fcImage) verifySHA256(ctx context.Context, expectedSize int64, expectedSHA256 string) error {
	if in.before.Size != expectedSize {
		return errors.New("Firecracker image size mismatch")
	}
	h := sha256.New()
	if err := fcCopyN(h, archiveContextReader{ctx, in}, expectedSize); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != expectedSHA256 {
		return errors.New("Firecracker image digest mismatch")
	}
	return in.unchanged()
}

func (m *fcHibernationMetadata) provePayloads(ctx context.Context, dir string) error {
	return m.proveLocalPayloads(ctx, dir, true)
}

func fcCheckHibernationMarker(dir string) error {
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
	return nil
}

// Only memory is incremental across captures. Disk and state come from the
// head. Resolve published siblings newest first, counting the head as layer 1.
func (m *fcHibernationMetadata) memoryAncestors(ctx context.Context, dir string) ([]LayeredDiffSource, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	seen := map[string]bool{filepath.Base(dir): true}
	ancestors := make([]LayeredDiffSource, 0, fcMaxUFFDDiffLayers-1)
	for id := m.ParentSnapshotID; id != ""; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if seen[id] || len(seen) >= fcMaxUFFDDiffLayers {
			return nil, errors.New("cyclic or too deep Firecracker memory diff chain")
		}
		seen[id] = true
		parentDir := filepath.Join(filepath.Dir(dir), id)
		if info, err := os.Lstat(parentDir); err != nil || !info.IsDir() {
			return nil, fmt.Errorf("invalid Firecracker memory parent directory %q", id)
		}
		if err := fcCheckHibernationMarker(parentDir); err != nil {
			return nil, err
		}
		parent, err := readFCHibernation(parentDir)
		if err != nil {
			return nil, err
		}
		if parent == nil || parent.Mode != fcHibernationModeDiff || parent.fcSnapshotBase != m.fcSnapshotBase || parent.MemLogicalBytes != m.MemLogicalBytes {
			return nil, fmt.Errorf("incompatible Firecracker memory parent %q", id)
		}
		ancestors = append(ancestors, LayeredDiffSource{Path: filepath.Join(parentDir, parent.MemPayload.File), Payload: parent.MemPayload})
		id = parent.ParentSnapshotID
	}
	return ancestors, nil
}

// Remote RAM replaces the memory member; layered UFFD verifies it on its
// pinned descriptor. Both still require the marker, descriptor, disk and state.
func (m *fcHibernationMetadata) proveLocalPayloads(ctx context.Context, dir string, includeMem bool) error {
	if err := fcCheckHibernationMarker(dir); err != nil {
		return err
	}
	d, _, err := readFCDescriptor(dir)
	if err != nil || !m.matches(d) {
		return errors.New("Firecracker hibernation descriptor mismatch")
	}
	g, ctx := errgroup.WithContext(ctx)
	for _, p := range [...]fcHibernationPayload{m.MemPayload, m.RootfsPayload, m.StatePayload} {
		if !includeMem && p.File == m.MemPayload.File {
			continue
		}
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
	if m.ParentSnapshotID != "" {
		g.Go(func() error {
			ancestors, err := m.memoryAncestors(ctx, dir)
			if err != nil {
				return err
			}
			for _, src := range ancestors {
				if err := fcVerifyFileSHA256(ctx, src.Path, src.Payload.CompressedBytes, src.Payload.CompressedSHA256); err != nil {
					return err
				}
			}
			return nil
		})
	}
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

// Even for the same inode, a v3 tree root cannot authenticate a flat file
// pin (notably a shared base drive), or vice versa.
type fcDigestKey struct {
	stamp   fcFileStamp
	chunked bool
}

type fcDigestCache struct {
	mu      sync.RWMutex
	entries map[fcDigestKey]string
	order   [256]fcDigestKey
	next    int
}

func (c *fcDigestCache) load(stamp fcFileStamp, chunked bool) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	digest, ok := c.entries[fcDigestKey{stamp, chunked}]
	return digest, ok
}

func (c *fcDigestCache) store(stamp fcFileStamp, chunked bool, digest string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[fcDigestKey]string)
	}
	// Evict one old witness, never the whole cache: a rollover partway
	// through a bundle must not discard the first files of that same bundle.
	key := fcDigestKey{stamp, chunked}
	if _, known := c.entries[key]; !known {
		if len(c.entries) == len(c.order) {
			delete(c.entries, c.order[c.next])
		}
		c.order[c.next] = key
		c.next = (c.next + 1) % len(c.order)
	}
	c.entries[key] = digest
}

var fcVerifiedDigestCache fcDigestCache
var fcSealedCaptureCache fcDigestCache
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
		if b.mem != nil {
			b.mem.Close()
		}
		b.rootfs.Close()
	}
}

func (b *fcVerifiedBase) unchanged() error {
	if b == nil {
		return nil
	}
	if b.mem == nil {
		return b.rootfs.unchanged()
	}
	return errors.Join(b.mem.unchanged(), b.rootfs.unchanged())
}

func (in *fcImage) verifyTemplateDigest(ctx context.Context, size int64, digest string, chunked bool) error {
	if chunked {
		if err := fctemplate.VerifyArtifactV3(ctx, in.File, size, digest); err != nil {
			return err
		}
		return in.unchanged()
	}
	return in.verifySHA256(ctx, size, digest)
}

func (b fcSnapshotBase) open(ctx context.Context, dir string) (*fcVerifiedBase, error) {
	return b.openForRestore(ctx, dir, true)
}

func (b fcSnapshotBase) openForRestore(ctx context.Context, dir string, includeMem bool) (*fcVerifiedBase, error) {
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
			if cached, ok := fcVerifiedDigestCache.load(stamp, b.BaseChunkedV3); ok {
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
		fcBaseHashCalls.Add(1)
		if err = in.verifyTemplateDigest(ctx, size, digest, b.BaseChunkedV3); err != nil {
			in.Close()
			return nil, err
		}
		if cacheable && fcStampSettled(stamp, time.Now()) {
			fcVerifiedDigestCache.store(stamp, b.BaseChunkedV3, digest)
		}
		return in, nil
	}
	verified := &fcVerifiedBase{fcSnapshotBase: b}
	var err error
	if includeMem {
		verified.mem, err = verify("snapshot.mem", b.BaseMemBytes, b.BaseMemSHA256)
		if err != nil {
			return nil, err
		}
	}
	verified.rootfs, err = verify("rootfs.ext4", b.BaseRootfsBytes, b.BaseRootfsSHA256)
	if err != nil {
		if verified.mem != nil {
			verified.mem.Close()
		}
		return nil, err
	}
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

// A discard masks the parent just like dirty data. Read the staging file
// over both kinds of interval: holes yield zero, later guest writes win.
func fcNextDirtyData(file *os.File, pos, size int64, removed []firecracker.OverlayRange) (int64, int64, error) {
	data, hole, err := fcNextData(file, pos, size)
	if err != nil || len(removed) == 0 {
		return data, hole, err
	}
	i := sort.Search(len(removed), func(i int) bool {
		return removed[i].Offset+removed[i].Length > pos
	})
	if i < len(removed) && removed[i].Offset < data {
		r := removed[i]
		return max(pos, r.Offset), min(size, r.Offset+r.Length), nil
	}
	return data, hole, nil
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
	drop, err := NewPageCacheDropWriter(out, PageCacheIsolatorOptions{MinDropBytes: fcDiffMinDropBytes})
	if err != nil {
		return p, err
	}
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
	bw := fcDiffWriter(drop)
	enc.Reset(io.MultiWriter(bw, compressed))
	err = encode(io.MultiWriter(enc, plain), &p)
	closeErr := enc.Close()
	enc.Reset(nil)
	fcDiffEncoderPool.Put(enc)
	if err = errors.Join(err, closeErr, fcFlushDiffWriter(bw), drop.Finish()); err != nil {
		return p, err
	}
	p.CompressedSHA256 = compressed.SumHex()
	p.PayloadSHA256 = plain.SumHex()
	err = finishFCPayload(out, &p)
	return p, err
}

// Except for balloon discards, dirty RAM holes mean unchanged. For complete
// images a hole over base data means zero, so visit both sparse layouts.
func encodeDiffFile(ctx context.Context, w io.Writer, p *fcHibernationPayload, current, base *fcImage, dirtyRAM bool) error {
	return encodeDiffFileWithFiemap(ctx, w, p, current, base, dirtyRAM, true)
}

func encodeDiffFileWithFiemap(ctx context.Context, w io.Writer, p *fcHibernationPayload, current, base *fcImage, dirtyRAM, allowFiemap bool) error {
	if _, err := io.WriteString(w, fcDiffStreamMagic); err != nil {
		return err
	}
	if err := fcWriteUint64(w, uint64(current.before.Size)); err != nil {
		return err
	}
	scan := fcDiffScan{dirtyRAM: dirtyRAM, allowFiemap: allowFiemap}
	err := scan.walk(ctx, current, base, func(start, length int64, tail []byte) error {
		if err := fcWriteUint64(w, uint64(start)); err != nil {
			return err
		}
		if err := fcWriteUint64(w, uint64(length)); err != nil {
			return err
		}
		p.DataBytes += length
		p.ExtentCount++
		// FCSDF1 needs the length before the bytes. Only reread the prefix
		// of a run that no longer fits in the comparison buffer.
		if n := length - int64(len(tail)); n > 0 {
			if err := fcCopyN(w, archiveContextReader{ctx, io.NewSectionReader(current, start, n)}, n); err != nil {
				return err
			}
		}
		if len(tail) != 0 {
			_, err := w.Write(tail)
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	return errors.Join(fcWriteUint64(w, fcDiffStreamEnd), fcWriteUint64(w, 0))
}

type fcDiffScan struct {
	dirtyRAM, allowFiemap, splitBlocks bool
	removed                            []firecracker.OverlayRange
	hotChunks                          []uint64
	ranges                             []fcLogicalRange
	mapped                             bool
	parent                             *fcChunkLayer
	carry                              func(index int, hot bool) error
}

// Each hot or cold window has its own forward cursor. Even when a parent
// contains many chunks in a single hole, seek that hole only once.
type fcDirtyCursor struct {
	mem        *fcImage
	removed    []firecracker.OverlayRange
	data, hole int64
}

func (d *fcDirtyCursor) next(pos int64) (int64, int64, error) {
	var err error
	if pos >= d.hole {
		d.data, d.hole, err = fcNextDirtyData(d.mem.File, pos, d.mem.before.Size, d.removed)
	}
	return max(pos, d.data), d.hole, err
}

func (e fcChunkEntry) readPacked(file *os.File) (*[]byte, error) {
	buf := fcBorrowChunk(int(e.compLen))
	if _, err := file.ReadAt(*buf, e.fileOffset); err != nil {
		fcReleaseChunk(buf)
		return nil, err
	}
	return buf, nil
}

// Reconstruct only the intersecting portion of this entry. A staging read
// spans both writes and discards: a written page wins even inside a discard,
// while a discarded hole reads as zero rather than inheriting parent data.
func (d *fcDirtyCursor) merge(file *os.File, e fcChunkEntry, pos int64, dst []byte) error {
	if e.kind == fcChunkKindZero {
		clear(dst)
	} else {
		packed, err := e.readPacked(file)
		if err != nil {
			return err
		}
		job := fcChunkJob{entry: e, data: packed}
		err = job.unpack()
		if err == nil {
			copy(dst, (*job.data)[pos-e.guestOffset:])
		}
		fcReleaseChunk(job.data)
		if err != nil {
			return err
		}
	}
	end := pos + int64(len(dst))
	for off := pos; off < end; {
		data, hole, err := d.next(off)
		if err != nil || data >= end {
			return err
		}
		if _, err = d.mem.ReadAt(dst[data-pos:min(hole, end)-pos], data); err != nil {
			return err
		}
		off = hole
	}
	return nil
}

// walk compares pages once for both formats. With splitBlocks the entire
// run is borrowed from the current block; otherwise only its tail may be.
func (s fcDiffScan) walk(ctx context.Context, current, base *fcImage, emit func(start, length int64, tail []byte) error) error {
	size := current.before.Size
	if base != nil && base.before.Size != size {
		return errors.New("Firecracker image and base differ in size")
	}
	if s.allowFiemap && base != nil && !s.dirtyRAM && current.before.Dev == base.before.Dev {
		s.ranges, s.mapped = fcFiemapDiffRanges(ctx, current.File, base.File, size)
	}
	// Visit a disjoint partition: priority windows first, then the gaps
	// between them. Neither extra scans of RAM nor a spool of cold data
	// are needed. Each window still uses the same dirty-hole semantics.
	hot := fcHotChunks(s.hotChunks, size)
	for _, idx := range hot {
		off := int64(idx) * fcDiffChunkSize
		if err := s.walkRange(ctx, current, base, off, min(size, off+fcDiffChunkSize), true, emit); err != nil {
			return err
		}
	}
	slices.Sort(hot)
	var pos int64
	for _, idx := range hot {
		off := int64(idx) * fcDiffChunkSize
		if pos < off {
			if err := s.walkRange(ctx, current, base, pos, off, false, emit); err != nil {
				return err
			}
		}
		pos = off + fcDiffChunkSize
	}
	if pos < size {
		if err := s.walkRange(ctx, current, base, pos, size, false, emit); err != nil {
			return err
		}
	}
	return current.unchanged()
}

func (s fcDiffScan) walkRange(ctx context.Context, current, base *fcImage, pos, limit int64, hot bool, emit func(int64, int64, []byte) error) error {
	size := current.before.Size
	ranges := s.ranges
	if !s.dirtyRAM {
		s.removed = nil
	}
	if s.mapped && pos != 0 {
		ranges = ranges[sort.Search(len(ranges), func(i int) bool { return ranges[i].end > pos }):]
	}
	dirty := fcDirtyCursor{mem: current, removed: s.removed}
	var parent []fcChunkEntry
	var index int
	if s.parent != nil {
		parent = s.parent.entries
		index = sort.Search(len(parent), func(i int) bool { return parent[i].end() > pos })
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
	var start, end, chunk int64
	flush := func() error {
		if start == end {
			return nil
		}
		err := emit(start, end-start, buf[max(start, chunk)-chunk:end-chunk])
		start = end
		return err
	}
	for pos < limit {
		var data, hole int64
		var inherited *fcChunkEntry
		var err error
		if s.mapped {
			if len(ranges) == 0 {
				break
			}
			data, hole = max(pos, ranges[0].start), ranges[0].end
			ranges = ranges[1:]
		} else {
			data, hole, err = dirty.next(pos)
			if err != nil {
				return err
			}
			if index < len(parent) && parent[index].guestOffset < limit {
				e := &parent[index]
				if data < e.guestOffset {
					// Consume only the dirty prefix before the next parent entry.
					hole = min(hole, e.guestOffset)
				} else {
					lo, hi := max(pos, e.guestOffset), min(limit, e.end())
					index++
					if data >= hi && e.kind != fcChunkKindZero && hi-lo == fcDiffChunkSize &&
						e.rawLen == fcDiffChunkSize && lo%fcDiffChunkSize == 0 {
						if err := ctx.Err(); err != nil {
							return err
						}
						if err := flush(); err != nil {
							return err
						}
						if err := s.carry(index-1, hot); err != nil {
							return err
						}
						pos = hi
						continue
					}
					if data > lo || hole < hi {
						inherited = e
					}
					data, hole = lo, hi
				}
			}
			if base != nil && !s.dirtyRAM {
				if err = nextBase(pos); err != nil {
					return err
				}
				if other := max(pos, baseData); other < data {
					data, hole = other, baseHole
				}
			}
		}
		if data >= limit {
			break
		}
		hole = min(hole, limit)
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
			if inherited != nil {
				err = dirty.merge(s.parent.file, *inherited, pos, buf[:n])
			} else {
				_, err = current.ReadAt(buf[:n], pos)
			}
			if err != nil {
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
			if s.splitBlocks {
				if err = flush(); err != nil {
					return err
				}
			}
			pos += n
		}
	}
	return flush()
}

// FCSDC1 stores only dirty runs. A gap means "use the base", never zero.
// The header and fixed-width index are authenticated independently of the
// data so a pager can validate the complete address map without reading RAM.
type fcChunkEntry struct {
	guestOffset, fileOffset int64
	compLen, rawLen         uint32
	kind, checksum          uint32
}

func (e fcChunkEntry) end() int64 { return e.guestOffset + int64(e.rawLen) }

func (e fcChunkEntry) appendTo(index []byte) []byte {
	le := binary.LittleEndian
	index = le.AppendUint64(index, uint64(e.guestOffset))
	index = le.AppendUint64(index, uint64(e.fileOffset))
	index = le.AppendUint32(index, e.compLen)
	index = le.AppendUint32(index, e.rawLen)
	index = le.AppendUint32(index, e.kind)
	return le.AppendUint32(index, e.checksum)
}

func fcIsChunkStream(file *os.File) (bool, error) {
	var magic [8]byte
	_, err := file.ReadAt(magic[:], 0)
	return string(magic[:]) == fcChunkStreamMagic, err
}

// fcReadChunkIndex returns the guest-sorted table. When requested, physical
// receives the nonzero entry indices in file order, or nil for an already
// packed table. The ordinary ordered case needs no permutation or sort.
func fcReadChunkIndex(ctx context.Context, file *os.File, fileSize int64, p fcHibernationPayload, size int64, physical ...*[]uint32) ([]fcChunkEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !p.valid(p.File, size) || fileSize != p.CompressedBytes || fileSize < fcChunkHeaderSize+fcChunkFooterSize {
		return nil, errors.New("invalid Firecracker chunk payload size or metadata")
	}
	var header [fcChunkHeaderSize]byte
	var footer [fcChunkFooterSize]byte
	if _, err := file.ReadAt(header[:], 0); err != nil {
		return nil, err
	}
	footerOff := fileSize - fcChunkFooterSize
	if _, err := file.ReadAt(footer[:], footerOff); err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	chunkSize := le.Uint32(header[16:])
	if string(header[:8]) != fcChunkStreamMagic || le.Uint64(header[8:]) != uint64(size) ||
		chunkSize < fcSparsePageSize || chunkSize > fcMaxChunkSize || chunkSize%fcSparsePageSize != 0 ||
		le.Uint32(header[20:]) != 0 || le.Uint64(header[24:]) != 0 {
		return nil, errors.New("invalid Firecracker chunk header")
	}
	indexOff, count := int64(le.Uint64(footer[:])), le.Uint64(footer[8:])
	if string(footer[80:]) != fcChunkFooterMagic || le.Uint64(footer[72:]) != 0 ||
		le.Uint64(footer[16:]) != uint64(size) || le.Uint64(footer[24:]) != uint64(p.ExtentCount) || le.Uint64(footer[32:]) != uint64(p.DataBytes) ||
		indexOff < fcChunkHeaderSize || indexOff > footerOff || count > uint64(fcMaxExtents(p.DataBytes)) ||
		count*fcChunkEntrySize != uint64(footerOff-indexOff) {
		return nil, errors.New("invalid Firecracker chunk footer")
	}

	h := sha256.New()
	h.Write(header[:])
	// Don't allocate a potentially enormous table based on a forged count.
	entries := make([]fcChunkEntry, 0, min(count, fcDiffIOBufferSize/fcChunkEntrySize))
	var end, data, extents int64
	var reordered bool
	var nonzero int
	packed := int64(fcChunkHeaderSize)
	if count != 0 {
		buf := fcHashChunkPool.Get().(*[]byte)
		defer fcHashChunkPool.Put(buf)
		for off := indexOff; off < footerOff; {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			block := (*buf)[:min(footerOff-off, int64(len(*buf)))]
			if _, err := file.ReadAt(block, off); err != nil {
				return nil, err
			}
			h.Write(block)
			off += int64(len(block))
			for len(block) != 0 {
				e := fcChunkEntry{
					guestOffset: int64(le.Uint64(block)), fileOffset: int64(le.Uint64(block[8:])),
					compLen: le.Uint32(block[16:]), rawLen: le.Uint32(block[20:]),
					kind: le.Uint32(block[24:]), checksum: le.Uint32(block[28:]),
				}
				block = block[fcChunkEntrySize:]
				if e.guestOffset < end || e.guestOffset%fcSparsePageSize != 0 || e.rawLen == 0 || int64(e.rawLen) > size-e.guestOffset ||
					e.rawLen%fcSparsePageSize != 0 && e.end() != size {
					return nil, errors.New("invalid Firecracker chunk range")
				}
				switch e.kind {
				case fcChunkKindZero:
					if e.rawLen > fcMaxZeroRun || e.fileOffset != 0 || e.compLen != 0 || e.checksum != 0 {
						return nil, errors.New("invalid Firecracker zero run")
					}
				case fcChunkKindZstd, fcChunkKindRaw:
					if e.rawLen > chunkSize || e.compLen == 0 || e.fileOffset < fcChunkHeaderSize || e.fileOffset > indexOff-int64(e.compLen) ||
						e.kind == fcChunkKindZstd && e.compLen >= e.rawLen || e.kind == fcChunkKindRaw && e.compLen != e.rawLen {
						return nil, errors.New("invalid Firecracker packed chunk")
					}
					reordered = reordered || e.fileOffset != packed
					nonzero++
					packed += int64(e.compLen)
					if packed > indexOff {
						return nil, errors.New("Firecracker chunk overlaps index")
					}
				default:
					return nil, errors.New("invalid Firecracker chunk flags")
				}
				if len(entries) == 0 || e.guestOffset != end {
					extents++
				}
				end = e.end()
				data += int64(e.rawLen)
				entries = append(entries, e)
			}
		}
	}
	if packed != indexOff || extents != p.ExtentCount || data != p.DataBytes {
		return nil, errors.New("Firecracker chunk totals mismatch")
	}
	sum := h.Sum(nil)
	if !bytes.Equal(sum, footer[40:72]) || hex.EncodeToString(sum) != p.PayloadSHA256 {
		return nil, errors.New("Firecracker chunk index checksum mismatch")
	}
	var order []uint32
	if reordered {
		order = make([]uint32, 0, nonzero)
		for i, e := range entries {
			if e.compLen != 0 {
				order = append(order, uint32(i))
			}
		}
		slices.SortFunc(order, func(i, j uint32) int {
			return cmp.Compare(entries[i].fileOffset, entries[j].fileOffset)
		})
		// The sum check above proves the final end, but not that a gap
		// and an overlap of equal length didn't cancel each other out.
		next := int64(fcChunkHeaderSize)
		for _, i := range order {
			e := entries[i]
			if e.fileOffset != next {
				return nil, errors.New("gap or overlap in Firecracker packed chunks")
			}
			next += int64(e.compLen)
		}
	}
	if len(physical) != 0 {
		*physical[0] = order
	}
	return entries, ctx.Err()
}

// Page-sized classes keep a cached one-page fault from pinning a 64 KiB
// allocation. The slice length is the exact size to read, write or verify.
func fcBorrowChunk(n int) *[]byte {
	i := (n - 1) / fcSparsePageSize
	if b, _ := fcChunkBuffers[i].Get().(*[]byte); b != nil {
		*b = (*b)[:n]
		return b
	}
	b := make([]byte, n, (i+1)*fcSparsePageSize)
	return &b
}

func fcReleaseChunk(b *[]byte) {
	fcChunkBuffers[(cap(*b)-1)/fcSparsePageSize].Put(b)
}

type fcChunkJob struct {
	entry fcChunkEntry
	data  *[]byte // nil for zero runs
	done  chan error
	// The ordered writer owns the packed data plus at most one decoded
	// buffer. A cache hit borrows immutable bytes instead.
	raw    *[]byte
	cached []byte
	hot    bool
}

type fcSubmitChunk func(fcChunkJob) error

// submit transfers the buffer even on error. Only the producer/consumer
// touches the stream. A fixed ring bounds both work in flight and results
// awaiting an earlier chunk, and drains all borrowed buffers on failure.
func fcProcessChunks(ctx context.Context, produce func(fcSubmitChunk) error, work, consume func(*fcChunkJob) error) error {
	n := fcDiffZstdConcurrency()
	queue := make(chan *fcChunkJob, n)
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			for job := range queue {
				err := ctx.Err()
				if err == nil && job.data != nil {
					err = work(job)
				}
				job.done <- err
			}
		})
	}
	slots := make([]fcChunkJob, 2*n)
	var head, pending int
	var err error
	drain := func() {
		job := &slots[head]
		result := <-job.done
		if err == nil {
			err = result
			if err == nil {
				err = ctx.Err()
			}
			if err == nil {
				err = consume(job)
			}
		}
		if job.data != nil {
			fcReleaseChunk(job.data)
		}
		if job.raw != nil {
			fcReleaseChunk(job.raw)
		}
		*job = fcChunkJob{done: job.done}
		head = (head + 1) % len(slots)
		pending--
	}
	err = produce(func(next fcChunkJob) error {
		job := &slots[(head+pending)%len(slots)]
		next.done = job.done
		if next.done == nil {
			next.done = make(chan error, 1)
		}
		*job = next
		queue <- job
		pending++
		if pending == len(slots) {
			drain()
		}
		return err
	})
	close(queue)
	for pending > 0 {
		drain()
	}
	wg.Wait()
	if err != nil {
		return err
	}
	return ctx.Err()
}

func fcIncompressible(enc *zstd.Encoder, raw []byte) bool {
	const slice = 1 << 10
	if len(raw) < 16<<10 {
		return false
	}
	buf := fcBorrowChunk(3*slice + enc.MaxEncodedSize(3*slice))
	sample := (*buf)[:3*slice]
	copy(sample, raw[:slice])
	copy(sample[slice:], raw[(len(raw)-slice)/2:][:slice])
	copy(sample[2*slice:], raw[len(raw)-slice:])
	n := len(enc.EncodeAll(sample, (*buf)[len(sample):len(sample)]))
	fcReleaseChunk(buf)
	return n >= 2950
}

func fcCompressChunk(job *fcChunkJob) error {
	if job.entry.compLen != 0 {
		if job.cached != nil {
			return nil
		}
		if err := job.decode(true); err != nil {
			return fmt.Errorf("Firecracker parent chunk at %d: %w", job.entry.guestOffset, err)
		}
		return nil
	}
	enc, _ := fcChunkEncoderPool.Get().(*zstd.Encoder)
	if enc == nil {
		var err error
		enc, err = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1), zstd.WithEncoderCRC(false))
		if err != nil {
			return err
		}
	}
	raw := *job.data
	job.entry.checksum = crc32.Checksum(raw, fcChunkCRC)
	job.entry.kind = fcChunkKindRaw
	if !fcIncompressible(enc, raw) {
		dst := fcBorrowChunk(enc.MaxEncodedSize(len(raw)))
		*dst = enc.EncodeAll(raw, (*dst)[:0])
		if len(*dst) < len(raw) {
			job.raw, job.data = job.data, dst
			job.entry.kind = fcChunkKindZstd
		} else {
			fcReleaseChunk(dst)
		}
	}
	fcChunkEncoderPool.Put(enc)
	job.entry.compLen = uint32(len(*job.data))
	return nil
}

// unpack is shared by streaming restore and individual faults. The job
// always owns exactly one buffer on return, including on decode failure.
func (job *fcChunkJob) unpack() error { return job.decode(false) }

// Carry verifies the same bytes as restore, but still needs the original
// packed frame for output. The slot drains both buffers even on error.
func (job *fcChunkJob) decode(carry bool) error {
	e := job.entry
	data := job.data
	if e.kind == fcChunkKindZstd {
		dec, _ := fcChunkDecoderPool.Get().(*zstd.Decoder)
		if dec == nil {
			var err error
			dec, err = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(1<<20),
				zstd.WithDecoderMaxWindow(1<<20), zstd.WithDecodeAllCapLimit(true))
			if err != nil {
				return err
			}
		}
		frame := job.data
		data = fcBorrowChunk(int(e.rawLen))
		if carry {
			job.raw = data
		} else {
			defer fcReleaseChunk(frame)
			job.data = data
		}
		raw, err := dec.DecodeAll(*frame, (*data)[:0:e.rawLen])
		fcChunkDecoderPool.Put(dec)
		if err != nil {
			return err
		}
		if len(raw) != int(e.rawLen) {
			return errors.New("Firecracker chunk decoded length mismatch")
		}
	}
	if crc32.Checksum(*data, fcChunkCRC) != e.checksum {
		return errors.New("Firecracker chunk CRC32C mismatch")
	}
	return nil
}

// The producer visits hot windows first. Keep only detached raw bytes until
// the final index and the digest of the synced wire stream are both known.
type fcChunkWarmup struct {
	cache     *SharedChunkCache
	remaining int64
	chunks    []fcWarmChunk
	entries   []fcChunkEntry
}

type fcWarmChunk struct {
	off int64
	raw []byte
}

func (w *fcChunkWarmup) retain(job *fcChunkJob) {
	e := job.entry
	if e.kind != fcChunkKindZstd || !job.hot || int64(e.rawLen) > w.remaining {
		return
	}
	raw := job.cached
	if raw == nil {
		raw, job.raw = *job.raw, nil // transfer ownership out of the ring
	}
	w.chunks = append(w.chunks, fcWarmChunk{e.guestOffset, raw})
	w.remaining -= int64(len(raw))
}

func (w *fcChunkWarmup) publish(sum string) error {
	if len(w.chunks) == 0 {
		return nil
	}
	var digest [32]byte
	if _, err := hex.Decode(digest[:], []byte(sum)); err != nil {
		return err
	}
	for _, c := range w.chunks {
		i := sort.Search(len(w.entries), func(i int) bool { return w.entries[i].guestOffset >= c.off })
		w.cache.Prepopulate(digest, uint32(i), c.raw)
	}
	return nil
}

// A valid stream digest authenticates the bytes, not their decodability.
// Verify each carried entry even when no warmup budget remains.
func (w *fcChunkWarmup) carry(parent *fcChunkLayer, index int, hot bool, submit fcSubmitChunk) error {
	e := parent.entries[index]
	job := fcChunkJob{entry: e, hot: hot}
	if e.kind == fcChunkKindZstd && w.cache != nil && int64(e.rawLen) <= w.cache.maxBytes {
		key := SharedChunkKey{CompressedSHA256: parent.digest, ChunkIdx: uint32(index)}
		job.cached, _ = w.cache.s3.Get(key)
	}
	// Even on a decoded hit, preserve the exact parent frame on the wire.
	packed, err := e.readPacked(parent.file)
	if err != nil {
		return err
	}
	job.data = packed
	return submit(job)
}

func encodeChunkedDiffPayload(ctx context.Context, dir string, current, base *fcImage, dirtyRAM bool) (fcHibernationPayload, error) {
	return fcEncodeMemChunked(ctx, dir, current, base, fcHibernationSource{dirtyRAM: dirtyRAM}, nil)
}

func fcEncodeMemChunked(ctx context.Context, dir string, current, base *fcImage, s fcHibernationSource, parentImg *fcImage) (fcHibernationPayload, error) {
	p := fcHibernationPayload{File: "mem.diff.zst"}
	scan := fcDiffScan{dirtyRAM: s.dirtyRAM, allowFiemap: true, splitBlocks: true, hotChunks: s.hotChunks, removed: s.removed}
	if parentImg != nil {
		if err := parentImg.verifyCachedSHA256(ctx, s.parent.CompressedBytes, s.parent.CompressedSHA256); err != nil {
			return p, err
		}
		scan.parent = &fcChunkLayer{file: parentImg.File}
		if err := scan.parent.readIndex(ctx, parentImg, *s.parent, current.before.Size); err != nil {
			return p, err
		}
	}
	out, err := os.OpenFile(filepath.Join(dir, p.File), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return p, err
	}
	defer out.Close()
	drop, err := NewPageCacheDropWriter(out, fcLocalMemDropOptions(s.resources.ObservePhysicalMemory(ctx)))
	if err != nil {
		return p, err
	}
	compressed := newFCAsyncHasher()
	defer compressed.Close()
	bw := fcDiffWriter(drop)
	warm := fcChunkWarmup{cache: s.cache}
	if s.cache != nil {
		warm.remaining = min(s.cache.maxBytes, fcUFFDMaxPrefetchBudget)
	}
	err = writeFCChunkStream(ctx, io.MultiWriter(bw, compressed), &p, current, base, scan, &warm)
	if err = errors.Join(err, fcFlushDiffWriter(bw), drop.Finish()); err != nil {
		return p, err
	}
	if parentImg != nil {
		if err = parentImg.unchanged(); err != nil {
			return p, err
		}
	}
	p.CompressedSHA256 = compressed.SumHex()
	if err = finishFCPayload(out, &p); err != nil {
		return p, err
	}
	return p, warm.publish(p.CompressedSHA256)
}

func fcLocalMemDropOptions(mem PhysicalMemoryObservation, ok bool) PageCacheIsolatorOptions {
	if ok && mem.AvailableBytes >= 2<<30 {
		return PageCacheIsolatorOptions{MinDropBytes: fcDiffLocalMemMinDropBytes, ChunkBytes: 16 << 20}
	}
	return PageCacheIsolatorOptions{MinDropBytes: fcDiffMinDropBytes}
}

func writeFCChunkStream(ctx context.Context, w io.Writer, p *fcHibernationPayload, current, base *fcImage, scan fcDiffScan, warm *fcChunkWarmup) error {
	le := binary.LittleEndian
	var header [fcChunkHeaderSize]byte
	copy(header[:], fcChunkStreamMagic)
	le.PutUint64(header[8:], uint64(current.before.Size))
	le.PutUint32(header[16:], fcDiffChunkSize)
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	produce := func(submit fcSubmitChunk) error {
		scan.carry = func(i int, hot bool) error {
			return warm.carry(scan.parent, i, hot, submit)
		}
		return scan.walk(ctx, current, base, func(off, _ int64, data []byte) error {
			for len(data) != 0 {
				n := min(fcSparsePageSize, len(data))
				zero := bytes.Equal(data[:n], fcZeroChunk[:n])
				limit := fcDiffChunkSize - int(off%fcDiffChunkSize)
				for n < len(data) && (zero || n < limit) {
					next := min(n+fcSparsePageSize, len(data))
					if bytes.Equal(data[n:next], fcZeroChunk[:next-n]) != zero {
						break
					}
					n = next
				}
				var buf *[]byte
				if !zero {
					buf = fcBorrowChunk(n)
					copy(*buf, data[:n])
				}
				e := fcChunkEntry{guestOffset: off, rawLen: uint32(n)}
				if err := submit(fcChunkJob{entry: e, data: buf, hot: true}); err != nil {
					return err
				}
				off, data = off+int64(n), data[n:]
			}
			return nil
		})
	}
	var entries []fcChunkEntry
	packed := int64(fcChunkHeaderSize)
	consume := func(job *fcChunkJob) error {
		e := job.entry
		warm.retain(job)
		p.DataBytes += int64(e.rawLen)
		if e.kind == fcChunkKindZero && len(entries) > 0 {
			prev := &entries[len(entries)-1]
			if prev.kind == fcChunkKindZero && prev.end() == e.guestOffset && prev.rawLen+e.rawLen <= fcMaxZeroRun {
				prev.rawLen += e.rawLen
				return nil
			}
		}
		if job.data != nil {
			e.fileOffset = packed
			if _, err := w.Write(*job.data); err != nil {
				return err
			}
			packed += int64(e.compLen)
		}
		entries = append(entries, e)
		return nil
	}
	if err := fcProcessChunks(ctx, produce, fcCompressChunk, consume); err != nil {
		return err
	}
	if len(scan.hotChunks) != 0 {
		slices.SortFunc(entries, func(a, b fcChunkEntry) int { return cmp.Compare(a.guestOffset, b.guestOffset) })
	}
	warm.entries = entries
	h := sha256.New()
	h.Write(header[:])
	if len(entries) != 0 {
		// Serialize in blocks rather than keeping a second copy of the index.
		buf := fcHashChunkPool.Get().(*[]byte)
		defer fcHashChunkPool.Put(buf)
		block := (*buf)[:0]
		for i, e := range entries {
			if i == 0 || entries[i-1].end() != e.guestOffset {
				p.ExtentCount++
			}
			block = e.appendTo(block)
			if len(block) == fcDiffIOBufferSize || i == len(entries)-1 {
				if err := ctx.Err(); err != nil {
					return err
				}
				h.Write(block)
				if _, err := w.Write(block); err != nil {
					return err
				}
				block = block[:0]
			}
		}
	}
	var footer [fcChunkFooterSize]byte
	le.PutUint64(footer[:], uint64(packed))
	le.PutUint64(footer[8:], uint64(len(entries)))
	le.PutUint64(footer[16:], uint64(current.before.Size))
	le.PutUint64(footer[24:], uint64(p.ExtentCount))
	le.PutUint64(footer[32:], uint64(p.DataBytes))
	h.Sum(footer[40:40])
	copy(footer[80:], fcChunkFooterMagic)
	p.PayloadSHA256 = hex.EncodeToString(footer[40:72])
	p.CompressedBytes = packed + int64(len(entries))*fcChunkEntrySize + fcChunkFooterSize
	_, err := w.Write(footer[:])
	return err
}

func decodeChunkedFCPayload(ctx context.Context, in *fcImage, p fcHibernationPayload, size int64, source io.Reader, apply func(int64, []byte) error) error {
	var physical []uint32
	entries, err := fcReadChunkIndex(ctx, in.File, in.before.Size, p, size, &physical)
	if err != nil {
		return err
	}
	// The metadata preads did not advance source. Consume every byte in
	// wire order through the existing compressed hash and retention tee.
	var header [fcChunkHeaderSize]byte
	if err := readFCDecodedChunk(ctx, source, header[:]); err != nil {
		return err
	}
	produce := func(submit fcSubmitChunk) error {
		ahead := fcChunkReadAhead{physical: physical}
		if physical != nil {
			ahead.pending = make(map[int64]*[]byte)
			defer ahead.close()
		}
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			var buf *[]byte
			if e.compLen != 0 {
				var err error
				buf, err = ahead.read(ctx, source, entries, e)
				if err != nil {
					return err
				}
			}
			if err := submit(fcChunkJob{entry: e, data: buf}); err != nil {
				return err
			}
		}
		return nil
	}
	consume := func(job *fcChunkJob) error {
		e := job.entry
		if job.data != nil {
			return apply(e.guestOffset, *job.data)
		}
		for off := e.guestOffset; off < e.end(); {
			if err := ctx.Err(); err != nil {
				return err
			}
			n := min(e.end()-off, int64(len(fcZeroChunk)))
			if err := apply(off, fcZeroChunk[:n]); err != nil {
				return err
			}
			off += n
		}
		return nil
	}
	if err := fcProcessChunks(ctx, produce, (*fcChunkJob).unpack, consume); err != nil {
		return err
	}
	trailer := int64(len(entries))*fcChunkEntrySize + fcChunkFooterSize
	if err := fcCopyN(io.Discard, archiveContextReader{ctx, source}, trailer); err != nil {
		return err
	}
	return ctx.Err()
}

// Encoded hot windows displace at most 16 MiB. Accept other valid FCSDC1
// permutations too, without letting an arbitrary reverse index pin all RAM.
// Only overflow uses an unlinked scratch file; source is always single-pass.
type fcChunkReadAhead struct {
	physical []uint32
	pending  map[int64]*[]byte
	bytes    int
	spill    *os.File
}

// The incremental checkpoint writer requires guest order. Read ahead only
// the displaced compressed chunks; submit them for parallel unpacking when
// their guest offsets arrive.
func (a *fcChunkReadAhead) read(ctx context.Context, source io.Reader, entries []fcChunkEntry, e fcChunkEntry) (*[]byte, error) {
	if a.physical != nil {
		for len(a.physical) > 0 && entries[a.physical[0]].fileOffset < e.fileOffset {
			if err := a.save(ctx, source, entries[a.physical[0]]); err != nil {
				return nil, err
			}
			a.physical = a.physical[1:]
		}
		if len(a.physical) == 0 || entries[a.physical[0]].fileOffset != e.fileOffset {
			return a.take(e)
		}
		a.physical = a.physical[1:]
	}
	buf := fcBorrowChunk(int(e.compLen))
	if err := readFCDecodedChunk(ctx, source, *buf); err != nil {
		fcReleaseChunk(buf)
		return nil, err
	}
	return buf, nil
}

func (a *fcChunkReadAhead) save(ctx context.Context, source io.Reader, e fcChunkEntry) error {
	buf := fcBorrowChunk(int(e.compLen))
	if err := readFCDecodedChunk(ctx, source, *buf); err != nil {
		fcReleaseChunk(buf)
		return err
	}
	if a.bytes+cap(*buf) <= fcUFFDMaxPrefetchBudget {
		a.pending[e.fileOffset] = buf
		a.bytes += cap(*buf)
		return nil
	}
	defer fcReleaseChunk(buf)
	if a.spill == nil {
		f, err := os.CreateTemp("", "fc-chunks-*")
		if err != nil {
			return err
		}
		a.spill = f
		if err := os.Remove(f.Name()); err != nil {
			return err
		}
	}
	_, err := a.spill.WriteAt(*buf, e.fileOffset)
	return err
}

func (a *fcChunkReadAhead) take(e fcChunkEntry) (*[]byte, error) {
	if buf := a.pending[e.fileOffset]; buf != nil {
		delete(a.pending, e.fileOffset)
		a.bytes -= cap(*buf)
		return buf, nil
	}
	buf := fcBorrowChunk(int(e.compLen))
	if _, err := a.spill.ReadAt(*buf, e.fileOffset); err != nil {
		fcReleaseChunk(buf)
		return nil, err
	}
	return buf, nil
}

func (a *fcChunkReadAhead) close() {
	for _, buf := range a.pending {
		fcReleaseChunk(buf)
	}
	if a.spill != nil {
		a.spill.Close()
	}
}

// A parent is a validated, independent copy of the previous memory stream.
// Fold it into the disposable, node-owned staging inode, *only* where KVM
// reported holes outside balloon discards. Written zeroes remain data.
func mergeFCParent(ctx context.Context, path string, p fcHibernationPayload, mem *fcImage, removed []firecracker.OverlayRange) error {
	size := mem.before.Size
	err := decodeFCPayload(ctx, path, p, size, nil, func(pos int64, data []byte) error {
		end := pos + int64(len(data))
		for off := pos; off < end; {
			start, hole, err := fcNextDirtyData(mem.File, off, size, removed)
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
	removed            []firecracker.OverlayRange
	hotChunks          []uint64 // sealed wake order for physical layout and cache admission
	cache              *SharedChunkCache
	resources          *NodeResources
	parentMemDiffPath  string
	parent             *fcHibernationPayload
}

// encode consumes the helper's raw memory and state staging files. The paused
// VM's disk is read directly; no raw rootfs copy is needed in the bundle.
func (s fcHibernationSource) encode(ctx context.Context, dir string) (*fcHibernationMetadata, error) {
	access := os.O_RDONLY
	var parentImg *fcImage
	if s.parentMemDiffPath != "" {
		if !s.dirtyRAM || s.base == nil || s.parent == nil || !s.parent.valid("mem.diff.zst", s.base.BaseMemBytes) {
			return nil, errors.New("invalid Firecracker parent memory source")
		}
		image, err := openFCImage(s.parentMemDiffPath, os.O_RDONLY, s.parent.CompressedBytes)
		if err != nil {
			return nil, err
		}
		chunked, err := fcIsChunkStream(image.File)
		if err != nil || !chunked {
			if err = errors.Join(err, image.Close()); err != nil {
				return nil, err
			}
			access = os.O_RDWR // Only FCSDF1 folds into the staging inode.
		} else {
			parentImg = image
			defer parentImg.Close()
		}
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
	if s.parentMemDiffPath != "" && m.MemLogicalBytes != m.BaseMemBytes {
		return nil, errors.New("invalid Firecracker parent memory size")
	}
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		if s.parentMemDiffPath != "" && parentImg == nil {
			if err := mergeFCParent(ctx, s.parentMemDiffPath, *s.parent, mem, s.removed); err != nil {
				return err
			}
		}
		var err error
		if m.Mode == fcHibernationModeDiff {
			m.MemPayload, err = fcEncodeMemChunked(ctx, dir, mem, baseMem, s, parentImg)
		} else {
			m.MemPayload, err = encodeFCPayload(dir, "mem.full.zst", func(w io.Writer, p *fcHibernationPayload) error {
				return encodeDiffFile(ctx, w, p, mem, nil, false)
			})
		}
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
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".fc-json-")
	if err != nil {
		return err
	}
	if _, err = file.Write(body); err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err == nil {
		err = unix.Renameat2(unix.AT_FDCWD, file.Name(), unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
	}
	if err != nil {
		return errors.Join(err, os.Remove(file.Name()))
	}
	return syncFCPath(dir)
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
	chunked := false
	if p.File != "snapshot.state.zst" {
		chunked, err = fcIsChunkStream(in.File)
		if err != nil {
			return err
		}
	}
	// Only the sequential compressed stream is disposable. Index preads
	// leave its offset alone, and the shared template is never advised.
	oneShot, err := NewPageCacheOneShotReader(in.File, PageCacheIsolatorOptions{})
	if err != nil {
		return err
	}
	defer func() {
		if finishErr := oneShot.Finish(); finishErr != nil {
			err = errors.Join(err, finishErr)
		}
		if err == nil {
			err = in.unchanged()
		}
	}()
	compressed := newFCAsyncHasher()
	defer compressed.Close()
	// Bound disk read-ahead, but count only bytes consumed by the frame.
	br := fcDiffReaderPool.Get().(*bufio.Reader)
	br.Reset(io.LimitReader(archiveContextReader{ctx, oneShot}, p.CompressedBytes+1))
	defer func() {
		br.Reset(nil)
		fcDiffReaderPool.Put(br)
	}()
	limited := &io.LimitedReader{R: br, N: p.CompressedBytes + 1}
	source := io.TeeReader(limited, compressed)
	if retain != nil {
		drop, e := NewPageCacheDropWriter(retain, PageCacheIsolatorOptions{MinDropBytes: fcDiffMinDropBytes})
		if e != nil {
			return e
		}
		bw := fcDiffWriter(drop)
		defer func() { err = errors.Join(err, fcFlushDiffWriter(bw), drop.Finish()) }()
		source = io.TeeReader(source, bw)
	}
	if chunked {
		if err = decodeChunkedFCPayload(ctx, in, p, size, source, apply); err != nil {
			return err
		}
		if compressed.SumHex() != p.CompressedSHA256 {
			return errors.New("Firecracker chunk stream checksum mismatch")
		}
		return nil
	}
	plain := newFCAsyncHasher()
	defer plain.Close()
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
	return nil
}

type fcMaterialization struct {
	memDir, rootfsDir string
	keepParent        bool
	skipMem           bool
}

// Only for exclusive staging outputs. Sync the permission change with the
// contents, then witness the final inode, not a fresh lookup by name.
func finishFCPayload(out *os.File, p *fcHibernationPayload) error {
	seal := p.File == "mem.diff.zst" || p.File == "rootfs.diff.zst" || p.File == "snapshot.state.zst"
	if seal {
		if err := out.Chmod(0400); err != nil {
			return err
		}
	}
	if err := out.Sync(); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(out.Fd()), &st); err != nil {
		return err
	}
	if !seal {
		p.CompressedBytes = st.Size
		return nil
	}
	stamp, ok := fcStampFromStat(&st)
	if !ok || stamp.mode&0777 != 0400 || p.CompressedBytes != 0 && stamp.size != p.CompressedBytes {
		return errors.New("invalid Firecracker sealed capture")
	}
	p.CompressedBytes = stamp.size
	fcSealedCaptureCache.store(stamp, false, p.CompressedSHA256)
	return nil
}

func finishFCOutput(out *os.File, mode os.FileMode, size int64) error {
	if err := out.Chmod(mode); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	return checkFCOutput(out, mode, size)
}

func checkFCOutput(out *os.File, mode os.FileMode, size int64) error {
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
		if dest.skipMem && item.name == "snapshot.mem" {
			continue
		}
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
			apply := func(off int64, data []byte) error {
				_, err := out.WriteAt(data, off)
				return err
			}
			if item.name == "snapshot.mem" && m.ParentSnapshotID != "" {
				ancestors, err := m.memoryAncestors(ctx, dir)
				if err != nil {
					return err
				}
				for _, src := range slices.Backward(ancestors) {
					if err := decodeFCPayload(ctx, src.Path, src.Payload, item.size, nil, apply); err != nil {
						return fmt.Errorf("decode parent memory: %w", err)
					}
				}
			}
			err = decodeFCPayload(ctx, filepath.Join(dir, item.p.File), item.p, item.size, parent, apply)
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
