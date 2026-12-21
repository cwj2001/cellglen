//go:build linux

package worker

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"slices"
	"sort"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
)

// A missing page is not a zero: it may never have faulted into this VM's
// private memfd. Only compare pages supplied by the log, a discard or a parent.
type fcMemfdWindow struct {
	data [fcDiffChunkSize]byte
	mask uint16 // one bit per 4 KiB page
}

func (w *fcMemfdWindow) put(start int, data []byte) {
	copy(w.data[start:], data)
	w.mask |= uint16(1<<(len(data)/fcSparsePageSize)-1) << (start / fcSparsePageSize)
}

// Guest writes after a balloon discard win, as in fcNextDirtyData. Never
// populate a clean page by reading a hole in the live UFFD mapping.
func (w *fcMemfdWindow) overlay(mem io.ReaderAt, off, n int64, dirty []byte, removed []firecracker.OverlayRange) error {
	for _, r := range removed {
		if r.Offset >= off+n {
			break
		}
		start, end := max(off, r.Offset), min(off+n, r.Offset+r.Length)
		w.put(int(start-off), fcZeroChunk[:end-start])
	}
	if dirty[0] == 0 && (len(dirty) == 1 || dirty[1] == 0) {
		return nil
	}
	return firecracker.StreamDirtyRangesFromMemfd(io.NewSectionReader(mem, off, n), dirty, fcSparsePageSize, func(pos int64, page []byte) error {
		w.put(int(pos), page)
		return nil
	})
}

// Submit contiguous changed runs, splitting zeros from data and stopping at
// the same 64 KiB boundaries used by writeFCChunkStream.
func (w *fcMemfdWindow) submit(off int64, base *fcImage, ref []byte, submit fcSubmitChunk) error {
	if w.mask == 0 {
		return nil
	}
	first, limit := bits.TrailingZeros16(w.mask)*fcSparsePageSize, bits.Len16(w.mask)*fcSparsePageSize
	if _, err := base.ReadAt(ref[first:limit], off+int64(first)); err != nil {
		return err
	}
	var start, end int
	var zero bool
	flush := func() error {
		if end == start {
			return nil
		}
		var buf *[]byte
		if !zero {
			buf = fcBorrowChunk(end - start)
			copy(*buf, w.data[start:end])
		}
		return submit(fcChunkEntry{guestOffset: off + int64(start), rawLen: uint32(end - start)}, buf)
	}
	for pos := first; pos < limit; pos += fcSparsePageSize {
		page := w.data[pos : pos+fcSparsePageSize]
		if w.mask&(1<<(pos/fcSparsePageSize)) == 0 || bytes.Equal(page, ref[pos:pos+fcSparsePageSize]) {
			continue
		}
		isZero := bytes.Equal(page, fcZeroChunk[:fcSparsePageSize])
		if pos != end || zero != isZero {
			if err := flush(); err != nil {
				return err
			}
			start, zero = pos, isZero
		}
		end = pos + fcSparsePageSize
	}
	return flush()
}

func (s fcHibernationSource) walkSharedMemfd(ctx context.Context, mem io.ReaderAt, bitmap []byte, submit fcSubmitChunk) error {
	size := s.base.BaseMemBytes
	pages := size / fcSparsePageSize
	if !fcLogicalSize(size) || size%fcSparsePageSize != 0 || int64(len(bitmap)) != (pages+7)/8 ||
		pages%8 != 0 && bitmap[len(bitmap)-1]>>(pages%8) != 0 {
		return errors.New("invalid Firecracker SharedMemfd dirty bitmap")
	}
	var end int64
	for _, r := range s.removed {
		if r.Offset < end || r.Length <= 0 || r.Length > size-r.Offset || r.Offset%fcSparsePageSize != 0 || r.Length%fcSparsePageSize != 0 {
			return errors.New("invalid Firecracker SharedMemfd discard range")
		}
		end = r.Offset + r.Length
	}
	hot := fcHotChunks(s.hotChunks, size)
	// A hot permutation needs nonsequential parent reads. Use the existing
	// indexed pager when available, pinning and authenticating its exact inode.
	// The ordinary cold case can decode and hash the parent in a single pass.
	var indexed *ChunkIndexedUFFDBacking
	var pinned *fcImage
	if s.parentMemDiffPath != "" {
		if s.parent == nil || !s.parent.valid("mem.diff.zst", size) {
			return errors.New("invalid Firecracker SharedMemfd parent")
		}
		if len(hot) != 0 {
			var err error
			pinned, err = fcOpenChunkDiff(ctx, s.parentMemDiffPath, *s.parent, size)
			if err != nil {
				return err
			}
			if pinned != nil {
				if err := pinned.verifySHA256(ctx, s.parent.CompressedBytes, s.parent.CompressedSHA256); err != nil {
					return errors.Join(err, pinned.Close())
				}
				base, err := s.base.pinMem()
				if err != nil {
					return errors.Join(err, pinned.Close())
				}
				indexed, err = NewChunkIndexedUFFDBacking(base, pinned.File, *s.parent, size, withChunkPrefetchBudget(0))
				if err != nil {
					return err
				}
				defer indexed.Close()
			}
		}
	}
	ref := fcBorrowChunk(fcDiffChunkSize)
	defer fcReleaseChunk(ref)
	visit := func(off int64, w *fcMemfdWindow) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(size-off, int64(fcDiffChunkSize))
		if indexed != nil {
			entries := indexed.layers[0].entries
			i := sort.Search(len(entries), func(i int) bool { return entries[i].end() > off })
			for ; i < len(entries) && entries[i].guestOffset < off+n; i++ {
				start, end := max(off, entries[i].guestOffset), min(off+n, entries[i].end())
				if err := indexed.ReadAt(w.data[start-off:end-off], start); err != nil {
					return err
				}
				w.mask |= uint16(1<<((end-start)/fcSparsePageSize)-1) << ((start - off) / fcSparsePageSize)
			}
		}
		first := off / (8 * fcSparsePageSize)
		dirty := bitmap[first:min(first+2, int64(len(bitmap)))]
		i := sort.Search(len(s.removed), func(i int) bool { return s.removed[i].Offset+s.removed[i].Length > off })
		if err := w.overlay(mem, off, n, dirty, s.removed[i:]); err != nil {
			return err
		}
		return w.submit(off, s.base.mem, (*ref)[:n], submit)
	}

	// Only legacy sequential parents need a separate pass to collect hot
	// windows (bounded by fcMaxHotChunkHints). Never spool the cold bytes.
	priority := make(map[int64]*fcMemfdWindow, len(hot))
	for _, idx := range hot {
		priority[int64(idx)*fcDiffChunkSize] = nil
	}
	parent := func(put func(int64, int, []byte) error) error {
		if s.parentMemDiffPath == "" || indexed != nil {
			return nil
		}
		return decodeFCPayload(ctx, s.parentMemDiffPath, *s.parent, size, nil, func(off int64, data []byte) error {
			for len(data) != 0 {
				pos := int(off % fcDiffChunkSize)
				n := min(len(data), fcDiffChunkSize-pos)
				if err := put(off-int64(pos), pos, data[:n]); err != nil {
					return err
				}
				off, data = off+int64(n), data[n:]
			}
			return nil
		})
	}
	var window fcMemfdWindow
	if len(hot) != 0 {
		err := parent(func(off int64, pos int, data []byte) error {
			if w, ok := priority[off]; ok {
				if w == nil {
					w = new(fcMemfdWindow)
					priority[off] = w
				}
				w.put(pos, data)
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, idx := range hot {
			off := int64(idx) * fcDiffChunkSize
			w := priority[off]
			if w == nil {
				window.mask = 0
				w = &window
			}
			if err := visit(off, w); err != nil {
				return err
			}
			priority[off] = nil
		}
	}
	window.mask = 0
	var next int64
	advance := func(limit int64) error {
		for ; next < limit; next += fcDiffChunkSize {
			if _, skip := priority[next]; !skip {
				if err := visit(next, &window); err != nil {
					return err
				}
			}
			window.mask = 0
		}
		return nil
	}
	err := parent(func(off int64, pos int, data []byte) error {
		if err := advance(off); err != nil {
			return err
		}
		window.put(pos, data)
		return nil
	})
	if err != nil {
		return err
	}
	if err := advance(size); err != nil {
		return err
	}
	if pinned != nil {
		return pinned.unchanged()
	}
	return nil
}

// encodeSharedMemfdDiff uses the FCSDC1 chunk workers, index entries and
// checksums directly. The only memory file created is the final mem.diff.zst.
func (s fcHibernationSource) encodeSharedMemfdDiff(ctx context.Context, dir string, mem io.ReaderAt, bitmap []byte) (fcHibernationPayload, error) {
	p := fcHibernationPayload{File: "mem.diff.zst"}
	out, err := os.OpenFile(filepath.Join(dir, p.File), os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return p, err
	}
	defer out.Close()
	drop, err := NewPageCacheDropWriter(out, PageCacheIsolatorOptions{})
	if err != nil {
		return p, err
	}
	compressed := newFCAsyncHasher()
	defer compressed.Close()
	bw := fcDiffWriter(drop)
	w := io.MultiWriter(bw, compressed)
	le := binary.LittleEndian
	var header [fcChunkHeaderSize]byte
	copy(header[:], fcChunkStreamMagic)
	le.PutUint64(header[8:], uint64(s.base.BaseMemBytes))
	le.PutUint32(header[16:], fcDiffChunkSize)
	_, err = w.Write(header[:])
	packed := int64(fcChunkHeaderSize)
	var entries []fcChunkEntry
	if err == nil {
		err = fcProcessChunks(ctx, func(submit fcSubmitChunk) error {
			return s.walkSharedMemfd(ctx, mem, bitmap, submit)
		}, fcCompressChunk, func(job *fcChunkJob) error {
			e := job.entry
			p.DataBytes += int64(e.rawLen)
			if job.data != nil {
				e.fileOffset = packed
				if _, err := w.Write(*job.data); err != nil {
					return err
				}
				packed += int64(e.compLen)
			} else if len(entries) != 0 {
				prev := &entries[len(entries)-1]
				if prev.kind == fcChunkKindZero && prev.end() == e.guestOffset && prev.rawLen+e.rawLen <= fcMaxZeroRun {
					prev.rawLen += e.rawLen
					return nil
				}
			}
			entries = append(entries, e)
			return nil
		})
	}
	if err == nil {
		if len(s.hotChunks) != 0 {
			slices.SortFunc(entries, func(a, b fcChunkEntry) int { return cmp.Compare(a.guestOffset, b.guestOffset) })
		}
		err = writeSharedMemfdIndex(ctx, w, &p, header[:], packed, entries)
	}
	if err = errors.Join(err, fcFlushDiffWriter(bw), drop.Finish()); err != nil {
		return p, err
	}
	p.CompressedSHA256 = compressed.SumHex()
	return p, out.Sync()
}

func writeSharedMemfdIndex(ctx context.Context, w io.Writer, p *fcHibernationPayload, header []byte, packed int64, entries []fcChunkEntry) error {
	h := sha256.New()
	h.Write(header)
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
	var footer [fcChunkFooterSize]byte
	le := binary.LittleEndian
	le.PutUint64(footer[:], uint64(packed))
	le.PutUint64(footer[8:], uint64(len(entries)))
	copy(footer[16:24], header[8:16])
	le.PutUint64(footer[24:], uint64(p.ExtentCount))
	le.PutUint64(footer[32:], uint64(p.DataBytes))
	h.Sum(footer[40:40])
	copy(footer[80:], fcChunkFooterMagic)
	p.PayloadSHA256 = hex.EncodeToString(footer[40:72])
	p.CompressedBytes = packed + int64(len(entries))*fcChunkEntrySize + fcChunkFooterSize
	_, err := w.Write(footer[:])
	return err
}

func (s fcHibernationSource) encodeSharedMemfd(ctx context.Context, dir string, mem io.ReaderAt, bitmap []byte) (*fcHibernationMetadata, error) {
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
	m := &fcHibernationMetadata{Schema: fcHibernationSchema, Mode: fcHibernationModeDiff, TemplateID: s.templateID,
		fcSnapshotBase: s.base.fcSnapshotBase, MemLogicalBytes: s.base.BaseMemBytes, RootfsLogicalBytes: root.before.Size,
		StateLogicalBytes: state.before.Size, RootfsInodes: s.inodes}
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		var err error
		m.MemPayload, err = s.encodeSharedMemfdDiff(ctx, dir, mem, bitmap)
		return err
	})
	g.Go(func() error {
		var err error
		m.RootfsPayload, err = encodeFCPayload(dir, "rootfs.diff.zst", func(w io.Writer, p *fcHibernationPayload) error {
			return encodeDiffFile(ctx, w, p, root, s.base.rootfs, false)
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
	if err := g.Wait(); err != nil {
		return nil, err
	}
	if err := errors.Join(m.validate(), s.base.unchanged()); err != nil {
		return nil, err
	}
	return m, writeFCJSON(filepath.Join(dir, fcHibernationMetaName), m)
}
