//go:build linux

package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/klauspost/compress/zstd"
)

// A valid external writer need not respect our 16 MiB hot-prefix policy.
// Reverse enough raw chunks to exercise bounded read-ahead and its cleanup.
func TestFCChunkReversePhysicalPartition(t *testing.T) {
	const chunk, count = fcDiffChunkSize, 258
	const size, index = count * chunk, fcChunkHeaderSize + count*chunk
	wire := make([]byte, index+count*fcChunkEntrySize+fcChunkFooterSize)
	le := binary.LittleEndian
	copy(wire, fcChunkStreamMagic)
	le.PutUint64(wire[8:], size)
	le.PutUint32(wire[16:], chunk)
	for i := range count {
		at := fcChunkHeaderSize + (count-1-i)*chunk
		data := wire[at : at+chunk]
		le.PutUint64(data, uint64(i+1))
		entry := fcChunkEntry{guestOffset: int64(i * chunk), fileOffset: int64(at), rawLen: chunk, compLen: chunk,
			kind: fcChunkKindRaw, checksum: crc32.Checksum(data, fcChunkCRC)}
		entry.appendTo(wire[index+i*fcChunkEntrySize:][:0])
	}
	footer := wire[len(wire)-fcChunkFooterSize:]
	le.PutUint64(footer, index)
	le.PutUint64(footer[8:], count)
	le.PutUint64(footer[16:], size)
	le.PutUint64(footer[24:], 1)
	le.PutUint64(footer[32:], size)
	copy(footer[80:], fcChunkFooterMagic)
	p := fcHibernationPayload{File: "mem.diff.zst", DataBytes: size, ExtentCount: 1}
	fcSealTestChunks(wire, index, &p)
	path := filepath.Join(t.TempDir(), p.File)
	fcMust(t, os.WriteFile(path, wire, 0600))
	before := fcUFFDFDCount(t)
	var next int64
	fcMust(t, decodeFCPayload(t.Context(), path, p, size, nil, func(off int64, data []byte) error {
		if off != next || le.Uint64(data) != uint64(off/chunk+1) {
			return fmt.Errorf("wrong reverse chunk at %d, expected %d", off, next)
		}
		next += int64(len(data))
		return nil
	}))
	if next != size || fcUFFDFDCount(t) != before {
		t.Fatalf("incomplete reverse delivery or leaked scratch file: %d bytes", next)
	}
}

func TestFCIndexedParentMergeWindows(t *testing.T) {
	const chunk, page, size = fcDiffChunkSize, fcSparsePageSize, 10 * fcDiffChunkSize
	baseDir, prev, stage := t.TempDir(), t.TempDir(), t.TempDir()
	mem, root := filepath.Join(baseDir, "snapshot.mem"), filepath.Join(baseDir, "rootfs.ext4")
	want := bytes.Repeat([]byte{0x11}, size)
	fcMust(t, os.WriteFile(mem, want, 0600))
	fcSparseDisk(t, root, page)
	base := fcTestBase(t, baseDir)
	// Full raw and zstd windows, a three-window zero run, a gap, and
	// a partial entry. All are visited out of order by the next capture.
	rand.NewChaCha8([32]byte{27}).Read(want[:chunk])
	copy(want[chunk:], bytes.Repeat([]byte{0x22}, 2*chunk))
	clear(want[3*chunk : 6*chunk])
	copy(want[7*chunk:], bytes.Repeat([]byte{0x77}, chunk+page))
	copy(want[9*chunk:], bytes.Repeat([]byte{0x99}, chunk))
	previous := filepath.Join(prev, "snapshot.mem")
	fcMust(t, os.WriteFile(previous, want, 0600))
	parent := fcTestEncodeChunks(t, mem, previous, size)
	parentPath := filepath.Join(prev, parent.File)
	cache := NewSharedChunkCache(2 << 20)
	// Window 1 is already in the parent cache. Window 7 must be unpacked
	// on a hot miss even though its compressed frame is carried directly.
	cached := bytes.Clone(want[chunk : 2*chunk])
	cache.Prepopulate(sha256.Sum256(fcBytes(t, parentPath)), 1, cached)

	dirty := filepath.Join(stage, "snapshot.mem")
	fcSparseDisk(t, dirty, size)
	removed := []firecracker.OverlayRange{
		{Offset: 2*chunk + page, Length: 3 * page},
		{Offset: 4 * chunk, Length: 2 * page},
		{Offset: 6*chunk + page, Length: 2 * page},
	}
	for _, r := range removed {
		clear(want[r.Offset : r.Offset+r.Length])
	}
	put := func(off, n int, value byte) {
		b := bytes.Repeat([]byte{value}, n)
		fcPut(t, dirty, int64(off), b)
		copy(want[off:], b)
	}
	put(page, page, 0)                // an explicit zero masks raw parent data
	put(3*page, page, 0x11)           // redirtied to the base
	put(4*chunk+page, page, 0x44)     // write after discard over a parent zero
	put(6*chunk+2*page, page, 0x66)   // write after discard over a gap
	put(9*chunk-2*page, 4*page, 0x88) // SEEK_HOLE beyond the hot window
	fcMust(t, os.Chmod(dirty, 0400))
	before, err := openFCImage(dirty, os.O_RDONLY, size)
	fcMust(t, err)
	defer before.Close()
	fcMust(t, os.WriteFile(filepath.Join(stage, "snapshot.state"), []byte("paused"), 0600))
	src := fcHibernationSource{rootfs: root, base: base, dirtyRAM: true, cache: cache, parent: &parent,
		parentMemDiffPath: parentPath, removed: removed, hotChunks: []uint64{7, 8, 2, 5, 4, 1, 0, 7}}
	m, err := src.encode(t.Context(), stage)
	fcMust(t, err)
	fcMust(t, before.unchanged())
	p := m.MemPayload
	path := filepath.Join(stage, p.File)
	if p.CompressedSHA256 != digestBytes(fcBytes(t, path)) || p.CompressedSHA256 == parent.CompressedSHA256 {
		t.Fatalf("bad merged stream digest: %+v", p)
	}
	got := fcBytes(t, mem)
	fcMust(t, decodeFCPayload(t.Context(), path, p, size, nil, func(off int64, b []byte) error {
		copy(got[off:], b)
		return nil
	}))
	if !bytes.Equal(got, want) {
		t.Fatal("merged RAM differs from written/discard/parent/base precedence")
	}
	pager := fcOpenTestChunks(t, mem, path, p, size, withSharedChunkCache(cache), withChunkPrefetchBudget(0))
	first := int64(-1)
	for i, e := range pager.layers[0].entries {
		if e.kind == fcChunkKindZero {
			continue
		}
		if e.fileOffset == fcChunkHeaderSize {
			first = e.guestOffset
		}
		if e.guestOffset == chunk {
			raw, ok := cache.s3.Get(SharedChunkKey{CompressedSHA256: pager.layers[0].digest, ChunkIdx: uint32(i)})
			if !ok || &raw[0] != &cached[0] {
				t.Fatal("hot parent hit was not reused under the next digest")
			}
		}
		buf := make([]byte, e.rawLen)
		ok, err := pager.TryReadAt(buf, e.guestOffset)
		if e.kind == fcChunkKindRaw {
			if ok || err != nil || cache.s3.Has(SharedChunkKey{pager.layers[0].digest, uint32(i)}) {
				t.Fatalf("raw entry retained at %d", e.guestOffset)
			}
			continue
		}
		if !ok || err != nil || !bytes.Equal(buf, want[e.guestOffset:e.end()]) {
			t.Fatalf("wrong or missing final-index cache entry at %d: %v", e.guestOffset, err)
		}
	}
	if first != 7*chunk || pager.Stats().CompressedBytesRead != 0 {
		t.Fatalf("hot order or prepopulation lost: first=%d stats=%+v", first, pager.Stats())
	}
}

func TestFCIndexedParentRechunk(t *testing.T) {
	const chunk, page, size = fcDiffChunkSize, fcSparsePageSize, 5 * fcDiffChunkSize
	baseDir := t.TempDir()
	mem, root := filepath.Join(baseDir, "snapshot.mem"), filepath.Join(baseDir, "rootfs.ext4")
	fcSparseDisk(t, mem, size)
	fcSparseDisk(t, root, page)
	base := fcTestBase(t, baseDir)
	// Use a different frame from the local encoder so recompression cannot
	// pass as direct carry. The input header permits up to 256 KiB.
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderCRC(true), zstd.WithEncoderConcurrency(1))
	fcMust(t, err)
	defer enc.Close()
	for _, tc := range []struct {
		name        string
		off, length int
		hot         []uint64
	}{
		{"aligned", 2 * chunk, chunk, []uint64{2}},
		{"aligned-cold", 2 * chunk, chunk, nil},
		{"misaligned", page, chunk, nil},
		{"large-cold", 0, 4 * chunk, nil},
		{"large-nonmonotonic", 0, 4 * chunk, []uint64{3, 0, 2}},
		{"partial", chunk - page, 2 * page, []uint64{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := bytes.Repeat([]byte{0x35}, tc.length)
			for i := range len(raw) / page {
				raw[i*page] = byte(i + 1)
			}
			frame := enc.EncodeAll(raw, nil)
			e := fcChunkEntry{guestOffset: int64(tc.off), fileOffset: fcChunkHeaderSize, compLen: uint32(len(frame)),
				rawLen: uint32(len(raw)), kind: fcChunkKindZstd, checksum: crc32.Checksum(raw, fcChunkCRC)}
			index := fcChunkHeaderSize + len(frame)
			wire := make([]byte, index+fcChunkEntrySize+fcChunkFooterSize)
			le := binary.LittleEndian
			copy(wire, fcChunkStreamMagic)
			le.PutUint64(wire[8:], size)
			le.PutUint32(wire[16:], fcMaxChunkSize)
			copy(wire[fcChunkHeaderSize:], frame)
			e.appendTo(wire[index:index])
			footer := wire[index+fcChunkEntrySize:]
			le.PutUint64(footer, uint64(index))
			le.PutUint64(footer[8:], 1)
			le.PutUint64(footer[16:], size)
			le.PutUint64(footer[24:], 1)
			le.PutUint64(footer[32:], uint64(tc.length))
			copy(footer[80:], fcChunkFooterMagic)
			p := fcHibernationPayload{File: "mem.diff.zst", DataBytes: int64(tc.length), ExtentCount: 1}
			fcSealTestChunks(wire, index, &p)
			path := filepath.Join(t.TempDir(), p.File)
			fcMust(t, os.WriteFile(path, wire, 0600))
			stage := t.TempDir()
			fcSparseDisk(t, filepath.Join(stage, "snapshot.mem"), size)
			next := fcTestEncode(t, stage, fcHibernationSource{rootfs: root, base: base, dirtyRAM: true,
				parent: &p, parentMemDiffPath: path, hotChunks: tc.hot, cache: NewSharedChunkCache(size)})
			out := filepath.Join(stage, p.File)
			if tc.length == chunk && tc.off%chunk == 0 && !bytes.Equal(fcBytes(t, out)[fcChunkHeaderSize:index], frame) {
				t.Fatal("compatible clean parent frame was recompressed")
			}
			pager := fcOpenTestChunks(t, mem, out, next.MemPayload, size, withChunkPrefetchBudget(0))
			for _, e := range pager.layers[0].entries {
				if e.rawLen > chunk || e.guestOffset/chunk != (e.end()-1)/chunk {
					t.Fatalf("invalid output boundary: %+v", e)
				}
			}
			got, want := make([]byte, size), make([]byte, size)
			copy(want[tc.off:], raw)
			fcMust(t, pager.ReadAt(got, 0))
			if !bytes.Equal(got, want) || next.MemPayload.DataBytes != int64(tc.length) {
				t.Fatalf("lost parent bytes: %+v", next.MemPayload)
			}
		})
	}
}

func TestFCIndexedParentIntegrityBeforeCache(t *testing.T) {
	mem, path, p, _ := fcTestChunkWire(t)
	dir := filepath.Dir(mem)
	fcMust(t, os.Rename(mem, filepath.Join(dir, "snapshot.mem")))
	root := filepath.Join(dir, "rootfs.ext4")
	fcSparseDisk(t, root, fcSparsePageSize)
	base := fcTestBase(t, dir)
	wire := fcBytes(t, path)
	for _, tc := range []string{"digest mismatch", "index checksum mismatch", "CRC32C mismatch"} {
		t.Run(tc, func(t *testing.T) {
			meta := p
			switch tc {
			case "digest mismatch":
				meta.CompressedSHA256 = strings.Repeat("0", 64)
			case "index checksum mismatch":
				meta.PayloadSHA256 = strings.Repeat("0", 64)
			case "CRC32C mismatch":
				bad := bytes.Clone(wire)
				bad[fcChunkHeaderSize] ^= 1
				fcMust(t, os.Chmod(path, 0600))
				fcMust(t, os.WriteFile(path, bad, 0600))
				meta.CompressedSHA256 = digestBytes(bad)
			}
			stage := t.TempDir()
			fcSparseDisk(t, filepath.Join(stage, "snapshot.mem"), fcChunkTestSize)
			fcMust(t, os.WriteFile(filepath.Join(stage, "snapshot.state"), []byte("paused"), 0600))
			src := fcHibernationSource{rootfs: root, base: base, dirtyRAM: true, parentMemDiffPath: path, parent: &meta,
				hotChunks: []uint64{1, 0}, cache: NewSharedChunkCache(fcChunkTestSize),
				removed: []firecracker.OverlayRange{{Offset: fcSparsePageSize, Length: fcSparsePageSize}}}
			if _, err := src.encode(t.Context(), stage); err == nil || !strings.Contains(err.Error(), tc) || src.cache.Entries() != 0 {
				t.Fatalf("invalid parent accepted or cache polluted: err=%v entries=%d", err, src.cache.Entries())
			}
		})
	}
}

func TestFCIndexedParentColdCarryRejectsCorruption(t *testing.T) {
	mem, path, parent, _ := fcTestChunkWire(t)
	dir := filepath.Dir(mem)
	fcMust(t, os.Rename(mem, filepath.Join(dir, "snapshot.mem")))
	root := filepath.Join(dir, "rootfs.ext4")
	fcSparseDisk(t, root, fcSparsePageSize)
	base := fcTestBase(t, dir)
	original := fcBytes(t, path)
	index := int(binary.LittleEndian.Uint64(original[len(original)-fcChunkFooterSize:]))
	// The first two entries are complete aligned raw and zstd chunks. Re-seal
	// both digests so only frame decoding or the per-chunk CRC can reject them.
	for _, tc := range []struct {
		name string
		at   int
	}{
		{"raw-crc", index + 28},
		{"zstd-crc", index + fcChunkEntrySize + 28},
		{"zstd-frame", fcChunkHeaderSize + fcDiffChunkSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, meta := bytes.Clone(original), parent
			wire[tc.at] ^= 0xff
			fcSealTestChunks(wire, index, &meta)
			bad := filepath.Join(t.TempDir(), meta.File)
			fcMust(t, os.WriteFile(bad, wire, 0600))
			stage := t.TempDir()
			fcSparseDisk(t, filepath.Join(stage, "snapshot.mem"), fcChunkTestSize)
			fcMust(t, os.WriteFile(filepath.Join(stage, "snapshot.state"), []byte("paused"), 0600))
			src := fcHibernationSource{rootfs: root, base: base, dirtyRAM: true, parentMemDiffPath: bad,
				parent: &meta, cache: NewSharedChunkCache(fcChunkTestSize)}
			if _, err := src.encode(t.Context(), stage); err == nil || !strings.Contains(err.Error(), "parent chunk") {
				t.Fatalf("cold carry did not reject corrupt chunk: %v", err)
			}
			if _, err := os.Stat(filepath.Join(stage, fcHibernationMetaName)); !os.IsNotExist(err) || src.cache.Entries() != 0 {
				t.Fatalf("corrupt parent published metadata or warmed cache: stat=%v entries=%d", err, src.cache.Entries())
			}
		})
	}
}

func TestFCDiffScanFlushesBeforeCarry(t *testing.T) {
	const chunk = fcDiffChunkSize
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	fcSparseDisk(t, path, 2*chunk)
	fcPut(t, path, 0, bytes.Repeat([]byte{0x31}, chunk))
	mem, err := openFCImage(path, os.O_RDONLY, 2*chunk)
	fcMust(t, err)
	defer mem.Close()
	var offsets []int64
	parent := &fcChunkLayer{entries: []fcChunkEntry{{guestOffset: chunk, rawLen: chunk, kind: fcChunkKindZstd}}}
	scan := fcDiffScan{dirtyRAM: true, parent: parent, carry: func(i int, _ bool) error {
		offsets = append(offsets, parent.entries[i].guestOffset)
		return nil
	}}
	fcMust(t, scan.walk(t.Context(), mem, nil, func(off, _ int64, _ []byte) error {
		offsets = append(offsets, off)
		return nil
	}))
	if !slices.Equal(offsets, []int64{0, chunk}) {
		t.Fatalf("dirty run and carried chunk out of order: %v", offsets)
	}
}

func TestFCChunkWarmupBudgetAndHotPriority(t *testing.T) {
	const chunk, size = fcDiffChunkSize, (16 << 20) + fcDiffChunkSize
	baseDir, dir := t.TempDir(), t.TempDir()
	mem, root := filepath.Join(baseDir, "snapshot.mem"), filepath.Join(baseDir, "rootfs.ext4")
	fcSparseDisk(t, mem, size)
	fcSparseDisk(t, root, fcSparsePageSize)
	file, err := os.Create(filepath.Join(dir, "snapshot.mem"))
	fcMust(t, err)
	block := bytes.Repeat([]byte{0x45}, chunk)
	for i := range size / chunk {
		binary.LittleEndian.PutUint32(block, uint32(i))
		_, err := file.Write(block)
		fcMust(t, err)
	}
	fcMust(t, file.Close())
	cache := NewSharedChunkCache(32 << 20)
	m := fcTestEncode(t, dir, fcHibernationSource{rootfs: root, base: fcTestBase(t, baseDir), dirtyRAM: true,
		hotChunks: []uint64{256}, cache: cache})
	pager := fcOpenTestChunks(t, mem, filepath.Join(dir, m.MemPayload.File), m.MemPayload, size,
		withSharedChunkCache(cache), withChunkPrefetchBudget(0))
	if cache.Bytes() != 16<<20 {
		t.Fatalf("warmup used %d bytes", cache.Bytes())
	}
	for _, idx := range []int{256, 0, 254, 255} {
		buf := make([]byte, fcSparsePageSize)
		ok, err := pager.TryReadAt(buf, int64(idx*chunk))
		if err != nil || ok != (idx != 255) || ok && binary.LittleEndian.Uint32(buf) != uint32(idx) {
			t.Fatalf("window %d: hit=%t, tag=%d, err=%v", idx, ok, binary.LittleEndian.Uint32(buf), err)
		}
	}
}

func TestFCCaptureWarmsEnginePager(t *testing.T) {
	f, d, i := fcCycleFixture(t)
	f.SharedChunkCache = NewSharedChunkCache(1 << 20)
	d.setPage(2, 0x65)
	d.setPage(5, 0x93)
	snap, _ := fcHibernate(t, f, i, "engine-warmup")
	dir := filepath.Join(f.Config().Home, "snapshots", snap.ID)
	m, err := readFCHibernation(dir)
	fcMust(t, err)
	base, err := m.fcSnapshotBase.open(t.Context(), f.template)
	fcMust(t, err)
	defer base.close()
	o, err := fcOpenUFFDOverlay(t.Context(), dir, m, base)
	fcMust(t, err)
	defer o.close()
	b, err := f.pinMemOverlay(t.Context(), t.TempDir(), o)
	fcMust(t, err)
	defer b.Close()
	pager := b.(*ChunkIndexedUFFDBacking)
	pager.wg.Wait()
	buf := make([]byte, fcSparsePageSize)
	for _, page := range []int{2, 5} {
		off := page * fcSparsePageSize
		ok, err := pager.TryReadAt(buf, int64(off))
		if !ok || err != nil || !bytes.Equal(buf, d.ram[off:off+len(buf)]) {
			t.Fatalf("wrong prepopulated page %d: %v", page, err)
		}
	}
	if s := pager.Stats(); s.CompressedBytesRead != 0 || s.SharedCacheMisses != 0 || f.SharedChunkCache.Hits() < 2 {
		t.Fatalf("wake did not reuse the engine's capture cache: %+v", s)
	}
}

func TestFCPinnedOverlayHotCapture(t *testing.T) {
	const chunk, page = fcDiffChunkSize, fcSparsePageSize
	ctx := t.Context()
	mem, path, payload, want := fcTestChunkWire(t)
	dir := filepath.Dir(mem)
	fcMust(t, os.Rename(mem, filepath.Join(dir, "snapshot.mem")))
	root := filepath.Join(dir, "rootfs.ext4")
	fcSparseDisk(t, root, page)
	base := fcTestBase(t, dir)
	m := &fcHibernationMetadata{MemPayload: payload, MemLogicalBytes: fcChunkTestSize}
	overlay, err := fcOpenUFFDOverlay(ctx, filepath.Dir(path), m, base)
	fcMust(t, err)
	defer overlay.close()
	f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir()}}}
	defer f.CloseUFFD()
	vm := f.vmDir("guest")
	fcMust(t, os.MkdirAll(vm, 0700))
	b, err := f.pinMemOverlay(ctx, vm, overlay)
	fcMust(t, err)
	h, _, err := f.startUFFD("guest", b)
	fcMust(t, err)
	defer h.Close()
	// The zero-only plan is a demand too; speculative prefetch is not.
	buf := make([]byte, page)
	fcMust(t, b.ReadAt(buf, 3*chunk))
	if !bytes.Equal(buf, want[3*chunk:3*chunk+page]) {
		t.Fatal("wrong pinned overlay data")
	}
	if _, zero, err := b.PlanBatch(2*chunk, page, page); !zero || err != nil {
		t.Fatalf("expected dirty zero: %t, %v", zero, err)
	}
	hot := f.sealHotChunkHint("guest")
	fcMust(t, b.ReadAt(buf, 0))
	if !slices.Equal(hot, []uint64{3, 2}) || !slices.Equal(f.sealHotChunkHint("guest"), hot) || f.sealHotChunkHint("other") != nil {
		t.Fatalf("lost or contaminated wake order: %v", hot)
	}
	// Exercise the capture hook with newly dirty bytes in every window.
	stage := t.TempDir()
	fcMust(t, os.WriteFile(filepath.Join(stage, "snapshot.mem"), bytes.Repeat([]byte{0x72}, fcChunkTestSize), 0600))
	source := fcHibernationSource{base: base, rootfs: root, dirtyRAM: true, hotChunks: f.sealHotChunkHint("guest")}
	captured := fcTestEncode(t, stage, source)
	p := captured.MemPayload
	file, err := os.Open(filepath.Join(stage, p.File))
	fcMust(t, err)
	defer file.Close()
	var physical []uint32
	entries, err := fcReadChunkIndex(ctx, file, p.CompressedBytes, p, fcChunkTestSize, &physical)
	fcMust(t, err)
	if !slices.Equal(physical, []uint32{3, 2, 0, 1}) || entries[3].fileOffset != fcChunkHeaderSize {
		t.Fatalf("wrong physical FCSDC1 order: %v, %+v", physical, entries)
	}
	if !f.forgetUFFD("guest", h) || f.sealHotChunkHint("guest") != nil {
		t.Fatal("forgotten handler retained its wake order")
	}
}

func TestFCChunkHotFrontAndRestore(t *testing.T) {
	const chunk, page, size = fcDiffChunkSize, fcSparsePageSize, 9 * fcDiffChunkSize
	baseDir, dir := t.TempDir(), t.TempDir()
	mem, root := filepath.Join(baseDir, "snapshot.mem"), filepath.Join(baseDir, "rootfs.ext4")
	want := bytes.Repeat([]byte{0x44}, size)
	fcMust(t, os.WriteFile(mem, want, 0600))
	fcSparseDisk(t, root, 4*page)
	base := fcTestBase(t, baseDir)
	// A mid-window start, two runs within one hint, a clean hint, a
	// dirty-zero hint and an incompressible hot window.
	copy(want[page:], bytes.Repeat([]byte{0xa5}, 2*chunk))
	want[3*chunk] = 0x81
	clear(want[3*chunk+page : 3*chunk+2*page])
	want[3*chunk+2*page] = 0x82
	clear(want[5*chunk : 6*chunk])
	rand.NewChaCha8([32]byte{11, 71}).Read(want[6*chunk : 7*chunk])
	copy(want[7*chunk+page:], bytes.Repeat([]byte{0x73}, 2*chunk-page))
	dirty := filepath.Join(dir, "snapshot.mem")
	fcMust(t, os.WriteFile(dirty, want, 0600))
	current, err := openFCImage(dirty, os.O_RDONLY, size)
	fcMust(t, err)
	hot := []uint64{^uint64(0), 6, 5, 3, 4, 6, 0, 3}
	p, err := fcEncodeMemChunked(t.Context(), dir, current, base.mem, fcHibernationSource{hotChunks: hot}, nil)
	fcMust(t, err)
	fcMust(t, current.Close())
	path := filepath.Join(dir, p.File)
	wire := fcBytes(t, path)
	le := binary.LittleEndian
	header, footer := wire[:32], wire[len(wire)-88:]
	indexOff := int(le.Uint64(footer))
	index := wire[indexOff : len(wire)-88]
	h := sha256.New()
	h.Write(header)
	h.Write(index)
	if string(header[:8]) != "FCSDC1\n\x00" || le.Uint64(header[8:]) != size || le.Uint32(header[16:]) != chunk ||
		!bytes.Equal(header[20:], make([]byte, 12)) || string(footer[80:]) != "1CDCSFCF" || le.Uint64(footer[72:]) != 0 ||
		le.Uint64(footer[8:])*32 != uint64(len(index)) || le.Uint64(footer[16:]) != size ||
		le.Uint64(footer[24:]) != uint64(p.ExtentCount) || le.Uint64(footer[32:]) != uint64(p.DataBytes) ||
		!bytes.Equal(footer[40:72], h.Sum(nil)) || p.PayloadSHA256 != fmt.Sprintf("%x", h.Sum(nil)) ||
		p.CompressedSHA256 != digestBytes(wire) || p.CompressedBytes != int64(len(wire)) {
		t.Fatalf("bad hot stream framing or digests: %+v", p)
	}
	file, err := os.Open(path)
	fcMust(t, err)
	entries, err := fcReadChunkIndex(t.Context(), file, p.CompressedBytes, p, size)
	fcMust(t, err)
	fcMust(t, file.Close())
	byGuest := make(map[int64]int)
	for i, e := range entries {
		if i > 0 && entries[i-1].end() > e.guestOffset {
			t.Fatalf("unsorted index at %d: %+v", i, e)
		}
		if e.kind != fcChunkKindZero {
			if e.guestOffset/chunk != (e.end()-1)/chunk {
				t.Fatalf("chunk crosses a hint boundary: %+v", e)
			}
			byGuest[e.guestOffset] = i
		}
	}
	physical := []int64{6 * chunk, 3 * chunk, 3*chunk + 2*page, page, chunk, 2 * chunk, 7*chunk + page, 8 * chunk}
	packed := int64(fcChunkHeaderSize)
	for _, off := range physical {
		i, ok := byGuest[off]
		if !ok || entries[i].fileOffset != packed {
			t.Fatalf("expected guest %d at physical %d: %+v", off, packed, entries)
		}
		packed += int64(entries[i].compLen)
	}
	if packed != int64(indexOff) || len(byGuest) != len(physical) {
		t.Fatalf("packed end %d, index at %d, entries %+v", packed, indexOff, entries)
	}
	for _, tc := range []struct {
		name   string
		offset uint64
	}{
		{"gap", uint64(entries[byGuest[3*chunk]].fileOffset + 1)},
		{"overlap", uint64(entries[byGuest[3*chunk]].fileOffset - 1)},
		{"header", 31}, {"index", uint64(indexOff)}, {"overflow", ^uint64(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad, meta := bytes.Clone(wire), p
			le.PutUint64(bad[indexOff+byGuest[3*chunk]*32+8:], tc.offset)
			fcSealTestChunks(bad, indexOff, &meta)
			f, err := os.CreateTemp(t.TempDir(), "bad")
			fcMust(t, err)
			defer f.Close()
			_, err = f.Write(bad)
			fcMust(t, err)
			if _, err := fcReadChunkIndex(t.Context(), f, meta.CompressedBytes, meta, size); err == nil {
				t.Fatal("accepted re-signed invalid partition")
			}
		})
	}

	retained, err := os.CreateTemp(t.TempDir(), "retained")
	fcMust(t, err)
	got := fcBytes(t, mem)
	var delivered []int64
	fcMust(t, decodeFCPayload(t.Context(), path, p, size, retained, func(off int64, data []byte) error {
		delivered = append(delivered, off)
		copy(got[off:], data)
		return nil
	}))
	fcMust(t, retained.Close())
	if !slices.IsSorted(delivered) || !bytes.Equal(got, want) || !bytes.Equal(fcBytes(t, retained.Name()), wire) {
		t.Fatalf("incremental delivery, RAM or retained bytes differ: %v", delivered)
	}
	// Exercise the hibernation source and the normal file restore, too.
	stage, out := t.TempDir(), t.TempDir()
	fcMust(t, os.WriteFile(filepath.Join(stage, "snapshot.mem"), want, 0600))
	m := fcTestEncode(t, stage, fcHibernationSource{base: base, rootfs: root, hotChunks: hot})
	fcMust(t, m.materialize(t.Context(), stage, base, fcMaterialization{memDir: out, rootfsDir: out, keepParent: true}))
	fcAssertImage(t, filepath.Join(out, "snapshot.mem"), want, firecracker.RestoreInputMode)
	fcAssertImage(t, filepath.Join(out, fcParentMemName), wire, 0600)

	b := fcOpenTestChunks(t, mem, path, p, size, withReadyPrefill, withChunkPrefetchBudget(chunk))
	b.wg.Wait()
	c, done := b.TryPopReady()
	if done || c == nil {
		t.Fatal("physical-front raw chunk was not handed off")
	}
	defer b.ReleaseReady(c)
	if s := b.Stats(); s.PrefetchedChunks != 1 || s.PrefetchHits != 0 || s.CompressedBytesRead != chunk || c.Offset != 6*chunk || !bytes.Equal(c.Data, want[6*chunk:7*chunk]) {
		t.Fatalf("physical-front prefetch: %+v", s)
	}
	fcCheckChunkBatches(t, b, want)
	fcMust(t, b.Close())
	t.Run("kernel", func(t *testing.T) {
		fcRequireKernelUFFD(t)
		backing := fcOpenTestChunks(t, mem, path, p, size)
		handler, err := firecracker.NewUFFDHandler(filepath.Join(t.TempDir(), "uffd.sock"), backing)
		fcMust(t, err)
		defer handler.Close()
		fcUFFDFaultKernel(t, handler, want)
		fcMust(t, handler.Close())
	})
}
