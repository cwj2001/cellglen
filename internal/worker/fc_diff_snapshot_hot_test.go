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
	"testing"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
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
	p, err := fcEncodeMemChunked(t.Context(), dir, current, base.mem, false, hot)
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

	b := fcOpenTestChunks(t, mem, path, p, size, withChunkPrefetchBudget(chunk))
	b.wg.Wait()
	buf := make([]byte, page)
	fcMust(t, b.ReadAt(buf, 6*chunk))
	if s := b.Stats(); s.PrefetchedChunks != 1 || s.PrefetchHits != 1 || s.CompressedBytesRead != chunk || !bytes.Equal(buf, want[6*chunk:6*chunk+page]) {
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
