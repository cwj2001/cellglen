package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/egress"
	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"
)

func fcMust(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fcBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	fcMust(t, err)
	return b
}

func fcPut(t *testing.T, path string, offset int64, data []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	fcMust(t, err)
	_, err = f.WriteAt(data, offset)
	fcMust(t, errors.Join(err, f.Close()))
}

func fcAssertImage(t *testing.T, path string, want []byte, mode os.FileMode) {
	t.Helper()
	f, err := os.Open(path)
	fcMust(t, err)
	defer f.Close()
	info, err := f.Stat()
	fcMust(t, err)
	if info.Mode() != mode || info.Size() != int64(len(want)) {
		t.Fatalf("%s: mode=%o size=%d, want %o and %d", path, info.Mode(), info.Size(), mode, len(want))
	}
	buf := make([]byte, min(64<<10, len(want)))
	for off := 0; off < len(want); {
		n := min(len(buf), len(want)-off)
		_, err = io.ReadFull(f, buf[:n])
		fcMust(t, err)
		if !bytes.Equal(buf[:n], want[off:off+n]) {
			t.Fatalf("wrong bytes in %s at [%d,%d)", path, off, off+n)
		}
		off += n
	}
}

func fcTestBase(t testing.TB, dir string) *fcVerifiedBase {
	t.Helper()
	measure := func(name string) (int64, string) {
		f, err := os.Open(filepath.Join(dir, name))
		fcMust(t, err)
		defer f.Close()
		h := sha256.New()
		size, err := io.Copy(h, f)
		fcMust(t, err)
		return size, fmt.Sprintf("%x", h.Sum(nil))
	}
	b := fcSnapshotBase{BaseSnapshotID: filepath.Base(dir)}
	b.BaseMemBytes, b.BaseMemSHA256 = measure("snapshot.mem")
	b.BaseRootfsBytes, b.BaseRootfsSHA256 = measure("rootfs.ext4")
	base, err := b.open(t.Context(), dir)
	fcMust(t, err)
	t.Cleanup(base.close)
	return base
}

func fcTestEncode(t *testing.T, dir string, source fcHibernationSource) *fcHibernationMetadata {
	t.Helper()
	fcMust(t, os.WriteFile(filepath.Join(dir, "snapshot.state"), []byte("paused state"), 0600))
	return fcTestEncodeStaged(t, dir, source)
}

func fcTestEncodeStaged(t testing.TB, dir string, source fcHibernationSource) *fcHibernationMetadata {
	t.Helper()
	_, err := source.encode(t.Context(), dir)
	fcMust(t, err)
	m, err := readFCHibernation(dir)
	fcMust(t, err)
	if m == nil {
		t.Fatal("compact capture fell back to legacy")
	}
	fcMust(t, os.Remove(filepath.Join(dir, "snapshot.mem")))
	fcMust(t, os.Remove(filepath.Join(dir, "snapshot.state")))
	fcMust(t, writeFCSizedDescriptor(dir, "guest", m.TemplateID, m.sizes()))
	fcMust(t, writeSynced(filepath.Join(dir, "complete")))
	return m
}

const (
	fcBenchDirtyMemBytes  = 32 << 20
	fcBenchDirtyDiskBytes = 8 << 20
	fcBenchDirtyBytes     = fcBenchDirtyMemBytes + fcBenchDirtyDiskBytes
)

func fcBenchDirty32MFixture(b *testing.B) (source fcHibernationSource, stage func() string) {
	b.Helper()
	const (
		memSize  = 128 << 20
		diskSize = 64 << 20
		stripes  = 16
	)
	ctx := b.Context()
	root := b.TempDir()
	baseDir := filepath.Join(root, "base")
	fcMust(b, os.Mkdir(baseDir, 0700))
	create := func(dir, name string) *os.File {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		fcMust(b, err)
		return f
	}
	writeAt := func(f *os.File, off int64, data []byte) {
		_, err := f.WriteAt(data, off)
		fcMust(b, err)
	}
	rng := rand.NewChaCha8([32]byte{32, 8})
	block := make([]byte, 1<<20)
	// Populate the first MiB of each stripe, leaving the rest sparse.
	populate := func(name string, size int64) {
		f := create(baseDir, name)
		fcMust(b, f.Truncate(size))
		for i := range stripes {
			rng.Read(block)
			writeAt(f, int64(i)*(size/stripes), block)
		}
		fcMust(b, f.Close())
	}
	populate("snapshot.mem", memSize)
	populate("rootfs.ext4", diskSize)
	time.Sleep(fcDigestCacheMinAge)
	base := fcTestBase(b, baseDir)

	clone := func(src *os.File, dir, name string, size int64) *os.File {
		dst := create(dir, name)
		fcMust(b, checkpointstore.CloneFileCoW(ctx, src, dst, size))
		return dst
	}
	// Fixed-size records with a sequence number, a 64-byte value and spare capacity.
	var seq uint64
	fillRecords := func() {
		clear(block)
		for i := 0; i < len(block); i += 256 {
			seq++
			binary.LittleEndian.PutUint64(block[i:], seq)
			rng.Read(block[i+8 : i+72])
		}
	}
	mem := create(root, "snapshot.mem")
	b.Cleanup(func() { mem.Close() })
	fcMust(b, mem.Truncate(memSize))
	// Each 8 MiB stripe has a 1 MiB high-entropy run and another MiB
	// scattered one page at a time across the last 4 MiB.
	for i := range stripes {
		start := int64(i) * (memSize / stripes)
		rng.Read(block)
		writeAt(mem, start, block)
		fillRecords()
		for j := 0; j < len(block); j += fcSparsePageSize {
			writeAt(mem, start+4<<20+4*int64(j), block[j:j+fcSparsePageSize])
		}
	}
	disk := clone(base.rootfs.File, root, "rootfs.ext4", diskSize)
	// Overwrite alternate populated stripes, leaving the others shared.
	for i := 0; i < stripes; i += 2 {
		fillRecords()
		writeAt(disk, int64(i)*(diskSize/stripes), block)
	}
	fcMust(b, disk.Close())
	state := make([]byte, 256<<10)
	rng.Read(state)

	// prove resolves the base as a sibling of the published snapshot.
	stage = func() string {
		b.Helper()
		dir, err := os.MkdirTemp(root, "snap-")
		fcMust(b, err)
		fcMust(b, clone(mem, dir, "snapshot.mem", memSize).Close())
		fcMust(b, os.WriteFile(filepath.Join(dir, "snapshot.state"), state, 0600))
		return dir
	}
	return fcHibernationSource{base: base, dirtyRAM: true, rootfs: disk.Name()}, stage
}

func fcBenchCompressedBytes(b *testing.B, m *fcHibernationMetadata) int64 {
	b.Helper()
	if m.MemPayload.DataBytes != fcBenchDirtyMemBytes || m.RootfsPayload.DataBytes != fcBenchDirtyDiskBytes {
		b.Fatalf("unexpected dirty bytes: RAM=%d rootfs=%d", m.MemPayload.DataBytes, m.RootfsPayload.DataBytes)
	}
	return m.MemPayload.CompressedBytes + m.RootfsPayload.CompressedBytes + m.StatePayload.CompressedBytes
}

func BenchmarkLocalDiffHibernateDirty32M(b *testing.B) {
	b.StopTimer()
	ctx := b.Context()
	source, stage := fcBenchDirty32MFixture(b)
	b.SetBytes(fcBenchDirtyBytes)
	var compressedBytes int64
	b.ResetTimer()
	for range b.N {
		dir := stage()
		b.StartTimer()
		m, err := source.encode(ctx, dir)
		b.StopTimer()
		fcMust(b, err)
		compressedBytes = fcBenchCompressedBytes(b, m)
		fcMust(b, os.RemoveAll(dir))
	}
	b.ReportMetric(float64(compressedBytes), "compressed_B")
	b.ReportMetric(float64(fcBenchDirtyBytes)/float64(compressedBytes), "ratio_x")
}

func BenchmarkLocalDiffRestoreDirty32M(b *testing.B) {
	b.StopTimer()
	ctx := b.Context()
	source, stage := fcBenchDirty32MFixture(b)
	snapDir := stage()
	m := fcTestEncodeStaged(b, snapDir, source)
	b.SetBytes(fcBenchDirtyBytes)
	b.ResetTimer()
	b.ReportMetric(float64(fcBenchCompressedBytes(b, m)), "compressed_B")
	for range b.N {
		outDir := b.TempDir()
		b.StartTimer()
		err := m.materialize(ctx, snapDir, source.base, fcMaterialization{memDir: outDir, rootfsDir: outDir, keepParent: true})
		b.StopTimer()
		fcMust(b, err)
		fcMust(b, os.RemoveAll(outDir))
	}
}

func BenchmarkLocalDiffProveDirty32M(b *testing.B) {
	ctx := b.Context()
	source, stage := fcBenchDirty32MFixture(b)
	snapDir := stage()
	m := fcTestEncodeStaged(b, snapDir, source)
	b.SetBytes(fcBenchCompressedBytes(b, m))
	for b.Loop() {
		if err := m.prove(ctx, snapDir); err != nil {
			b.Fatal(err)
		}
	}
}

func TestFCWakeDigestCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mem.diff.zst")
	data := []byte("compressed payload")
	size, digest := int64(len(data)), fmt.Sprintf("%x", sha256.Sum256(data))
	fcMust(t, os.WriteFile(path, data, 0600))
	// A chmod must not bypass the settling guard on a future mtime.
	future := time.Now().Add(time.Hour)
	fcMust(t, os.Chtimes(path, future, future))
	fcMust(t, os.Chmod(path, 0400))
	fcMust(t, fcVerifyFileSHA256(t.Context(), path, size, digest))
	stamp, err := templateFileStamp(path)
	fcMust(t, err)
	if _, ok := fcVerifiedDigestCache.load(stamp, false); ok {
		t.Fatal("cached unsettled payload")
	}
	fcMust(t, os.Chmod(path, 0600))
	fcMust(t, os.Chtimes(path, time.Now(), time.Now()))
	stamp, err = templateFileStamp(path)
	fcMust(t, err)
	fcMust(t, settleTemplateStamps(t.Context(), fcTemplateArtifactStamps{stamp}))
	fcMust(t, fcVerifyFileSHA256(t.Context(), path, size, digest))

	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	fcMust(t, err)
	defer unix.Close(fd)
	_, err = unix.InotifyAddWatch(fd, path, unix.IN_ACCESS)
	fcMust(t, err)
	fcMust(t, fcVerifyFileSHA256(t.Context(), path, size, digest))
	var events [4096]byte
	if n, err := unix.Read(fd, events[:]); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("re-read verified payload: %d event bytes, %v", n, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := fcVerifyFileSHA256(ctx, path, size, digest); !errors.Is(err, context.Canceled) {
		t.Fatalf("cached verification ignored cancellation: %v", err)
	}
	if fcVerifyFileSHA256(t.Context(), path, size+1, digest) == nil ||
		fcVerifyFileSHA256(t.Context(), path, size, strings.Repeat("0", 64)) == nil {
		t.Fatal("cache authenticated a different payload identity")
	}
	fcPut(t, path, 0, []byte("X"))
	if fcVerifyFileSHA256(t.Context(), path, size, digest) == nil {
		t.Fatal("cache authenticated an in-place edit")
	}

	fcMust(t, os.WriteFile(path, data, 0600))
	fcMust(t, os.Link(path, path+".alias"))
	time.Sleep(fcDigestCacheMinAge)
	fcMust(t, fcVerifyFileSHA256(t.Context(), path, size, digest))
	if n, err := unix.Read(fd, events[:]); err != nil || n == 0 {
		t.Fatalf("missing verification read: %d event bytes, %v", n, err)
	}
	fcMust(t, fcVerifyFileSHA256(t.Context(), path, size, digest))
	if n, err := unix.Read(fd, events[:]); err != nil || n == 0 {
		t.Fatalf("cached a hard-linked payload: %d event bytes, %v", n, err)
	}
}

func TestWriteFCJSONAtomicNoReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, fcDescriptorName)
	creations := fcWatchCreations(t, dir)
	fcMust(t, writeFCJSON(path, "original"))
	if slices.Contains(creations(), fcDescriptorName) {
		t.Fatal("descriptor became visible before the complete file was published")
	}
	if err := writeFCJSON(path, "replacement"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("replaced an existing descriptor: %v", err)
	}
	files, err := os.ReadDir(dir)
	fcMust(t, err)
	if len(files) != 1 || string(fcBytes(t, path)) != `"original"` {
		t.Fatalf("lost original or leaked temporary file: %v", files)
	}
}

func TestFCBaseDigestCacheHitsAndRejectsTampering(t *testing.T) {
	now := time.Unix(10, 0)
	for _, age := range []time.Duration{-time.Second, fcDigestCacheMinAge - 1, fcDigestCacheMinAge} {
		ts := now.Add(-age)
		for _, stamp := range []fcFileStamp{
			{mtimSec: ts.Unix(), mtimNs: int64(ts.Nanosecond())},
			{ctimSec: ts.Unix(), ctimNs: int64(ts.Nanosecond())},
		} {
			if fcStampSettled(stamp, now) != (age >= fcDigestCacheMinAge) {
				t.Fatalf("incorrect cache eligibility at age %v: %+v", age, stamp)
			}
		}
	}

	for _, change := range []string{"validated-cache", "in-place", "replacement", "truncate", "chmod", "hardlink"} {
		t.Run(change, func(t *testing.T) {
			cfg, manifest := fcTemplateFixture(t, 1)
			dir := cfg.TemplateDir
			mem := filepath.Join(dir, "snapshot.mem")
			base := fcTemplateSnapshotBase("base", manifest)
			check := func(valid bool, hashes int64) {
				t.Helper()
				before := fcBaseHashCalls.Load()
				verified, err := base.open(t.Context(), dir)
				verified.close()
				if got := fcBaseHashCalls.Load() - before; (err == nil) != valid || got != hashes {
					t.Fatalf("open: err=%v, hashes=%d; want valid=%t, hashes=%d", err, got, valid, hashes)
				}
			}
			// Keep the real guard enabled: the next write must not share a
			// timestamp with a cached file even on a coarse kernel clock.
			time.Sleep(fcDigestCacheMinAge)
			if change == "validated-cache" {
				fcMust(t, validateFCCache(dir, manifest))
				check(true, 0)
				base.BaseMemSHA256 = digestBytes([]byte("wrong"))
				check(false, 0)
				return
			}
			check(true, 2)
			check(true, 0)
			switch change {
			case "in-place":
				info, err := os.Stat(mem)
				fcMust(t, err)
				fcPut(t, mem, 0, []byte("X"))
				fcMust(t, os.Chtimes(mem, info.ModTime(), info.ModTime())) // ctime alone must suffice
			case "replacement":
				fcMust(t, os.WriteFile(mem+".new", []byte("Xemory"), 0600))
				fcMust(t, os.Rename(mem+".new", mem))
			case "truncate":
				fcMust(t, os.Truncate(mem, base.BaseMemBytes-1))
				check(false, 0)
				return
			case "chmod":
				fcMust(t, os.Chmod(mem, 0640))
				check(true, 1)
				fcPut(t, mem, 0, []byte("X"))
			case "hardlink":
				fcMust(t, os.Link(mem, mem+".link"))
				time.Sleep(fcDigestCacheMinAge)
				check(true, 1)
				check(true, 1)
				fcPut(t, mem+".link", 0, []byte("X"))
			}
			check(false, 1)
		})
	}
}

func TestFCFiemapSyncPolicy(t *testing.T) {
	const page, size = fcSparsePageSize, 2 * fcSparsePageSize
	cur, base := new(os.File), new(os.File)
	for _, tc := range []struct {
		name            string
		flag, retryFlag uint32
		retryFails      bool
		wantReads       int
		want            []fcLogicalRange
	}{
		{"stable", 0, 0, false, 2, nil},
		{"unknown", fiemapExtentUnknown, 0, false, 3, nil},
		{"delalloc", fiemapExtentDelalloc, 0, false, 3, nil},
		{"still unsafe", fiemapExtentUnknown | fiemapExtentDelalloc, fiemapExtentUnknown, false, 3, []fcLogicalRange{{page, size}}},
		{"unwritten", 0x800, 0, false, 2, []fcLogicalRange{{page, size}}},
		{"retry failed", fiemapExtentDelalloc, 0, true, 3, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			got, ok := fcFiemapDiffRangesWith(t.Context(), cur, base, size, func(_ context.Context, file *os.File, n int64, flags uint32) ([]fiemapExtent, bool) {
				reads++
				wantFile, wantFlags := base, fiemapFlagSync
				if reads == 1 {
					wantFile = cur
				} else if reads == 2 {
					wantFlags = 0
				}
				if n != size || file != wantFile || flags != wantFlags || reads > tc.wantReads {
					t.Fatalf("read %d: file=%p size=%d flags=%#x", reads, file, n, flags)
				}
				es := []fiemapExtent{{Physical: page, Length: page}, {Logical: page, Physical: 3 * page, Length: page}}
				switch reads {
				case 2:
					es[1].Flags = tc.flag
					if tc.wantReads == 3 {
						es[0].Physical = 7 * page // Must also discard the earlier observation.
					}
				case 3:
					if tc.retryFails {
						return nil, false
					}
					es[1].Flags = tc.retryFlag
				}
				return es, true
			})
			if reads != tc.wantReads || ok == tc.retryFails || !slices.Equal(got, tc.want) {
				t.Fatalf("reads=%d mapped=%t ranges=%v, want %d/%t/%v", reads, ok, got, tc.wantReads, !tc.retryFails, tc.want)
			}
		})
	}
}

func TestFCFiemapDiffRangesAndParity(t *testing.T) {
	const page = fcSparsePageSize
	extent := func(logical, physical, length uint64) fiemapExtent {
		return fiemapExtent{Logical: logical, Physical: physical, Length: length, Flags: fiemapExtentShared}
	}
	check := func(name string, size int64, cur, base []fiemapExtent, want ...fcLogicalRange) {
		t.Helper()
		if got := fcDiffRangesFromExtents(cur, base, size); !slices.Equal(got, want) {
			t.Fatalf("%s: compare %v, want %v", name, got, want)
		}
	}
	check("holes", page+37, nil, nil)
	check("shared, diverged, hole over data and data over hole", 6*page+37,
		[]fiemapExtent{extent(0, 2*page, 73), extent(73, 2*page+73, page-73),
			extent(page, 9*page, page), extent(2*page, 4*page, page), extent(4*page, 6*page, page)},
		[]fiemapExtent{extent(0, 2*page, 3*page), extent(5*page, 7*page, page)},
		fcLogicalRange{page, 2 * page}, fcLogicalRange{4 * page, 6 * page})
	check("unaligned shared interior", 4*page+37,
		[]fiemapExtent{extent(17, 2*page, 3*page)},
		[]fiemapExtent{extent(0, 8*page, 17), extent(17, 2*page, 3*page), extent(3*page+17, 9*page, page-17)},
		fcLogicalRange{0, page}, fcLogicalRange{3 * page, 4 * page})
	check("partial tail change", page+37, nil, []fiemapExtent{extent(page+12, page, 1)}, fcLogicalRange{page, page + 37})
	check("physical overflow", 2*page, []fiemapExtent{extent(0, ^uint64(0)-page+1, 2*page)},
		[]fiemapExtent{extent(page, 0, page)}, fcLogicalRange{0, 2 * page})
	plain := []fiemapExtent{{Length: page, Physical: page, Flags: fiemapExtentLast}}
	shared := []fiemapExtent{extent(0, page, page)}
	check("plain equal addresses", page, plain, shared)
	for _, flag := range []uint32{2, 4, 8, 0x80, 0x100, 0x200, 0x400, 0x800, 0x1000, 1 << 31} {
		unsafe := []fiemapExtent{shared[0]}
		unsafe[0].Flags |= flag
		name := fmt.Sprintf("unsafe flag %#x", flag)
		check(name, page, unsafe, shared, fcLogicalRange{0, page})
		check(name, page, shared, unsafe, fcLogicalRange{0, page})
	}

	const size = 5<<20 + 37
	dir := t.TempDir()
	src, err := os.CreateTemp(dir, "base")
	fcMust(t, err)
	fcMust(t, src.Truncate(size))
	_, err = src.Write(bytes.Repeat([]byte{1}, fcArchiveBufferSize+page))
	fcMust(t, err)
	// More than one FIEMAP batch on filesystems with 4 KiB sparse extents.
	for off := int64(2 << 20); off < 5<<20; off += 2 * page {
		_, err = src.WriteAt([]byte{2}, off)
		fcMust(t, err)
	}
	fcMust(t, src.Close())
	base, err := openFCImage(src.Name(), os.O_RDONLY, size)
	fcMust(t, err)
	defer base.Close()
	for _, method := range []string{"clone", "copy"} {
		t.Run(method, func(t *testing.T) {
			ctx := t.Context()
			dst, err := os.CreateTemp(dir, method)
			fcMust(t, err)
			defer dst.Close()
			if method == "clone" {
				fcMust(t, checkpointstore.CloneFileCoW(ctx, base.File, dst, size))
				// CloneFileCoW can fall back to a copy. Probe a known data page
				// independently so silently disabling FIEMAP cannot pass here.
				if unix.IoctlFileCloneRange(int(dst.Fd()), &unix.FileCloneRange{Src_fd: int64(base.Fd()), Src_length: page}) == nil {
					ranges, ok := fcFiemapDiffRanges(ctx, dst, base.File, size)
					if !ok || len(ranges) != 0 && ranges[0].start < page {
						t.Fatalf("shared first page was not skipped: mapped=%t ranges=%v", ok, ranges)
					}
				}
			} else {
				fcMust(t, checkpointstore.CopySparseExtents(ctx, base.File, dst, size))
			}
			fcPut(t, dst.Name(), fcArchiveBufferSize-page, make([]byte, 2*page))
			fcPut(t, dst.Name(), 2<<20+page, []byte("new data"))
			fcPut(t, dst.Name(), size-1, []byte{3})
			cur, err := openFCImage(dst.Name(), os.O_RDONLY, size)
			fcMust(t, err)
			defer cur.Close()
			var mapped, sparse bytes.Buffer
			var a, b fcHibernationPayload
			fcMust(t, encodeDiffFileWithFiemap(ctx, &mapped, &a, cur, base, false, true))
			fcMust(t, encodeDiffFileWithFiemap(ctx, &sparse, &b, cur, base, false, false))
			if a != b || a.ExtentCount != 3 || a.DataBytes != 3*page+37 || !bytes.Equal(mapped.Bytes(), sparse.Bytes()) {
				t.Fatalf("FIEMAP and sparse encodings differ: %+v vs %+v", a, b)
			}
		})
	}
}

func TestFCSDC1PageCacheIsolationPreservesTemplate(t *testing.T) {
	const size = 5 << 20 // cross the default 4 MiB writeback and read windows
	dir, capture, out := t.TempDir(), t.TempDir(), t.TempDir()
	mem, root := filepath.Join(dir, "snapshot.mem"), filepath.Join(dir, "rootfs.ext4")
	original := bytes.Repeat([]byte{0x37}, size)
	fcMust(t, os.WriteFile(mem, original, 0400))
	fcMust(t, os.WriteFile(root, original[:fcSparsePageSize], 0400))
	base := fcTestBase(t, dir)
	want := make([]byte, size)
	rand.NewChaCha8([32]byte{7}).Read(want)
	fcMust(t, os.WriteFile(filepath.Join(capture, "snapshot.mem"), want, 0600))
	disk := filepath.Join(t.TempDir(), "rootfs.ext4")
	fcMust(t, os.WriteFile(disk, want[:fcSparsePageSize], 0600))
	m := fcTestEncode(t, capture, fcHibernationSource{rootfs: disk, base: base})
	wire := fcBytes(t, filepath.Join(capture, m.MemPayload.File))
	if !bytes.HasPrefix(wire, []byte(fcChunkStreamMagic)) || len(wire) < 4<<20 {
		t.Fatalf("expected multi-window FCSDC1, got %d bytes", len(wire))
	}
	fcMust(t, m.materialize(t.Context(), capture, base, fcMaterialization{memDir: out, rootfsDir: out, keepParent: true}))
	fcAssertImage(t, filepath.Join(out, "snapshot.mem"), want, firecracker.RestoreInputMode)
	fcAssertImage(t, filepath.Join(out, "rootfs.ext4"), want[:fcSparsePageSize], 0600)
	fcAssertImage(t, filepath.Join(out, fcParentMemName), wire, 0600)
	fcMust(t, base.unchanged())
	fcAssertImage(t, mem, original, 0400)
	fcAssertImage(t, root, original[:fcSparsePageSize], 0400)
}

func TestFCDiffDirtyPagesRebaseAndClone(t *testing.T) {
	const size, page = 16 << 20, fcSparsePageSize
	baseDir, dir, vm := t.TempDir(), t.TempDir(), t.TempDir()
	mem, root := filepath.Join(baseDir, "snapshot.mem"), filepath.Join(baseDir, "rootfs.ext4")
	delta, disk := filepath.Join(dir, "snapshot.mem"), filepath.Join(vm, "rootfs.ext4")
	for _, path := range []string{mem, root, delta, disk} {
		fcSparseDisk(t, path, size)
	}
	a, b, zero := bytes.Repeat([]byte{0xa5}, page), bytes.Repeat([]byte{0x7b}, page), make([]byte, page)
	for _, path := range []string{mem, root} {
		fcPut(t, path, 0, a)
		fcPut(t, path, page, b)
		fcPut(t, path, 3*page, a)
		fcPut(t, path, size-page, b)
	}
	base := fcTestBase(t, baseDir)
	// Page zero was explicitly dirtied to zero, page 3 was redirtied to
	// the same value, and the final page was not touched at all.
	fcPut(t, delta, 0, zero)
	fcPut(t, delta, page, a)
	fcPut(t, delta, 3*page, a)
	changed := make([]byte, 128<<10)
	for j := range changed {
		changed[j] = byte(j*31 + j/251)
	}
	fcPut(t, delta, 5<<20, changed)
	// The old rootfs data at zero is now a hole; page 1 was written zero.
	fcPut(t, disk, page, zero)
	fcPut(t, disk, 3*page, a)
	fcPut(t, disk, 9<<20, changed)
	fcPut(t, disk, size-page, b)
	wantMem := fcBytes(t, mem)
	copy(wantMem, zero)
	copy(wantMem[page:], a)
	copy(wantMem[5<<20:], changed)
	wantRoot := fcBytes(t, disk)
	m := fcTestEncode(t, dir, fcHibernationSource{base: base, dirtyRAM: true, rootfs: disk})
	if m.Mode != "diff" || m.MemPayload.ExtentCount != 2 || m.RootfsPayload.ExtentCount != 2 || m.MemPayload.DataBytes != int64(len(changed)+2*page) || m.RootfsPayload.DataBytes != m.MemPayload.DataBytes {
		t.Fatalf("incorrect changed-page runs: %+v", m)
	}
	if actual := fcSnapshotActualBytes(dir); actual <= 0 || actual*5 >= 2*size {
		t.Fatalf("%d bytes on disk for %d logical bytes", actual, 2*size)
	}
	out := t.TempDir()
	fcMust(t, m.materialize(t.Context(), dir, base, fcMaterialization{memDir: out, rootfsDir: out, keepParent: true}))
	fcAssertImage(t, filepath.Join(out, "snapshot.mem"), wantMem, 0644)
	fcAssertImage(t, filepath.Join(out, "rootfs.ext4"), wantRoot, 0600)
	fcAssertImage(t, filepath.Join(out, "snapshot.state"), []byte("paused state"), 0644)
	fcAssertImage(t, filepath.Join(out, fcParentMemName), fcBytes(t, filepath.Join(dir, "mem.diff.zst")), 0600)

	for _, errno := range []unix.Errno{unix.EXDEV, unix.EOPNOTSUPP, unix.ENOTTY, unix.EINVAL, unix.EIO} {
		t.Run(errno.Error(), func(t *testing.T) {
			for _, image := range []struct {
				src  *fcImage
				p    fcHibernationPayload
				want []byte
				mode os.FileMode
			}{{base.mem, m.MemPayload, wantMem, 0644}, {base.rootfs, m.RootfsPayload, wantRoot, 0600}} {
				file, err := os.CreateTemp(t.TempDir(), "clone")
				fcMust(t, err)
				defer file.Close()
				err = cloneFileCoWWith(t.Context(), image.src.File, file, size, func(dst int, r *unix.FileCloneRange) error {
					if dst != int(file.Fd()) || r.Src_fd != int64(image.src.Fd()) || r.Src_length != size || r.Src_offset != 0 || r.Dest_offset != 0 {
						t.Fatalf("invalid clone range: %+v", r)
					}
					return errno
				})
				if errno == unix.EIO {
					if !errors.Is(err, unix.EIO) || !fcFileHasSize(file.Name(), 0) {
						t.Fatalf("I/O failure incorrectly fell back to copying: %v", err)
					}
					continue
				}
				fcMust(t, err)
				if AllocatedFileBytes(file.Name()) > 64<<10 {
					t.Fatal("sparse fallback copied holes")
				}
				fcMust(t, decodeFCPayload(t.Context(), filepath.Join(dir, image.p.File), image.p, size, nil, func(off int64, b []byte) error {
					_, err := file.WriteAt(b, off)
					return err
				}))
				fcMust(t, finishFCOutput(file, image.mode, size))
				fcAssertImage(t, file.Name(), image.want, image.mode)
			}
		})
	}

	// Retire the first capture. Only the VM-private, authenticated parent
	// stream remains. Overlap restores page 1 to T and clears part of a run.
	fcMust(t, os.RemoveAll(dir))
	next := t.TempDir()
	delta = filepath.Join(next, "snapshot.mem")
	fcSparseDisk(t, delta, size)
	fcPut(t, delta, page, b)
	fcPut(t, delta, 2*page, a)
	fcPut(t, delta, 5<<20+page, zero)
	copy(wantMem[page:], b)
	copy(wantMem[2*page:], a)
	copy(wantMem[5<<20+page:], zero)
	second := fcTestEncode(t, next, fcHibernationSource{rootfs: disk, base: base, dirtyRAM: true, parentMemDiffPath: filepath.Join(out, fcParentMemName), parent: &m.MemPayload})
	if second.fcSnapshotBase != base.fcSnapshotBase || second.MemPayload.DataBytes != m.MemPayload.DataBytes-page {
		t.Fatalf("second diff did not rebase on T: %+v", second)
	}
	restored := t.TempDir()
	fcMust(t, second.materialize(t.Context(), next, base, fcMaterialization{memDir: restored, rootfsDir: restored}))
	fcAssertImage(t, filepath.Join(restored, "snapshot.mem"), wantMem, 0644)
	fcAssertImage(t, filepath.Join(restored, "rootfs.ext4"), wantRoot, 0600)
}

func TestFCDiffBalloonRemovedHoles(t *testing.T) {
	const page, size = fcSparsePageSize, 7 * fcSparsePageSize
	baseDir := t.TempDir()
	mem, root := filepath.Join(baseDir, "snapshot.mem"), filepath.Join(baseDir, "rootfs.ext4")
	original := bytes.Repeat([]byte{0x31}, size)
	clear(original[5*page : 6*page])
	fcMust(t, os.WriteFile(mem, original, 0600))
	fcSparseDisk(t, root, size)
	base := fcTestBase(t, baseDir)
	parentDir := t.TempDir()
	parent := bytes.Repeat([]byte{0x42}, 6*page)
	parentMem := filepath.Join(parentDir, "snapshot.mem")
	fcSparseDisk(t, parentMem, size)
	fcPut(t, parentMem, 0, parent)
	first := fcTestEncode(t, parentDir, fcHibernationSource{base: base, rootfs: root, dirtyRAM: true})
	legacyDir := t.TempDir()
	legacyMem := filepath.Join(legacyDir, "snapshot.mem")
	fcSparseDisk(t, legacyMem, size)
	fcPut(t, legacyMem, 0, parent)
	legacy := fcUFFDEncodeDiff(t, mem, legacyMem, size)
	for _, tc := range []struct {
		name, dir string
		payload   *fcHibernationPayload
	}{
		{"none", "", nil},
		{"FCSDC1", parentDir, &first.MemPayload},
		{"FCSDF1", legacyDir, &legacy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dirty := filepath.Join(dir, "snapshot.mem")
			fcSparseDisk(t, dirty, size)
			redirtied := bytes.Repeat([]byte{0x53}, page)
			fcPut(t, dirty, 2*page, redirtied)
			src := fcHibernationSource{base: base, rootfs: root, dirtyRAM: true,
				removed: []firecracker.OverlayRange{{Offset: page, Length: 3 * page}, {Offset: 5 * page, Length: page}}}
			want := bytes.Clone(original)
			changed := int64(3 * page)
			if tc.payload != nil {
				src.parentMemDiffPath = filepath.Join(tc.dir, tc.payload.File)
				src.parent = tc.payload
				copy(want, parent)
				changed += 2 * page // only pages 0 and 4 survive from the parent
			}
			clear(want[page : 4*page])
			clear(want[5*page : 6*page])
			copy(want[2*page:], redirtied)
			m := fcTestEncode(t, dir, src)
			if m.MemPayload.DataBytes != changed {
				t.Fatalf("dirty bytes %d, want %d", m.MemPayload.DataBytes, changed)
			}
			path := filepath.Join(dir, m.MemPayload.File)
			got := bytes.Clone(original)
			fcMust(t, decodeFCPayload(t.Context(), path, m.MemPayload, size, nil, func(off int64, data []byte) error {
				copy(got[off:], data)
				return nil
			}))
			if !bytes.Equal(got, want) {
				t.Fatal("decoded RAM lost a discard, redirty or inherited page")
			}
			b := fcOpenTestChunks(t, mem, path, m.MemPayload, size, withChunkPrefetchBudget(0))
			clear(got)
			fcMust(t, b.ReadAt(got, 0))
			if !bytes.Equal(got, want) {
				t.Fatal("paged RAM differs from the ballooned guest")
			}
		})
	}
}

func TestFCStandaloneHibernationSparseTailAndLargeRun(t *testing.T) {
	const size = 16<<20 + 33
	dir, out := t.TempDir(), t.TempDir()
	mem, disk := filepath.Join(dir, "snapshot.mem"), filepath.Join(t.TempDir(), "rootfs.ext4")
	fcSparseDisk(t, mem, size)
	fcSparseDisk(t, disk, size)
	fcPut(t, mem, 0, bytes.Repeat([]byte{0x4f}, 2<<20+fcSparsePageSize))
	fcPut(t, mem, 3<<20, make([]byte, fcSparsePageSize))
	fcPut(t, mem, size-7, []byte("partial"))
	fcPut(t, disk, 5<<20, make([]byte, fcSparsePageSize))
	want := fcBytes(t, mem)
	m := fcTestEncode(t, dir, fcHibernationSource{rootfs: disk})
	if m.Mode != "full" || m.MemPayload.ExtentCount != 2 || m.MemPayload.DataBytes != 2<<20+fcSparsePageSize+33 || m.RootfsPayload.DataBytes != 0 || m.RootfsPayload.ExtentCount != 0 {
		t.Fatalf("full stream lost coalescing or encoded zero pages: %+v", m)
	}
	fcMust(t, m.materialize(t.Context(), dir, nil, fcMaterialization{memDir: out, rootfsDir: out}))
	fcAssertImage(t, filepath.Join(out, "snapshot.mem"), want, 0644)
	fcAssertImage(t, filepath.Join(out, "rootfs.ext4"), fcBytes(t, disk), 0600)
	if AllocatedFileBytes(filepath.Join(out, "snapshot.mem")) >= 3<<20 || AllocatedFileBytes(filepath.Join(out, "rootfs.ext4")) != 0 {
		t.Fatal("standalone capture densified holes")
	}
}

func fcSmallFull(t *testing.T) (string, *fcHibernationMetadata) {
	t.Helper()
	dir := t.TempDir()
	disk := filepath.Join(t.TempDir(), "rootfs.ext4")
	fcSparseDisk(t, disk, 4*fcSparsePageSize)
	fcSparseDisk(t, filepath.Join(dir, "snapshot.mem"), 4*fcSparsePageSize)
	return dir, fcTestEncode(t, dir, fcHibernationSource{rootfs: disk})
}

func TestFCHibernationRejectsInvalidMetadata(t *testing.T) {
	dir, good := fcSmallFull(t)
	path := filepath.Join(dir, fcHibernationMetaName)
	for name, change := range map[string]func(*fcHibernationMetadata){
		"schema":              func(m *fcHibernationMetadata) { m.Schema = "unknown" },
		"mode":                func(m *fcHibernationMetadata) { m.Mode = "other" },
		"full base":           func(m *fcHibernationMetadata) { m.BaseMemBytes = 1 },
		"invalid base":        func(m *fcHibernationMetadata) { m.Mode = "diff"; m.BaseSnapshotID = "../x" },
		"filename":            func(m *fcHibernationMetadata) { m.MemPayload.File = "../mem.full.zst" },
		"digest":              func(m *fcHibernationMetadata) { m.RootfsPayload.PayloadSHA256 = "0123" },
		"negative compressed": func(m *fcHibernationMetadata) { m.MemPayload.CompressedBytes = -1 },
		"compressed overflow": func(m *fcHibernationMetadata) { m.StatePayload.CompressedBytes = 1<<63 - 1 },
		"oversized RAM":       func(m *fcHibernationMetadata) { m.MemLogicalBytes = fcDiffMaxLogicalBytes + 1 },
		"negative size":       func(m *fcHibernationMetadata) { m.RootfsLogicalBytes = -1 },
		"oversized state": func(m *fcHibernationMetadata) {
			m.StateLogicalBytes = fcDiffMaxStateBytes + 1
			m.StatePayload.DataBytes = m.StateLogicalBytes
		},
		"state mismatch": func(m *fcHibernationMetadata) { m.StatePayload.DataBytes++ },
		"excess data": func(m *fcHibernationMetadata) {
			m.MemPayload.DataBytes = m.MemLogicalBytes + 1
			m.MemPayload.ExtentCount = 1
		},
		"excess extents": func(m *fcHibernationMetadata) {
			m.MemPayload.DataBytes = m.MemLogicalBytes
			m.MemPayload.ExtentCount = 5
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := *good
			change(&m)
			data, err := json.Marshal(m)
			fcMust(t, err)
			fcMust(t, os.WriteFile(path, data, 0600))
			if _, err = readFCHibernation(dir); err == nil {
				t.Fatal("invalid metadata accepted")
			}
		})
	}
	data, err := json.Marshal(good)
	fcMust(t, err)
	for _, text := range []string{`{"extra":true,` + string(data[1:]), string(data) + "{}", string(data) + strings.Repeat(" ", fcDiffMaxMetaBytes)} {
		fcMust(t, os.WriteFile(path, []byte(text), 0600))
		if _, err = readFCHibernation(dir); err == nil {
			t.Fatal("non-strict metadata accepted")
		}
	}
	fcMust(t, os.Remove(path))
	fcMust(t, os.Symlink("missing", path))
	if _, err = readFCHibernation(dir); err == nil {
		t.Fatal("dangling metadata symlink selected legacy restore")
	}
	for _, size := range []int64{0, fcDiffMaxStateBytes + 1} {
		stage := t.TempDir()
		fcSparseDisk(t, filepath.Join(stage, "snapshot.mem"), 4096)
		fcSparseDisk(t, filepath.Join(stage, "snapshot.state"), size)
		fcSparseDisk(t, filepath.Join(stage, "rootfs.ext4"), 4096)
		if _, err = (fcHibernationSource{rootfs: filepath.Join(stage, "rootfs.ext4")}).encode(t.Context(), stage); err == nil {
			t.Fatalf("encoded invalid state size %d", size)
		}
	}
}

func fcTestDiffStream(size uint64, extents ...fcTestExtent) []byte {
	b := binary.LittleEndian.AppendUint64([]byte("FCSDF1\n\x00"), size)
	for _, x := range extents {
		b = binary.LittleEndian.AppendUint64(b, x.offset)
		b = binary.LittleEndian.AppendUint64(b, x.length)
		b = append(b, x.body...)
	}
	b = binary.LittleEndian.AppendUint64(b, 0x31444e4546444346)
	return binary.LittleEndian.AppendUint64(b, 0)
}

func TestFCPayloadWireCompatibility(t *testing.T) {
	// Cross multiple zstd blocks, hash chunks and archive buffers, with a
	// partial final page. Construct the expected FCSDF1 bytes independently.
	const offset, size = fcSparsePageSize, 2<<20 + 37
	image := make([]byte, size)
	rand.NewChaCha8([32]byte{0xfc, 1}).Read(image[offset:])
	stream := fcTestDiffStream(size, fcTestExtent{offset, size - offset, image[offset:]})

	t.Run("stock single-threaded reader", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "snapshot.mem")
		fcMust(t, os.WriteFile(path, image, 0600))
		mem, err := openFCImage(path, os.O_RDONLY, size)
		fcMust(t, err)
		defer mem.Close()
		p, err := encodeFCPayload(dir, "mem.full.zst", func(w io.Writer, p *fcHibernationPayload) error {
			return encodeDiffFile(t.Context(), w, p, mem, nil, false)
		})
		fcMust(t, err)
		encoded := fcBytes(t, filepath.Join(dir, p.File))
		frame := &checkpointstore.SingleZstdFrameReader{Source: bytes.NewReader(encoded)}
		dec, err := zstd.NewReader(frame, zstd.WithDecoderConcurrency(1))
		fcMust(t, err)
		defer dec.Close()
		got, err := io.ReadAll(dec)
		fcMust(t, err)
		if !frame.Done() || !bytes.Equal(got, stream) {
			t.Fatal("stock decoder did not recover one exact FCSDF1 stream")
		}
		if p.ExtentCount != 1 || p.DataBytes != size-offset || p.CompressedBytes != int64(len(encoded)) ||
			p.CompressedSHA256 != digestBytes(encoded) || p.PayloadSHA256 != digestBytes(stream) {
			t.Fatalf("payload metadata does not match wire bytes: %+v", p)
		}
	})

	for _, tc := range []struct {
		name        string
		plain       []byte
		count, data int64
	}{
		{"mem.diff.zst", stream, 1, size - offset},
		{"snapshot.state.zst", image, 0, size},
	} {
		t.Run("legacy CRC writer/"+tc.name, func(t *testing.T) {
			var encoded bytes.Buffer
			enc, err := zstd.NewWriter(&encoded, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1), zstd.WithEncoderCRC(true))
			fcMust(t, err)
			_, err = enc.Write(tc.plain)
			fcMust(t, errors.Join(err, enc.Close()))
			p := fcHibernationPayload{
				File: tc.name, DataBytes: tc.data, ExtentCount: tc.count, PayloadSHA256: digestBytes(tc.plain),
				CompressedBytes: int64(encoded.Len()), CompressedSHA256: digestBytes(encoded.Bytes()),
			}
			path := filepath.Join(t.TempDir(), tc.name)
			fcMust(t, os.WriteFile(path, encoded.Bytes(), 0600))
			got := make([]byte, size)
			fcMust(t, decodeFCPayload(t.Context(), path, p, size, nil, func(off int64, data []byte) error {
				copy(got[off:], data)
				return nil
			}))
			if !bytes.Equal(got, image) {
				t.Fatal("legacy frame restored different bytes")
			}
		})
	}
}

func fcTestEncodeChunks(t testing.TB, base, dirty string, size int64) fcHibernationPayload {
	t.Helper()
	b, err := openFCImage(base, os.O_RDONLY, size)
	fcMust(t, err)
	defer b.Close()
	in, err := openFCImage(dirty, os.O_RDONLY, size)
	fcMust(t, err)
	defer in.Close()
	p, err := encodeChunkedDiffPayload(t.Context(), filepath.Dir(dirty), in, b, true)
	fcMust(t, err)
	if !p.valid("mem.diff.zst", size) {
		t.Fatalf("invalid chunk payload metadata: %+v", p)
	}
	return p
}

const fcChunkTestSize = 4 * (64 << 10)

// Four entries in two logical extents: raw, compressed, zero, gap, compressed.
func fcTestChunkWire(t *testing.T) (base, path string, p fcHibernationPayload, want []byte) {
	t.Helper()
	const chunk, page = 64 << 10, fcSparsePageSize
	dir := t.TempDir()
	base, dirty := filepath.Join(dir, "base"), filepath.Join(dir, "dirty")
	fcSparseDisk(t, base, fcChunkTestSize)
	fcSparseDisk(t, dirty, fcChunkTestSize)
	fcPut(t, base, 2*chunk, bytes.Repeat([]byte{0x7a}, 3*page))
	want = fcBytes(t, base)
	rand.NewChaCha8([32]byte{18, 91}).Read(want[:chunk])
	copy(want[chunk:], bytes.Repeat([]byte{0x31}, chunk))
	clear(want[2*chunk : 2*chunk+2*page])
	copy(want[3*chunk:], bytes.Repeat([]byte{0x5c}, page))
	fcPut(t, dirty, 0, want[:2*chunk+2*page])
	fcPut(t, dirty, 3*chunk, want[3*chunk:3*chunk+page])
	p = fcTestEncodeChunks(t, base, dirty, fcChunkTestSize)
	return base, filepath.Join(dir, p.File), p, want
}

func TestFCChunkStreamWireAndDelivery(t *testing.T) {
	const chunk, page = 64 << 10, fcSparsePageSize
	base, path, p, want := fcTestChunkWire(t)
	wire := fcBytes(t, path)
	le := binary.LittleEndian
	header, footer := wire[:32], wire[len(wire)-88:]
	index := wire[le.Uint64(footer) : len(wire)-88]
	sum := sha256.New()
	sum.Write(header)
	sum.Write(index)
	if string(header[:8]) != "FCSDC1\n\x00" || le.Uint64(header[8:]) != fcChunkTestSize || le.Uint32(header[16:]) != chunk ||
		!bytes.Equal(header[20:], make([]byte, 12)) || string(footer[80:]) != "1CDCSFCF" || le.Uint64(footer[72:]) != 0 ||
		le.Uint64(footer[8:]) != 4 || len(index) != 4*32 || le.Uint64(footer[16:]) != fcChunkTestSize ||
		le.Uint64(footer[24:]) != 2 || le.Uint64(footer[32:]) != 2*chunk+3*page || !bytes.Equal(footer[40:72], sum.Sum(nil)) {
		t.Fatal("invalid FCSDC1 framing or index digest")
	}
	if p.ExtentCount != 2 || p.DataBytes != 2*chunk+3*page || p.CompressedBytes != int64(len(wire)) ||
		p.CompressedBytes > 120+p.DataBytes+p.DataBytes/128 || p.CompressedSHA256 != digestBytes(wire) || p.PayloadSHA256 != fmt.Sprintf("%x", sum.Sum(nil)) {
		t.Fatalf("incorrect FCSDC1 metadata: %+v", p)
	}
	packed := uint64(32)
	for i, expected := range []struct{ off, n, kind int }{
		{0, chunk, 2}, {chunk, chunk, 1}, {2 * chunk, 2 * page, 0}, {3 * chunk, page, 1},
	} {
		e := index[32*i:]
		n := le.Uint32(e[16:])
		if le.Uint64(e) != uint64(expected.off) || le.Uint32(e[20:]) != uint32(expected.n) || le.Uint32(e[24:]) != uint32(expected.kind) {
			t.Fatalf("incorrect entry %d: %x", i, e[:32])
		}
		if expected.kind == 0 {
			if n != 0 || le.Uint64(e[8:]) != 0 || le.Uint32(e[28:]) != 0 {
				t.Fatal("dirty zero run stored a payload")
			}
			continue
		}
		data := want[expected.off : expected.off+expected.n]
		if le.Uint64(e[8:]) != packed || le.Uint32(e[28:]) != crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli)) ||
			expected.kind == 1 && (n == 0 || int(n) >= len(data)) ||
			expected.kind == 2 && !bytes.Equal(wire[packed:packed+uint64(n)], data) {
			t.Fatalf("wrong encoding of chunk %d", i)
		}
		packed += uint64(n)
	}
	if packed != le.Uint64(footer) {
		t.Fatal("gap or trailing bytes in packed region")
	}

	got := fcBytes(t, base)
	var end int64
	retain, err := os.CreateTemp(t.TempDir(), "parent")
	fcMust(t, err)
	fcMust(t, decodeFCPayload(t.Context(), path, p, fcChunkTestSize, retain, func(off int64, data []byte) error {
		if off < end {
			t.Fatalf("out-of-order delivery %d after %d", off, end)
		}
		end = off + int64(len(data))
		copy(got[off:], data)
		return nil
	}))
	fcMust(t, retain.Close())
	if !bytes.Equal(got, want) || !bytes.Equal(fcBytes(t, retain.Name()), wire) {
		t.Fatal("decoded image or retained FCSDC1 stream differed")
	}
	bad := p
	bad.CompressedSHA256 = strings.Repeat("0", 64)
	if err := decodeFCPayload(t.Context(), path, bad, fcChunkTestSize, nil, func(int64, []byte) error { return nil }); err == nil {
		t.Fatal("file restore ignored the compressed file digest")
	}
	for _, stop := range []error{context.Canceled, unix.ENOSPC} {
		ctx, cancel := context.WithCancel(t.Context())
		calls := 0
		err := decodeFCPayload(ctx, path, p, fcChunkTestSize, nil, func(int64, []byte) error {
			calls++
			if stop == context.Canceled {
				cancel()
				return nil
			}
			return stop
		})
		cancel()
		if !errors.Is(err, stop) || calls != 1 {
			t.Fatalf("decode after %v: %d callbacks, err=%v", stop, calls, err)
		}
	}
}

func TestFCChunkStreamEmptyTailAndLongZero(t *testing.T) {
	const page, size = fcSparsePageSize, 3<<20 + 37
	for _, tc := range []string{"empty", "tail", "zero"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			base, dirty := filepath.Join(dir, "base"), filepath.Join(dir, "dirty")
			fcSparseDisk(t, base, size)
			fcSparseDisk(t, dirty, size)
			want := make([]byte, size)
			switch tc {
			case "tail":
				want[size-1] = 0xa7
				fcPut(t, dirty, size-37, want[size-37:])
			case "zero":
				fcPut(t, base, 0, bytes.Repeat([]byte{9}, size))
				fcPut(t, dirty, 0, want)
			}
			p := fcTestEncodeChunks(t, base, dirty, size)
			if tc == "empty" && (p.DataBytes != 0 || p.ExtentCount != 0 || p.CompressedBytes != 120) ||
				tc == "tail" && (p.DataBytes != 37 || p.ExtentCount != 1) ||
				tc == "zero" && (p.DataBytes != size || p.ExtentCount != 1 || p.CompressedBytes != 152) {
				t.Fatalf("wrong %s run: %+v", tc, p)
			}
			got := fcBytes(t, base)
			path := filepath.Join(dir, p.File)
			fcMust(t, decodeFCPayload(t.Context(), path, p, size, nil, func(off int64, data []byte) error {
				if off%page != 0 || len(data) > len(fcZeroChunk) {
					t.Fatalf("bad callback at %d, len=%d", off, len(data))
				}
				copy(got[off:], data)
				return nil
			}))
			if !bytes.Equal(got, want) {
				t.Fatal("wrong partial-page image")
			}
			if tc == "zero" {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				calls := 0
				err := decodeFCPayload(ctx, path, p, size, nil, func(int64, []byte) error {
					calls++
					cancel()
					return nil
				})
				if calls != 1 || !errors.Is(err, context.Canceled) {
					t.Fatalf("long zero run ignored cancellation: calls=%d err=%v", calls, err)
				}
			}
		})
	}
}

func TestFCPayloadCancellationStopsAfterFirstChunk(t *testing.T) {
	const dataSize = 8 * fcArchiveBufferSize
	for _, name := range []string{"mem.diff.zst", "snapshot.state.zst"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p, err := encodeFCPayload(dir, name, func(w io.Writer, p *fcHibernationPayload) error {
				p.DataBytes = dataSize
				if name == "mem.diff.zst" {
					p.ExtentCount = 1
					_, err := io.WriteString(w, fcDiffStreamMagic)
					fcMust(t, err)
					fcMust(t, fcWriteUint64(w, dataSize))
					fcMust(t, fcWriteUint64(w, 0))
					fcMust(t, fcWriteUint64(w, dataSize))
				}
				for range dataSize / fcArchiveBufferSize {
					_, err := w.Write(fcZeroChunk[:])
					fcMust(t, err)
				}
				if p.ExtentCount != 0 {
					fcMust(t, fcWriteUint64(w, fcDiffStreamEnd))
					fcMust(t, fcWriteUint64(w, 0))
				}
				return nil
			})
			fcMust(t, err)
			// The entire compressed payload fits in the disk read-ahead buffer.
			if p.CompressedBytes >= fcDiffIOBufferSize {
				t.Fatalf("compressed fixture exceeds read-ahead buffer: %d bytes", p.CompressedBytes)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			chunks := 0
			err = decodeFCPayload(ctx, filepath.Join(dir, name), p, dataSize, nil, func(int64, []byte) error {
				chunks++
				cancel()
				return nil
			})
			if !errors.Is(err, context.Canceled) || chunks != 1 {
				t.Fatalf("decode applied %d chunks and returned %v; want one chunk and context.Canceled", chunks, err)
			}
		})
	}
}

func TestFCHibernationRejectsMalformedStreamsAndCleansOutputs(t *testing.T) {
	dir, good := fcSmallFull(t)
	// Allow the malformed state fixtures to replace the sealed stream.
	fcMust(t, os.Chmod(filepath.Join(dir, good.StatePayload.File), 0600))
	const page = fcSparsePageSize
	size := uint64(good.MemLogicalBytes)
	one := fcTestExtent{0, page, bytes.Repeat([]byte{0x9a}, page)}
	two := fcTestExtent{page, page, one.body}
	stream := func(x ...fcTestExtent) []byte { return fcTestDiffStream(size, x...) }
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	fcMust(t, err)
	defer encoder.Close()
	for _, tc := range []struct {
		name        string
		plain       []byte
		count, data int64
	}{
		{"magic", make([]byte, 32), 0, 0},
		{"size", fcTestDiffStream(size + 1), 0, 0},
		{"overlap", stream(one, one), 2, 2 * page},
		{"out of order", stream(two, one), 2, 2 * page},
		{"unaligned offset", stream(fcTestExtent{1, page, one.body}), 1, page},
		{"unaligned length", stream(fcTestExtent{0, 7, one.body[:7]}), 1, 7},
		{"zero length", stream(fcTestExtent{}), 1, page},
		{"out of bounds", stream(fcTestExtent{size, page, one.body}), 1, page},
		{"wraparound", stream(fcTestExtent{page, ^uint64(0), nil}), 1, page},
		{"forged count", stream(one), 2, 2 * page},
		{"understated count", stream(one, two), 1, 2 * page},
		{"data budget", stream(one), 1, 1},
		{"missing terminator", stream(one)[:16+16+page], 1, page},
		{"trailing bytes", append(stream(), 7), 0, 0},
		{"expansion bomb", append(stream(), make([]byte, 2<<20)...), 0, 0},
		{"trailing frame", stream(), 0, 0},
		{"trailing skippable", stream(), 0, 0},
		{"compressed digest", stream(), 0, 0},
		{"payload digest", stream(), 0, 0},
		{"corrupt byte", stream(), 0, 0},
		{"short compressed", stream(), 0, 0},
		{"state bomb", bytes.Repeat([]byte{7}, 1<<20), 0, good.StateLogicalBytes},
		{"short state", []byte("short"), 0, good.StateLogicalBytes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := *good
			p := &m.MemPayload
			if tc.name == "state bomb" || tc.name == "short state" {
				p = &m.StatePayload
			}
			encoded := encoder.EncodeAll(tc.plain, nil)
			switch tc.name {
			case "trailing frame":
				encoded = append(encoded, encoder.EncodeAll([]byte("extra"), nil)...)
			case "trailing skippable":
				encoded = append(encoded, 0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0)
			}
			p.ExtentCount, p.DataBytes = tc.count, tc.data
			p.CompressedBytes, p.CompressedSHA256, p.PayloadSHA256 = int64(len(encoded)), digestBytes(encoded), digestBytes(tc.plain)
			switch tc.name {
			case "corrupt byte":
				encoded[len(encoded)/2] ^= 0xff
			case "compressed digest":
				p.CompressedSHA256 = strings.Repeat("0", 64)
			case "payload digest":
				p.PayloadSHA256 = strings.Repeat("0", 64)
			case "short compressed":
				encoded = encoded[:len(encoded)-1]
			}
			fcMust(t, m.validate())
			path := filepath.Join(dir, p.File)
			original := fcBytes(t, path)
			defer func() { fcMust(t, os.WriteFile(path, original, 0600)) }()
			fcMust(t, os.WriteFile(path, encoded, 0600))
			out := t.TempDir()
			if err := m.materialize(t.Context(), dir, nil, fcMaterialization{memDir: out, rootfsDir: out}); err == nil {
				t.Fatal("invalid stream was accepted")
			}
			entries, err := os.ReadDir(out)
			if err != nil || len(entries) != 0 {
				t.Fatalf("failed restore left partial files: %v %v", entries, err)
			}
		})
	}
}

func TestFCDiffRejectsBadHeaderBeforeReadingData(t *testing.T) {
	for _, x := range []fcTestExtent{{1, 4096, nil}, {0, 5, nil}, {8192, 4096, nil}, {4096, ^uint64(0), nil}, {0, 8192, nil}} {
		x.body = []byte("unconsumed")
		r := bytes.NewReader(fcTestDiffStream(8192, x))
		err := readFCExtentStream(t.Context(), r, fcHibernationPayload{ExtentCount: 1, DataBytes: 4096}, 8192, func(int64, []byte) error {
			t.Fatal("invalid extent was applied")
			return nil
		})
		if err == nil || r.Len() != len(x.body)+16 {
			t.Fatalf("invalid header consumed data: %+v, remaining=%d", x, r.Len())
		}
	}
}

// The fake VMM has a real, disposable process identity for the ledger. It
// models KVM's dirty log, notably clearing it on either kind of snapshot.
type fcCycleDriver struct {
	fcAbsentDriver
	process              *exec.Cmd
	stdin                io.WriteCloser
	run                  fcRun
	slot                 int
	airGapped            bool
	input                fcSnapshot
	state, lastType      string
	ephemeral            bool
	ram                  []byte
	dirty                map[int]bool
	aliveErr, restoreErr error
	killErr              error
}

func (d *fcCycleDriver) Restore(_ context.Context, _ string, s fcSnapshot, _ string, network fcNetwork, _ RuntimeCPUPlacement) (fcRun, error) {
	d.slot, d.airGapped = network.Index, network.Vsock
	if d.restoreErr != nil {
		return fcRun{}, d.restoreErr
	}
	mem, err := os.ReadFile(s.Mem)
	if err != nil {
		return fcRun{}, err
	}
	if _, err = os.ReadFile(s.State); err != nil {
		return fcRun{}, err
	}
	d.input, d.ram, d.dirty = s, mem, map[int]bool{}
	return d.start()
}

func (d *fcCycleDriver) start() (fcRun, error) {
	cmd := exec.Command("cat")
	var err error
	d.stdin, err = cmd.StdinPipe()
	if err != nil {
		return fcRun{}, err
	}
	if err = cmd.Start(); err != nil {
		return fcRun{}, err
	}
	d.process, d.state = cmd, "Running"
	c, err := readProcessCounters(uint32(cmd.Process.Pid))
	d.run = fcRun{PID: cmd.Process.Pid, StartTicks: c.start}
	return d.run, err
}

func (d *fcCycleDriver) Status(ctx context.Context, _ string) (firecracker.Status, error) {
	if d.process == nil {
		return firecracker.Status{}, ctx.Err()
	}
	return firecracker.Status{Run: firecracker.RunIdentity(d.run), Alive: true, Slot: d.slot, AirGapped: d.airGapped}, d.aliveErr
}

func (d *fcCycleDriver) Alive(string) (fcRun, bool, error) {
	return d.run, d.process != nil, d.aliveErr
}
func (d *fcCycleDriver) Kill(context.Context, string) error {
	if d.killErr != nil {
		return d.killErr
	}
	if d.process == nil {
		return nil
	}
	err := errors.Join(d.stdin.Close(), d.process.Wait())
	d.process = nil
	return err
}
func (d *fcCycleDriver) State(context.Context, string) (string, error) { return d.state, nil }
func (d *fcCycleDriver) Pause(context.Context, string) error           { d.state = "Paused"; return nil }
func (d *fcCycleDriver) Resume(context.Context, string) error          { d.state = "Running"; return nil }
func (d *fcCycleDriver) setPage(n int, value byte) {
	copy(d.ram[n*fcSparsePageSize:], bytes.Repeat([]byte{value}, fcSparsePageSize))
	d.dirty[n] = true
}
func (d *fcCycleDriver) CreateEphemeralDiffSnapshot(_ context.Context, _, dir string) error {
	return d.snapshot(dir, "Diff", true)
}
func (d *fcCycleDriver) CreateEphemeralSnapshot(_ context.Context, _, dir string) error {
	return d.snapshot(dir, "Full", true)
}
func (d *fcCycleDriver) CreateSnapshot(_ context.Context, _, dir string) error {
	return d.snapshot(dir, "Full", false)
}
func (d *fcCycleDriver) snapshot(dir, kind string, ephemeral bool) error {
	if d.state != "Paused" {
		return errors.New("capture of running VM")
	}
	d.lastType, d.ephemeral = kind, ephemeral
	file, err := os.Create(filepath.Join(dir, "snapshot.mem"))
	if err != nil {
		return err
	}
	defer file.Close()
	if err = file.Truncate(int64(len(d.ram))); err != nil {
		return err
	}
	for off := 0; off < len(d.ram); off += fcSparsePageSize {
		if kind == "Full" || d.dirty[off/fcSparsePageSize] {
			if _, err = file.WriteAt(d.ram[off:off+fcSparsePageSize], int64(off)); err != nil {
				return err
			}
		}
	}
	clear(d.dirty)
	return os.WriteFile(filepath.Join(dir, "snapshot.state"), []byte("captured state"), 0644)
}

func fcCycleFixture(t *testing.T) (*Firecracker, *fcCycleDriver, core.Instance) {
	t.Helper()
	return fcCycleFixtureWithRAM(t, 16*fcSparsePageSize)
}

func fcCycleFixtureWithRAM(t *testing.T, size int64) (*Firecracker, *fcCycleDriver, core.Instance) {
	t.Helper()
	c, m := fcTemplateFixture(t, 4)
	makeExt4File(t, filepath.Join(c.TemplateDir, "rootfs.ext4"), 4<<20, 512)
	fcSparseDisk(t, filepath.Join(c.TemplateDir, "snapshot.mem"), size)
	m, err := m.Measure(c.TemplateDir)
	fcMust(t, err)
	writeFCTemplateManifest(t, c.TemplateDir, m)
	manifest, cache, err := loadFCTemplate(c)
	fcMust(t, err)
	policy, err := egress.Resolve(egress.Ceiling{Version: 1, Mode: egress.Deny}, egress.Request{})
	fcMust(t, err)
	bin := t.TempDir()
	fcStartupNetwork(t, bin, policy)
	c.Helper, c.Firecracker, c.OperationTimeoutSeconds = filepath.Join(bin, "helper"), "/pinned/native", 10
	resources, _ := openDiskNumeric(t, filepath.Join(t.TempDir(), "resources"), testDiskConfig(c.Home), testDiskFrame(), Guaranteed)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	fcMust(t, err)
	t.Cleanup(func() { listener.Close() })
	i := core.Instance{ID: "cycle", StorageMode: "none", TemplateID: "base", AccessToken: strings.Repeat("a", 64), CPUCount: c.CPUCount, MemoryMB: c.MemoryMB, DiskSizeMB: c.DiskSizeMB, Egress: policy,
		Ports: []core.PortMapping{{GuestPort: core.EnvdPort, HostPort: listener.Addr().(*net.TCPAddr).Port}}, CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Owner: core.ExecutionOwner{NodeID: "node-one", Incarnation: "incarnation-one", Generation: 1}}
	d := &fcCycleDriver{}
	t.Cleanup(func() { fcMust(t, d.Kill(context.Background(), i.ID)) })
	w := &Worker{config: c, resources: resources}
	token := i.AccessToken
	var syncedRun fcRun
	var syncedToken string
	w.client = &http.Client{Transport: suspensionTransport(func(r *http.Request) (*http.Response, error) {
		code, body, header := http.StatusNoContent, "", http.Header{}
		switch r.URL.Path {
		case "/init":
			header.Set("X-Envd-Process-Env-Mode", "explicit-v1")
			syncedRun, syncedToken = d.run, token
		case "/health":
		case "/bootstrap/runtime-sync-v1":
			if r.Header.Get("X-Access-Token") != token {
				code = http.StatusUnauthorized
				break
			}
			checkRuntimeSyncRequest(t, r, token != syncedToken)
			syncedRun, syncedToken = d.run, token
		case "/unfreeze":
			if syncedRun != d.run || syncedToken != token {
				t.Fatal("workload thawed before syncing the active guest runtime")
			}
		case "/files":
			code = 200
			if r.Header.Get("X-Access-Token") != token {
				code = 401
			}
		case "/identity/rotate":
			if r.Header.Get("X-Access-Token") != token {
				code = 401
			} else {
				var request struct{ AccessToken string }
				fcMust(t, json.NewDecoder(r.Body).Decode(&request))
				token = request.AccessToken
			}
		case "/process.Process/Start":
			return guestProcessResponse(0), nil
		case "/freeze":
			code, body = 200, `{"frozen":2,"failed":0,"notFrozen":0,"unobservable":0,"requested":2,"mode":"legacy"}`
		default:
			t.Fatalf("unexpected guest request %s", r.URL.Path)
		}
		return &http.Response{StatusCode: code, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	f := &Firecracker{w: w, driver: d, validatedTemplate: manifest, template: cache}
	_, err = f.Provision(t.Context(), i, core.Storage{})
	fcMust(t, err)
	return f, d, i
}

func fcCycleSnapshot(i core.Instance, id string) core.Snapshot {
	return core.Snapshot{ID: id, SourceID: i.ID, EngineRef: "platform-" + id + ":capture", Owner: i.Owner, StorageMode: i.StorageMode, AccessToken: i.AccessToken, Egress: i.Egress}
}

func fcHibernate(t *testing.T, f *Firecracker, i core.Instance, id string) (core.Snapshot, SuspensionIntent) {
	t.Helper()
	pause := SuspensionIntent{Origin: "ready", OperationKey: "pause-" + id, FreezeKey: "pause-" + id}
	fcMust(t, f.PauseResident(t.Context(), i, pause))
	s := fcCycleSnapshot(i, id)
	ref, err := f.CaptureSuspended(t.Context(), i, id, SuspensionIntent{Origin: "paused", OperationKey: "capture-" + id, FreezeKey: pause.FreezeKey})
	fcMust(t, err)
	if ref != s.EngineRef {
		t.Fatalf("wrong capture reference %s", ref)
	}
	fcMust(t, f.ProveSnapshot(t.Context(), s))
	fcMust(t, f.Remove(t.Context(), i))
	fcMust(t, f.ProveInstanceAbsent(t.Context(), i.ID))
	return s, SuspensionIntent{Origin: "hibernated", OperationKey: "restore-" + id, FreezeKey: pause.FreezeKey}
}

func fcAssertBacking(t *testing.T, f *Firecracker, i core.Instance, active, backing string, expected bool) {
	t.Helper()
	got, err := f.BackingStillReferenced(t.Context(), i.ID, active, backing)
	if err != nil || got != expected {
		t.Fatalf("active=%s backing=%s: got %t, %v; want %t", active, backing, got, err, expected)
	}
}

func TestFCCompactHibernationLifecycle(t *testing.T) {
	f, d, i := fcCycleFixture(t)
	ctx := t.Context()
	origin, err := f.readVMOrigin(i.ID)
	fcMust(t, err)
	if !origin.DetachedBacking || origin.BaseSnapshotID != filepath.Base(f.template) || origin.BaseMemSHA256 != f.validatedTemplate.SnapshotMemSHA256 {
		t.Fatalf("wrong template origin: %+v", origin)
	}
	info, err := os.Stat(filepath.Join(f.vmDir(i.ID), "origin.json"))
	fcMust(t, err)
	if info.Mode().Perm() != 0600 {
		t.Fatal("VM origin is not private")
	}
	d.setPage(0, 0)
	d.setPage(2, 0x35)
	wantMem := bytes.Clone(d.ram)
	disk := filepath.Join(f.vmDir(i.ID), "rootfs.ext4")
	fcPut(t, disk, 3<<20, []byte("guest disk mutation"))
	wantRoot := fcBytes(t, disk)
	s, resume := fcHibernate(t, f, i, "first")
	dir := filepath.Join(f.Config().Home, "snapshots", s.ID)
	m, err := readFCHibernation(dir)
	fcMust(t, err)
	if d.lastType != "Diff" || !d.ephemeral || m.Mode != "diff" || m.RootfsInodes == 0 {
		t.Fatalf("unexpected capture: %s ephemeral=%t %+v", d.lastType, d.ephemeral, m)
	}
	for _, name := range fcCheckpointFiles {
		if _, err = os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("raw %s staging retained", name)
		}
	}
	actual := fcSnapshotActualBytes(dir)
	reserved, err := fcHibernationCacheBytes(i.DiskSizeMB, i.MemoryMB)
	fcMust(t, err)
	if status := f.w.resources.Status(); actual < 1 || actual >= reserved/5 || status.CommittedCacheBytes != actual || fcNonSharedSnapshotBytes(dir) != actual {
		t.Fatalf("compact quota was not settled: actual=%d worst=%d ledger=%d", actual, reserved, status.CommittedCacheBytes)
	}
	var n, allocated, inodes int64
	fcMust(t, f.w.resources.db.QueryRow("SELECT bytes, allocated_bytes, allocated_inodes FROM disk_cache WHERE key=?", "snapshot:"+s.ID).Scan(&n, &allocated, &inodes))
	if n != actual || allocated != n || inodes != 7 {
		t.Fatalf("bad disk credit: %d %d %d", n, allocated, inodes)
	}
	fcAssertBacking(t, f, i, s.ID, s.ID, true)
	fcAssertBacking(t, f, i, s.ID, m.BaseSnapshotID, true)
	fcAssertBacking(t, f, i, s.ID, "irrelevant", false)
	evidence, archive := fcExport(t, f, s)
	entries, err := os.ReadDir(filepath.Dir(archive))
	fcMust(t, err)
	if len(entries) != 1 || entries[0].Name() != "archive" {
		t.Fatalf("export retained private staging: %v", entries)
	}
	extracted := t.TempDir()
	_, graph, err := fcReadArchive(ctx, openArchive(t, archive), evidence.Runtime, extracted)
	fcMust(t, err)
	if graph.HeadID != evidence.NativeID {
		t.Fatal("portable archive changed capture identity")
	}
	fcAssertImage(t, filepath.Join(extracted, "snapshot.mem"), wantMem, 0644)
	fcAssertImage(t, filepath.Join(extracted, "rootfs.ext4"), wantRoot, 0644)
	fcMust(t, f.RestoreSuspended(ctx, i, core.Storage{}, s, resume))
	wantBytes := SandboxDiskDemand(i.DiskSizeMB) + m.MemLogicalBytes + m.StateLogicalBytes + m.MemPayload.CompressedBytes
	if st := f.w.resources.Status(); st.CommittedDiskBytes != wantBytes || st.CommittedDiskInodes != f.w.resources.SandboxHostInodeDemand()+4 {
		t.Fatalf("file restore did not charge private memory, state and parent: %+v", st)
	}
	mat := f.materializedSnapshotDir(i.ID)
	if d.input.Mem != filepath.Join(mat, "snapshot.mem") || d.input.State != filepath.Join(mat, "snapshot.state") {
		t.Fatalf("wrong restore inputs: %+v", d.input)
	}
	fcAssertImage(t, d.input.Mem, wantMem, firecracker.RestoreInputMode)
	fcAssertImage(t, d.input.State, []byte("captured state"), firecracker.RestoreInputMode)
	fcAssertImage(t, disk, wantRoot, 0600)
	fcAssertBacking(t, f, i, "", s.ID, false)
	fcMust(t, f.RemoveSnapshot(ctx, s))
	d.setPage(2, 0x49)
	d.setPage(4, 0x61)
	wantMem = bytes.Clone(d.ram)
	s, resume = fcHibernate(t, f, i, "second")
	if d.lastType != "Diff" {
		t.Fatal("repeated hibernation fell back to Full")
	}
	fcMust(t, f.RestoreSuspended(ctx, i, core.Storage{}, s, resume))
	fcAssertImage(t, d.input.Mem, wantMem, 0644)
	fcAssertBacking(t, f, i, s.ID, "first", false)
	fcAssertBacking(t, f, i, s.ID, m.BaseSnapshotID, true)
	originPath := filepath.Join(f.vmDir(i.ID), "origin.json")
	fcMust(t, os.Remove(originPath))
	fcAssertBacking(t, f, i, "", s.ID, true)
	fcMust(t, os.WriteFile(originPath, []byte("{"), 0600))
	fcAssertBacking(t, f, i, "", s.ID, true)
	d.aliveErr = errors.New("status unavailable")
	if held, err := f.BackingStillReferenced(ctx, i.ID, "", s.ID); !held || !errors.Is(err, d.aliveErr) {
		t.Fatal("lost status did not retain backing")
	}
	d.aliveErr = nil
	fcMust(t, f.Remove(ctx, i))
	fcAssertBacking(t, f, i, "", s.ID, false)
	fcMust(t, os.Mkdir(mat, 0700))
	if f.ProveInstanceAbsent(ctx, i.ID) == nil {
		t.Fatal("ignored materialization residue")
	}
	fcMust(t, os.WriteFile(filepath.Join(f.Config().Home, "snapshots", s.ID, fcHibernationMetaName), []byte("{"), 0600))
	if held, err := f.BackingStillReferenced(ctx, i.ID, s.ID, "first"); !held || err == nil {
		t.Fatal("corrupt active metadata did not retain backing")
	}
}

func TestFCCompactRestoreRejectsTamperingBeforeNativeStart(t *testing.T) {
	f, d, i := fcCycleFixture(t)
	d.setPage(4, 0xa1)
	s, resume := fcHibernate(t, f, i, "verify")
	dir := filepath.Join(f.Config().Home, "snapshots", s.ID)
	mat := f.materializedSnapshotDir(i.ID)
	meta, err := readFCHibernation(dir)
	fcMust(t, err)
	for _, tc := range []struct{ name, file string }{
		{"flipped RAM", "snapshot.mem"}, {"flipped disk", "rootfs.ext4"}, {"short base", "snapshot.mem"}, {"missing base", "rootfs.ext4"}, {"symlink", "snapshot.mem"},
		{"wrong digest", ""}, {"wrong disk geometry", ""}, {"too many inodes", ""}, {"preexisting materialization", ""}, {"payload length", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, fcHibernationMetaName)
			if tc.file != "" {
				path = filepath.Join(f.template, tc.file)
			}
			if tc.name == "payload length" {
				path = filepath.Join(dir, meta.MemPayload.File)
				fcMust(t, os.Chmod(path, 0600))
			}
			original := fcBytes(t, path)
			defer func() {
				if tc.name == "symlink" {
					fcMust(t, os.Remove(path))
				}
				fcMust(t, os.WriteFile(path, original, 0644))
			}()
			m := *meta
			switch tc.name {
			case "flipped RAM", "flipped disk":
				fcPut(t, path, 0, []byte{original[0] ^ 1})
			case "missing base":
				fcMust(t, os.Remove(path))
			case "short base", "payload length":
				fcMust(t, os.Truncate(path, int64(len(original)-1)))
			case "symlink":
				target := filepath.Join(t.TempDir(), "other")
				fcMust(t, os.Rename(path, target))
				fcMust(t, os.Symlink(target, path))
			case "preexisting materialization":
				fcMust(t, os.Mkdir(mat, 0700))
				defer os.Remove(mat)
			default:
				switch tc.name {
				case "wrong digest":
					m.BaseMemSHA256 = strings.Repeat("0", 64)
				case "wrong disk geometry":
					m.RootfsLogicalBytes++
					m.BaseRootfsBytes++
				case "too many inodes":
					m.RootfsInodes = 1 << 20
				}
				encoded, err := json.Marshal(m)
				fcMust(t, err)
				fcMust(t, os.WriteFile(path, encoded, 0600))
			}
			fork := i
			fork.AccessToken = strings.Repeat("b", 64)
			_, err := f.Restore(t.Context(), fork, core.Storage{}, s)
			var failure *StartupError
			if !errors.As(err, &failure) || failure.NativeStarted() || !failure.CleanupComplete() || f.w.resources.Status().CommittedMemoryBytes != 0 {
				t.Fatalf("invalid restore not refused pre-native: %v", err)
			}
			for _, path := range []string{f.vmDir(i.ID), f.netPath(i.ID), filepath.Join(mat, "snapshot.mem"), filepath.Join(mat, "snapshot.state")} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatalf("created %s before verification", path)
				}
			}
			if tc.name == "payload length" || tc.name == "wrong disk geometry" {
				if _, _, err := f.fcCaptureEvidenceFor(i.ID, i.TemplateID, s.ID, nil); err == nil {
					t.Fatal("proved changed compact evidence")
				}
			}
		})
	}
	d.restoreErr = errors.New("VMM restore rejected")
	if err := f.RestoreSuspended(t.Context(), i, core.Storage{}, s, resume); !errors.Is(err, d.restoreErr) {
		t.Fatalf("failed restore did not reach driver: %v", err)
	}
	fcMust(t, f.ProveInstanceAbsent(t.Context(), i.ID))
}

func TestFCHibernationRefusesRetiredHooksAndPreservesWitness(t *testing.T) {
	ctx := t.Context()
	f, d, i := fcCycleFixture(t)
	pause := SuspensionIntent{Origin: "ready", OperationKey: "pause", FreezeKey: "pause"}
	fcMust(t, f.PauseResidentPortable(ctx, i, pause))
	snap := fcCycleSnapshot(i, "legacy-hooks")
	ref, err := f.CaptureSuspended(ctx, i, snap.ID, SuspensionIntent{Origin: "paused", OperationKey: "capture", FreezeKey: pause.FreezeKey})
	fcMust(t, err)
	snap.EngineRef = ref
	fcMust(t, f.Remove(ctx, i))
	fcAddRetiredCheckpointHooks(t, f, snap.ID)
	witness := f.w.suspensionPath(i)
	before := fcBytes(t, witness)
	d.restoreErr = errors.New("unexpected wake launch")

	intent := SuspensionIntent{Origin: "hibernated", OperationKey: "wake", FreezeKey: pause.FreezeKey}
	// After the fake VMM has stopped, use the real fixture file for pin checks.
	f.w.config.Firecracker = filepath.Join(f.Config().TemplateDir, "firecracker")
	evidence, err := f.ProveSuspendedCheckpoint(ctx, i, snap, intent)
	fcMust(t, err)
	for _, kind := range []string{"local", "portable"} {
		t.Run(kind, func(t *testing.T) {
			var err error
			if kind == "local" {
				err = f.RestoreSuspended(ctx, i, core.Storage{}, snap, intent)
			} else {
				err = f.RestoreSuspendedCheckpoint(ctx, i, core.Storage{}, snap, evidence.Runtime, intent)
			}
			fcAssertRetiredCheckpointHooksRefused(t, err)
			if !bytes.Equal(fcBytes(t, witness), before) {
				t.Fatalf("refused %s wake changed the durable hibernation witness", kind)
			}
			fcMust(t, f.ProveInstanceAbsent(ctx, i.ID))
		})
	}
}

func TestFCFullCaptureAfterLiveBitmapResetAndBaseEviction(t *testing.T) {
	for _, evicted := range []bool{false, true} {
		t.Run(fmt.Sprint("evicted=", evicted), func(t *testing.T) {
			f, d, i := fcCycleFixture(t)
			d.setPage(0, 0)
			d.setPage(3, 0x34)
			if evicted {
				fcMust(t, os.Rename(f.template, f.template+".offline"))
			} else {
				_, err := f.Capture(t.Context(), i, "live")
				fcMust(t, err)
				if d.ephemeral {
					t.Fatal("live capture used ephemeral adoption")
				}
				o, err := f.readVMOrigin(i.ID)
				fcMust(t, err)
				if !o.DirtyBitmapReset {
					t.Fatal("live snapshot did not invalidate dirty log")
				}
			}
			d.setPage(5, 0x55)
			want := bytes.Clone(d.ram)
			s, resume := fcHibernate(t, f, i, "saved")
			m, err := readFCHibernation(filepath.Join(f.Config().Home, "snapshots", s.ID))
			fcMust(t, err)
			if d.lastType != "Full" || !d.ephemeral || (m.Mode == "full") != evicted {
				t.Fatalf("wrong fallback: API=%s ephemeral=%t mode=%s", d.lastType, d.ephemeral, m.Mode)
			}
			if evicted {
				fcMust(t, os.Rename(f.template+".offline", f.template))
			}
			fcMust(t, f.RestoreSuspended(t.Context(), i, core.Storage{}, s, resume))
			fcAssertImage(t, d.input.Mem, want, 0644)
			if evicted {
				o, err := f.readVMOrigin(i.ID)
				fcMust(t, err)
				if !o.DetachedBacking || o.ParentFullMemPath != d.input.Mem || o.BaseSnapshotID != filepath.Base(f.template) {
					t.Fatalf("cannot rebase restored Full: %+v", o)
				}
				again, _ := fcHibernate(t, f, i, "rebased")
				next, err := readFCHibernation(filepath.Join(f.Config().Home, "snapshots", again.ID))
				fcMust(t, err)
				if d.lastType != "Full" || next.Mode != "diff" {
					t.Fatal("standalone Full was not rebased against the recovered template")
				}
			}
		})
	}
}

func TestFCLegacyHibernationRestoreAndBacking(t *testing.T) {
	f, d, i := fcCycleFixture(t)
	d.setPage(3, 0x51)
	ctx := t.Context()
	s := fcCycleSnapshot(i, "legacy")
	_, err := f.Capture(ctx, i, s.ID)
	fcMust(t, err)
	fcMust(t, f.ProveSnapshot(ctx, s))
	_, _, err = f.fcCaptureEvidenceFor(i.ID, i.TemplateID, s.ID, nil)
	fcMust(t, err)
	// Model the v0.1 worker's witness for this uncompressed Full.
	pause := SuspensionIntent{Origin: "ready", OperationKey: "pause", FreezeKey: "pause"}
	fcMust(t, f.PauseResident(ctx, i, pause))
	w, err := f.w.readSuspension(i)
	fcMust(t, err)
	w.Phase, w.SnapshotID = "captured", s.ID
	fcMust(t, f.w.writeSuspension(i, w))
	fcMust(t, f.Remove(ctx, i))
	fcMust(t, f.RestoreSuspended(ctx, i, core.Storage{}, s, SuspensionIntent{Origin: "hibernated", OperationKey: "resume", FreezeKey: pause.FreezeKey}))
	input := filepath.Join(f.Config().Home, "snapshots", s.ID, "snapshot.mem")
	if d.input.Mem != input || d.ram[3*fcSparsePageSize] != 0x51 {
		t.Fatal("legacy restore lost original memory")
	}
	o, err := f.readVMOrigin(i.ID)
	fcMust(t, err)
	if o.DetachedBacking || o.ParentFullMemPath != input || o.SourceSnapshotID != s.ID {
		t.Fatalf("wrong legacy origin: %+v", o)
	}
	fcAssertBacking(t, f, i, "", s.ID, true)
	fcAssertBacking(t, f, i, "", "unrelated", false)
	fcMust(t, f.Remove(ctx, i))
	fcAssertBacking(t, f, i, "", s.ID, false)
	fork := i
	fork.ID, fork.AccessToken = "fork", strings.Repeat("b", 64)
	_, err = f.Restore(ctx, fork, core.Storage{}, s)
	fcMust(t, err)
	if d.input.Mem != input || d.input.State != filepath.Join(filepath.Dir(input), "snapshot.state") {
		t.Fatal("legacy fork no longer uses raw capture inputs")
	}
	fcAssertBacking(t, f, fork, "", s.ID, true)
}

func TestFCHibernationCoarseSparseFallbackPreservesRAM(t *testing.T) {
	f, d, i := fcCycleFixture(t)
	f.sparse4KProbe = func(string) bool { return false }
	// Cycle 1: dirty a page and clear a non-zero base page.
	d.setPage(0, 0x00)
	d.setPage(2, 0x7a)
	want1 := bytes.Clone(d.ram)
	s1, resume1 := fcHibernate(t, f, i, "coarse1")
	m1, err := readFCHibernation(filepath.Join(f.Config().Home, "snapshots", s1.ID))
	fcMust(t, err)
	if d.lastType != "Full" || m1.Mode != fcHibernationModeDiff {
		t.Fatalf("coarse sparse FS should capture Full and encode diff against base: api=%s mode=%s", d.lastType, m1.Mode)
	}
	fcMust(t, f.RestoreSuspended(t.Context(), i, core.Storage{}, s1, resume1))
	fcAssertImage(t, d.input.Mem, want1, 0644)

	// Cycle 2: mutate another page and verify untouched base pages survive intact.
	d.setPage(4, 0x9b)
	want2 := bytes.Clone(d.ram)
	s2, resume2 := fcHibernate(t, f, i, "coarse2")
	m2, err := readFCHibernation(filepath.Join(f.Config().Home, "snapshots", s2.ID))
	fcMust(t, err)
	if d.lastType != "Full" || m2.Mode != fcHibernationModeDiff {
		t.Fatalf("cycle 2 coarse sparse FS should capture Full and encode diff: api=%s mode=%s", d.lastType, m2.Mode)
	}
	fcMust(t, f.RestoreSuspended(t.Context(), i, core.Storage{}, s2, resume2))
	fcAssertImage(t, d.input.Mem, want2, 0644)
}

func TestFCProveSnapshotRejectsSameLengthCorruption(t *testing.T) {
	f, d, i := fcCycleFixture(t)
	d.setPage(2, 0x42)
	s, _ := fcHibernate(t, f, i, "corrupt")
	ctx := t.Context()
	fcMust(t, f.ProveSnapshot(ctx, s))
	snapDir := filepath.Join(f.Config().Home, "snapshots", s.ID)
	for _, name := range []string{"mem.diff.zst", "rootfs.diff.zst", "snapshot.state.zst"} {
		fcMust(t, os.Chmod(filepath.Join(snapDir, name), 0600))
	}
	flipByte := func(t *testing.T, path string) func() {
		t.Helper()
		raw, err := os.ReadFile(path)
		fcMust(t, err)
		orig := bytes.Clone(raw)
		raw[len(raw)/2] ^= 0xff
		fcMust(t, os.WriteFile(path, raw, 0644))
		return func() { fcMust(t, os.WriteFile(path, orig, 0644)) }
	}
	for name, path := range map[string]string{
		"mem-payload":    filepath.Join(snapDir, "mem.diff.zst"),
		"rootfs-payload": filepath.Join(snapDir, "rootfs.diff.zst"),
		"state-payload":  filepath.Join(snapDir, "snapshot.state.zst"),
		"base-mem":       filepath.Join(f.template, "snapshot.mem"),
		"base-rootfs":    filepath.Join(f.template, "rootfs.ext4"),
	} {
		t.Run(name, func(t *testing.T) {
			restore := flipByte(t, path)
			defer restore()
			if err := f.ProveSnapshot(ctx, s); err == nil {
				t.Fatalf("ProveSnapshot accepted same-length corruption in %s", name)
			}
		})
	}
	fcMust(t, f.ProveSnapshot(ctx, s))
}

func TestFCLocalOnlyBackingAndCacheAbsenceConfirm(t *testing.T) {
	f, d, i := fcCycleFixture(t)
	d.setPage(1, 0x66)
	ctx := t.Context()
	s := fcCycleSnapshot(i, "localonly")
	_, err := f.Capture(ctx, i, s.ID)
	fcMust(t, err)
	// Simulate local-only Firecracker node with no validatedTemplate configured.
	f.validatedTemplate = fctemplate.Manifest{}
	member, err := f.InspectSuspensionBacking(ctx, i, s)
	fcMust(t, err)
	fcMust(t, f.ProveSuspensionBackingSubset(ctx, s, member))

	// Legacy v0.1 raw directory without descriptor.json also works locally.
	snapDir := filepath.Join(f.Config().Home, "snapshots", s.ID)
	fcMust(t, os.Remove(filepath.Join(snapDir, fcDescriptorName)))
	legacyMember, err := f.InspectSuspensionBacking(ctx, i, s)
	fcMust(t, err)
	fcMust(t, f.ProveSuspensionBackingSubset(ctx, s, legacyMember))

	// Simulate crash between RemoveAll and ConfirmCacheAbsent: dir is gone,
	// disk_cache reservation remains until ConfirmSnapshotCacheAbsent runs.
	fcMust(t, os.RemoveAll(snapDir))
	if f.w.resources.Status().CommittedCacheBytes == 0 {
		t.Fatal("expected disk_cache reservation to remain before ConfirmSnapshotCacheAbsent")
	}
	fcMust(t, f.ConfirmSnapshotCacheAbsent(ctx, s.ID))
	if st := f.w.resources.Status(); st.CommittedCacheBytes != 0 {
		t.Fatalf("ConfirmSnapshotCacheAbsent did not clear reservation: %+v", st)
	}
}
