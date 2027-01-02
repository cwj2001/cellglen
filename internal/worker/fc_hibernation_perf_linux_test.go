//go:build linux

package worker

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/unix"
)

func TestFCChunkEntropyProbe(t *testing.T) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1), zstd.WithEncoderCRC(false))
	fcMust(t, err)
	defer enc.Close()
	for _, tc := range []struct {
		name         string
		size, random int
		skip, raw    bool
	}{
		{"short", 12 << 10, 12 << 10, false, true},
		{"threshold", 16 << 10, 16 << 10, true, true},
		{"entropy", fcDiffChunkSize, fcDiffChunkSize, true, true},
		{"header", fcDiffChunkSize, 4096, false, false},
		{"tail-compressible", fcDiffChunkSize, fcDiffChunkSize - 4096, false, false},
		{"middle-compressible", fcDiffChunkSize, fcDiffChunkSize, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := fcBorrowChunk(tc.size)
			clear(*buf)
			rand.NewChaCha8([32]byte{23}).Read((*buf)[:tc.random])
			if tc.name == "middle-compressible" {
				clear((*buf)[tc.size/2-4096 : tc.size/2+4096])
			}
			want := bytes.Clone(*buf)
			if fcIncompressible(enc, want) != tc.skip {
				t.Fatal("wrong full-encode decision")
			}
			job := fcChunkJob{entry: fcChunkEntry{rawLen: uint32(tc.size)}, data: buf}
			fcMust(t, fcCompressChunk(&job))
			if job.raw != nil {
				fcReleaseChunk(job.raw)
			}
			if (job.entry.kind == fcChunkKindRaw) != tc.raw || job.entry.checksum != crc32.Checksum(want, fcChunkCRC) {
				t.Fatalf("bad classification or checksum: %+v", job.entry)
			}
			fcMust(t, job.unpack())
			defer fcReleaseChunk(job.data)
			if !bytes.Equal(*job.data, want) {
				t.Fatal("chunk did not round trip")
			}
		})
	}
}

func TestFCCaptureAndParentDigestSettlement(t *testing.T) {
	f, d, i := fcCycleFixture(t)
	f.SharedChunkCache = NewSharedChunkCache(1 << 20)
	d.setPage(2, 0x47)
	snap, _ := fcHibernate(t, f, i, "sealed")
	dir := filepath.Join(f.Config().Home, "snapshots", snap.ID)
	m, err := readFCHibernation(dir)
	fcMust(t, err)
	check := func(path string, p fcHibernationPayload) {
		t.Helper()
		stamp, err := templateFileStamp(path)
		fcMust(t, err)
		fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
		fcMust(t, err)
		defer unix.Close(fd)
		_, err = unix.InotifyAddWatch(fd, path, unix.IN_ACCESS)
		fcMust(t, err)
		var events [4096]byte
		// The virtual clock predates these real files. Even a read-only
		// parent or a previously remembered digest must be read again.
		synctest.Test(t, func(t *testing.T) {
			if fcStampSettled(stamp, time.Now()) {
				t.Fatal("expected an unsettled file")
			}
			fcMust(t, fcVerifyFileSHA256(t.Context(), path, p.CompressedBytes, p.CompressedSHA256))
			if n, err := unix.Read(fd, events[:]); err != nil || n == 0 {
				t.Fatalf("unsettled digest bypassed verification for %s: %v", path, err)
			}
		})
		fcMust(t, settleTemplateStamps(t.Context(), fcTemplateArtifactStamps{stamp}))
		fcMust(t, fcVerifyFileSHA256(t.Context(), path, p.CompressedBytes, p.CompressedSHA256))
		if _, err := unix.Read(fd, events[:]); err != nil && !errors.Is(err, unix.EAGAIN) {
			t.Fatal(err)
		}
		fcMust(t, fcVerifyFileSHA256(t.Context(), path, p.CompressedBytes, p.CompressedSHA256))
		if _, err := unix.Read(fd, events[:]); !errors.Is(err, unix.EAGAIN) {
			t.Fatalf("settled digest not reused for %s: %v", path, err)
		}
	}
	for _, p := range []fcHibernationPayload{m.MemPayload, m.RootfsPayload, m.StatePayload} {
		check(filepath.Join(dir, p.File), p)
	}
	base, err := m.fcSnapshotBase.open(t.Context(), f.template)
	fcMust(t, err)
	defer base.close()
	o, err := fcOpenUFFDOverlay(t.Context(), dir, m, base)
	fcMust(t, err)
	defer o.close()
	vm := filepath.Join(t.TempDir(), "vm")
	fcMust(t, os.Mkdir(vm, 0700))
	backing, err := f.pinMemOverlay(t.Context(), vm, o)
	fcMust(t, err)
	defer backing.Close()
	b := backing.(*ChunkIndexedUFFDBacking)
	b.wg.Wait()
	flags, err := unix.FcntlInt(b.layers[0].file.Fd(), unix.F_GETFL, 0)
	fcMust(t, err)
	if flags&unix.O_ACCMODE != unix.O_RDONLY {
		t.Fatal("pager retained write access")
	}
	parent := filepath.Join(vm, fcParentMemName)
	check(parent, m.MemPayload)
	key := SharedChunkKey{CompressedSHA256: b.layers[0].digest}
	if !f.SharedChunkCache.s3.Has(key) {
		t.Fatal("no resident stream before retirement")
	}
	fcMust(t, f.RemoveSnapshot(t.Context(), snap))
	if f.SharedChunkCache.s3.Has(key) {
		t.Fatal("retired stream still resident")
	}
	fcMust(t, os.RemoveAll(vm))
	if _, err := os.Stat(vm); !os.IsNotExist(err) {
		t.Fatalf("sealed parent blocked retirement: %v", err)
	}
	buf := make([]byte, fcSparsePageSize)
	fcMust(t, b.ReadAt(buf, 2*fcSparsePageSize))
	if !bytes.Equal(buf, bytes.Repeat([]byte{0x47}, len(buf))) {
		t.Fatal("retiring snapshot invalidated pinned descriptor")
	}
}

func TestFCCaptureRejectsMutation(t *testing.T) {
	_, path, p, _ := fcTestChunkWire(t)
	in, err := openFCImage(path, os.O_RDONLY, p.CompressedBytes)
	fcMust(t, err)
	defer in.Close()
	fcMust(t, os.Link(path, path+".alias"))
	if in.verifyCachedSHA256(t.Context(), p.CompressedBytes, p.CompressedSHA256) == nil {
		t.Fatal("accepted changed link count on pinned inode")
	}
	fcPut(t, path, fcChunkHeaderSize, []byte{fcBytes(t, path)[fcChunkHeaderSize] ^ 1})
	verify := func() error { return fcVerifyFileSHA256(t.Context(), path, p.CompressedBytes, p.CompressedSHA256) }
	if verify() == nil {
		t.Fatal("accepted mutable alias")
	}
	fcMust(t, os.Chmod(path, 0400))
	if verify() == nil {
		t.Fatal("accepted read-only hard link")
	}
	fcMust(t, os.Remove(path+".alias"))
	changed := time.Unix(in.before.Mtim.Sec-1, 0)
	fcMust(t, os.Chtimes(path, changed, changed))
	if verify() == nil {
		t.Fatal("re-sealing changed bytes bypassed verification")
	}
}

func TestFCCarryRejectsCorruptFrameOnDecodedHit(t *testing.T) {
	base, path, p, want := fcTestChunkWire(t)
	cache := NewSharedChunkCache(fcChunkTestSize)
	b := fcOpenTestChunks(t, base, path, p, fcChunkTestSize, withSharedChunkCache(cache), withChunkPrefetchBudget(0))
	layer := &b.layers[0]
	e := layer.entries[1]
	buf := make([]byte, e.rawLen)
	fcMust(t, b.ReadAt(buf, e.guestOffset))
	if e.kind != fcChunkKindZstd || !bytes.Equal(buf, want[e.guestOffset:e.end()]) {
		t.Fatal("expected a valid decoded zstd chunk")
	}
	// Simulate damage after parent admission but before the packed read.
	fcPut(t, path, e.fileOffset, []byte{0})
	warm := fcChunkWarmup{cache: cache, remaining: fcChunkTestSize}
	produce := func(submit fcSubmitChunk) error {
		return warm.carry(layer, 1, true, func(job fcChunkJob) error {
			if !bytes.Equal(job.cached, buf) {
				t.Error("carry did not hit the decoded cache")
			}
			return submit(job)
		})
	}
	written := false
	err := fcProcessChunks(t.Context(), produce, fcCompressChunk, func(job *fcChunkJob) error {
		written = true
		warm.retain(job)
		return nil
	})
	if err == nil || written || len(warm.chunks) != 0 {
		t.Fatalf("corrupt frame reached successor: err=%v written=%t warmed=%d", err, written, len(warm.chunks))
	}
}

func TestFCParallelCarryInOrder(t *testing.T) {
	base, path, p, want := fcTestChunkWire(t)
	b := fcOpenTestChunks(t, base, path, p, fcChunkTestSize, withChunkPrefetchBudget(0))
	layer := &b.layers[0]
	var warm fcChunkWarmup
	const count = 24
	produce := func(submit fcSubmitChunk) error {
		for i := range count {
			if err := warm.carry(layer, i%2, true, submit); err != nil {
				return err
			}
		}
		return nil
	}
	second := make(chan struct{})
	var once sync.Once
	work := func(job *fcChunkJob) error {
		if job.entry.kind == fcChunkKindRaw && fcDiffZstdConcurrency() > 1 {
			select {
			case <-second:
			case <-time.After(3 * time.Second):
				return errors.New("carry workers serialized")
			}
		}
		if err := fcCompressChunk(job); err != nil {
			return err
		}
		if job.entry.kind == fcChunkKindZstd {
			once.Do(func() { close(second) })
		}
		return nil
	}
	var next int
	wire := fcBytes(t, path)
	consume := func(job *fcChunkJob) error {
		e := layer.entries[next%2]
		if job.entry != e || !bytes.Equal(*job.data, wire[e.fileOffset:e.fileOffset+int64(e.compLen)]) ||
			e.kind == fcChunkKindZstd && (job.raw == nil || !bytes.Equal(*job.raw, want[e.guestOffset:e.end()])) {
			return fmt.Errorf("wrong carried frame or decoded data at %d", next)
		}
		next++
		return nil
	}
	fcMust(t, fcProcessChunks(t.Context(), produce, work, consume))
	if next != count {
		t.Fatalf("delivered %d frames", next)
	}
}

func TestFCLocalDropHeadroom(t *testing.T) {
	n := new(NodeResources)
	s := capacitySnapshot{at: time.Now(), cadence: time.Minute, memoryEnvelope: memoryEnvelope{memory: 8 << 30, memoryTotal: 12 << 30}}
	s.applyLimit(4<<30, 2<<30, true)
	for _, tc := range []struct {
		name    string
		pending int64
		age     time.Duration
		high    bool
	}{
		{"threshold", 0, 0, true}, {"pending", 1, 0, false}, {"expired", 0, 4 * time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sample := s
			sample.pending, sample.at = tc.pending, s.at.Add(-tc.age)
			n.capacitySnapshot.Store(&sample)
			opts := fcLocalMemDropOptions(n.ObservePhysicalMemory(t.Context()))
			file, err := os.CreateTemp(t.TempDir(), "mem")
			fcMust(t, err)
			defer file.Close()
			w, err := NewPageCacheDropWriter(file, opts)
			fcMust(t, err)
			defer w.Finish()
			threshold, window := int64(32<<20), int64(4<<20)
			if tc.high {
				threshold, window = 256<<20, 16<<20
			}
			if w.minDropBytes != threshold || w.chunk != window {
				t.Fatalf("wrong drop policy: %+v", opts)
			}
		})
	}
	if opts := fcLocalMemDropOptions((*NodeResources)(nil).ObservePhysicalMemory(t.Context())); opts.MinDropBytes != 32<<20 {
		t.Fatalf("unknown headroom was optimistic: %+v", opts)
	}
}

func TestFCSharedStreamEvictionConcurrent(t *testing.T) {
	cache := NewSharedChunkCache(256)
	a, b := sha256.Sum256([]byte("first")), sha256.Sum256([]byte("second"))
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 128 {
				idx := uint32((i + j) % 32)
				cache.Prepopulate(a, idx, []byte{1})
				cache.Prepopulate(b, idx, []byte{2})
				cache.s3.Get(SharedChunkKey{a, idx})
				cache.EvictStream(a)
			}
		})
	}
	wg.Wait()
	if cache.Bytes() != 32 || cache.Entries() != 32 || cache.Evictions() != 0 {
		t.Fatal("stream removal broke cache accounting")
	}
	for i := range uint32(32) {
		if got, ok := cache.s3.Get(SharedChunkKey{b, i}); !ok || got[0] != 2 {
			t.Fatalf("lost unrelated chunk %d", i)
		}
	}
	c := NewS3FIFOCache[int](3)
	for i := range 5 {
		c.Add(i, []byte{byte(i)})
	}
	c.Add(0, []byte{0}) // ghost hit enters main
	c.RemoveFunc(func(i int) bool { return i < 4 })
	if len(c.ghosts) != 0 || c.main.Len() != 0 || !c.Has(4) || c.Bytes() != 1 {
		t.Fatal("retained admission history or evicted survivor")
	}
}
