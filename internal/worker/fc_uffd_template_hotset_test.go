//go:build linux

package worker

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// Chtimes sets mtime but also advances ctime. Use the actual inode's cutoff.
func fcTemplateSettledAt(t *testing.T, path string) time.Time {
	t.Helper()
	var st unix.Stat_t
	fcMust(t, unix.Stat(path, &st))
	mtime := time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
	ctime := time.Unix(st.Ctim.Sec, st.Ctim.Nsec)
	if mtime.After(ctime) {
		return mtime.Add(fcDigestCacheMinAge)
	}
	return ctime.Add(fcDigestCacheMinAge)
}

func fcLearnTemplate(t *testing.T, c *fcTemplateHotCache, path string, offsets ...int64) {
	t.Helper()
	b, err := c.openAt(path, fcTemplateSettledAt(t, path))
	fcMust(t, err)
	defer c.wg.Wait()
	defer func() { fcMust(t, b.Close()) }()
	buf := make([]byte, fcSparsePageSize)
	for _, off := range offsets {
		if ok, err := b.(firecracker.UFFDFastBacking).TryReadAt(buf, off); ok || err != nil {
			t.Fatalf("cold template fault at %d ran on the poller: %t, %v", off, ok, err)
		}
		fcMust(t, b.ReadAt(buf, off))
	}
}

func fcOpenHotTemplate(t *testing.T, c *fcTemplateHotCache, path string) *firecracker.HotSetUFFDBacking {
	t.Helper()
	b, err := c.openAt(path, fcTemplateSettledAt(t, path))
	fcMust(t, err)
	hot, ok := b.(*firecracker.HotSetUFFDBacking)
	if !ok {
		b.Close()
		t.Fatalf("template not pinned: %T", b)
	}
	return hot
}

func TestFCTemplateHotSetRestore(t *testing.T) {
	t.Setenv("CELLGLEN_UFFD_HOTSET", "")
	f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir(), OperationTimeoutSeconds: 2}}}
	f.validatedTemplate.SnapshotMemBytes = fcDiffChunkSize
	d := fcUseUFFDTestDriver(t, f)
	input := fcSnapshot{Mem: filepath.Join(t.TempDir(), "snapshot.mem"), State: filepath.Join(t.TempDir(), "snapshot.state")}
	fcMust(t, os.WriteFile(input.Mem, bytes.Repeat([]byte{0x4b}, fcDiffChunkSize), 0600))
	fcMust(t, os.WriteFile(input.State, []byte("state"), 0600))
	time.Sleep(time.Until(fcTemplateSettledAt(t, input.Mem)))
	disk := filepath.Join(f.vmDir("guest"), "rootfs.ext4")
	_, err := f.restoreWithUFFD(t.Context(), "guest", input, disk, fcNetwork{TapName: "tap0"}, RuntimeCPUPlacement{}, nil, nil)
	fcMust(t, err)
	fcTriggerUFFDRead(t, d)
	fcNodeTemplateHotSets.wg.Wait()
	hot := fcOpenHotTemplate(t, &fcNodeTemplateHotSets, input.Mem)
	defer hot.Close()
	var buf [1]byte
	if ok, err := hot.TryReadAt(buf[:], 0); !ok || err != nil || buf[0] != 0x4b {
		t.Fatalf("default restore did not warm template: %t, %v, %x", ok, err, buf)
	}
}

func TestFCTemplateHotSetShared(t *testing.T) {
	t.Setenv("CELLGLEN_UFFD_HOTSET", "")
	const chunk, page = fcDiffChunkSize, fcSparsePageSize
	c := fcTemplateHotCache{maxBytes: 4 * chunk}
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	data := bytes.Repeat([]byte{0x51}, 4*chunk+page)
	data[chunk], data[4*chunk] = 0x75, 0x96
	fcMust(t, os.WriteFile(path, data, 0600))
	fcLearnTemplate(t, &c, path, chunk+page, 0, page, 4*chunk)
	a, b := fcOpenHotTemplate(t, &c, path), fcOpenHotTemplate(t, &c, path)
	if a.Hot != b.Hot {
		t.Fatal("restores did not borrow the same immutable table")
	}
	// The index and all hot reads must work with no descriptor at all.
	fcMust(t, a.Close())
	fcMust(t, b.Close())
	buf := make([]byte, 2*chunk)
	for _, backing := range []*firecracker.HotSetUFFDBacking{a, b} {
		clear(buf)
		n, zero, err := backing.PlanBatch(page, 3*chunk, page)
		if err != nil || zero || n != 2*chunk-page {
			t.Fatalf("hot prefix = %d zero=%t err=%v", n, zero, err)
		}
		if ok, err := backing.TryReadAt(buf[:n], page); !ok || err != nil || !bytes.Equal(buf[:n], data[page:2*chunk]) {
			t.Fatalf("cross-chunk RAM hit: %t, %v", ok, err)
		}
		if ok, err := backing.TryReadAt(buf[:2*page], 2*chunk-page); ok || err != nil {
			t.Fatalf("partial hit did not defer the whole read: %t, %v", ok, err)
		}
		fcMust(t, backing.ReadAt(buf[:page], 4*chunk))
		if !bytes.Equal(buf[:page], data[4*chunk:]) {
			t.Fatal("short last chunk differs")
		}
		if _, err := backing.TryReadAt(buf[:page+1], 4*chunk); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("hot read crossed EOF: %v", err)
		}
	}
	t.Setenv("CELLGLEN_UFFD_HOTSET", " off ")
	off, err := c.open(path)
	fcMust(t, err)
	defer off.Close()
	if _, ok := off.(*firecracker.SparseFileUFFDBacking); !ok {
		t.Fatalf("hot cache enabled despite operator override: %T", off)
	}
}

func TestFCTemplateHotSetStampSettlement(t *testing.T) {
	t.Setenv("CELLGLEN_UFFD_HOTSET", "")
	for _, last := range []string{"mtime", "ctime"} {
		t.Run(last, func(t *testing.T) {
			c := fcTemplateHotCache{maxBytes: fcDiffChunkSize}
			path := filepath.Join(t.TempDir(), "snapshot.mem")
			fcMust(t, os.WriteFile(path, bytes.Repeat([]byte{0x72}, fcDiffChunkSize), 0600))
			mtime := time.Now().Add(-time.Hour)
			if last == "mtime" {
				mtime = time.Now().Add(time.Hour)
			}
			fcMust(t, os.Chtimes(path, mtime, mtime))
			settled := fcTemplateSettledAt(t, path)
			checkBypass := func() {
				t.Helper()
				b, err := c.openAt(path, settled.Add(-time.Nanosecond))
				fcMust(t, err)
				defer b.Close()
				if _, ok := b.(*firecracker.SparseFileUFFDBacking); !ok {
					t.Fatalf("unsettled %s allowed cache participation: %T", last, b)
				}
			}
			checkBypass() // no learning
			fcLearnTemplate(t, &c, path, 0)
			hot := fcOpenHotTemplate(t, &c, path)
			defer hot.Close()
			var buf [1]byte
			if ok, err := hot.TryReadAt(buf[:], 0); !ok || err != nil || buf[0] != 0x72 {
				t.Fatalf("settled template miss: %t, %v, %x", ok, err, buf)
			}
			checkBypass() // no reuse, even with an exact stamp match
		})
	}
}

func TestFCTemplateHotSetIdentity(t *testing.T) {
	t.Setenv("CELLGLEN_UFFD_HOTSET", "")
	const chunk = fcDiffChunkSize
	c := fcTemplateHotCache{maxBytes: 8 * chunk}
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	write := func(path string, value byte, mtime time.Time) {
		fcMust(t, os.WriteFile(path, bytes.Repeat([]byte{value}, chunk), 0600))
		fcMust(t, os.Chtimes(path, mtime, mtime))
	}
	stamp := time.Unix(1700000000, 23)
	write(path, 1, stamp)
	fcLearnTemplate(t, &c, path, 0)
	stamp = stamp.Add(time.Second)
	write(path, 2, stamp) // same inode, new mtime
	fcLearnTemplate(t, &c, path, 0)
	old := fcOpenHotTemplate(t, &c, path)
	defer old.Close()
	write(path+".new", 3, stamp) // same size and mtime, new inode
	fcMust(t, os.Rename(path+".new", path))
	fcLearnTemplate(t, &c, path, 0)
	fresh := fcOpenHotTemplate(t, &c, path)
	defer fresh.Close()
	for b, want := range map[*firecracker.HotSetUFFDBacking]byte{old: 2, fresh: 3} {
		var buf [1]byte
		if ok, err := b.TryReadAt(buf[:], 0); !ok || err != nil || buf[0] != want {
			t.Fatalf("stale hot bytes: %t, %v, got %d want %d", ok, err, buf[0], want)
		}
	}
	// A mutation between learning and sealing must not publish mixed bytes.
	write(path, 4, stamp.Add(time.Second))
	learner, err := c.openAt(path, fcTemplateSettledAt(t, path))
	fcMust(t, err)
	fcMust(t, learner.ReadAt(make([]byte, 1), 0))
	write(path, 5, stamp.Add(2*time.Second))
	before := c.bytes
	fcMust(t, learner.Close())
	c.wg.Wait()
	if c.bytes != before {
		t.Fatal("changed image was published or its reservation leaked")
	}
}

func TestFCTemplateHotSetLRU(t *testing.T) {
	t.Setenv("CELLGLEN_UFFD_HOTSET", "")
	const chunk = fcDiffChunkSize
	c := fcTemplateHotCache{maxBytes: 2 * chunk}
	file := func(value byte) string {
		path := filepath.Join(t.TempDir(), "snapshot.mem")
		fcMust(t, os.WriteFile(path, bytes.Repeat([]byte{value}, 3*chunk), 0600))
		return path
	}
	a, b, d := file(1), file(2), file(3)
	fcLearnTemplate(t, &c, a, 0)
	fcLearnTemplate(t, &c, b, 0)
	second := fcOpenHotTemplate(t, &c, b)
	defer second.Close()
	first := fcOpenHotTemplate(t, &c, a) // touch A so B is the victim
	defer first.Close()
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			var buf [32]byte
			for range 512 {
				if ok, err := second.TryReadAt(buf[:], 0); err != nil || ok && buf[0] != 2 {
					t.Errorf("racing copy returned wrong bytes: %t, %v, %d", ok, err, buf[0])
					return
				}
			}
		})
	}
	fcLearnTemplate(t, &c, d, 0)
	readers.Wait()
	var buf [1]byte
	if ok, err := second.TryReadAt(buf[:], 0); ok || err != nil {
		t.Fatalf("evicted bytes still pinned by active VM: %t, %v", ok, err)
	}
	fcMust(t, second.ReadAt(buf[:], 0))
	if buf[0] != 2 || c.bytes > c.maxBytes {
		t.Fatalf("cold fallback byte=%d, cache=%d", buf[0], c.bytes)
	}
	if ok, err := first.TryReadAt(buf[:], 0); !ok || err != nil || buf[0] != 1 {
		t.Fatal("wrong LRU victim")
	}
	// The first two distinct demands win when one template exceeds the node.
	path := file(4)
	fcLearnTemplate(t, &c, path, 2*chunk, 2*chunk, chunk, 0)
	limited := fcOpenHotTemplate(t, &c, path)
	defer limited.Close()
	for i := range 3 {
		if ok, err := limited.TryReadAt(buf[:], int64(i*chunk)); err != nil || ok != (i != 0) {
			t.Fatalf("wrong bounded priority at %d: %t, %v", i, ok, err)
		}
	}
}

func TestFCTemplateHotSetLiveWake(t *testing.T) {
	t.Setenv("CELLGLEN_UFFD_HOTSET", "")
	const chunk = fcDiffChunkSize
	c := fcTemplateHotCache{maxBytes: 5 * chunk}
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	data := make([]byte, 5*chunk)
	for i := range 5 {
		data[i*chunk] = byte(i + 1)
	}
	fcMust(t, os.WriteFile(path, data, 0600))
	b, err := c.openAt(path, fcTemplateSettledAt(t, path))
	fcMust(t, err)
	f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir()}}}
	h, _, err := f.startUFFD("guest", b)
	fcMust(t, err)
	peer := fcUFFDPair(t, h, b.Size())
	defer unix.Close(peer)
	defer f.closeUFFD("guest")

	want := []uint64{3, 0, 2, 1}
	var buf [1]byte
	for _, idx := range want {
		fcMust(t, b.ReadAt(buf[:], int64(idx)*chunk))
	}
	f.sealTemplateHotSet("guest")
	c.wg.Wait()
	if f.uffdHandler("guest") != h || !h.ActiveFor(firecracker.RunIdentity{}) {
		t.Fatal("sealing retired the live handler")
	}
	hot := fcOpenHotTemplate(t, &c, path)
	defer hot.Close()
	for _, idx := range want {
		off := int64(idx) * chunk
		if ok, err := hot.TryReadAt(buf[:], off); !ok || err != nil || buf[0] != data[off] {
			t.Fatalf("live wake chunk %d: %t, %v, %x", idx, ok, err, buf)
		}
	}
	// Later faults still work but must not change first-hibernation priority.
	fcMust(t, b.ReadAt(buf[:], 4*chunk))
	f.sealTemplateHotSet("guest")
	if got := f.sealHotChunkHint("guest"); !slices.Equal(got, want) {
		t.Fatalf("first hibernation order %v, want %v", got, want)
	}
}

func TestFCTemplateHotSetFullWake(t *testing.T) {
	t.Setenv("CELLGLEN_UFFD_HOTSET", "")
	const chunk = fcDiffChunkSize
	c := fcTemplateHotCache{maxBytes: 32 << 20}
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	file, err := os.Create(path)
	fcMust(t, err)
	for i := range fcMaxHotChunkHints + 1 {
		_, err := file.WriteAt([]byte{0x4f}, int64(i*chunk))
		fcMust(t, err)
	}
	fcMust(t, file.Close())
	b, err := c.openAt(path, fcTemplateSettledAt(t, path))
	fcMust(t, err)
	defer b.Close()
	var buf [1]byte
	for i := range fcMaxHotChunkHints + 1 {
		fcMust(t, b.ReadAt(buf[:], int64(i*chunk)))
	}
	c.wg.Wait() // still running, not closed
	h := fcOpenHotTemplate(t, &c, path)
	defer h.Close()
	for _, idx := range []int{0, fcMaxHotChunkHints - 1, fcMaxHotChunkHints} {
		if ok, err := h.TryReadAt(buf[:], int64(idx*chunk)); err != nil || ok != (idx < fcMaxHotChunkHints) {
			t.Fatalf("wake boundary at %d: %t, %v", idx, ok, err)
		}
	}
}
