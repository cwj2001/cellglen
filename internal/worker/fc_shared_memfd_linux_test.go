//go:build linux

package worker

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

type sharedMemfdDriver struct {
	*fcCycleDriver
	version string
	fail    error
	calls   int
}

func (d *sharedMemfdDriver) FirecrackerVersion(context.Context) (string, error) {
	return "Firecracker " + d.version + "\n", nil
}

func (d *sharedMemfdDriver) CreateSharedMemfdSnapshot(_ context.Context, _, dir string) ([]byte, error) {
	d.calls++
	if d.state != "Paused" {
		return nil, errors.New("captured a running VM")
	}
	if d.fail != nil {
		return nil, d.fail
	}
	bitmap := make([]byte, (len(d.ram)/fcSparsePageSize+7)/8)
	for page := range d.dirty {
		bitmap[page/8] |= 1 << (page % 8)
	}
	return bitmap, os.WriteFile(filepath.Join(dir, "snapshot.state"), []byte("captured state"), 0600)
}

// The simulated VMM retains its original memfd so writes after the handshake
// are visible to the worker only through the received SCM_RIGHTS duplicate.
type sharedMemfdRestoreDriver struct {
	*sharedMemfdDriver
	fcUFFDRunKiller
	t        *testing.T
	f        *Firecracker
	mem      *os.File
	restores int
}

func (d *sharedMemfdRestoreDriver) RestoreWithUFFD(ctx context.Context, id string, s fcSnapshot, disk string, n fcNetwork, p RuntimeCPUPlacement, sock string) (fcRun, error) {
	d.restores++
	run, err := d.Restore(ctx, id, s, disk, n, p)
	if err != nil {
		return run, err
	}
	h := d.f.uffdHandler(id)
	if h == nil || sock != h.SocketPath() {
		d.t.Fatal("restore did not supply the worker's UFFD listener")
	}
	size := int64(len(d.ram))
	var extra []int
	if s.SharedMemfd {
		d.mem, err = firecracker.CreateSealedMemfd("live-guest", size)
		fcMust(d.t, err)
		d.t.Cleanup(func() { d.mem.Close() })
		extra = []int{int(d.mem.Fd())}
	}
	peer := fcUFFDPair(d.t, h, size, extra...)
	d.t.Cleanup(func() { unix.Close(peer) })
	return run, nil
}

func TestFCSharedMemfdConfigAndEmergencyOverride(t *testing.T) {
	f := &Firecracker{
		w:      &Worker{config: Config{SharedMemfd: "on"}},
		driver: &sharedMemfdDriver{version: "v1.19.0"},
	}
	hostErr := errors.New("unsafe THP")
	f.uffd.checkSharedMemfdTHP = func() error { return hostErr }
	t.Setenv(firecracker.SharedMemfdEnv, "")
	if enabled, err := f.resolveSharedMemfdMode(t.Context()); enabled || !errors.Is(err, hostErr) {
		t.Fatalf("JSON on bypassed host qualification: %t, %v", enabled, err)
	}
	f.uffd.checkSharedMemfdTHP = func() error { return nil }
	if enabled, err := f.resolveSharedMemfdMode(t.Context()); !enabled || err != nil {
		t.Fatalf("qualified JSON on: %t, %v", enabled, err)
	}
	t.Setenv(firecracker.SharedMemfdEnv, "off")
	if enabled, err := f.resolveSharedMemfdMode(t.Context()); enabled || err != nil {
		t.Fatalf("environment off did not override JSON on: %t, %v", enabled, err)
	}
}

func TestFCDriverAdapterUsesHelperVersionAuthority(t *testing.T) {
	dir := t.TempDir()
	untrusted := filepath.Join(dir, "firecracker")
	fcMust(t, os.WriteFile(untrusted, []byte("#!/bin/sh\nprintf 'Firecracker v1.19.0\\n'\n"), 0700))
	config := filepath.Join(dir, "absent-helper-config.json")
	old := firecracker.JailConfigPath
	firecracker.JailConfigPath = config
	t.Cleanup(func() { firecracker.JailConfigPath = old })
	t.Setenv(firecracker.SharedMemfdEnv, "on")

	f := &Firecracker{w: &Worker{config: Config{Firecracker: untrusted}}, driver: fcDriverAdapter{&firecracker.Driver{}}}
	enabled, err := f.resolveSharedMemfdMode(t.Context())
	if enabled || err == nil || !strings.Contains(err.Error(), config) {
		t.Fatalf("worker probed the wrong authority: enabled=%t error=%v", enabled, err)
	}
}

func TestFCSharedMemfdRestoreAndHibernate(t *testing.T) {
	unsafeTHP := errors.New("unsafe shmem_enabled: khugepaged zero-collapse risk")
	for _, tc := range []struct {
		name, mode, version string
		hostErr             error
		shared, stream      bool
		wantErr             string
	}{
		{"auto-diff", "auto", "v1.19.0", nil, true, false, ""},
		{"on-diff", "on", "v1.19.0", nil, true, false, ""},
		{"stream", "on", "v1.19.0", nil, true, true, ""},
		{"legacy", "auto", "v1.17.0", nil, false, false, ""},
		{"legacy-required", "on", "v1.17.0", nil, false, false, "1.19.0"},
		{"unsafe-host", "auto", "v1.19.0", unsafeTHP, false, false, ""},
		{"unsafe-host-required", "on", "v1.19.0", unsafeTHP, false, false, "khugepaged"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(firecracker.MemBackendEnv, "file")
			t.Setenv(firecracker.SharedMemfdEnv, tc.mode)
			f, cycle, i := fcCycleFixture(t)
			ctx := t.Context()
			fcMust(t, f.Remove(ctx, i))
			pager := fcUseUFFDTestDriver(t, f)
			f.uffd.checkSharedMemfdTHP = func() error { return tc.hostErr }
			d := &sharedMemfdRestoreDriver{
				sharedMemfdDriver: &sharedMemfdDriver{fcCycleDriver: cycle, version: tc.version},
				fcUFFDRunKiller:   pager, t: t, f: f,
			}
			f.driver = d
			if !tc.stream {
				// The v1.19 driver has no state-only capture operation.
				f.driver = struct {
					fcDriver
					fcVersionDriver
					fcUFFDRestoreDriver
				}{d, d, d}
			}
			_, err := f.Provision(ctx, i, core.Storage{})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || d.restores != 0 || f.uffdHandler(i.ID) != nil || f.HasLiveSharedMemfd(i.ID) {
					t.Fatalf("unsafe restore was not rejected before dispatch: restores=%d err=%v", d.restores, err)
				}
				return
			}
			fcMust(t, err)
			if d.restores != 1 || d.input.SharedMemfd != tc.shared || f.HasLiveSharedMemfd(i.ID) != tc.shared {
				t.Fatalf("restores=%d snapshot=%+v live=%t", d.restores, d.input, f.HasLiveSharedMemfd(i.ID))
			}
			d.setPage(4, 0x76)
			if d.mem != nil {
				_, err = d.mem.WriteAt(d.ram, 0)
				fcMust(t, err)
				fcMust(t, d.mem.Close())
			}
			snap, _ := fcHibernate(t, f, i, "handoff")
			if tc.stream {
				if d.calls != 1 || d.lastType != "" {
					t.Fatalf("streaming capture: bitmap calls=%d staged=%q", d.calls, d.lastType)
				}
			} else if d.calls != 0 || d.lastType != "Diff" {
				t.Fatalf("expected normal Diff: bitmap calls=%d staged=%q", d.calls, d.lastType)
			}
			if f.HasLiveSharedMemfd(i.ID) || f.uffdHandler(i.ID) != nil || len(pager.fenced) != 0 {
				t.Fatal("normal VM stop retained memory or fenced the run")
			}
			dir := filepath.Join(f.Config().Home, "snapshots", snap.ID)
			m, err := readFCHibernation(dir)
			fcMust(t, err)
			backing := fcOpenTestChunks(t, filepath.Join(f.template, "snapshot.mem"), filepath.Join(dir, m.MemPayload.File), m.MemPayload, m.MemLogicalBytes)
			fcCheckChunkBatches(t, backing, d.ram)
		})
	}
}

func TestFCSharedMemfdDiffMatchesStagedCapture(t *testing.T) {
	const page, size = fcSparsePageSize, 3*fcDiffChunkSize + 5*fcSparsePageSize
	ctx := t.Context()
	baseDir, parentDir := t.TempDir(), t.TempDir()
	basePath, root := filepath.Join(baseDir, "snapshot.mem"), filepath.Join(baseDir, "rootfs.ext4")
	original := bytes.Repeat([]byte{0x31}, size)
	fcMust(t, os.WriteFile(basePath, original, 0600))
	fcMust(t, os.WriteFile(root, original[:page], 0600))
	base := fcTestBase(t, baseDir)
	parent := bytes.Clone(original)
	for _, p := range []int{0, 1, 2, 3, 15, 16, 33, 51} {
		parent[p*page] = 0x42
	}
	fcMust(t, os.WriteFile(filepath.Join(parentDir, "snapshot.mem"), parent, 0600))
	first := fcTestEncode(t, parentDir, fcHibernationSource{base: base, rootfs: root})
	var hints HotChunkHint
	hints.Record(32 * page)
	hints.Record(51 * page)
	for _, tc := range []struct {
		name   string
		parent bool
		hot    []uint64
	}{{"base", false, nil}, {"parent", true, nil}, {"hot-parent", true, hints.Seal()}} {
		t.Run(tc.name, func(t *testing.T) {
			legacy, dir := t.TempDir(), t.TempDir()
			s := fcHibernationSource{base: base, rootfs: root, dirtyRAM: true, hotChunks: tc.hot,
				removed: []firecracker.OverlayRange{{Offset: page, Length: 3 * page}, {Offset: 15 * page, Length: 2 * page}}}
			want := bytes.Clone(original)
			if tc.parent {
				s.parentMemDiffPath, s.parent = filepath.Join(parentDir, first.MemPayload.File), &first.MemPayload
				copy(want, parent)
			}
			clear(want[page : 4*page])
			clear(want[15*page : 17*page])
			// Poison every clean page: a present page in a UFFD memfd isn't
			// necessarily dirty. Page 2 was rewritten after balloon discard.
			d := &sharedMemfdDriver{fcCycleDriver: &fcCycleDriver{state: "Paused", ram: bytes.Repeat([]byte{0xcd}, size), dirty: make(map[int]bool)}}
			d.setPage(2, 0x77)
			d.setPage(7, 0)
			d.setPage(8, 0x31)
			d.setPage(19, 0x57)
			d.setPage(20, 0x57)
			d.setPage(32, 0x81)
			d.setPage(52, 0x19)
			rand.NewChaCha8([32]byte{91}).Read(d.ram[32*page : 33*page])
			for p := range d.dirty {
				copy(want[p*page:], d.ram[p*page:(p+1)*page])
			}
			mem, err := firecracker.CreateSealedMemfd("live", size)
			fcMust(t, err)
			defer mem.Close()
			_, err = mem.WriteAt(d.ram, 0)
			fcMust(t, err)
			created := fcWatchCreations(t, dir)
			bitmap, err := d.CreateSharedMemfdSnapshot(ctx, "vm", dir)
			fcMust(t, err)
			m, err := s.encodeSharedMemfd(ctx, dir, mem, bitmap)
			fcMust(t, err)
			if names := created(); slices.Contains(names, "snapshot.mem") {
				t.Fatalf("created intermediate RAM file: %v", names)
			}
			fcMust(t, d.CreateDiffSnapshot(ctx, "vm", legacy))
			staged := fcTestEncodeStaged(t, legacy, s)
			path := filepath.Join(dir, m.MemPayload.File)
			wire := fcBytes(t, path)
			if *m != *staged || !bytes.Equal(wire, fcBytes(t, filepath.Join(legacy, staged.MemPayload.File))) ||
				!bytes.HasPrefix(wire, []byte(fcChunkStreamMagic)) || digestBytes(wire) != m.MemPayload.CompressedSHA256 {
				t.Fatalf("memfd and sparse diff differ: %+v vs %+v", m, staged)
			}
			out := t.TempDir()
			fcMust(t, fcMaterializeRestore(ctx, dir, m, base, fcMaterialization{memDir: out, rootfsDir: out}, firecracker.MemBackendFile))
			fcAssertImage(t, filepath.Join(out, "snapshot.mem"), want, firecracker.RestoreInputMode)
			fcAssertImage(t, filepath.Join(out, "rootfs.ext4"), original[:page], 0600)
			fcAssertImage(t, filepath.Join(out, "snapshot.state"), []byte("captured state"), firecracker.RestoreInputMode)
			pager := fcOpenTestChunks(t, basePath, path, m.MemPayload, size)
			fcCheckChunkBatches(t, pager, want)
			if tc.hot != nil {
				entries := pager.layers[0].entries
				idx := slices.IndexFunc(entries, func(e fcChunkEntry) bool { return e.fileOffset == fcChunkHeaderSize })
				if idx < 0 || entries[idx].guestOffset != 32*page {
					t.Fatal("first fault was not at the physical front")
				}
			}
		})
	}
}

func TestFCSharedMemfdCaptureGate(t *testing.T) {
	for _, tc := range []struct {
		mode, version, want string
		noDriver, noFD      bool
	}{
		{"", "v1.19.0", "Diff", false, false},
		{"auto", "v1.17.0", "Diff", false, false},
		{"on", "v1.17.0", "unsupported", false, false},
		{"auto", "v1.19.0", "shared", false, false},
		{"on", "v1.19.0", "failed", false, false},
		{"auto", "v1.19.0", "Diff", true, false},
		{"on", "v1.19.0", "Diff", true, false},
		{"auto", "v1.19.0", "Diff", false, true},
	} {
		t.Run(tc.mode+"/"+tc.version+"/"+tc.want, func(t *testing.T) {
			t.Setenv(firecracker.SharedMemfdEnv, tc.mode)
			f, cycle, i := fcCycleFixture(t)
			f.uffd.checkSharedMemfdTHP = func() error { return nil }
			d := &sharedMemfdDriver{fcCycleDriver: cycle, version: tc.version}
			if tc.noDriver {
				// A current VMM without the driver's capture extension.
				f.driver = struct {
					fcDriver
					fcVersionDriver
				}{cycle, d}
			} else {
				f.driver = d
			}
			if tc.want == "failed" {
				d.fail = errors.New("lost bitmap")
			}
			cycle.setPage(4, 0x76)
			if !tc.noFD {
				mem, err := firecracker.CreateSealedMemfd("guest", int64(len(d.ram)))
				fcMust(t, err)
				_, err = mem.WriteAt(d.ram, 0)
				fcMust(t, err)
				fcMust(t, f.registerSharedMemfd(i.ID, mem, int64(len(d.ram)), nil))
				defer f.closeSharedMemfd(i.ID)
			}
			fcMust(t, d.Pause(t.Context(), i.ID))
			dir := t.TempDir()
			created := fcWatchCreations(t, dir)
			err := f.captureHibernation(t.Context(), i, dir, nil)
			hasMem := slices.Contains(created(), "snapshot.mem")
			switch tc.want {
			case "unsupported":
				if err == nil || !strings.Contains(err.Error(), "1.19.0") || d.calls != 0 || hasMem {
					t.Fatalf("unsupported capture dispatched: %v", err)
				}
			case "failed":
				if !errors.Is(err, d.fail) || d.calls != 1 || hasMem || d.lastType != "" {
					t.Fatalf("failed capture retried or ignored: %v", err)
				}
			case "shared":
				fcMust(t, err)
				if d.calls != 1 || hasMem || d.lastType != "" {
					t.Fatalf("captured via %q, shared=%d, staged=%v", d.lastType, d.calls, hasMem)
				}
				m, err := readFCHibernation(dir)
				fcMust(t, err)
				fcMust(t, m.provePayloads(t.Context(), dir))
			default:
				fcMust(t, err)
				if !hasMem || d.calls != 0 || d.lastType != tc.want {
					t.Fatalf("expected legacy Diff, got %q, shared=%d", d.lastType, d.calls)
				}
			}
		})
	}
}

func TestFCSharedMemfdAfterFullCapture(t *testing.T) {
	t.Setenv(firecracker.SharedMemfdEnv, "on")
	ctx := t.Context()
	f, cycle, i := fcCycleFixture(t)
	f.uffd.checkSharedMemfdTHP = func() error { return nil }
	d := &sharedMemfdDriver{fcCycleDriver: cycle, version: "v1.19.0"}
	f.driver = d
	mem, err := firecracker.CreateSealedMemfd("capture", int64(len(d.ram)))
	fcMust(t, err)
	fcMust(t, f.registerSharedMemfd(i.ID, mem, int64(len(d.ram)), nil))
	defer f.closeSharedMemfd(i.ID)

	d.setPage(1, 0x31)
	_, err = f.Capture(ctx, i, "live")
	fcMust(t, err)
	if len(d.dirty) != 0 {
		t.Fatal("full snapshot did not drain the test dirty log")
	}
	d.setPage(2, 0x32)
	_, err = mem.WriteAt(d.ram, 0)
	fcMust(t, err)
	_, _, err = f.CaptureStepInPlace(ctx, i, "after-full")
	fcMust(t, err)
	if d.calls != 0 || !f.HasLiveSharedMemfd(i.ID) {
		t.Fatalf("reused a partial dirty bitmap or lost RAM custody: shared captures=%d", d.calls)
	}
	dir := filepath.Join(f.Config().Home, "snapshots", "after-full")
	m, err := readFCHibernation(dir)
	fcMust(t, err)
	fcCheckChunkBatches(t, fcOpenTestChunks(t, filepath.Join(f.template, "snapshot.mem"), filepath.Join(dir, m.MemPayload.File), m.MemPayload, m.MemLogicalBytes), d.ram)
}

func TestFCSharedMemfdStepsPreservePriorChanges(t *testing.T) {
	t.Setenv(firecracker.SharedMemfdEnv, "on")
	f, cycle, i := fcCycleFixture(t)
	f.uffd.checkSharedMemfdTHP = func() error { return nil }
	d := &sharedMemfdDriver{fcCycleDriver: cycle, version: "v1.19.0"}
	f.driver = d
	mem, err := firecracker.CreateSealedMemfd("steps", int64(len(d.ram)))
	fcMust(t, err)
	var hot HotChunkHint
	hot.Record(fcSparsePageSize)
	fcMust(t, f.registerSharedMemfd(i.ID, mem, int64(len(d.ram)), &hot))
	defer f.closeSharedMemfd(i.ID)
	for idx, name := range []string{"step-a", "step-b"} {
		d.setPage(idx+1, byte(50+idx))
		_, err := mem.WriteAt(d.ram, 0)
		fcMust(t, err)
		_, _, err = f.CaptureStepInPlace(t.Context(), i, name)
		fcMust(t, err)
	}
	if d.calls != 2 || d.lastType != "" {
		t.Fatalf("steps did not retain active memfd: shared=%d legacy=%q", d.calls, d.lastType)
	}
	dir := filepath.Join(f.Config().Home, "snapshots", "step-b")
	m, err := readFCHibernation(dir)
	fcMust(t, err)
	fcCheckChunkBatches(t, fcOpenTestChunks(t, filepath.Join(f.template, "snapshot.mem"), filepath.Join(dir, m.MemPayload.File), m.MemPayload, m.MemLogicalBytes), d.ram)
}

func TestFCCaptureHibernationWakeOrder(t *testing.T) {
	for _, mode := range []string{"staged", "shared"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f, cycle, i := fcCycleFixtureWithRAM(t, fcChunkTestSize)
			base, path, payload, _ := fcTestChunkWire(t)
			pager := fcOpenTestChunks(t, base, path, payload, fcChunkTestSize, withHotChunkRecorder(new(HotChunkHint)))
			_, _, err := f.startUFFD(i.ID, pager)
			fcMust(t, err)
			defer f.closeUFFD(i.ID)
			buf := make([]byte, fcSparsePageSize)
			fcMust(t, pager.ReadAt(buf, 3*fcDiffChunkSize))
			fcMust(t, pager.ReadAt(buf, fcDiffChunkSize))
			for chunk := range 4 {
				cycle.setPage(chunk*fcDiffChunkSize/fcSparsePageSize, byte(chunk+1))
			}
			t.Setenv(firecracker.SharedMemfdEnv, "")
			if mode == "shared" {
				t.Setenv(firecracker.SharedMemfdEnv, "on")
				f.uffd.checkSharedMemfdTHP = func() error { return nil }
				f.driver = &sharedMemfdDriver{fcCycleDriver: cycle, version: "v1.19.0"}
				mem, err := firecracker.CreateSealedMemfd("wake", fcChunkTestSize)
				fcMust(t, err)
				_, err = mem.WriteAt(cycle.ram, 0)
				fcMust(t, err)
				var local HotChunkHint
				local.Record(2 * fcDiffChunkSize)
				fcMust(t, f.registerSharedMemfd(i.ID, mem, fcChunkTestSize, &local))
				defer f.closeSharedMemfd(i.ID)
			}
			fcMust(t, cycle.Pause(ctx, i.ID))
			dir := t.TempDir()
			fcMust(t, f.captureHibernation(ctx, i, dir, nil))
			m, err := readFCHibernation(dir)
			fcMust(t, err)
			out := fcOpenTestChunks(t, filepath.Join(f.template, "snapshot.mem"), filepath.Join(dir, m.MemPayload.File), m.MemPayload, fcChunkTestSize)
			want := []uint32{3, 1, 0, 2}
			if mode == "shared" {
				want = []uint32{3, 1, 2, 0}
			}
			if got := out.layers[0].physical; !slices.Equal(got, want) {
				t.Fatalf("FCSDC1 physical order %v, want %v", got, want)
			}
			fcCheckChunkBatches(t, out, cycle.ram)
		})
	}
}

func TestFCSharedMemfdRetiredWithRun(t *testing.T) {
	f, d, i, snap, slot := fcRewindFixture(t, false)
	register := func() *os.File {
		t.Helper()
		mem, err := firecracker.CreateSealedMemfd("run", int64(len(d.ram)))
		fcMust(t, err)
		fcMust(t, f.registerSharedMemfd(i.ID, mem, int64(len(d.ram)), nil))
		return mem
	}
	defer f.closeSharedMemfd(i.ID)
	old := register()
	fcMust(t, f.RestoreStepInPlace(t.Context(), i, core.Storage{}, snap))
	if _, err := old.Stat(); !errors.Is(err, os.ErrClosed) || d.stopped != slot.Index {
		t.Fatalf("same-slot rewind: old descriptor error=%v stopped slot=%d", err, d.stopped)
	}
	replacement := register()
	fcMust(t, f.Remove(t.Context(), i))
	if _, err := replacement.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Remove left replacement descriptor open: %v", err)
	}
}

func TestFCSharedMemfdOwnershipAndInvalidInputs(t *testing.T) {
	const size = 5 * fcSparsePageSize
	f, other := new(Firecracker), new(Firecracker)
	file, err := firecracker.CreateSealedMemfd("owned", size)
	fcMust(t, err)
	defer file.Close()
	unsealed, err := os.CreateTemp(t.TempDir(), "regular")
	fcMust(t, err)
	defer unsealed.Close()
	fcMust(t, unsealed.Truncate(size))
	if f.registerSharedMemfd("guest", unsealed, size, nil) == nil || f.registerSharedMemfd("guest", file, size+fcSparsePageSize, nil) == nil {
		t.Fatal("accepted unsealed or wrong-size memory")
	}
	fcMust(t, f.registerSharedMemfd("guest", file, size, nil))
	if other.takeSharedMemfd("guest") != nil || f.registerSharedMemfd("guest", file, size, nil) == nil {
		t.Fatal("cross-engine ownership or replacement")
	}
	fcMust(t, f.closeSharedMemfd("guest"))
	fcMust(t, f.closeSharedMemfd("guest"))
	if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("descriptor still open: %v", err)
	}
	baseDir := t.TempDir()
	for _, name := range []string{"snapshot.mem", "rootfs.ext4"} {
		fcSparseDisk(t, filepath.Join(baseDir, name), size)
	}
	s := fcHibernationSource{base: fcTestBase(t, baseDir)}
	for _, bitmap := range [][]byte{nil, {0, 0}, {0x80}, {1}} {
		if _, err := s.encodeSharedMemfdDiff(t.Context(), t.TempDir(), bytes.NewReader(nil), bitmap); err == nil {
			t.Fatalf("accepted invalid bitmap or short read: %x", bitmap)
		}
	}
}
