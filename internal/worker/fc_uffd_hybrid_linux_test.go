//go:build linux

package worker

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func TestFCHybridRangeAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, override string
		probe          error
		noDriver       bool
		want           firecracker.MemBackend
	}{
		{name: "worker-config", want: firecracker.MemBackendHybrid},
		{name: "environment", override: " HYBRID ", want: firecracker.MemBackendHybrid},
		{name: "permission-denied", probe: unix.EPERM, want: firecracker.MemBackendFile},
		{name: "access-denied", probe: unix.EACCES, want: firecracker.MemBackendFile},
		{name: "syscall-unavailable", probe: unix.ENOSYS, want: firecracker.MemBackendFile},
		{name: "driver-unavailable", noDriver: true, want: firecracker.MemBackendFile},
		{name: "resource-exhaustion", probe: unix.EMFILE},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{MemBackend: "hybrid"}
			fcMust(t, cfg.validateRuntimeConfig())
			if tc.override != "" {
				cfg.MemBackend = "file"
			}
			t.Setenv(firecracker.MemBackendEnv, tc.override)
			f := &Firecracker{w: &Worker{config: cfg}, driver: &fcUFFDTestDriver{}}
			if tc.noDriver {
				f.driver = &fcAbsentDriver{}
			}
			f.ConfigureMemBackend()
			f.uffd.probe = func() error { return tc.probe }
			backend, err := f.resolveMemBackend()
			if backend != tc.want || (err != nil) != (tc.want == "") || err != nil && !errors.Is(err, tc.probe) {
				t.Fatalf("hybrid resolution = %q, %v; want %q", backend, err, tc.want)
			}
			if admitted := f.UsesUFFDMemoryBackend(); admitted != (tc.want == firecracker.MemBackendHybrid) {
				t.Fatalf("remote Range admission = %t with resolved backend %q", admitted, backend)
			}
		})
	}
}

type fcHybridTestDriver struct {
	*fcUFFDTestDriver
	fileInput fcSnapshot
	fileErr   error
}

func (d *fcHybridTestDriver) Restore(_ context.Context, _ string, s fcSnapshot, _ string, _ fcNetwork, _ RuntimeCPUPlacement) (fcRun, error) {
	d.fileInput = s
	if _, err := os.Stat(s.Mem); err != nil {
		d.t.Fatalf("file backend was given no materialized RAM: %q, %v", s.Mem, err)
	}
	return fcRun{}, d.fileErr
}

func fcUseHybridTestDriver(t *testing.T, f *Firecracker) *fcHybridTestDriver {
	t.Helper()
	uffd := fcUseUFFDTestDriver(t, f)
	uffd.preSpawn, uffd.failure = true, errors.New("stop before UFFD spawn")
	d := &fcHybridTestDriver{fcUFFDTestDriver: uffd, fileErr: errors.New("stop before file spawn")}
	f.driver = d
	f.uffd.envLookup = nil
	t.Setenv(firecracker.MemBackendEnv, "hybrid")
	return d
}

func TestFCHybridRestoreRouting(t *testing.T) {
	t.Setenv(firecracker.MemBackendEnv, "file")
	f, cycle, i := fcCycleFixture(t)
	ctx := t.Context()
	raw := fcCycleSnapshot(i, "hybrid-raw")
	ref, err := f.Capture(ctx, i, raw.ID)
	fcMust(t, err)
	if ref != raw.EngineRef {
		t.Fatalf("unexpected raw snapshot reference: %q", ref)
	}
	cycle.setPage(0, 0x73)
	diff, _ := fcHibernate(t, f, i, "hybrid-diff")
	d := fcUseHybridTestDriver(t, f)
	_, err = f.Provision(ctx, i, core.Storage{})
	if !errors.Is(err, d.fileErr) || d.fileInput.Mem != filepath.Join(f.template, "snapshot.mem") || d.calls != 0 {
		t.Fatalf("local template did not restore directly from the template RAM file: %+v, %v", d.fileInput, err)
	}

	i.ID, i.AccessToken = "hybrid-fork", strings.Repeat("b", 64)
	_, err = f.Restore(ctx, i, core.Storage{}, raw)
	if !errors.Is(err, d.fileErr) || d.fileInput.Mem != filepath.Join(f.w.config.Home, "snapshots", raw.ID, "snapshot.mem") || d.calls != 0 {
		t.Fatalf("ordinary snapshot did not restore directly from its RAM file: %+v, %v", d.fileInput, err)
	}
	_, err = f.Restore(ctx, i, core.Storage{}, diff)
	if !errors.Is(err, d.failure) || d.calls != 1 || d.input.Mem != "" || d.input.State != filepath.Join(f.materializedSnapshotDir(i.ID), "snapshot.state") {
		t.Fatalf("local overlay did not restore via UFFD without a private RAM file: %+v, %v", d.input, err)
	}

	// A reader for an ordinary snapshot also selects UFFD and transfers
	// custody. On a denied host the same reader remains with the caller.
	const chunkSize = 1 << 20
	zero := make([]byte, chunkSize)
	chunks := make([][]byte, i.MemoryMB)
	for j := range chunks {
		chunks[j] = zero
	}
	wire := fcRangeWire(t, chunks, chunkSize, checkpointstore.EncodeRangeChunkOptions{SparseZeros: true})
	reader := fcRangeReader(t, wire)
	remoteCtx, holder := BindRemoteRangeReader(ctx, reader)
	_, err = f.Restore(remoteCtx, i, core.Storage{}, raw)
	if !errors.Is(err, d.failure) || d.calls != 2 || d.input.Mem != "" || holder.Take() != nil {
		t.Fatalf("remote Range RAM did not take the UFFD restore path: %+v, %v", d.input, err)
	}
	if _, err = reader.ReadChunk(ctx, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("failed dispatch did not retire the remote reader: %v", err)
	}

	f.uffd.probe = func() error { return unix.EPERM }
	reader = fcRangeReader(t, wire)
	remoteCtx, holder = BindRemoteRangeReader(ctx, reader)
	_, err = f.Restore(remoteCtx, i, core.Storage{}, raw)
	if !errors.Is(err, d.fileErr) || d.calls != 2 || holder.Take() != reader {
		t.Fatalf("denied host did not retain the file backend and caller's reader: %+v, %v", d.fileInput, err)
	}
	_, err = f.Restore(ctx, i, core.Storage{}, diff)
	if !errors.Is(err, d.fileErr) || d.calls != 2 || d.fileInput.Mem != filepath.Join(f.materializedSnapshotDir(i.ID), "snapshot.mem") {
		t.Fatalf("denied host did not materialize local overlay RAM: %+v, %v", d.fileInput, err)
	}
}

func TestFCHybridCompactFullUsesFile(t *testing.T) {
	t.Setenv(firecracker.MemBackendEnv, "file")
	f, cycle, i := fcCycleFixture(t)
	cycle.setPage(0, 0x73)
	fcMust(t, os.Rename(f.template, f.template+".offline"))
	snap, resume := fcHibernate(t, f, i, "hybrid-full")
	d := fcUseHybridTestDriver(t, f)
	err := f.RestoreSuspended(t.Context(), i, core.Storage{}, snap, resume)
	if !errors.Is(err, d.fileErr) || d.calls != 0 || d.fileInput.Mem != filepath.Join(f.materializedSnapshotDir(i.ID), "snapshot.mem") {
		t.Fatalf("local full hibernation did not use file-backed RAM: %+v, %v", d.fileInput, err)
	}
}

func TestFCUFFDNonTemplateMemUsesUncachedColdReads(t *testing.T) {
	t.Setenv("CELLGLEN_UFFD_HOTSET", "")
	f := &Firecracker{w: &Worker{config: Config{Home: t.TempDir(), OperationTimeoutSeconds: 2}}}
	f.validatedTemplate.SnapshotMemBytes = fcDiffChunkSize
	d := fcUseUFFDTestDriver(t, f)
	input := fcSnapshot{Mem: filepath.Join(t.TempDir(), "snapshot.mem"), State: filepath.Join(t.TempDir(), "snapshot.state")}
	data := bytes.Repeat([]byte{0x73}, fcDiffChunkSize)
	fcMust(t, os.WriteFile(input.Mem, data, 0600))
	fcMust(t, os.WriteFile(input.State, []byte("state"), 0600))
	// Even a previously learned inode must not turn another snapshot's
	// restore into a cache access or a synchronous file read on the poller.
	fcLearnTemplate(t, &fcNodeTemplateHotSets, input.Mem, 0)
	b, err := f.openUFFDRestoreMem(input.Mem, false)
	fcMust(t, err)
	defer b.Close()
	buf := make([]byte, fcSparsePageSize)
	if fast, ok := b.(firecracker.UFFDFastBacking); ok {
		if hit, err := fast.TryReadAt(buf, 0); hit || err != nil {
			t.Fatalf("non-template RAM was read on the poller: hit=%t err=%v", hit, err)
		}
	}
	fcMust(t, b.ReadAt(buf, 0))
	if !bytes.Equal(buf, data[:len(buf)]) {
		t.Fatal("cold read did not return the snapshot page")
	}

	disk := filepath.Join(f.vmDir("guest"), "rootfs.ext4")
	_, _, err = f.restoreWithUFFD(t.Context(), "guest", input, disk, fcNetwork{TapName: "tap0"}, RuntimeCPUPlacement{}, false, nil, nil)
	fcMust(t, err)
	f.uffd.mu.Lock()
	reg := f.uffd.handlers["guest"]
	f.uffd.mu.Unlock()
	if reg.startup != nil || reg.hint != nil {
		t.Fatal("non-template restore registered a hot-set learner")
	}
	fcTriggerUFFDRead(t, d)
}
