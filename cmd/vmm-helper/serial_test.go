package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func serialTestFiles(t *testing.T, dir string) (writer, serial *os.File) {
	t.Helper()
	vm, err := os.Open(dir)
	uffdMust(t, err)
	defer vm.Close()
	writer, serial, err = openSpawnSerial(vm)
	uffdMust(t, err)
	t.Cleanup(func() { writer.Close(); serial.Close() })
	return writer, serial
}

func serialTestExit(t *testing.T, serial *os.File) func() {
	t.Helper()
	stamp := time.Unix(100, 50)
	status := unix.WaitStatus(unix.SIGKILL)
	uffdMust(t, firecracker.RecordVMExit(serial, status, stamp))
	return func() {
		t.Helper()
		got, at, ok := firecracker.VMExit(serial)
		if !ok || got != status || !at.Equal(stamp) {
			t.Fatalf("compaction lost exit xattr: status=%v at=%v present=%v", got, at, ok)
		}
	}
}

func TestSerialCollapseWithConcurrentAppend(t *testing.T) {
	writer, serial := serialTestFiles(t, t.TempDir())
	var fs unix.Statfs_t
	fd := int(serial.Fd())
	uffdMust(t, unix.Fstatfs(fd, &fs))
	seed := make([]byte, 2<<20)
	for i := range seed {
		seed[i] = byte((i / 4096) % 251)
	}
	_, err := writer.Write(seed)
	uffdMust(t, err)
	// Verify support on this fixture; the fallback has its own real FS test.
	if err := unix.Fallocate(fd, unix.FALLOC_FL_COLLAPSE_RANGE, 0, int64(fs.Bsize)); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
			t.Skipf("temporary filesystem does not support COLLAPSE_RANGE: %v", err)
		}
		t.Fatal(err)
	}
	uffdMust(t, serial.Truncate(0))
	_, err = writer.Write(seed)
	uffdMust(t, err)
	checkExit := serialTestExit(t, serial)

	const chunk = 1024
	appended := make([]byte, 256*chunk)
	for i := range len(appended) / chunk {
		copy(appended[i*chunk:], fmt.Sprintf("append record %03d\n", i))
	}
	started := make(chan struct{})
	compacted := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := writer.Write(appended[:chunk])
		close(started)
		if err != nil {
			done <- err
			return
		}
		last := len(appended) - chunk
		for i := chunk; i < last; i += chunk {
			if _, err := writer.Write(appended[i : i+chunk]); err != nil {
				done <- err
				return
			}
		}
		<-compacted
		_, err = writer.Write(appended[last:])
		done <- err
	}()
	<-started
	err = compactSerialLog(serial)
	close(compacted)
	uffdMust(t, <-done)
	uffdMust(t, err)
	got, err := io.ReadAll(serial)
	uffdMust(t, err)
	if len(got) < (32<<10)+chunk || len(got) > (32<<10)+int(fs.Bsize)+len(appended) || !bytes.HasSuffix(append(seed, appended...), got) {
		t.Fatalf("collapse did not leave a contiguous suffix of guest output: %d bytes", len(got))
	}
	checkExit()
}

func TestSerialTmpfsResetsWithoutSparseRegrowth(t *testing.T) {
	dir, err := os.MkdirTemp("/dev/shm", "cellglen-serial-")
	if err != nil {
		t.Skipf("tmpfs fixture unavailable: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	writer, serial := serialTestFiles(t, dir)
	var fs unix.Statfs_t
	uffdMust(t, unix.Fstatfs(int(serial.Fd()), &fs))
	if fs.Type != unix.TMPFS_MAGIC {
		t.Skip("/dev/shm is not tmpfs")
	}
	_, err = writer.Write(make([]byte, maxSerialLogBytes+1))
	uffdMust(t, err)
	checkExit := serialTestExit(t, serial)
	uffdMust(t, compactSerialLog(serial))
	info, err := serial.Stat()
	uffdMust(t, err)
	if info.Size() != 0 {
		t.Fatalf("tmpfs retained %d bytes instead of resetting", info.Size())
	}
	const fresh = "new guest line\n"
	_, err = writer.WriteString(fresh)
	uffdMust(t, err)
	got, err := io.ReadAll(serial)
	uffdMust(t, err)
	if string(got) != fresh {
		t.Fatalf("append after tmpfs reset regrew stale data or holes: %d bytes", len(got))
	}
	checkExit()
}

func newSerialTestAuthority(t *testing.T, root string) *authority {
	t.Helper()
	h := &authority{config: testDaemonConfig(os.Getuid()), slotFileCheck: allowSlotFile, slotsTmpfs: true}
	for name, target := range map[string]**os.File{"slots": &h.slots, "vms": &h.vms} {
		path := filepath.Join(root, name)
		uffdMust(t, os.MkdirAll(path, 0700))
		var err error
		*target, err = os.Open(path)
		uffdMust(t, err)
	}
	t.Cleanup(h.close)
	return h
}

func newSerialTestDaemon(t *testing.T, h *authority) *daemonServer {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	uffdMust(t, os.WriteFile(path, nil, 0600))
	stamp, err := statPolicyFile(path)
	uffdMust(t, err)
	root := filepath.Dir(h.slots.Name())
	return &daemonServer{
		policyPath: path,
		lockPolicy: func(path string) (io.Closer, error) {
			return unprivLockPolicy(path, false)
		},
		openAuth: func(*pidfdReaper) (*authority, error) {
			return newSerialTestAuthority(t, root), nil
		},
		cached: &cachedAuthority{auth: h, stamp: stamp},
	}
}

func serialTestIdentity(t *testing.T) firecracker.RunIdentity {
	t.Helper()
	run, alive, err := firecracker.ProcessIdentity(os.Getpid())
	if err != nil || !alive {
		t.Fatalf("fixture process unavailable: %v", err)
	}
	return run
}

func serialTestRecord(t *testing.T, h *authority, s state, size int64) string {
	t.Helper()
	vm, err := h.newVM(s.ID)
	uffdMust(t, err)
	defer vm.Close()
	file, err := beneath(vm, serialLogName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	uffdMust(t, err)
	uffdMust(t, file.Truncate(size))
	uffdMust(t, file.Close())
	uffdMust(t, h.save(s))
	return filepath.Join(h.vms.Name(), s.ID, serialLogName)
}

func serialTestSize(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	uffdMust(t, err)
	return info.Size()
}

func TestSerialMaintenanceRecoversOnlyLiveAppendRuns(t *testing.T) {
	root := t.TempDir()
	h := newSerialTestAuthority(t, root)
	run := serialTestIdentity(t)
	reusedPID := run
	reusedPID.StartTicks++
	const oversized = maxSerialLogBytes + 1
	legacy := serialTestRecord(t, h, state{ID: "legacy", Index: 1, VMM: run}, oversized)
	template := serialTestRecord(t, h, state{ID: fctemplate.BuilderVMIDPrefix + "one", Index: 2, SerialAppend: true, VMM: run}, oversized)
	dead := serialTestRecord(t, h, state{ID: "dead", Index: 3, SerialAppend: true, VMM: reusedPID}, oversized)
	small := serialTestRecord(t, h, state{ID: "small", Index: 4, SerialAppend: true, VMM: run}, maxSerialLogBytes)
	spawned := state{ID: "current", Index: 5}
	recordTestSpawn(t, &spawned, spawnSpec{}, run)
	current := serialTestRecord(t, h, spawned, oversized)

	// A fresh authority sees custody on disk, without any reaper registration.
	var maintenance serialLogMaintenance
	restarted := newSerialTestDaemon(t, newSerialTestAuthority(t, root))
	unlock, err := h.lockSlot(spawned.Index)
	uffdMust(t, err)
	maintenance.tick(t.Context(), restarted)
	unlock()
	if got := serialTestSize(t, current); got != oversized {
		t.Fatalf("maintenance touched the jail during a lifecycle lock: %d bytes", got)
	}
	maintenance.tick(t.Context(), restarted)
	if got := serialTestSize(t, current); got >= oversized {
		t.Fatalf("restarted maintenance missed a proven append run: %d bytes", got)
	}
	for path, want := range map[string]int64{legacy: oversized, template: oversized, dead: oversized, small: maxSerialLogBytes} {
		if got := serialTestSize(t, path); got != want {
			t.Errorf("compacted an exempt run at %s: %d bytes, want %d", path, got, want)
		}
	}
}

func TestSerialMaintenanceCannotFollowReusedJail(t *testing.T) {
	h := newSerialTestAuthority(t, t.TempDir())
	d := newSerialTestDaemon(t, h)
	s := state{ID: "reused", Index: 1, SerialAppend: true, VMM: serialTestIdentity(t)}
	const size = maxSerialLogBytes + 1
	path := serialTestRecord(t, h, s, size)
	var m serialLogMaintenance
	uffdMust(t, m.discover(t.Context(), h))
	candidate := m.candidate(h, s.Index)
	pinned, _ := d.pinSerialLog(d.cached, s.Index, candidate)
	if pinned == nil {
		t.Fatal("failed to pin append run")
	}
	defer pinned.Close()

	// Both lifecycle locks must be available before compaction I/O.
	policy, err := unprivLockPolicy(d.policyPath, true)
	uffdMust(t, err)
	defer policy.Close()
	unlock, locked, err := h.tryLockSlot(s.Index)
	uffdMust(t, err)
	if !locked {
		t.Fatal("pin retained slot lock")
	}
	defer unlock()

	// Reuse the slot and ID after the maintenance FD is pinned but before I/O.
	oldDir := filepath.Dir(path)
	uffdMust(t, os.Rename(oldDir, oldDir+".old"))
	s.SerialAppend = false
	replacement := serialTestRecord(t, h, s, size)
	unlock()
	uffdMust(t, policy.Close())
	if reopened, _ := d.pinSerialLog(d.cached, s.Index, candidate); reopened != nil {
		reopened.Close()
		t.Fatal("stale discovery authorized a non-append replacement")
	}
	uffdMust(t, compactSerialLog(pinned))
	if got := serialTestSize(t, replacement); got != size {
		t.Fatalf("compaction followed reused jail: %d bytes", got)
	}
}

func TestSerialMaintenanceRoundRobinAcrossReloads(t *testing.T) {
	h := newSerialTestAuthority(t, t.TempDir())
	d := newSerialTestDaemon(t, h)
	run := serialTestIdentity(t)
	const size = maxSerialLogBytes + 1
	var paths [2*serialMaintenanceBudget + 1]string
	for i := range paths {
		paths[i] = serialTestRecord(t, h, state{ID: fmt.Sprintf("vm-%d", i), Index: i + 1, SerialAppend: true, VMM: run}, size)
	}
	var m serialLogMaintenance
	for start := 0; start < len(paths); start += serialMaintenanceBudget {
		end := min(start+serialMaintenanceBudget, len(paths))
		m.tick(t.Context(), d)
		for i, path := range paths {
			compacted := serialTestSize(t, path) < size
			if compacted != (i >= start && i < end) {
				t.Fatalf("tick beginning at slot %d: slot %d compacted = %t", start+1, i+1, compacted)
			}
		}
		if end < len(paths) {
			// Keep the earlier slots busy and supersede the authority before
			// every tick; restarting at slot 1 would starve later slots.
			for _, path := range paths[start:end] {
				uffdMust(t, os.Truncate(path, size))
			}
			// The next batch must still begin after the last probed slot
			// even if that record disappears and shifts the sorted indexes.
			uffdMust(t, os.Remove(filepath.Join(h.slots.Name(), stateName(end))))
			d.reloadOnSIGHUP()
		}
	}
}

func TestSerialMaintenanceBoundsQuietSparseFleet(t *testing.T) {
	h := newSerialTestAuthority(t, t.TempDir())
	d := newSerialTestDaemon(t, h)
	run := serialTestIdentity(t)
	const size = maxSerialLogBytes + 1
	var paths [2*serialMaintenanceBudget + 1]string
	for i := range paths {
		logSize := int64(0)
		if i == serialMaintenanceBudget || i == len(paths)-1 {
			logSize = size
		}
		// Spread the records across the entire configured range.
		slot := 1 + i*(h.config.Slots-1)/(len(paths)-1)
		paths[i] = serialTestRecord(t, h, state{ID: fmt.Sprintf("vm-%d", i), Index: slot, SerialAppend: true, VMM: run}, logSize)
	}

	var m serialLogMaintenance
	first, last := paths[serialMaintenanceBudget], paths[len(paths)-1]
	m.tick(t.Context(), d)
	if serialTestSize(t, first) != size || serialTestSize(t, last) != size {
		t.Fatal("quiet logs did not count toward the probe budget")
	}
	for _, path := range paths[:serialMaintenanceBudget] {
		uffdMust(t, os.Truncate(path, size))
	}
	m.tick(t.Context(), d)
	if serialTestSize(t, first) >= size || serialTestSize(t, last) != size {
		t.Fatal("second tick did not continue through the next batch of recorded slots")
	}
	m.tick(t.Context(), d)
	if serialTestSize(t, last) >= size {
		t.Fatal("sparse slot range starved the last VM")
	}
}

func TestSerialMaintenanceRefreshesAfterPolicyApply(t *testing.T) {
	for _, tc := range []struct {
		name string
		hup  bool
	}{{"stale cache", false}, {"SIGHUP during apply", true}} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSerialTestAuthority(t, t.TempDir())
			d := newSerialTestDaemon(t, h)
			fresh := newSerialTestAuthority(t, t.TempDir())
			const size = maxSerialLogBytes + 1
			s := state{ID: "vm", Index: 1, SerialAppend: true, VMM: serialTestIdentity(t)}
			original := serialTestRecord(t, h, s, 0)
			replacement := serialTestRecord(t, fresh, s, size)

			var m serialLogMaintenance
			m.tick(t.Context(), d)
			uffdMust(t, os.Truncate(original, size))

			opens := 0
			d.openAuth = func(*pidfdReaper) (*authority, error) {
				opens++
				if exclusive, err := unprivLockPolicy(d.policyPath, true); err == nil {
					exclusive.Close()
					t.Fatal("reloaded authority without holding the policy lock")
				}
				return fresh, nil
			}
			policy, err := unprivLockPolicy(d.policyPath, true)
			uffdMust(t, err)
			defer policy.Close()
			uffdMust(t, atomicWriteFileErr(d.policyPath, []byte("replacement")))
			if tc.hup {
				d.reloadOnSIGHUP()
				if _, err := h.slots.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Fatalf("SIGHUP did not close the authority between ticks: %v", err)
				}
			}
			m.tick(t.Context(), d)
			if opens != 0 || serialTestSize(t, original) != size || serialTestSize(t, replacement) != size {
				t.Fatal("maintenance reloaded or compacted while policy apply held LOCK_EX")
			}
			for _, auth := range []*authority{h, fresh} {
				if _, err := os.Stat(filepath.Join(auth.slots.Name(), "1.lock")); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("touched the slot lock before acquiring the policy lock: %v", err)
				}
			}
			uffdMust(t, policy.Close())

			// No lifecycle RPC or subsequent SIGHUP primes the cache.
			m.tick(t.Context(), d)
			if serialTestSize(t, original) != size || serialTestSize(t, replacement) >= size {
				t.Fatal("maintenance did not resume on the replacement authority only")
			}
		})
	}
}

func TestSerialMaintenanceSkipsGenerationReplacedDuringTick(t *testing.T) {
	h := newSerialTestAuthority(t, t.TempDir())
	d := newSerialTestDaemon(t, h)
	const size = maxSerialLogBytes + 1
	s := state{ID: "vm", Index: 1, SerialAppend: true, VMM: serialTestIdentity(t)}
	original := serialTestRecord(t, h, s, size)
	fresh := newSerialTestAuthority(t, t.TempDir())
	replacement := serialTestRecord(t, fresh, s, size)
	entry := &cachedAuthority{auth: fresh, stamp: d.cached.stamp}
	lockPolicy := d.lockPolicy
	calls := 0
	d.lockPolicy = func(path string) (io.Closer, error) {
		calls++
		if calls == 2 {
			// Acquisition must have dropped LOCK_SH before attempting a pin.
			exclusive, err := unprivLockPolicy(path, true)
			uffdMust(t, err)
			uffdMust(t, exclusive.Close())
		}
		lock, err := lockPolicy(path)
		if err == nil && calls == 2 {
			// A reload under the same shared lock can supersede the borrow
			// even though the policy file itself has not changed.
			d.evictIdleAuthority()
			d.mu.Lock()
			d.cached = entry
			d.mu.Unlock()
		}
		return lock, err
	}
	var m serialLogMaintenance
	m.tick(t.Context(), d)
	if serialTestSize(t, original) != size || serialTestSize(t, replacement) != size {
		t.Fatal("maintenance compacted while switching authority generations")
	}

	d.lockPolicy = lockPolicy
	m.tick(t.Context(), d)
	if serialTestSize(t, replacement) >= size {
		t.Fatal("the next tick did not compact under the replacement authority")
	}
}
