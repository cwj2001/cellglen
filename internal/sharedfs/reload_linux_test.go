//go:build linux

package sharedfs

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func enabledExports(exports ...ExportConfig) Config {
	return Config{Enabled: true, Exports: exports}
}

func checkRead(t *testing.T, client *Client, handle uint64, want string) {
	t.Helper()
	got, err := client.Read(handle, 0, uint32(len(want)+1))
	must(t, err)
	if string(got) != want {
		t.Fatalf("read %q, want %q", got, want)
	}
}

func TestReloadKeepsActiveAndUnconnectedSandboxGrants(t *testing.T) {
	oldRoot, nextRoot := t.TempDir(), t.TempDir()
	must(t, os.WriteFile(oldRoot+"/file", []byte("old"), 0600))
	must(t, os.WriteFile(nextRoot+"/file", []byte("new"), 0600))
	m := manager(t, ExportConfig{Name: "data", HostPath: oldRoot})
	old, err := m.NewServer("active", grantFor("data", false))
	must(t, err)
	active := pipeClient(t, old)
	_, err = active.Hello("data")
	must(t, err)
	h, err := active.Open("file", OpenFlagRdWr)
	must(t, err)
	dormant, err := m.NewServer("dormant", grantFor("data", false))
	must(t, err)
	retiredFD := old.grants["data"].root

	must(t, m.Reload(enabledExports(DefaultExportConfig("data", nextRoot))))
	fresh := mount(t, m, "fresh", true)
	freshHandle, err := fresh.Open("file", OpenFlagRdOnly)
	must(t, err)
	checkRead(t, fresh, freshHandle, "new")
	checkRead(t, active, h, "old")
	_, err = active.Write(h, 0, []byte("kept"))
	must(t, err)
	must(t, m.StopSandbox("active"))
	_, err = active.Read(h, 0, 1)
	wantErr(t, err, unix.EIO)

	late := pipeClient(t, dormant)
	ro, err := late.Hello("data")
	must(t, err)
	if ro {
		t.Fatal("an already issued grant acquired the replacement's read-only policy")
	}
	lateHandle, err := late.Open("file", OpenFlagRdOnly)
	must(t, err)
	checkRead(t, late, lateHandle, "kept")
	must(t, m.StopSandbox("dormant"))
	wantErr(t, unix.Fstat(retiredFD, &unix.Stat_t{}), unix.EBADF)
	checkRead(t, fresh, freshHandle, "new")
}

func TestReloadIdenticalEffectiveConfigKeepsPin(t *testing.T) {
	root := filepath.Join(t.TempDir(), "export")
	must(t, os.Mkdir(root, 0700))
	must(t, os.WriteFile(root+"/file", []byte("pinned"), 0600))
	cfg := ExportConfig{Name: "data", HostPath: root, ReadOnly: true}
	m := manager(t, cfg)
	must(t, os.Rename(root, root+"-retired-path"))
	must(t, os.Mkdir(root, 0700))
	must(t, os.WriteFile(root+"/file", []byte("replacement"), 0600))

	must(t, m.Reload(enabledExports(DefaultExportConfig("data", root))))
	c := mount(t, m, "after", true)
	h, err := c.Open("file", OpenFlagRdOnly)
	must(t, err)
	checkRead(t, c, h, "pinned")
}

func TestReloadRollsBackValidationPinAndWritableScanFailures(t *testing.T) {
	old, staged := t.TempDir(), t.TempDir()
	must(t, os.WriteFile(old+"/old", nil, 0600))
	must(t, os.WriteFile(staged+"/staged", nil, 0600))
	m := manager(t, DefaultExportConfig("data", old))
	next := DefaultExportConfig("data", staged)
	other := ExportConfig{Name: "other", HostPath: t.TempDir() + "/missing", MaxBytes: 3, MaxInodes: 2}
	wantErr(t, m.Reload(enabledExports(next, other)), unix.ENOENT)
	must(t, os.MkdirAll(other.HostPath+"/dir", 0700))
	must(t, os.WriteFile(other.HostPath+"/dir/seed", []byte("four"), 0600))
	wantErr(t, m.Reload(enabledExports(next, other)), unix.ENOSPC)
	other.MaxBytes++
	other.MaxInodes = 1
	wantErr(t, m.Reload(enabledExports(next, other)), unix.ENOSPC)
	other.MaxInodes++
	if err := m.Reload(Config{Exports: []ExportConfig{{Name: "bad", HostPath: "relative"}}}); err == nil {
		t.Fatal("invalid disabled config was accepted")
	}
	c := mount(t, m, "after-failure", true)
	_, err := c.Lookup("old")
	must(t, err)
	_, err = c.Lookup("staged")
	wantErr(t, err, unix.ENOENT)
	wantErr(t, m.ValidateMounts(grantFor("other", true)), unix.EACCES)

	// A successful retry must pin the new directory, not a stale staged pin.
	must(t, os.Rename(staged, filepath.Join(t.TempDir(), "original")))
	must(t, os.Mkdir(staged, 0700))
	must(t, os.WriteFile(staged+"/retry", nil, 0600))
	must(t, m.Reload(enabledExports(next, other)))
	c = mount(t, m, "after-retry", true)
	_, err = c.Lookup("retry")
	must(t, err)
	_, err = c.Lookup("staged")
	wantErr(t, err, unix.ENOENT)
	s, err := m.NewServer("quota", grantFor("other", false))
	must(t, err)
	quota := pipeClient(t, s)
	_, err = quota.Hello("other")
	must(t, err)
	stats, err := quota.Statfs()
	must(t, err)
	if stats.FreeBytes != 0 || stats.FreeInodes != 0 {
		t.Fatalf("published writable export did not account for its existing subtree: %+v", stats)
	}
}

func TestReloadSharesWritableAccountingAcrossDisableAndReadOnlyFlip(t *testing.T) {
	cfg := ExportConfig{Name: "data", HostPath: t.TempDir(), MaxBytes: 4, MaxInodes: 1, MaxOpenFiles: 2}
	must(t, os.WriteFile(cfg.HostPath+"/seed", []byte("seed"), 0600))
	m := manager(t, cfg)
	old := mount(t, m, "old", false)
	h, err := old.Open("seed", OpenFlagRdWr)
	must(t, err)
	must(t, m.Reload(Config{Exports: []ExportConfig{DefaultExportConfig("unopened", cfg.HostPath+"/missing")}}))
	wantErr(t, m.ValidateMounts(grantFor("data", false)), ErrDisabled)
	_, err = m.NewServer("blocked", grantFor("data", false))
	wantErr(t, err, ErrDisabled)
	checkRead(t, old, h, "seed")

	changed := cfg
	changed.MaxBytes++
	wantErr(t, m.Reload(enabledExports(changed)), unix.EBUSY)
	wantErr(t, m.ValidateMounts(grantFor("data", false)), ErrDisabled)
	must(t, m.Reload(enabledExports(cfg)))
	_, err = m.NewServer("old", grantFor("data", false))
	wantErr(t, err, unix.EBUSY)
	same := mount(t, m, "same", false)
	sameHandle, err := same.Open("seed", OpenFlagRdOnly)
	must(t, err)
	_, err = same.Open("seed", OpenFlagRdOnly)
	wantErr(t, err, unix.EMFILE)
	must(t, same.Release(sameHandle))

	readOnly := cfg
	readOnly.ReadOnly = true
	must(t, m.Reload(enabledExports(readOnly)))
	wantErr(t, m.ValidateMounts(grantFor("data", false)), unix.EROFS)
	s, err := m.NewServer("reader", grantFor("data", false))
	must(t, err)
	reader := pipeClient(t, s)
	ro, err := reader.Hello("data")
	must(t, err)
	if !ro {
		t.Fatal("new grant has write authority after a read-only reload")
	}
	readHandle, err := reader.Open("seed", OpenFlagRdOnly)
	must(t, err)
	_, err = reader.Open("seed", OpenFlagRdOnly)
	wantErr(t, err, unix.EMFILE)
	_, err = same.Open("seed", OpenFlagRdOnly)
	wantErr(t, err, unix.EMFILE)
	_, err = reader.Write(readHandle, 0, []byte("x"))
	wantErr(t, err, unix.EROFS)

	// Reusing this pin must preserve its live writable accounting.
	must(t, m.Reload(enabledExports(readOnly)))
	must(t, old.Unlink("seed"))
	must(t, old.Release(h))
	checkRead(t, reader, readHandle, "seed")
	_, _, err = same.Create("next", OpenFlagRdWr, 0600)
	wantErr(t, err, unix.ENOSPC) // The new reader still holds the unlinked inode.
	stats, err := same.Statfs()
	must(t, err)
	if stats.FreeBytes != 0 || stats.FreeInodes != 0 {
		t.Fatalf("open-unlinked file escaped quota after reload: %+v", stats)
	}
	must(t, reader.Release(readHandle))
	h, _, err = same.Create("next", OpenFlagRdWr, 0600)
	must(t, err)
	_, err = same.Write(h, 0, []byte("next"))
	must(t, err)
	must(t, m.StopSandbox("old"))
	must(t, m.StopSandbox("same"))
	wantErr(t, m.Reload(enabledExports(changed)), unix.EBUSY)
	must(t, m.StopSandbox("reader"))
	must(t, m.Reload(enabledExports(changed)))
	current := mount(t, m, "changed", false)
	stats, err = current.Statfs()
	must(t, err)
	if stats.FreeBytes != 1 || stats.FreeInodes != 0 {
		t.Fatalf("new writable limits or initial usage not applied: %+v", stats)
	}
}

func TestReloadRejectsOverlappingRetiredRootsAfterHostRename(t *testing.T) {
	old, parent := t.TempDir(), t.TempDir()
	must(t, os.Mkdir(old+"/child", 0700))
	m := manager(t, ExportConfig{Name: "data", HostPath: old})
	_, err := m.NewServer("unconnected", grantFor("data", false))
	must(t, err)
	unrelated := DefaultExportConfig("data", t.TempDir())
	must(t, m.Reload(enabledExports(unrelated)))
	moved := parent + "/moved"
	must(t, os.Rename(old, moved))
	for _, p := range []string{moved, moved + "/child", parent} {
		candidate := ExportConfig{Name: "next", HostPath: p}
		wantErr(t, m.Reload(enabledExports(candidate)), unix.EBUSY)
	}
	must(t, m.ValidateMounts(grantFor("data", true)))
	must(t, m.StopSandbox("unconnected"))
	must(t, m.Reload(enabledExports(ExportConfig{Name: "data", HostPath: moved + "/child"})))
}

func awaitReloadEvent(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SharedFS operation")
		return nil
	}
}

func runReloadOperation(fn func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	return done
}

// Hold the prospective policy between the real pin/scan and commit.
func pauseReload(t *testing.T, m *Manager, cfg Config, name string) (int, func(), <-chan error) {
	t.Helper()
	prepared := make(chan int, 1)
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	t.Cleanup(resume)
	done := runReloadOperation(func() error {
		return m.reload(cfg, func(c ExportConfig) (*export, error) {
			e, err := pinExport(c)
			if err == nil && c.Name == name {
				prepared <- e.root
				<-release
			}
			return e, err
		})
	})
	select {
	case fd := <-prepared:
		return fd, resume, done
	case err := <-done:
		t.Fatalf("reload returned before pinning %q: %v", name, err)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for pin of %q", name)
	}
	return -1, nil, nil
}

func TestReloadRejectsWritableGrantChurnBeforePublishingQuota(t *testing.T) {
	for _, tc := range []struct {
		name       string
		start, end bool
	}{
		{name: "start", start: true},
		{name: "finish", end: true},
		{name: "start-and-finish", start: true, end: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := ExportConfig{Name: "data", HostPath: t.TempDir(), MaxBytes: 8}
			must(t, os.WriteFile(old.HostPath+"/seed", []byte("old"), 0600))
			m := manager(t, old)
			var writer *Server
			startWriter := func() error {
				var err error
				writer, err = m.NewServer("writer", grantFor("data", false))
				return err
			}
			if !tc.start {
				must(t, startWriter())
			}
			next := old
			next.MaxBytes = 12
			if !tc.end {
				// No overlap can mask failure to advance writeGen on start.
				next.HostPath = t.TempDir()
			}
			staged, resume, done := pauseReload(t, m, enabledExports(next), "data")
			if tc.start {
				must(t, awaitReloadEvent(t, runReloadOperation(startWriter)))
			}
			c := pipeClient(t, writer)
			_, err := c.Hello("data")
			must(t, err)
			h, err := c.Open("seed", OpenFlagRdWr)
			must(t, err)
			_, err = c.Write(h, 3, []byte("grow"))
			must(t, err)
			if tc.end {
				must(t, awaitReloadEvent(t, runReloadOperation(func() error { return m.StopSandbox("writer") })))
			}
			resume()
			wantErr(t, awaitReloadEvent(t, done), unix.EBUSY)
			wantErr(t, unix.Fstat(staged, &unix.Stat_t{}), unix.EBADF)

			current := mount(t, m, "after-abort", true)
			h, err = current.Open("seed", OpenFlagRdOnly)
			must(t, err)
			checkRead(t, current, h, "oldgrow")
			must(t, m.StopSandbox("after-abort"))
			must(t, m.StopSandbox("writer"))
			must(t, m.Reload(enabledExports(next)))
			c = mount(t, m, "after-retry", false)
			stats, err := c.Statfs()
			must(t, err)
			wantFree := int64(12)
			if tc.end {
				wantFree -= 7
			}
			if stats.FreeBytes != wantFree {
				t.Fatalf("free bytes after reload = %d, want %d", stats.FreeBytes, wantFree)
			}
		})
	}
}

func TestReloadChecksGrantsAdmittedWhileScanning(t *testing.T) {
	old := ExportConfig{Name: "data", HostPath: t.TempDir()}
	next := ExportConfig{Name: "data", HostPath: old.HostPath + "/child"}
	must(t, os.Mkdir(next.HostPath, 0700))
	m := manager(t, old)
	_, resume, done := pauseReload(t, m, enabledExports(next), "data")
	// A read-only grant keeps the old export live without changing writeGen.
	must(t, awaitReloadEvent(t, runReloadOperation(func() error {
		if err := m.ValidateMounts(grantFor("data", true)); err != nil {
			return err
		}
		_, err := m.NewServer("late-reader", grantFor("data", true))
		return err
	})))
	resume()
	wantErr(t, awaitReloadEvent(t, done), unix.EBUSY)
	must(t, m.StopSandbox("late-reader"))
	must(t, m.Reload(enabledExports(next)))
}

func TestReloadKeepsReusedPinWhileLastRetiredGrantCloses(t *testing.T) {
	root := filepath.Join(t.TempDir(), "export")
	must(t, os.Mkdir(root, 0700))
	must(t, os.WriteFile(root+"/file", []byte("pinned"), 0600))
	old := DefaultExportConfig("data", root)
	m := manager(t, old)
	_, err := m.NewServer("retired", grantFor("data", true))
	must(t, err)
	must(t, m.Reload(enabledExports(DefaultExportConfig("data", t.TempDir()))))

	other := ExportConfig{Name: "other", HostPath: t.TempDir()}
	_, resume, done := pauseReload(t, m, enabledExports(old, other), "other")
	must(t, awaitReloadEvent(t, runReloadOperation(func() error { return m.StopSandbox("retired") })))
	must(t, os.Rename(root, root+"-moved"))
	must(t, os.Mkdir(root, 0700))
	must(t, os.WriteFile(root+"/file", []byte("replacement"), 0600))
	resume()
	must(t, awaitReloadEvent(t, done))

	c := mount(t, m, "reused", true)
	h, err := c.Open("file", OpenFlagRdOnly)
	must(t, err)
	checkRead(t, c, h, "pinned")
}

func TestReloadRevalidatesReusedPinAgainstMovedRetiringRoot(t *testing.T) {
	for _, tc := range []struct {
		name     string
		readOnly bool
	}{
		{name: "writable"},
		{name: "independent-read-only", readOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reused := ExportConfig{Name: "data", HostPath: t.TempDir(), ReadOnly: tc.readOnly}
			retiring := ExportConfig{Name: "data", HostPath: t.TempDir(), ReadOnly: tc.readOnly}
			must(t, os.WriteFile(reused.HostPath+"/seed", []byte("reused"), 0600))
			m := manager(t, reused)
			_, err := m.NewServer("reused-reader", grantFor("data", true))
			must(t, err)
			must(t, m.Reload(enabledExports(retiring)))
			_, err = m.NewServer("retiring-reader", grantFor("data", true))
			must(t, err)

			other := DefaultExportConfig("other", t.TempDir())
			cfg := enabledExports(reused, other)
			staged, resume, done := pauseReload(t, m, cfg, "other")
			// Configured paths stay disjoint, but the reused fd is now
			// above the retiring grant's fd.
			must(t, os.Rename(retiring.HostPath, reused.HostPath+"/moved"))
			resume()
			err = awaitReloadEvent(t, done)
			if tc.readOnly {
				must(t, err)
			} else {
				wantErr(t, err, unix.EBUSY)
				wantErr(t, unix.Fstat(staged, &unix.Stat_t{}), unix.EBADF)
				wantErr(t, m.ValidateMounts(grantFor("other", true)), unix.EACCES)
				must(t, m.StopSandbox("retiring-reader"))
				must(t, m.Reload(cfg))
			}

			c := mount(t, m, "after-reload", true)
			h, err := c.Open("seed", OpenFlagRdOnly)
			must(t, err)
			checkRead(t, c, h, "reused")
		})
	}
}

func TestReloadRevalidatesOverlapsBetweenReusedPins(t *testing.T) {
	data := ExportConfig{Name: "data", HostPath: t.TempDir()}
	other := DefaultExportConfig("other", t.TempDir())
	must(t, os.WriteFile(filepath.Join(data.HostPath, "seed"), []byte("reused"), 0600))
	m := manager(t, data, other)
	cfg := enabledExports(data, other)

	// Both configs are unchanged; only the pinned roots now overlap.
	moved := filepath.Join(other.HostPath, "moved")
	must(t, os.Rename(data.HostPath, moved))
	wantErr(t, m.Reload(cfg), unix.EBUSY)

	must(t, os.Rename(moved, data.HostPath))
	must(t, m.Reload(cfg))
	c := mount(t, m, "after-restore", true)
	h, err := c.Open("seed", OpenFlagRdOnly)
	must(t, err)
	checkRead(t, c, h, "reused")
}

func TestCloseJoinsReloadAfterDrainingServers(t *testing.T) {
	old := DefaultExportConfig("data", t.TempDir())
	m := manager(t, old)
	active, err := m.NewServer("active", grantFor("data", true))
	must(t, err)
	c := pipeClient(t, active)
	_, err = c.Hello("data")
	must(t, err)
	reused := active.grants["data"].root

	next := ExportConfig{Name: "other", HostPath: t.TempDir()}
	staged, resume, done := pauseReload(t, m, enabledExports(old, next), "other")
	closeAndCheckPins := func() error {
		if err := m.Close(); err != nil {
			return err
		}
		for _, fd := range []int{reused, staged} {
			if err := unix.Fstat(fd, &unix.Stat_t{}); !errors.Is(err, unix.EBADF) {
				return fmt.Errorf("export fd %d after Close: Fstat = %v, want EBADF", fd, err)
			}
		}
		return nil
	}
	first := runReloadOperation(closeAndCheckPins)
	wantErr(t, awaitReloadEvent(t, runReloadOperation(func() error {
		var b [1]byte
		_, err := c.conn.Read(b[:])
		return err
	})), io.EOF)
	must(t, awaitReloadEvent(t, runReloadOperation(active.Close)))
	must(t, unix.Fstat(reused, &unix.Stat_t{}))
	must(t, unix.Fstat(staged, &unix.Stat_t{}))

	second := runReloadOperation(closeAndCheckPins)
	select {
	case err := <-first:
		t.Fatalf("Close returned before the paused reload could clean up: %v", err)
	case err := <-second:
		t.Fatalf("concurrent Close returned before reload could clean up: %v", err)
	case <-time.After(25 * time.Millisecond):
	}

	resume()
	must(t, awaitReloadEvent(t, first))
	must(t, awaitReloadEvent(t, second))
	wantErr(t, awaitReloadEvent(t, done), net.ErrClosed)
}

func TestReloadConcurrentClose(t *testing.T) {
	old := DefaultExportConfig("data", t.TempDir())
	next := DefaultExportConfig("data", t.TempDir())
	m := manager(t, old)
	retired, err := m.NewServer("retired", grantFor("data", true))
	must(t, err)
	c := pipeClient(t, retired)
	_, err = c.Hello("data")
	must(t, err)
	h, err := c.Open(".", OpenFlagDirectory)
	must(t, err)
	must(t, m.Reload(enabledExports(next)))
	current, err := m.NewServer("current", grantFor("data", true))
	must(t, err)

	start := make(chan struct{})
	reloads := make(chan error, 6)
	for _, cfg := range []Config{enabledExports(old), {}, enabledExports(next), {}, enabledExports(old), enabledExports(next)} {
		go func() {
			<-start
			reloads <- m.Reload(cfg)
		}()
	}
	closes := make(chan error, 3)
	for _, closeFn := range []func() error{m.Close, m.Close, func() error { return m.StopSandbox("retired") }} {
		go func() {
			<-start
			closes <- closeFn()
		}()
	}
	close(start)
	for range cap(reloads) {
		if err := <-reloads; err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("concurrent reload: %v", err)
		}
	}
	for range cap(closes) {
		must(t, <-closes)
	}
	wantErr(t, m.Reload(enabledExports(next)), net.ErrClosed)
	_, err = c.Read(h, 0, 1)
	wantErr(t, err, unix.EIO)
	for _, s := range []*Server{retired, current} {
		wantErr(t, unix.Fstat(s.grants["data"].root, &unix.Stat_t{}), unix.EBADF)
	}
}
