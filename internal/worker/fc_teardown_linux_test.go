//go:build linux

package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const fcTeardownCharge = 1 << 30

type fcTeardownDriver struct {
	fcAbsentDriver
	id    string
	calls []string
	stop  func() error
}

func (d *fcTeardownDriver) removal(call, id string, slot int) error {
	if id != d.id || slot != fcFencedSlot {
		return errors.New("wrong native ID or slot")
	}
	d.calls = append(d.calls, call)
	if d.stop != nil {
		return d.stop()
	}
	return nil
}

func (d *fcTeardownDriver) Kill(_ context.Context, id string) error {
	return d.removal("kill", id, fcFencedSlot)
}

func (d *fcTeardownDriver) KillSlot(_ context.Context, id string, slot int) error {
	return d.removal("kill-slot", id, slot)
}

func (d *fcTeardownDriver) StopForRewind(_ context.Context, id string, slot int) error {
	return d.removal("stop-for-rewind", id, slot)
}

func (d *fcTeardownDriver) CleanDeadSlot(_ context.Context, id string, slot int, run firecracker.RunIdentity) error {
	if run != fcFencedBirth {
		return errors.New("wrong birth for dead-slot cleanup")
	}
	return d.removal("clean-dead-slot", id, slot)
}

func (d *fcTeardownDriver) DownDeadNetwork(_ context.Context, id string, slot int, run firecracker.RunIdentity) error {
	if run != fcFencedBirth {
		return errors.New("wrong birth for dead network cleanup")
	}
	return d.removal("down-dead-network", id, slot)
}

func fcTeardownFixture(t *testing.T) (*Firecracker, *fcTeardownDriver, core.Instance, fcNetwork, string) {
	t.Helper()
	f, claim, i := fcFencedPlain(t)
	fcFencedRegister(t, claim, fcFencedBirth)
	fcMust(t, claim.Finish(true, true))
	fcFencedLocalResidue(t, f, i.ID, false, true)
	n, err := f.readNetwork(i.ID)
	fcMust(t, err)
	n.Receipt.Birth = "teardown-birth"
	store, err := templatebuild.OpenBaseStore(t.TempDir())
	fcMust(t, err)
	f.BaseStore = store
	n.BaseImageSHA256 = fcNetworkTestBase(t, store, "teardown base")
	fcMust(t, f.pinSnapshotBase(n.BaseImageSHA256, "vm:"+i.ID))
	fcMust(t, f.writeNetwork(i.ID, n))
	d := &fcTeardownDriver{id: i.ID}
	f.driver = d

	bin := t.TempDir()
	trace := filepath.Join(bin, "trace")
	fcMust(t, os.WriteFile(trace, nil, 0600))
	fcMust(t, os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\n[ \"$1\" = -n ] || exit 1\nshift\nexec \"$@\"\n"), 0700))
	f.w.config.Helper = filepath.Join(bin, "helper")
	fcMust(t, os.WriteFile(f.w.config.Helper, []byte(`#!/bin/sh
[ "$2" = --id ] && [ "$3" = "$FC_TEARDOWN_ID" ] && [ "$4" = --slot ] && [ "$5" = 7 ] && [ "$#" = 5 ] || exit 1
printf '%s\n' "$1" >> "$FC_TEARDOWN_TRACE"
case $1 in
status) printf '{"slot":7}';;
net-down) [ "$FC_TEARDOWN_FAIL_DOWN" != yes ] || { echo 'net-down refused' >&2; exit 1; };;
*) exit 1;;
esac
`), 0700))
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
	t.Setenv("FC_TEARDOWN_ID", i.ID)
	t.Setenv("FC_TEARDOWN_TRACE", trace)
	t.Setenv("FC_TEARDOWN_FAIL_DOWN", "no")

	fcMust(t, claim.node.beginResidentRemoval(i.ID, f.w.config.Home, true))
	t.Cleanup(func() { claim.node.endResidentRemoval(i.ID) })
	return f, d, i, n, trace
}

type fcTeardownPagerBacking struct {
	entered chan struct{}
	release <-chan struct{}
	err     error
}

func (*fcTeardownPagerBacking) Size() int64 { return 4096 }

func (*fcTeardownPagerBacking) PlanBatch(_, maxLen, _ int64) (int64, bool, error) {
	return maxLen, true, nil
}

func (*fcTeardownPagerBacking) ReadAt(dst []byte, _ int64) error {
	clear(dst)
	return nil
}

func (b *fcTeardownPagerBacking) Close() error {
	if b.entered != nil {
		close(b.entered)
		<-b.release
	}
	return b.err
}

func fcTeardownPager(t *testing.T, f *Firecracker, id string, backing *fcTeardownPagerBacking) *firecracker.UFFDHandler {
	t.Helper()
	h, err := firecracker.NewUFFDHandler(filepath.Join(f.vmDir(id), "uffd.sock"), backing)
	fcMust(t, err)
	f.uffd.handlers = map[string]fcUFFDRegistration{id: {handler: h}}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func fcTeardownPath(t *testing.T, path string, exists bool) {
	t.Helper()
	_, err := os.Lstat(path)
	if exists && err != nil || !exists && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s: want exists=%t, stat error=%v", path, exists, err)
	}
}

func TestFCTeardownWaitsForBothCleanupBranches(t *testing.T) {
	f, d, i, n, trace := fcTeardownFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stopStarted, allowStop := make(chan struct{}), make(chan struct{})
	pagerStarted, allowPager := make(chan struct{}), make(chan struct{})
	networkStarted, allowNetwork := make(chan struct{}), make(chan struct{})
	stop := sync.OnceFunc(func() { close(allowStop) })
	pager := sync.OnceFunc(func() { close(allowPager) })
	network := sync.OnceFunc(func() { close(allowNetwork) })
	d.stop = func() error {
		close(stopStarted)
		<-allowStop
		return nil
	}
	pagerErr := errors.New("pager close failed")
	h := fcTeardownPager(t, f, i.ID, &fcTeardownPagerBacking{entered: pagerStarted, release: allowPager, err: pagerErr})
	// The first detach is pre-stop. The second occurs in downNetwork after the
	// status reply, and holds that branch before the destructive helper call.
	var detaches int
	f.auditDetach = func(_ int, _ string) {
		detaches++
		if detaches == 2 {
			close(networkStarted)
			<-allowNetwork
		}
	}
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		err = f.teardownVM(ctx, i, i.ID, nil, nil)
	}()
	t.Cleanup(func() { stop(); pager(); network(); <-done })
	waitFor := func(state <-chan struct{}, name string) {
		t.Helper()
		select {
		case <-state:
		case <-ctx.Done():
			t.Fatalf("did not reach %s", name)
		}
	}
	waitFor(stopStarted, "stop dispatch")
	if f.uffdHandler(i.ID) != h || len(fcBytes(t, trace)) != 0 {
		t.Fatal("teardown effects ran before stop was confirmed")
	}
	stop()
	waitFor(pagerStarted, "pager close")
	waitFor(networkStarted, "network teardown while pager close is blocked")
	f.netMu.RLock()
	retiring := f.retiringNet[i.ID]
	f.netMu.RUnlock()
	if retiring != n.Index || f.w.resources.Status().CommittedMemoryBytes != fcTeardownCharge {
		t.Fatal("slot or resident custody was not held across cleanup")
	}
	fcTeardownPath(t, f.netPath(i.ID), true)
	fcTeardownPath(t, f.materializedSnapshotDir(i.ID), true)
	fcTeardownPath(t, f.vmDir(i.ID), true)
	fcCheckNetworkBaseGC(t, f.BaseStore)
	pager()
	waitFor(h.Done(), "pager retirement")
	fcTeardownPath(t, f.netPath(i.ID), true)
	if f.w.resources.Status().CommittedMemoryBytes != fcTeardownCharge {
		t.Fatal("resident settled before network teardown")
	}
	network()
	waitFor(done, "resident settlement")
	if !errors.Is(err, pagerErr) || f.w.resources.Status().CommittedMemoryBytes != 0 || f.uffdHandler(i.ID) != nil {
		t.Fatalf("pager close error must be reported without blocking settlement: %v", err)
	}
	for _, path := range []string{f.netPath(i.ID), f.materializedSnapshotDir(i.ID), f.vmDir(i.ID)} {
		fcTeardownPath(t, path, false)
	}
	if got := string(fcBytes(t, trace)); got != "status\nnet-down\n" {
		t.Fatalf("network commands = %q", got)
	}
	fcCheckNetworkBaseGC(t, f.BaseStore, n.BaseImageSHA256)
	_, err = f.reserveSlot("next", fcNetwork{Index: n.Index})
	fcMust(t, err)
}

func TestFCTeardownReportsCleanupErrorsBeforeUnlinkOrSettlement(t *testing.T) {
	for _, tc := range []struct {
		name           string
		networkFailure bool
	}{
		{name: "local-failure"},
		{name: "both-branches-fail", networkFailure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _, i, n, trace := fcTeardownFixture(t)
			// A symlink loop in the materialized directory's parent produces a
			// RemoveAll failure even as root, without obstructing the VM path.
			mat := f.materializedSnapshotDir(i.ID)
			fcMust(t, os.Remove(mat))
			fcMust(t, os.Remove(filepath.Dir(mat)))
			fcMust(t, os.Symlink("snapshots", filepath.Dir(mat)))
			pagerErr := errors.New("pager close failed")
			fcTeardownPager(t, f, i.ID, &fcTeardownPagerBacking{err: pagerErr})
			if tc.networkFailure {
				t.Setenv("FC_TEARDOWN_FAIL_DOWN", "yes")
			}
			err := f.teardownVM(t.Context(), i, i.ID, nil, nil)
			if !errors.Is(err, unix.ELOOP) || !errors.Is(err, pagerErr) || strings.Contains(err.Error(), "net-down refused") != tc.networkFailure {
				t.Fatalf("cleanup failures not joined: %v", err)
			}
			fcTeardownPath(t, f.vmDir(i.ID), false)
			fcTeardownPath(t, f.netPath(i.ID), true)
			if got := string(fcBytes(t, trace)); got != "status\nnet-down\n" || f.w.resources.Status().CommittedMemoryBytes != fcTeardownCharge {
				t.Fatalf("teardown failed to run independent cleanup or released custody: %q", got)
			}
			if tc.networkFailure {
				fcCheckNetworkBaseGC(t, f.BaseStore)
			} else {
				fcCheckNetworkBaseGC(t, f.BaseStore, n.BaseImageSHA256)
			}
			if _, err := f.reserveSlot("next", fcNetwork{Index: n.Index}); err == nil {
				t.Fatal("released slot after incomplete teardown")
			}
		})
	}
}

func TestFCTeardownRequiresConfirmedStop(t *testing.T) {
	f, d, i, _, trace := fcTeardownFixture(t)
	h := fcTeardownPager(t, f, i.ID, &fcTeardownPagerBacking{})
	stopErr := errors.New("could not confirm native stop")
	d.stop = func() error { return stopErr }
	if err := f.teardownVM(t.Context(), i, i.ID, nil, nil); !errors.Is(err, stopErr) {
		t.Fatalf("lost stop error: %v", err)
	}
	for _, path := range []string{f.netPath(i.ID), f.materializedSnapshotDir(i.ID), f.vmDir(i.ID)} {
		fcTeardownPath(t, path, true)
	}
	if f.uffdHandler(i.ID) != h || len(fcBytes(t, trace)) != 0 || f.w.resources.Status().CommittedMemoryBytes != fcTeardownCharge {
		t.Fatal("failed stop permitted cleanup or settlement")
	}
	fcCheckNetworkBaseGC(t, f.BaseStore)
}

func TestFCTeardownRetiresPagerOnReservationFailure(t *testing.T) {
	f, d, i, n, trace := fcTeardownFixture(t)
	pagerErr := errors.New("pager close failed")
	h := fcTeardownPager(t, f, i.ID, &fcTeardownPagerBacking{err: pagerErr})
	// Conflicting retirement evidence prevents release even after a successful kill.
	f.retiringNet = map[string]int{i.ID: n.Index + 1}
	err := f.teardownVM(t.Context(), i, i.ID, nil, nil)
	if !slices.Equal(d.calls, []string{"kill-slot"}) || !errors.Is(err, errIndeterminateCustody) || !errors.Is(err, pagerErr) {
		t.Fatalf("stop and reservation/pager errors = %v, %v", d.calls, err)
	}
	select {
	case <-h.Done():
	default:
		t.Fatal("stopped pager still running")
	}
	if f.uffdHandler(i.ID) != nil || len(fcBytes(t, trace)) != 0 || f.w.resources.Status().CommittedMemoryBytes != fcTeardownCharge {
		t.Fatal("pager registration survived or reservation failure released custody")
	}
	if f.retiringNet[i.ID] != n.Index+1 || f.netUsed[n.Index] != i.ID {
		t.Fatal("reservation failure changed slot ownership")
	}
	for _, path := range []string{f.netPath(i.ID), f.materializedSnapshotDir(i.ID), f.vmDir(i.ID)} {
		fcTeardownPath(t, path, true)
	}
	fcCheckNetworkBaseGC(t, f.BaseStore)
}

func TestFCTeardownNetworkRecordFailure(t *testing.T) {
	for _, tc := range []struct {
		name, call string
	}{
		{name: "absent", call: "kill"},
		{name: "invalid", call: "kill"},
		{name: "unpin-failed", call: "kill-slot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, d, i, _, trace := fcTeardownFixture(t)
			store, path := f.BaseStore, f.netPath(i.ID)
			// Prime the slot index from the valid record before simulating
			// residue from a previous attempt or corruption in the record.
			fcMust(t, f.scanNetworksLocked(filepath.Dir(path)))
			switch tc.name {
			case "absent":
				fcMust(t, os.Remove(path))
			case "invalid":
				fcMust(t, os.WriteFile(path, []byte(`{}`), 0600))
			case "unpin-failed":
				f.BaseStore = nil
			}
			err := f.teardownVM(t.Context(), i, i.ID, nil, nil)
			settled := tc.name == "absent"
			if (err == nil) != settled || !slices.Equal(d.calls, []string{tc.call}) {
				t.Fatalf("unexpected teardown result: native=%v err=%v", d.calls, err)
			}
			for _, local := range []string{f.materializedSnapshotDir(i.ID), f.vmDir(i.ID)} {
				fcTeardownPath(t, local, false)
			}
			fcTeardownPath(t, path, !settled)
			wantTrace := ""
			if tc.name == "unpin-failed" {
				wantTrace = "status\nnet-down\n"
			}
			if got := string(fcBytes(t, trace)); got != wantTrace || (f.w.resources.Status().CommittedMemoryBytes == 0) != settled {
				t.Fatalf("wrong network effects or settlement: %q", got)
			}
			fcCheckNetworkBaseGC(t, store)
		})
	}
}

func TestFCTeardownMissingCleanerRetainsCustody(t *testing.T) {
	for _, tc := range []struct {
		name      string
		airGapped bool
	}{
		{"air-gapped", true},
		{"networked", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, d, i, n, trace := fcTeardownFixture(t)
			f.driver = &d.fcAbsentDriver
			h := fcTeardownPager(t, f, i.ID, &fcTeardownPagerBacking{})
			fcMust(t, f.reserveNetworkRetirement(i.ID, n.Index))
			stopped := &firecracker.Status{Slot: n.Index, Run: fcFencedBirth, AirGapped: tc.airGapped}
			if err := f.teardownVM(t.Context(), i, i.ID, nil, stopped); !errors.Is(err, errIndeterminateCustody) {
				t.Fatalf("missing cleaner: %v", err)
			}
			if d.kills != 0 || len(fcBytes(t, trace)) != 0 || f.uffdHandler(i.ID) != h ||
				f.retiringNet[i.ID] != n.Index || f.w.resources.Status().CommittedMemoryBytes != fcTeardownCharge {
				t.Fatal("missing cleaner permitted fallback removal or released custody")
			}
			fcTeardownPath(t, f.netPath(i.ID), true)
			fcTeardownPath(t, f.vmDir(i.ID), true)
			fcCheckNetworkBaseGC(t, f.BaseStore)
		})
	}
}

func TestFCTeardownRetainedAndStoppedCustody(t *testing.T) {
	for _, tc := range []struct {
		name, call string
		retained   bool
		stopped    *firecracker.Status
	}{
		{name: "retained", call: "stop-for-rewind", retained: true},
		{name: "stopped", call: "clean-dead-slot", stopped: &firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth, AirGapped: true}},
		{name: "networked", call: "down-dead-network", stopped: &firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth}},
		{name: "never-started", stopped: &firecracker.Status{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, d, i, n, trace := fcTeardownFixture(t)
			fcTeardownPager(t, f, i.ID, &fcTeardownPagerBacking{})
			var retained *fcNetwork
			if tc.retained {
				retained = &n
			} else {
				// The caller owns the slot retirement reservation for stopped VMs.
				fcMust(t, f.reserveNetworkRetirement(i.ID, n.Index))
			}
			fcMust(t, f.teardownVM(t.Context(), i, i.ID, retained, tc.stopped))
			var want []string
			if tc.call != "" {
				want = []string{tc.call}
			}
			if !slices.Equal(d.calls, want) || len(fcBytes(t, trace)) != 0 {
				t.Fatalf("unexpected helper dispatches: native=%v want=%v", d.calls, want)
			}
			fcTeardownPath(t, f.materializedSnapshotDir(i.ID), false)
			fcTeardownPath(t, f.vmDir(i.ID), false)
			fcTeardownPath(t, f.netPath(i.ID), tc.retained)
			if f.w.resources.Status().CommittedMemoryBytes != 0 || f.uffdHandler(i.ID) != nil {
				t.Fatal("did not retire the old resident and its pager")
			}
			if tc.retained {
				fcCheckNetworkBaseGC(t, f.BaseStore)
			} else {
				fcCheckNetworkBaseGC(t, f.BaseStore, n.BaseImageSHA256)
			}
			if _, err := f.reserveSlot("next", fcNetwork{Index: n.Index}); (err != nil) != tc.retained {
				t.Fatalf("slot custody disagrees with retained=%t: %v", tc.retained, err)
			}
		})
	}
}
