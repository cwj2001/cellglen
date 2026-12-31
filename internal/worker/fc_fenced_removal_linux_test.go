//go:build linux

package worker

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

const fcFencedSlot = 7

var fcFencedBirth = firecracker.RunIdentity{PID: math.MaxInt32, StartTicks: 123}

type fcFencedTestDriver struct {
	exitCustodyDriver
	cleaned     int
	cleanedID   string
	cleanCheck  func() error
	orphanFence func() error
}

func (d *fcFencedTestDriver) CleanDeadSlot(_ context.Context, id string, slot int, run firecracker.RunIdentity) error {
	if id == "" || slot != d.status.Slot || run != d.status.Run || d.status.Alive || !d.status.AirGapped {
		return errors.New("mismatched dead slot cleanup")
	}
	if d.cleanCheck != nil {
		if err := d.cleanCheck(); err != nil {
			return err
		}
	}
	d.cleaned++
	d.cleanedID = id
	d.status = firecracker.Status{}
	return nil
}

func (d *fcFencedTestDriver) KillUFFDRun(context.Context, string, int, firecracker.RunIdentity) error {
	if d.orphanFence != nil {
		return d.orphanFence()
	}
	d.uffdKills++
	return errors.New("unexpected UFFD kill")
}

func fcFencedPlain(t *testing.T) (*Firecracker, *StartupClaim, core.Instance) {
	t.Helper()
	home := t.TempDir()
	n := openNumeric(t, filepath.Join(home, "authority"), Guaranteed, 8<<30, numericReader())
	i := core.Instance{ID: "custody"}
	c, err := n.Acquire(t.Context(), i.ID, home, 1000, 1<<30)
	fcMust(t, err)
	fcMust(t, c.BeginNative())
	return &Firecracker{w: &Worker{resources: n, config: Config{Home: home, Helper: "/helper", OperationTimeoutSeconds: 2}}}, c, i
}

func fcFencedRegister(t *testing.T, claim *StartupClaim, run firecracker.RunIdentity) {
	t.Helper()
	fcMust(t, claim.Register(RunIdentity{PID: uint32(run.PID), StartTicks: run.StartTicks, UID: uint32(os.Getuid())}, "/pinned/native"))
}

func fcFencedLocalResidue(t *testing.T, f *Firecracker, id string, airGapped, networkRecord bool) {
	t.Helper()
	if networkRecord {
		fcMust(t, os.MkdirAll(filepath.Dir(f.netPath(id)), 0700))
		fcMust(t, f.writeNetwork(id, fcNetwork{Index: fcFencedSlot, Vsock: airGapped}))
	}
	fcMust(t, os.MkdirAll(f.vmDir(id), 0700))
	fcMust(t, os.MkdirAll(f.materializedSnapshotDir(id), 0700))
	f.netUsed = map[int]string{fcFencedSlot: id}
	f.netByID = map[string]int{id: fcFencedSlot}
}

func TestFirecrackerRemoveFencedRefusesUnprovenBirth(t *testing.T) {
	for _, name := range []string{"helper-unavailable", "empty-status-no-birth", "partial-birth", "different-birth", "different-slot", "reused-slot", "different-kind", "helper-live", "accepted-live", "no-custody-driver"} {
		t.Run(name, func(t *testing.T) {
			f, claim, i := fcFencedPlain(t)
			d := &fcFencedTestDriver{exitCustodyDriver: exitCustodyDriver{status: firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth, AirGapped: true}}}
			f.driver = d
			fcFencedLocalResidue(t, f, i.ID, true, name != "reused-slot")
			if name != "empty-status-no-birth" {
				birth := fcFencedBirth
				if name == "accepted-live" {
					var err error
					birth, _, err = firecracker.ProcessIdentity(os.Getpid())
					fcMust(t, err)
					d.status.Run = birth
				}
				fcFencedRegister(t, claim, birth)
			}
			fcMust(t, claim.Finish(true, true))
			n := claim.node
			_ = n.markNativeCustodyUnknown(i.ID, errors.New("lost custody"))
			switch name {
			case "helper-unavailable":
				d.statusErr = unix.EIO
			case "empty-status-no-birth":
				d.status = firecracker.Status{}
			case "partial-birth":
				_, err := n.db.Exec("UPDATE resident SET start_ticks=0 WHERE sid=?", i.ID)
				fcMust(t, err)
			case "different-birth":
				d.status.Run.StartTicks++
			case "different-slot":
				d.status.Slot++
			case "reused-slot":
				delete(f.netByID, i.ID)
				f.netUsed[fcFencedSlot] = "different-sandbox"
			case "different-kind":
				d.status.AirGapped = false
			case "helper-live":
				d.status.Alive = true
			case "no-custody-driver":
				f.driver = struct{ fcDriver }{d}
			}
			if err := f.RemoveFenced(t.Context(), i); !errors.Is(err, errIndeterminateCustody) {
				t.Fatalf("unproven death authorized removal: %v", err)
			}
			if err := f.ProveInstanceAbsent(t.Context(), i.ID); !errors.Is(err, errIndeterminateCustody) {
				t.Fatalf("unproven death authorized absence: %v", err)
			}
			_, err := os.Stat(f.vmDir(i.ID))
			fcMust(t, err)
			if d.kills+d.uffdKills+d.aliveChecks+d.cleaned != 0 || !n.NativeCustodyUnknown(i.ID) || n.Status().CommittedMemoryBytes != 1<<30 || f.netUsed[fcFencedSlot] == "" {
				t.Fatalf("failed proof changed native or ledger custody: driver=%+v status=%+v net=%v", d, n.Status(), f.netUsed)
			}
		})
	}
}

func TestFirecrackerRemoveFencedDeadSlots(t *testing.T) {
	for _, tc := range []struct {
		name                                  string
		workerFence, networkRecord, airGapped bool
	}{
		{name: "agent-only-air-gapped", networkRecord: true, airGapped: true},
		{name: "worker-only-missing-network-record", workerFence: true},
		{name: "air-gapped-missing-network-record", workerFence: true, airGapped: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, claim, i := fcFencedPlain(t)
			n, home := claim.node, f.w.config.Home
			fcFencedRegister(t, claim, fcFencedBirth)
			fcMust(t, claim.Finish(true, true))
			fcFencedLocalResidue(t, f, i.ID, tc.airGapped, tc.networkRecord)
			if tc.workerFence {
				_ = n.markNativeCustodyUnknown(i.ID, errors.New("lost custody"))
			}

			statusPath, logPath, failurePath := filepath.Join(home, "status"), filepath.Join(home, "calls"), filepath.Join(home, "fail-cleanup")
			t.Setenv("PATH", home)
			t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
			t.Setenv("FC_FENCED_STATUS", statusPath)
			t.Setenv("FC_FENCED_LOG", logPath)
			t.Setenv("FC_FENCED_FAILURE", failurePath)
			fcMust(t, os.WriteFile(filepath.Join(home, "sudo"), []byte(`#!/bin/sh
shift 2
case "$1" in
status) /bin/cat "$FC_FENCED_STATUS";;
clean|net-down)
  printf '%s\n' "$*" >> "$FC_FENCED_LOG"
  [ ! -e "$FC_FENCED_FAILURE" ] || exit 1
  printf '{}' > "$FC_FENCED_STATUS";;
*) printf 'unexpected: %s\n' "$*" >> "$FC_FENCED_LOG"; exit 1;;
esac
`), 0700))
			f.driver = fcDriverAdapter{&firecracker.Driver{Root: home, Helper: f.w.config.Helper}}
			writeStatus := func(alive bool) {
				data, err := json.Marshal(firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth, Alive: alive, AirGapped: tc.airGapped})
				fcMust(t, err)
				fcMust(t, os.WriteFile(statusPath, data, 0600))
			}
			writeStatus(true)
			if err := f.RemoveFenced(t.Context(), i); !errors.Is(err, errIndeterminateCustody) {
				t.Fatalf("live slot was not protected: %v", err)
			}
			if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("live slot reached a mutating helper: %v", err)
			}
			writeStatus(false)
			if !tc.networkRecord {
				fcMust(t, os.RemoveAll(f.vmDir(i.ID)))
				fcMust(t, os.RemoveAll(f.materializedSnapshotDir(i.ID)))
				fcMust(t, f.ProveInstanceAbsent(t.Context(), i.ID))
				if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("passive dead-slot proof dispatched cleanup: %v", err)
				}
			}
			fcMust(t, os.WriteFile(failurePath, nil, 0600))
			if err := f.RemoveFenced(t.Context(), i); !errors.Is(err, errIndeterminateCustody) || n.Status().CommittedMemoryBytes != 1<<30 || f.netUsed[fcFencedSlot] != i.ID {
				t.Fatalf("failed helper cleanup settled resources: %v %+v %v", err, n.Status(), f.netUsed)
			}
			fcMust(t, os.Remove(failurePath))
			fcMust(t, f.RemoveFenced(t.Context(), i))
			fcMust(t, f.ProveInstanceAbsent(t.Context(), i.ID))
			verb := "net-down"
			if tc.airGapped {
				verb = "clean"
			}
			want := verb + " --id " + i.ID + " --slot 7 --pid " + strconv.Itoa(fcFencedBirth.PID) + " --start-ticks 123\n"
			if got := string(fcBytes(t, logPath)); got != want+want {
				t.Fatalf("unexpected teardown dispatch (including retry): %q", got)
			}
			if n.NativeCustodyUnknown(i.ID) || n.Status().CommittedMemoryBytes != 0 || len(f.netUsed) != 0 || len(f.netByID) != 0 {
				t.Fatalf("dead slot cleanup stranded resources: %+v %v", n.Status(), f.netUsed)
			}
		})
	}
}

func TestFirecrackerRemoveFencedNativeAlias(t *testing.T) {
	ctx := t.Context()
	f, claim, i := fcFencedPlain(t)
	n := claim.node
	fcFencedRegister(t, claim, fcFencedBirth)
	fcMust(t, claim.Finish(true, true))
	fcFencedLocalResidue(t, f, i.ID, true, true)

	store, err := templatebuild.OpenBaseStore(t.TempDir())
	fcMust(t, err)
	f.BaseStore = store
	basePath := filepath.Join(t.TempDir(), "base.ext4")
	fcMust(t, os.WriteFile(basePath, make([]byte, 4096), 0600))
	base, err := store.AcquireBase(ctx, basePath)
	fcMust(t, err)
	network, err := f.readNetwork(i.ID)
	fcMust(t, err)
	network.BaseImageSHA256 = base.ID
	fcMust(t, f.writeNetwork(i.ID, network))
	const nativeID = "sb-22222222222222222222222222222222"
	bindTestAlias(t, f, i.ID, nativeID)
	fcMust(t, f.pinSnapshotBase(base.ID, "vm:"+nativeID))
	fcMust(t, n.RestoreCustodyFence(ctx, i.ID))

	keys := []string{nativeBindingKey + i.ID, nativeOwnerKey + nativeID}
	mustState := func(want string) {
		t.Helper()
		for _, key := range keys {
			var state string
			err := n.db.QueryRowContext(ctx, `SELECT json_extract(value, '$.state') FROM metadata WHERE key=?`, key).Scan(&state)
			fcMust(t, err)
			if state != want {
				t.Fatalf("custody state %s=%q, want %q", key, state, want)
			}
		}
	}
	paths := []string{f.vmDirByNativeID(nativeID), f.netPathByNativeID(nativeID), f.materializedSnapshotDir(i.ID)}
	d := &fcFencedTestDriver{exitCustodyDriver: exitCustodyDriver{
		status: firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth, AirGapped: true},
	}}
	f.driver = d
	refuses := func() {
		t.Helper()
		if err := f.RemoveFenced(ctx, i); !errors.Is(err, errIndeterminateCustody) || d.cleaned != 0 {
			t.Fatalf("unproven retirement dispatched physical cleanup: %v", err)
		}
		mustState(nativeClaimed)
		for _, path := range paths {
			_, err := os.Stat(path)
			fcMust(t, err)
		}
		if !n.NativeCustodyUnknown(i.ID) || n.Status().CommittedMemoryBytes != 1<<30 || f.netUsed[fcFencedSlot] != nativeID {
			t.Fatalf("refused removal lost custody: status=%+v slots=%v", n.Status(), f.netUsed)
		}
	}

	d.status.Run.StartTicks++
	refuses()
	if err := f.ProveInstanceAbsent(ctx, i.ID); !errors.Is(err, errIndeterminateCustody) || d.statusID != nativeID {
		t.Fatalf("stale birth proved absence or queried the wrong ID: id=%q err=%v", d.statusID, err)
	}
	d.status.Run = fcFencedBirth

	supervised := make(chan struct{})
	f.uffd.handlers = map[string]fcUFFDRegistration{nativeID: {supervised: supervised}}
	probes := d.probes
	refuses()
	if d.probes != probes {
		t.Fatal("an unfinished physical UFFD supervisor did not block native proof")
	}
	close(supervised)

	_, err = n.db.Exec(`CREATE TRIGGER reject_alias_retirement BEFORE UPDATE ON metadata
		WHEN OLD.key LIKE 'native_owner:%' BEGIN SELECT RAISE(ABORT, 'injected retirement failure'); END`)
	fcMust(t, err)
	refuses()
	_, err = n.db.Exec(`DROP TRIGGER reject_alias_retirement`)
	fcMust(t, err)

	d.cleanCheck = func() error {
		mustState(nativeRetiring)
		return unix.EIO
	}
	if err := f.RemoveFenced(ctx, i); !errors.Is(err, unix.EIO) || f.retiringNet[nativeID] != fcFencedSlot ||
		n.Status().CommittedMemoryBytes != 1<<30 {
		t.Fatalf("failed cleanup lost retirement custody: err=%v slots=%v status=%+v", err, f.retiringNet, n.Status())
	}
	d.cleanCheck = func() error {
		mustState(nativeRetiring)
		return nil
	}
	fcMust(t, f.RemoveFenced(ctx, i))
	if d.cleaned != 1 || d.cleanedID != nativeID || d.kills+d.uffdKills+d.aliveChecks != 0 {
		t.Fatalf("unexpected native cleanup: %+v", d)
	}
	for _, path := range paths {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("physical residue remains at %q: %v", path, err)
		}
	}
	for _, key := range keys {
		var value string
		if err := n.db.QueryRowContext(ctx, "SELECT value FROM metadata WHERE key=?", key).Scan(&value); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("settlement retained alias metadata %s: %v", key, err)
		}
	}
	removed, err := store.GCUnreferencedBases(ctx)
	fcMust(t, err)
	if _, pager := f.uffd.handlers[nativeID]; pager || len(removed) != 1 || removed[0] != base.ID ||
		f.netUsed[fcFencedSlot] != "" || f.netByID[nativeID] != 0 || f.retiringNet[nativeID] != 0 ||
		n.NativeCustodyUnknown(i.ID) || n.Status().CommittedMemoryBytes != 0 {
		t.Fatalf("physical custody remains: pager=%t bases=%v slots=%v status=%+v", pager, removed, f.netUsed, n.Status())
	}
	fcMust(t, f.ProveInstanceAbsent(ctx, i.ID))
	fcMust(t, f.RemoveFenced(ctx, i))
}

func TestFirecrackerRemoveFencedSerializesWithClaimsAndRemoval(t *testing.T) {
	f, claim, i := fcFencedPlain(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	entered, resume := make(chan struct{}), make(chan struct{})
	var probes atomic.Int32
	d := &fcAbsenceStatusDriver{status: func(ctx context.Context, _ string) (firecracker.Status, error) {
		if probes.Add(1) == 1 {
			close(entered)
			select {
			case <-resume:
			case <-ctx.Done():
				return firecracker.Status{}, ctx.Err()
			}
		}
		return firecracker.Status{}, nil
	}}
	f.driver = d
	if err := f.RemoveFenced(ctx, i); !errors.Is(err, errIndeterminateCustody) || probes.Load() != 0 {
		t.Fatalf("active claim did not exclude removal proof: %v", err)
	}
	fcFencedRegister(t, claim, fcFencedBirth)
	_ = claim.markNativeCustodyUnknown(unix.EIO)
	if err := f.ProveInstanceAbsent(ctx, i.ID); !errors.Is(err, errIndeterminateCustody) || probes.Load() != 0 {
		t.Fatalf("active claim did not exclude fenced absence proof: %v", err)
	}
	fcMust(t, claim.Finish(true, false))
	done := make(chan error, 1)
	go func() { done <- f.RemoveFenced(ctx, i) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("guarded removal did not reach its proof")
	}
	second, absence := f.RemoveFenced(ctx, i), f.ProveInstanceAbsent(ctx, i.ID)
	close(resume)
	fcMust(t, <-done)
	if !errors.Is(second, errIndeterminateCustody) || !errors.Is(absence, errIndeterminateCustody) || probes.Load() != 1 || d.kills != 0 {
		t.Fatalf("concurrent removal bypassed the proof guard: calls=%d remove=%v absence=%v", probes.Load(), second, absence)
	}
}

func TestFirecrackerRemoveFencedWaitsForUFFDSupervision(t *testing.T) {
	f, claim, i := fcFencedPlain(t)
	fcFencedRegister(t, claim, fcFencedBirth)
	fcMust(t, claim.Finish(true, true))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	fencing, release, supervised := make(chan struct{}), make(chan struct{}), make(chan struct{})
	d := &fcFencedTestDriver{orphanFence: func() error {
		close(fencing)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return unix.EIO
	}}
	f.driver = d
	path := filepath.Join(t.TempDir(), "snapshot.mem")
	fcMust(t, os.WriteFile(path, make([]byte, fcSparsePageSize), 0600))
	b, err := fcBuildSparseMemBacking(path)
	fcMust(t, err)
	h, _, err := f.startUFFD(i.ID, fcUFFDReadError{b})
	fcMust(t, err)
	defer f.CloseUFFD()
	peer := fcUFFDPair(t, h, b.Size())
	defer unix.Close(peer)
	f.uffd.mu.Lock()
	reg := f.uffd.handlers[i.ID]
	reg.supervised = supervised
	f.uffd.handlers[i.ID] = reg
	f.uffd.mu.Unlock()
	refuses := func() {
		t.Helper()
		if err := f.RemoveFenced(ctx, i); !errors.Is(err, errIndeterminateCustody) || d.probes != 0 || f.uffdHandler(i.ID) != h {
			t.Fatalf("active pager or supervisor did not exclude cleanup: %v", err)
		}
	}
	refuses()
	var msg [32]byte
	msg[0] = firecracker.UFFD_EVENT_PAGEFAULT
	binary.NativeEndian.PutUint64(msg[16:], fcUFFDAddr)
	_, err = unix.Write(peer, msg[:])
	fcMust(t, err)
	select {
	case <-h.Done():
	case <-ctx.Done():
		t.Fatal("pager never completed its failed fault")
	}
	refuses() // Handler exited, but the supervisor hasn't published fencing yet.
	go func() {
		defer close(supervised)
		f.superviseUFFD(d, i.ID, fcFencedSlot, fcFencedBirth, h)
	}()
	select {
	case <-fencing:
	case <-ctx.Done():
		t.Fatal("supervisor never attempted orphan fencing")
	}
	refuses()
	close(release)
	select {
	case <-supervised:
	case <-ctx.Done():
		t.Fatal("supervisor never published custody loss")
	}
	if !claim.node.NativeCustodyUnknown(i.ID) || h.Err() == nil {
		t.Fatal("failed supervisor did not retain a custody fence and pager failure")
	}
	fcMust(t, f.RemoveFenced(ctx, i))
	fcMust(t, f.ProveInstanceAbsent(ctx, i.ID))
	if f.uffdHandler(i.ID) != nil || d.kills+d.uffdKills+d.cleaned != 0 {
		t.Fatalf("dead-only cleanup left a pager or dispatched another kill: %+v", d)
	}
}

func TestFirecrackerRemoveRejectsPagerCustodyLostBeforeDispatch(t *testing.T) {
	for _, dispatch := range []string{"kill-slot", "kill-id"} {
		t.Run(dispatch, func(t *testing.T) {
			f, claim, i := fcFencedPlain(t)
			fcFencedRegister(t, claim, fcFencedBirth)
			fcMust(t, claim.Finish(true, true))
			n := claim.node
			fcFencedLocalResidue(t, f, i.ID, false, true)
			network, err := f.readNetwork(i.ID)
			fcMust(t, err)
			network.Receipt.Birth = "audit-birth"
			fcMust(t, f.writeNetwork(i.ID, network))

			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			beforeDispatch, resume := make(chan struct{}), make(chan struct{})
			f.auditDetach = func(int, string) {
				close(beforeDispatch)
				select {
				case <-resume:
				case <-ctx.Done():
				}
			}
			notified := make(chan string, 1)
			n.SetCustodyNotifier(func(id string) { notified <- id })
			var guarded int
			d := &fcFencedTestDriver{orphanFence: func() error {
				guarded++
				return unix.EIO
			}}
			f.driver = d
			if dispatch == "kill-id" {
				f.driver = struct{ fcDriver }{d}
			}

			path := filepath.Join(t.TempDir(), "snapshot.mem")
			fcMust(t, os.WriteFile(path, make([]byte, fcSparsePageSize), 0600))
			b, err := fcBuildSparseMemBacking(path)
			fcMust(t, err)
			h, _, err := f.startUFFD(i.ID, fcUFFDReadError{b})
			fcMust(t, err)
			defer f.CloseUFFD()
			peer := fcUFFDPair(t, h, b.Size())
			defer unix.Close(peer)
			supervised := make(chan struct{})
			f.uffd.mu.Lock()
			reg := f.uffd.handlers[i.ID]
			reg.supervised = supervised
			f.uffd.handlers[i.ID] = reg
			f.uffd.mu.Unlock()
			guardResult := make(chan error, 1)
			go func() {
				defer close(supervised)
				_, err := f.superviseUFFD(d, i.ID, fcFencedSlot, fcFencedBirth, h)
				guardResult <- err
			}()

			removed := make(chan error, 1)
			go func() { removed <- f.Remove(ctx, i) }()
			select {
			case <-beforeDispatch:
			case <-ctx.Done():
				t.Fatal("removal did not reach the pause after taking its guard")
			}
			var msg [32]byte
			msg[0] = firecracker.UFFD_EVENT_PAGEFAULT
			binary.NativeEndian.PutUint64(msg[16:], fcUFFDAddr)
			_, err = unix.Write(peer, msg[:])
			fcMust(t, err)
			select {
			case <-supervised:
			case <-ctx.Done():
				t.Fatal("active removal prevented guarded supervision from settling")
			}
			if err := <-guardResult; !errors.Is(err, errIndeterminateCustody) || !errors.Is(err, unix.EIO) || guarded != 1 {
				t.Fatalf("failed guarded kill was not reported: calls=%d err=%v", guarded, err)
			}
			select {
			case sid := <-notified:
				if sid != i.ID {
					t.Fatalf("wrong custody notification: %q", sid)
				}
			default:
				t.Fatal("active removal suppressed the custody notification")
			}
			var reason string
			fcMust(t, n.db.QueryRow("SELECT reason FROM resident WHERE sid=?", i.ID).Scan(&reason))
			if !n.NativeCustodyUnknown(i.ID) || reason != startupCustodyUnknownReason {
				t.Fatalf("active removal suppressed the worker fence: %q", reason)
			}
			close(resume)
			select {
			case err := <-removed:
				if !errors.Is(err, errIndeterminateCustody) {
					t.Fatalf("lost custody allowed ordinary removal: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("removal did not return after custody was lost")
			}
			if d.kills+d.cleaned != 0 || f.uffdHandler(i.ID) != h || n.Status().CommittedMemoryBytes != 1<<30 {
				t.Fatalf("removal with lost custody touched native state or refunded memory: driver=%+v status=%+v", d, n.Status())
			}
		})
	}
}

func TestFirecrackerRemoveFencedPlainReplayAfterResourceReopen(t *testing.T) {
	f, claim, i := fcFencedPlain(t)
	n, home := claim.node, f.w.config.Home
	fcFencedRegister(t, claim, fcFencedBirth)
	fcMust(t, claim.Finish(true, true))
	fcMust(t, n.RestoreCustodyFence(t.Context(), i.ID))
	d := &fcFencedTestDriver{exitCustodyDriver: exitCustodyDriver{status: firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth, AirGapped: true}}}
	f.driver = d
	fcFencedLocalResidue(t, f, i.ID, true, true)
	fcMust(t, f.RemoveFenced(t.Context(), i))
	fcMust(t, n.Close())

	n = openNumeric(t, filepath.Join(home, "authority"), Guaranteed, 8<<30, numericReader())
	f = &Firecracker{driver: d, w: &Worker{resources: n, config: Config{Home: home}}}
	fcMust(t, f.RemoveFenced(t.Context(), i))
	refuses := func(engine *Firecracker, instance core.Instance) {
		t.Helper()
		if err := engine.RemoveFenced(t.Context(), instance); !errors.Is(err, errIndeterminateCustody) {
			t.Fatalf("unproven fenced replay was accepted: %v", err)
		}
	}
	refuses(f, core.Instance{ID: "missing-evidence"})
	otherHome := &Firecracker{driver: d, w: &Worker{resources: n, config: Config{Home: t.TempDir()}}}
	refuses(otherHome, i)

	fcMust(t, os.MkdirAll(f.vmDir(i.ID), 0700))
	refuses(f, i)
	_, err := os.Stat(f.vmDir(i.ID))
	fcMust(t, err)
	fcMust(t, os.RemoveAll(f.vmDir(i.ID)))
	d.status = firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth, AirGapped: true}
	refuses(f, i)
	d.status = firecracker.Status{}
	fcMust(t, f.RemoveFenced(t.Context(), i))
	if d.cleaned != 1 || d.kills+d.uffdKills+d.aliveChecks != 0 || n.Status().CommittedMemoryBytes != 0 {
		t.Fatalf("plain replay changed native custody or resource debits: driver=%+v status=%+v", d, n.Status())
	}

	reuse, err := n.Acquire(t.Context(), i.ID, home, 1000, 1<<30)
	fcMust(t, err)
	fcMust(t, reuse.BeginNative())
	fcMust(t, reuse.Finish(true, false))
	refuses(f, i) // A prior settlement is not the new resident's birth receipt.
	fcMust(t, f.Remove(t.Context(), i))
	refuses(f, i) // Ordinary settlement must not authorize a fenced replay.
	_, err = n.db.Exec("INSERT INTO metadata(key,value) VALUES(?,?)", fencedSettlementKey+i.ID, "stale evidence")
	fcMust(t, err)
	refuses(f, i)
}

func TestFirecrackerFencedAbsenceExcludesConcurrentRemoval(t *testing.T) {
	claim, run, child := runtimeCPUStartupTestClaim(t, 1200)
	n, home := claim.node, t.TempDir()
	i := core.Instance{ID: claim.sid}
	if err := claim.Finish(true, true); !IsIndeterminateCustody(err) {
		t.Fatalf("weight readback failure did not fence the sandbox: %v", err)
	}
	fcBindRuntimeCPUFencedHome(t, claim, &run.receipt, home, fcFencedBirth)
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
	allowRuntimeCPURemoval(t, run, child)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	entered, resume := make(chan struct{}), make(chan struct{})
	var probes atomic.Int32
	d := &fcAbsenceStatusDriver{status: func(ctx context.Context, _ string) (firecracker.Status, error) {
		if probes.Add(1) == 1 {
			close(entered)
			select {
			case <-resume:
			case <-ctx.Done():
				return firecracker.Status{}, ctx.Err()
			}
		}
		return firecracker.Status{}, nil
	}}
	f := &Firecracker{driver: d, w: &Worker{resources: n, config: Config{Home: home}}}
	proved := make(chan error, 1)
	go func() { proved <- f.ProveInstanceAbsent(ctx, i.ID) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("passive proof did not reach helper status")
	}
	removeErr := f.RemoveFenced(ctx, i)
	cpuErr := n.ProveRuntimeCPUAbsentOrEmpty(ctx, i.ID)
	close(resume)
	fcMust(t, <-proved)
	n.mu.Lock()
	ledgerErr := n.ledgerErr
	n.mu.Unlock()
	if !errors.Is(removeErr, errIndeterminateCustody) || !errors.Is(cpuErr, errIndeterminateCustody) || probes.Load() != 1 ||
		ledgerErr != nil || !n.NativeCustodyUnknown(i.ID) || n.Status().CommittedMemoryBytes != claim.declaredMemory {
		t.Fatalf("passive proof did not isolate settlement: remove=%v cpu=%v probes=%d ledger=%v status=%+v",
			removeErr, cpuErr, probes.Load(), ledgerErr, n.Status())
	}
	_, err := os.Stat(child)
	fcMust(t, err)
	fcMust(t, f.RemoveFenced(ctx, i))
}

func TestFirecrackerFencedSlotStaysReservedThroughSettlementRetry(t *testing.T) {
	for _, networkRecord := range []bool{true, false} {
		name := "missing-record-and-cache"
		if networkRecord {
			name = "durable-network-record"
		}
		t.Run(name, func(t *testing.T) {
			claim, run, child := runtimeCPUStartupTestClaim(t, 1200)
			n, home := claim.node, t.TempDir()
			i := core.Instance{ID: claim.sid}
			if err := claim.Finish(true, true); !IsIndeterminateCustody(err) {
				t.Fatalf("weight readback failure did not fence the sandbox: %v", err)
			}
			fcBindRuntimeCPUFencedHome(t, claim, &run.receipt, home, fcFencedBirth)
			runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
			d := &fcFencedTestDriver{exitCustodyDriver: exitCustodyDriver{status: firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth, AirGapped: true}}}
			f := &Firecracker{driver: d, maxSlots: fcFencedSlot, w: &Worker{resources: n, config: Config{Home: home}}}
			if networkRecord {
				fcFencedLocalResidue(t, f, i.ID, true, true)
			} else {
				fcMust(t, os.MkdirAll(filepath.Dir(f.netPath(i.ID)), 0700))
			}
			_, err := n.db.Exec(`CREATE TRIGGER reject_fc_settlement BEFORE DELETE ON resident
				BEGIN SELECT RAISE(ABORT,'injected Firecracker settlement failure'); END`)
			fcMust(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			settling, resume := make(chan struct{}), make(chan struct{})
			allowRuntimeCPURemoval(t, run, child)
			removeDir := run.removeDir
			run.removeDir = func(fd int, name string) error {
				close(settling)
				select {
				case <-resume:
				case <-ctx.Done():
					return ctx.Err()
				}
				return removeDir(fd, name)
			}
			removed := make(chan error, 1)
			go func() { removed <- f.RemoveFenced(ctx, i) }()
			select {
			case <-settling:
			case <-ctx.Done():
				t.Fatal("removal did not reach blocked settlement")
			}
			request := fcNetwork{Index: fcFencedSlot, Vsock: true}
			mustReserve := func(stage string) {
				t.Helper()
				if _, err := os.Stat(f.netPath(i.ID)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s: old network record remains: %v", stage, err)
				}
				if _, err := f.reserveSlot("replacement", request); err == nil || err.Error() != "requested Firecracker slot is unavailable" {
					t.Fatalf("%s: exhausted allocator rescan did not retain the old slot: %v", stage, err)
				}
			}
			mustReserve("blocked settlement")
			close(resume)
			if err := <-removed; err == nil || d.cleaned != 1 || n.Status().CommittedMemoryBytes != claim.declaredMemory {
				t.Fatalf("failed settlement did not retain residency: err=%v driver=%+v status=%+v", err, d, n.Status())
			}
			mustReserve("failed settlement")

			_, err = n.db.Exec("DROP TRIGGER reject_fc_settlement")
			fcMust(t, err)
			fcMust(t, f.RemoveFenced(ctx, i))
			reserved, err := f.reserveSlot("replacement", request)
			fcMust(t, err)
			if reserved.Index != fcFencedSlot || d.cleaned != 1 || n.Status().CommittedMemoryBytes != 0 {
				t.Fatalf("retry did not refund the retired slot and memory exactly once: slot=%d driver=%+v status=%+v", reserved.Index, d, n.Status())
			}
		})
	}
}

func TestFirecrackerRunningIDsKeepsTrackedOrphanUFFDOccupancy(t *testing.T) {
	f, claim, i := fcFencedPlain(t)
	fcFencedRegister(t, claim, fcFencedBirth)
	fcMust(t, claim.Finish(true, true))
	n := claim.node
	tracked := firecracker.ListEntry{ID: i.ID, Slot: fcFencedSlot, Alive: true, UFFD: true, Run: fcFencedBirth}
	other := firecracker.ListEntry{ID: "ordinary", Slot: 12, Alive: true}
	d := &fcFencedTestDriver{
		exitCustodyDriver: exitCustodyDriver{entries: []firecracker.ListEntry{tracked, other},
			status: firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth, Alive: true, UFFD: true, AirGapped: true}},
		orphanFence: func() error { return unix.EIO },
	}
	f.driver = d
	var notified string
	n.SetCustodyNotifier(func(id string) { notified = id })
	ids, err := f.RunningIDs(t.Context())
	fcMust(t, err)
	if !ids[i.ID] || !ids[other.ID] || !n.NativeCustodyUnknown(i.ID) || n.NativeCustodyUnknown(other.ID) || notified != i.ID || !n.Admission(500, 128<<20).Accepting {
		t.Fatalf("tracked UFFD loss was dropped or fenced unrelated admission: ids=%v notified=%q status=%+v", ids, notified, n.Status())
	}
	attempts := 0
	d.orphanFence = func() error { attempts++; return unix.EIO }
	tracked.ID = "untracked"
	d.entries = append(d.entries, tracked)
	if _, err := f.RunningIDs(t.Context()); !errors.Is(err, unix.EIO) || n.NativeCustodyUnknown(tracked.ID) || attempts != 1 {
		t.Fatalf("unowned UFFD occupancy did not fail inventory: %v", err)
	}
	d.listErr = unix.EACCES
	if ids, err := f.RunningIDs(t.Context()); ids != nil || !errors.Is(err, unix.EACCES) {
		t.Fatalf("unreadable helper inventory was accepted: %v %v", ids, err)
	}
}

func TestFirecrackerRemoveFencedRuntimeCPUWeightDriftAndReplay(t *testing.T) {
	claim, run, child := runtimeCPUStartupTestClaim(t, 1200)
	n, home := claim.node, t.TempDir()
	i := core.Instance{ID: claim.sid}
	if err := claim.Finish(true, true); !IsIndeterminateCustody(err) {
		t.Fatalf("weight readback failure did not fence the sandbox: %v", err)
	}
	fcBindRuntimeCPUFencedHome(t, claim, &run.receipt, home, fcFencedBirth)
	d := &fcFencedTestDriver{exitCustodyDriver: exitCustodyDriver{status: firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth, AirGapped: true}}}
	f := &Firecracker{driver: d, w: &Worker{resources: n, config: Config{Home: home}}}
	fcFencedLocalResidue(t, f, i.ID, true, true)
	if err := f.RemoveFenced(t.Context(), i); !errors.Is(err, errIndeterminateCustody) || d.cleaned != 0 || f.netUsed[fcFencedSlot] != i.ID {
		t.Fatalf("populated original cgroup authorized cleanup: %v", err)
	}
	runtimeCPUTestWrite(t, child, "cgroup.events", "populated 0\n")
	if err := f.ProveInstanceAbsent(t.Context(), i.ID); !errors.Is(err, errIndeterminateCustody) {
		t.Fatalf("passive proof accepted remaining VM residue: %v", err)
	}
	if d.cleaned != 0 || !n.NativeCustodyUnknown(i.ID) {
		t.Fatal("passive proof changed fenced custody")
	}
	allowRuntimeCPURemoval(t, run, child)
	removeDir := run.removeDir
	run.removeDir = func(fd int, name string) error {
		if f.netUsed[fcFencedSlot] != i.ID {
			t.Fatal("slot was refunded before original cgroup retirement")
		}
		return removeDir(fd, name)
	}
	fcMust(t, f.RemoveFenced(t.Context(), i))
	if _, err := os.Stat(child); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("guarded cleanup retained the original cgroup: %v", err)
	}
	fcMust(t, f.ProveInstanceAbsent(t.Context(), i.ID))
	if len(f.netUsed) != 0 || len(f.netByID) != 0 {
		t.Fatalf("old slot reservation survived CPU retirement: %v", f.netUsed)
	}
	// A subsequent process can still see the agent's marker if it crashed
	// after the worker settled. The absent ledger isn't authority over a
	// newly observed slot, even one the helper reports dead.
	f = &Firecracker{driver: d, w: &Worker{resources: n, config: Config{Home: home}}}
	d.status = firecracker.Status{Slot: fcFencedSlot, Run: fcFencedBirth, AirGapped: true}
	if err := f.RemoveFenced(t.Context(), i); !errors.Is(err, errIndeterminateCustody) {
		t.Fatalf("settled replay acquired changed native custody: %v", err)
	}
	d.status = firecracker.Status{}
	fcMust(t, f.RemoveFenced(t.Context(), i))
	fcMust(t, f.ProveInstanceAbsent(t.Context(), i.ID))
	if d.cleaned != 1 || d.kills+d.uffdKills != 0 || n.NativeCustodyUnknown(i.ID) || n.fencedCPU != 0 || n.committed != 0 || len(f.netUsed) != 0 {
		t.Fatalf("settled replay touched native custody or stranded charge: driver=%+v status=%+v", d, n.Status())
	}
}

func fcBindRuntimeCPUFencedHome(t *testing.T, claim *StartupClaim, receipt *RuntimeCPUReceipt, home string, run firecracker.RunIdentity) {
	t.Helper()
	receipt.Spec.Home = home
	encoded, err := runtimeCPUEncodeReceipt(*receipt)
	fcMust(t, err)
	_, err = claim.node.db.Exec("UPDATE runtime_cpu_run SET owner=?,receipt=? WHERE sid=?", home, encoded, claim.sid)
	fcMust(t, err)
	_, err = claim.node.db.Exec("UPDATE resident SET owner=?,pid=?,start_ticks=? WHERE sid=?", home, run.PID, run.StartTicks, claim.sid)
	fcMust(t, err)
}

func TestFirecrackerRemoveFencedRuntimeCPUIntentRequiresMissingChild(t *testing.T) {
	for _, name := range []string{"missing", "empty-unowned", "populated-unowned"} {
		t.Run(name, func(t *testing.T) {
			other, _, _ := runtimeCPUStartupTestClaim(t, 400)
			n, home := other.node, t.TempDir()
			fcMust(t, other.Finish(true, true))
			i := core.Instance{ID: "intent"}
			claim, err := n.Acquire(t.Context(), i.ID, "/owned/home", 1000, 1<<30)
			fcMust(t, err)
			receipt := runtimeCPUSQLIntent(t, n, i.ID)
			claim.nativeIntent, claim.runtimeCPUOperation = true, receipt.Spec.OperationID
			_ = claim.MarkRuntimeCPUUnknown(unix.EIO)
			fcMust(t, claim.Finish(true, false))
			fcBindRuntimeCPUFencedHome(t, claim, &receipt, home, firecracker.RunIdentity{})
			child := filepath.Join(receipt.RootPath, receipt.Spec.Name)
			d := &fcFencedTestDriver{}
			f := &Firecracker{driver: d, w: &Worker{resources: n, config: Config{Home: home}}}
			if name != "missing" {
				fcMust(t, os.Mkdir(child, 0700))
				if name == "populated-unowned" {
					runtimeCPUTestWrite(t, child, "cgroup.procs", "123\n")
				}
				if err := f.RemoveFenced(t.Context(), i); !errors.Is(err, errIndeterminateCustody) {
					t.Fatalf("existing unauthenticated intent child authorized removal: %v", err)
				}
				if err := f.ProveInstanceAbsent(t.Context(), i.ID); !errors.Is(err, errIndeterminateCustody) {
					t.Fatalf("existing unauthenticated intent child authorized absence: %v", err)
				}
				_, err := os.Stat(child)
				fcMust(t, err)
				if !n.NativeCustodyUnknown(i.ID) {
					t.Fatal("unauthenticated directory cleared the fence")
				}
				return
			}
			fcMust(t, f.ProveInstanceAbsent(t.Context(), i.ID))
			if !n.NativeCustodyUnknown(i.ID) || n.fencedCPU == 0 {
				t.Fatal("passive proof settled intent custody")
			}
			fcMust(t, f.RemoveFenced(t.Context(), i))
			fcMust(t, f.ProveInstanceAbsent(t.Context(), i.ID))
			if _, err := n.readRuntimeCPURun(i.ID); !errors.Is(err, sql.ErrNoRows) || n.NativeCustodyUnknown(i.ID) || n.fencedCPU != 0 || n.ledgerErr != nil || d.kills+d.uffdKills+d.cleaned != 0 {
				t.Fatalf("absent intent child was not cleanly settled: %v driver=%+v", err, d)
			}
		})
	}
}
