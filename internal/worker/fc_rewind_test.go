package worker

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestFCStepRewindPreservesIdentityAndEarlierDirtyPages(t *testing.T) {
	ctx := t.Context()
	f, d, i := fcCycleFixture(t)
	oldRun, oldPorts, expiry := d.run, slices.Clone(i.Ports), i.ExpiresAt
	var events []string
	next := f.w.client.Transport
	f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/identity/rotate":
			t.Fatal("step restore attempted identity rotation")
		case "/freeze", "/unfreeze":
			if r.Header.Get("X-Access-Token") != i.AccessToken || r.URL.Host != strings.TrimPrefix(i.RawURL(), "http://") || d.state != "Running" {
				t.Fatalf("wrong identity or VM state during %s", r.URL.Path)
			}
			events = append(events, r.URL.Path)
		}
		return next.RoundTrip(r)
	})
	disk := filepath.Join(f.vmDir(i.ID), "rootfs.ext4")
	d.setPage(1, 0x21)
	_, _, err := f.CaptureStepInPlace(ctx, i, "first-step")
	fcMust(t, err)
	d.setPage(3, 0x42)
	fcPut(t, disk, 3<<20, []byte("second step"))
	wantDisk, wantRAM := fcBytes(t, disk), bytes.Clone(d.ram)
	snap := fcCycleSnapshot(i, "second-step")
	ref, n, err := f.CaptureStepInPlace(ctx, i, snap.ID)
	fcMust(t, err)
	dir := filepath.Join(f.w.config.Home, "snapshots", snap.ID)
	if ref != snap.EngineRef || n <= 0 || n != fcNonSharedSnapshotBytes(dir) || d.run != oldRun || d.state != "Running" {
		t.Fatalf("capture = %q, %d; run = %+v, state = %s", ref, n, d.run, d.state)
	}
	if !bytes.HasPrefix(fcBytes(t, filepath.Join(dir, "mem.diff.zst")), []byte(fcChunkStreamMagic)) {
		t.Fatal("step is not a compact FCSDC1 capture")
	}
	if _, _, err = f.CaptureStepInPlace(ctx, i, snap.ID); err == nil {
		t.Fatal("replaced a published step")
	}
	d.setPage(1, 0xff)
	fcPut(t, disk, 3<<20, []byte("overwritten"))
	fcMust(t, f.RestoreStepInPlace(ctx, i, core.Storage{}, snap))
	if d.run == oldRun || d.state != "Running" || !bytes.Equal(d.ram, wantRAM) || !bytes.Equal(fcBytes(t, disk), wantDisk) {
		t.Fatal("step restore failed to replace the live VM with the captured disk and RAM")
	}
	if !slices.Equal(events, []string{"/freeze", "/unfreeze", "/freeze", "/unfreeze", "/unfreeze"}) || !slices.Equal(oldPorts, i.Ports) || !i.ExpiresAt.Equal(expiry) {
		t.Fatalf("unexpected guest transitions, ports or lease: %v, %v, %v", events, i.Ports, i.ExpiresAt)
	}
	witness, err := f.w.readSuspension(i)
	fcMust(t, err)
	if witness == nil || witness.Identity != suspensionIdentity(i) || witness.Phase != "running" || witness.Run.PID != uint32(d.run.PID) {
		t.Fatalf("invalid continuation witness: %+v", witness)
	}
	fcMust(t, f.PauseResident(ctx, i, SuspensionIntent{Origin: "ready", FreezeKey: "pause", OperationKey: "pause"}))
}

func TestFCStepRewindRetriesWithoutLiveSource(t *testing.T) {
	ctx := t.Context()
	f, d, i := fcCycleFixture(t)
	snap := fcCycleSnapshot(i, "retry")
	d.setPage(1, 0x21)
	_, _, err := f.CaptureStepInPlace(ctx, i, snap.ID)
	fcMust(t, err)
	d.restoreErr = errors.New("replacement unavailable")
	if err := f.RestoreStepInPlace(ctx, i, core.Storage{}, snap); err == nil || d.process != nil {
		t.Fatalf("expected failed replacement with no resident VM: %v", err)
	}
	d.restoreErr = nil
	fcMust(t, f.RestoreStepInPlace(ctx, i, core.Storage{}, snap))
	if d.process == nil || d.ram[fcSparsePageSize] != 0x21 {
		t.Fatal("retry failed to restore captured RAM")
	}
}

func TestFCStepRewindRefusesInvalidCaptureBeforeRemoval(t *testing.T) {
	ctx := t.Context()
	f, d, i := fcCycleFixture(t)
	if _, _, err := f.CaptureStepInPlace(ctx, i, "../step"); err == nil {
		t.Fatal("accepted invalid step ID")
	}
	snap := fcCycleSnapshot(i, "saved")
	_, _, err := f.CaptureStepInPlace(ctx, i, snap.ID)
	fcMust(t, err)
	before := d.run
	for _, change := range []func(*core.Snapshot){
		func(s *core.Snapshot) { s.SourceID = "other" },
		func(s *core.Snapshot) { s.AccessToken = strings.Repeat("x", 64) },
		func(s *core.Snapshot) { s.Bucket = "other" },
		func(s *core.Snapshot) {
			fcMust(t, os.Remove(filepath.Join(f.w.config.Home, "snapshots", s.ID, "snapshot.state.zst")))
		},
	} {
		bad := snap
		change(&bad)
		if err := f.RestoreStepInPlace(ctx, i, core.Storage{}, bad); err == nil || d.process == nil || d.run != before {
			t.Fatalf("invalid restore affected original run: %v", err)
		}
	}
}

type fcStepCaptureFailure struct {
	*fcCycleDriver
	cancel context.CancelFunc
}

func (d fcStepCaptureFailure) CreateSnapshot(ctx context.Context, id, dir string) error {
	if err := d.fcCycleDriver.CreateSnapshot(ctx, id, dir); err != nil {
		return err
	}
	d.cancel()
	return ctx.Err()
}

func TestFCStepCaptureCancellationResumesAndReleasesQuota(t *testing.T) {
	f, d, i := fcCycleFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.driver = fcStepCaptureFailure{d, cancel}
	before := f.w.resources.Status().CommittedCacheBytes
	thawed := false
	next := f.w.client.Transport
	f.w.client.Transport = suspensionTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/unfreeze" {
			thawed = r.Context().Err() == nil && d.state == "Running"
		}
		return next.RoundTrip(r)
	})
	ref, n, err := f.CaptureStepInPlace(ctx, i, "cancelled")
	if !errors.Is(err, context.Canceled) || ref != "" || n != 0 || !thawed || d.state != "Running" {
		t.Fatalf("capture = %q, %d, %v; thawed = %t, VM = %s", ref, n, err, thawed, d.state)
	}
	fcMust(t, f.ProveSnapshotAbsent(t.Context(), "cancelled"))
	if got := f.w.resources.Status().CommittedCacheBytes; got != before {
		t.Fatalf("leaked failed step cache reservation: %d -> %d", before, got)
	}
}
