package nodeagent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

const aliasedVolumeNativeID = "sb-325258356c47469aac8d8265ca0a210d"

type aliasedVolumeEngine struct {
	*liveTestEngine
	logical, native string
	retireOnRemove  bool
	guarded         func(context.Context, core.Instance) error
}

func (e *aliasedVolumeEngine) LiveVolumeStageID(id string) string {
	if e.native != "" {
		switch id {
		case e.logical:
			return e.native
		case e.native:
			return "" // The physical identifier is not a logical volume owner.
		}
	}
	return id
}

func (e *aliasedVolumeEngine) AttachLiveVolume(ctx context.Context, i core.Instance, d worker.FCVolumeDrive) error {
	dir := filepath.Dir(d.HostPath)
	if !filepath.IsAbs(d.HostPath) || filepath.Clean(d.HostPath) != d.HostPath || filepath.Base(filepath.Dir(dir)) != "staged-volumes" || filepath.Base(dir) != e.LiveVolumeStageID(i.ID) {
		return errors.New("volume image outside sandbox staging tree")
	}
	return e.liveTestEngine.AttachLiveVolume(ctx, i, d)
}

func (e *aliasedVolumeEngine) Remove(ctx context.Context, i core.Instance) error {
	if err := e.liveTestEngine.Remove(ctx, i); err != nil {
		return err
	}
	if e.retireOnRemove && i.ID == e.logical {
		e.native = ""
	}
	return nil
}

func (e *aliasedVolumeEngine) RemoveFenced(ctx context.Context, i core.Instance) error {
	if e.guarded == nil {
		return errors.New("fenced removal does not have an absence proof")
	}
	return e.guarded(ctx, i)
}

func aliasedVolumeHarness(t *testing.T) (*harness, *aliasedVolumeEngine, *volumes.Manager, *volumes.SQLiteStore, Service) {
	t.Helper()
	h, base := autoPauseHarness(t, 13000, 13009)
	e := &aliasedVolumeEngine{liveTestEngine: &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 2}}
	manager, catalog := openTestVolumeManager(t, t.TempDir(), nil)
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	for _, id := range []string{"boot", "work"} {
		_, err := manager.Create(t.Context(), volumes.VolumeSpec{ID: id, Name: id, SizeMiB: 1})
		mustOK(t, err)
	}
	return h, e, manager, catalog, startRemoteSuspensionHarness(t, h, e, true)
}

func attachAliasedTestVolume(t *testing.T, a *Agent, e *aliasedVolumeEngine, catalog *volumes.SQLiteStore, sid string) worker.FCVolumeDrive {
	t.Helper()
	got, err := a.AttachSandboxVolume(t.Context(), LiveVolumeAttachRequest{SandboxID: sid, VolumeID: "work", MountPath: "/data"})
	mustOK(t, err)
	d := e.attached[len(e.attached)-1]
	lease, err := catalog.GetAttachment(t.Context(), "work", sid)
	mustOK(t, err)
	if lease.SandboxID != sid || lease.State != volumes.AttachmentStateAttached || lease.FenceToken != d.FenceToken || got.Slot != d.Slot {
		t.Fatalf("wrong logical lease after physical attach: %+v, drive %+v", lease, d)
	}
	if _, err := catalog.GetAttachment(t.Context(), "work", aliasedVolumeNativeID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("physical ID became a catalog owner: %v", err)
	}
	return d
}

func TestAliasedLiveVolumeRecoversAlongsideLogicalBootStage(t *testing.T) {
	ctx := t.Context()
	h, e, _, catalog, svc := aliasedVolumeHarness(t)
	q := h.request()
	q.Volumes = []VolumeAttachmentRequest{{VolumeID: "boot"}}
	i, err := svc.Create(ctx, q)
	mustOK(t, err)
	e.logical, e.native = i.ID, aliasedVolumeNativeID
	boot := e.drives[0]
	if filepath.Base(filepath.Dir(boot.HostPath)) != i.ID {
		t.Fatalf("boot stage did not stay logical: %s", boot.HostPath)
	}
	d := attachAliasedTestVolume(t, h.agent, e, catalog, i.ID)
	writeVolumeMarker(t, d.HostPath, "dirty in native directory")
	h.stop()
	startRemoteSuspensionHarness(t, h, e, true)
	items, err := h.agent.ListSandboxVolumes(ctx, i.ID)
	mustOK(t, err)
	if len(items) != 2 || items[0].VolumeID != "boot" || items[1].VolumeID != "work" {
		t.Fatalf("restart lost one of the logical/physical stages: %+v", items)
	}
	checkVolumeMarker(t, d.HostPath, "dirty in native directory")
	mustOK(t, h.agent.DetachSandboxVolume(ctx, LiveVolumeDetachRequest{SandboxID: i.ID, VolumeID: "work"}))
	if len(e.detached) != 1 || e.detached[0].HostPath != d.HostPath {
		t.Fatalf("detach did not use the recovered path: %+v", e.detached)
	}
	if _, err := catalog.GetAttachment(ctx, "boot", i.ID); err != nil {
		t.Fatalf("detaching alias changed the logical boot lease: %v", err)
	}
	mustOK(t, h.agent.Remove(ctx, i.ID))
	for _, path := range []string{filepath.Dir(d.HostPath), filepath.Dir(boot.HostPath)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("remove left a stage directory: %s: %v", path, err)
		}
	}
}

func TestAliasedLiveVolumeHibernateResumeRetainsStageClaimAfterStop(t *testing.T) {
	ctx := t.Context()
	h, e, _, catalog, svc := aliasedVolumeHarness(t)
	i, err := svc.Create(ctx, h.request())
	mustOK(t, err)
	e.logical, e.native = i.ID, aliasedVolumeNativeID
	e.retireOnRemove = true
	d := attachAliasedTestVolume(t, h.agent, e, catalog, i.ID)
	if d.ReadOnly || filepath.Base(filepath.Dir(d.HostPath)) != aliasedVolumeNativeID {
		t.Fatalf("expected a writable physical stage: %+v", d)
	}
	const dirty = "written before hibernate"
	writeVolumeMarker(t, d.HostPath, dirty)

	hibernated, err := h.agent.Suspend(ctx, i.ID, "hibernate", "hibernate")
	mustOK(t, err)
	sameSuspensionIdentity(t, i, hibernated, "hibernated")
	if e.LiveVolumeStageID(i.ID) != i.ID {
		t.Fatal("hibernate did not retire the native alias")
	}
	lease, err := catalog.GetAttachment(ctx, "work", i.ID)
	mustOK(t, err)
	if lease.State != volumes.AttachmentStateSuspendedBound || lease.FenceToken != d.FenceToken {
		t.Fatalf("hibernate did not keep the suspended fence: %+v", lease)
	}
	mustOK(t, h.agent.Close())
	h.stop()
	startRemoteSuspensionHarness(t, h, e, true)

	resumed, err := h.agent.Resume(ctx, i.ID, "resume")
	mustOK(t, err)
	sameSuspensionIdentity(t, i, resumed, "running")
	if e.restores != 1 || len(e.drives) != 1 || e.drives[0].HostPath != d.HostPath || e.drives[0].FenceToken != d.FenceToken {
		t.Fatalf("resume did not restore the same fenced physical path: %+v", e.drives)
	}
	checkVolumeMarker(t, d.HostPath, dirty)
	const running = "written after resume"
	writeVolumeMarker(t, d.HostPath, running)
	mustOK(t, h.agent.Close())
	h.stop()
	checkVolumeMarker(t, d.HostPath, running)

	u := url.URL{Scheme: "file", Path: filepath.Join(h.cfg.StateDir, "agent.sqlite")}
	db, err := sql.Open("sqlite3", u.String()+"?mode=ro&immutable=1")
	mustOK(t, err)
	defer db.Close()
	var raw string
	mustOK(t, db.QueryRowContext(ctx, `SELECT value FROM authority WHERE key=?`, "volume-stage-owner:"+aliasedVolumeNativeID).Scan(&raw))
	claim, err := decodeVolumeStageClaim(aliasedVolumeNativeID, raw)
	mustOK(t, err)
	if claim.SandboxID != i.ID || len(claim.Fences) != 1 || claim.Fences["work"] != d.FenceToken {
		t.Fatalf("clean stop did not retain the exact physical stage claim: %+v", claim)
	}
}

func TestAliasedLiveVolumeRefusesUnattributedStagingDirectory(t *testing.T) {
	ctx := t.Context()
	h, e, _, catalog, svc := aliasedVolumeHarness(t)
	i, err := svc.Create(ctx, h.request())
	mustOK(t, err)
	e.logical, e.native = i.ID, aliasedVolumeNativeID
	target := t.TempDir()
	sentinel := filepath.Join(target, "work-fence-1.ext4")
	mustOK(t, os.WriteFile(sentinel, []byte("foreign data"), 0600))
	mustOK(t, protectedDir(h.agent.volumeStageRoot()))
	mustOK(t, os.Symlink(target, h.agent.volumeStageDir(e.native)))

	_, err = h.agent.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work"})
	if !errors.Is(err, volumes.ErrPreconditionFailed) || len(e.attached) != 0 {
		t.Fatalf("live attach followed an unattributed directory: %v, calls: %+v", err, e.attached)
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "foreign data" {
		t.Fatalf("attach or rollback modified another directory: %q, %v", data, err)
	}
	if _, err := catalog.GetAttachment(ctx, "work", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("path rejection stranded the logical lease: %v", err)
	}
}

func TestAliasedLiveVolumeRecoversStageBeforeSlotIntent(t *testing.T) {
	ctx := t.Context()
	h, e, _, catalog, svc := aliasedVolumeHarness(t)
	i, err := svc.Create(ctx, h.request())
	mustOK(t, err)
	e.logical, e.native = i.ID, aliasedVolumeNativeID
	_, err = h.agent.journal.db.Exec(`CREATE TRIGGER block_live_volume_slot BEFORE INSERT ON authority
		WHEN NEW.key GLOB 'volume-slots:*' BEGIN SELECT RAISE(FAIL, 'interrupted before dispatch'); END`)
	mustOK(t, err)
	_, err = h.agent.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work"})
	if err == nil || !strings.Contains(err.Error(), "interrupted before dispatch") || len(e.attached) != 0 {
		t.Fatalf("bad pre-dispatch failure: %v; driver calls: %+v", err, e.attached)
	}
	lease, err := catalog.GetAttachment(ctx, "work", i.ID)
	mustOK(t, err)
	stage := filepath.Join(h.cfg.StateDir, "staged-volumes", e.native, fmt.Sprintf("work-fence-%d.ext4", lease.FenceToken))
	writeVolumeMarker(t, stage, "never dispatched")
	_, err = h.agent.journal.db.Exec(`DROP TRIGGER block_live_volume_slot`)
	mustOK(t, err)
	h.stop()
	e.native = "" // Native retirement removed the worker's alias before agent recovery.
	startRemoteSuspensionHarness(t, h, e, true)
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pre-dispatch stage stranded after alias retirement: %v", err)
	}
	if _, err := catalog.GetAttachment(ctx, "work", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("pre-dispatch logical lease survived restart: %v", err)
	}
	if len(e.detached) != 0 {
		t.Fatalf("recovery tried native detach for a never-dispatched stage: %+v", e.detached)
	}
}

func TestAliasedLiveVolumeOrphanSweepRequiresLogicalAbsence(t *testing.T) {
	ctx := t.Context()
	h, e, manager, catalog, svc := aliasedVolumeHarness(t)
	i, err := svc.Create(ctx, h.request())
	mustOK(t, err)
	e.logical, e.native = i.ID, aliasedVolumeNativeID
	d := attachAliasedTestVolume(t, h.agent, e, catalog, i.ID)
	writeVolumeMarker(t, d.HostPath, "orphan must not be committed")
	h.stop()
	_, err = manager.Detach(ctx, "work", i.ID, d.FenceToken)
	mustOK(t, err)
	e.native = ""
	_, err = NewLocal(h.cfg, e, h.resources)
	if err == nil || !strings.Contains(err.Error(), "native VM still running") {
		t.Fatalf("restart did not require the logical owner's absence: %v", err)
	}
	checkVolumeMarker(t, d.HostPath, "orphan must not be committed")
	mustOK(t, e.Remove(ctx, i))
	startRemoteSuspensionHarness(t, h, e, true)
	if _, err := os.Stat(d.HostPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("proven orphan was retained after restart: %v", err)
	}
}

func TestAliasedLiveVolumeStaleStageDoesNotShadowNewerLogicalLease(t *testing.T) {
	ctx := t.Context()
	h, e, manager, catalog, svc := aliasedVolumeHarness(t)
	i, err := svc.Create(ctx, h.request())
	mustOK(t, err)
	e.logical, e.native = i.ID, aliasedVolumeNativeID
	old := attachAliasedTestVolume(t, h.agent, e, catalog, i.ID)
	writeVolumeMarker(t, old.HostPath, "stale dirty data")
	h.stop()
	mustOK(t, e.Remove(ctx, i))
	e.native = ""

	_, err = manager.Detach(ctx, "work", i.ID, old.FenceToken)
	mustOK(t, err)
	_, newer, err := manager.Attach(ctx, volumes.AttachSpec{VolumeID: "work", SandboxID: i.ID, NodeID: h.cfg.ID})
	mustOK(t, err)
	if newer.FenceToken <= old.FenceToken {
		t.Fatalf("fixture did not obtain a newer lease: %+v", newer)
	}
	logicalDir := filepath.Join(h.cfg.StateDir, "staged-volumes", i.ID)
	mustOK(t, protectedDir(logicalDir))
	fresh, err := manager.Stage(ctx, "work", newer.FenceToken, logicalDir)
	mustOK(t, err)
	writeVolumeMarker(t, fresh.HostPath, "current dirty data")
	mustOK(t, fresh.Close())

	startRemoteSuspensionHarness(t, h, e, true)
	if _, err := os.Stat(old.HostPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale stage survived orphan sweep: %v", err)
	}
	checkVolumeMarker(t, fresh.HostPath, "current dirty data")
	_, err = manager.Stage(ctx, "work", newer.FenceToken, t.TempDir())
	if !errors.Is(err, volumes.ErrVolumeBusy) {
		t.Fatalf("recovery did not lock the newer logical stage: %v", err)
	}
	mustOK(t, h.agent.Remove(ctx, i.ID))
}

func TestAliasedLiveVolumeRebootDiscardsWithoutPublishing(t *testing.T) {
	ctx := t.Context()
	h, e, manager, catalog, _ := aliasedVolumeHarness(t)
	bootID := "abcdef00-1234-4123-8123-123456789abc"
	h.cfg.BootIDReader = func() (string, error) { return bootID, nil }
	h.stop()
	svc := startRemoteSuspensionHarness(t, h, e, true)
	i, err := svc.Create(ctx, h.request())
	mustOK(t, err)
	e.logical, e.native = i.ID, aliasedVolumeNativeID
	d := attachAliasedTestVolume(t, h.agent, e, catalog, i.ID)
	writeVolumeMarker(t, d.HostPath, "dirty before reboot")
	h.stop()
	mustOK(t, e.Remove(ctx, i))
	e.native = ""
	bootID = "abcdef01-1234-4123-8123-123456789abc"

	startRemoteSuspensionHarness(t, h, e, true)
	if _, err := os.Stat(d.HostPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reboot retained the physical stage: %v", err)
	}
	if _, err := catalog.GetAttachment(ctx, "work", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("reboot retained the logical lease: %v", err)
	}
	_, replacement, err := manager.Attach(ctx, volumes.AttachSpec{VolumeID: "work", SandboxID: "different-reader", NodeID: h.cfg.ID})
	mustOK(t, err)
	fresh, err := manager.Stage(ctx, "work", replacement.FenceToken, t.TempDir())
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, fresh.Release()) })
	checkVolumeMarker(t, fresh.HostPath, "\x00\x00\x00")
}

func TestAliasedLiveVolumeGuardedRemovalAfterNativeRetirement(t *testing.T) {
	ctx := t.Context()
	h, e, _, catalog, svc := aliasedVolumeHarness(t)
	i, err := svc.Create(ctx, h.request())
	mustOK(t, err)
	e.logical, e.native = i.ID, aliasedVolumeNativeID
	d := attachAliasedTestVolume(t, h.agent, e, catalog, i.ID)
	dir := filepath.Dir(d.HostPath)
	orphan := filepath.Join(dir, "work-fence-999.ext4")
	mustOK(t, os.WriteFile(orphan, []byte("old fence"), 0600))
	if !h.agent.recordUnknownCustody(i.ID) {
		t.Fatal("cannot retain guarded removal custody")
	}
	e.guarded = func(ctx context.Context, logical core.Instance) error {
		if logical.ID != i.ID || e.native != aliasedVolumeNativeID {
			return errors.New("wrong native removal target")
		}
		e.native = ""
		return e.liveTestEngine.Remove(ctx, logical)
	}
	mustOK(t, svc.Remove(ctx, i.ID))
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("guarded removal left stages after worker retired alias: %v", err)
	}
	if _, err := catalog.GetAttachment(ctx, "work", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("guarded removal stranded the logical lease: %v", err)
	}
}

func TestAliasedVolumeGuardedCleanupCannotDeleteReassignedPhysicalDirectory(t *testing.T) {
	ctx := t.Context()
	h, e, _, catalog, svc := aliasedVolumeHarness(t)
	first, err := svc.Create(ctx, h.request())
	mustOK(t, err)
	second, err := svc.Create(ctx, h.request())
	mustOK(t, err)
	e.logical, e.native = first.ID, aliasedVolumeNativeID
	d := attachAliasedTestVolume(t, h.agent, e, catalog, first.ID)
	orphan := filepath.Join(filepath.Dir(d.HostPath), "work-fence-999.ext4")
	mustOK(t, os.WriteFile(orphan, []byte("must remain untouched"), 0600))

	// A stale agent receipt cannot authorize cleanup under a different live
	// worker owner, even when the original logical guest is proven absent.
	e.logical = second.ID
	if !h.agent.recordUnknownCustody(first.ID) {
		t.Fatal("cannot retain guarded removal custody")
	}
	e.guarded = e.liveTestEngine.Remove
	if err := svc.Remove(ctx, first.ID); err == nil {
		t.Fatal("guarded cleanup followed stale evidence into another owner")
	}
	if _, err := os.Stat(orphan); err != nil {
		t.Fatalf("guarded cleanup touched a foreign directory: %v", err)
	}
	if lease, err := catalog.GetAttachment(ctx, "work", first.ID); err != nil || lease.FenceToken != d.FenceToken {
		t.Fatalf("stale evidence changed the logical lease: %+v, %v", lease, err)
	}
}
