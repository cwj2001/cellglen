package volumes

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalDeleteInterruptionHidesVolumeAndStartupReclaimsIt(t *testing.T) {
	ctx := t.Context()
	cfg := LocalDriverConfig{RootDir: filepath.Join(t.TempDir(), "local"), MaxTotalBytes: 2 * mib, SkipFormat: true}
	d := localForTest(t, cfg)
	victim, survivor := testImage(), testImage()
	survivor.ID = "survivor"
	requireOK(t, d.Provision(ctx, victim))
	requireOK(t, d.Provision(ctx, survivor))
	parent := filepath.Join(cfg.RootDir, "volumes")
	visible := filepath.Join(parent, victim.ID)
	// Force the unlink part of Delete to stop after it has taken custody.
	requireOK(t, os.Mkdir(filepath.Join(visible, "interruption"), 0700))
	if err := d.Delete(ctx, victim); err == nil {
		t.Fatal("Delete unexpectedly removed a nested directory")
	}
	_, err := os.Stat(visible)
	requireError(t, err, os.ErrNotExist)
	requireOK(t, d.Delete(ctx, victim))

	entries, err := os.ReadDir(parent)
	requireOK(t, err)
	var hidden string
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), ".deleting-") {
			hidden = filepath.Join(parent, entry.Name())
			break
		}
	}
	if hidden == "" {
		t.Fatal("interrupted directory was not renamed out of the live namespace")
	}
	requireOK(t, os.Remove(filepath.Join(hidden, "interruption")))
	if err := os.Remove(filepath.Join(hidden, "meta.json")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	creating := filepath.Join(parent, ".create-in-progress")
	requireOK(t, os.Mkdir(creating, 0700))
	partial := filepath.Join(creating, "working")
	requireOK(t, os.WriteFile(partial, []byte("formatting"), 0600))
	// Only actual tombstone directories should be traversed (never a symlink).
	link := filepath.Join(parent, ".deleting-link")
	requireOK(t, os.Symlink(creating, link))

	restarted, err := NewLocalDriver(cfg)
	requireOK(t, err)
	_, err = os.Stat(hidden)
	requireError(t, err, os.ErrNotExist)
	data, err := os.ReadFile(partial)
	requireOK(t, err)
	if string(data) != "formatting" {
		t.Fatalf("startup modified an in-flight creation: %q", data)
	}
	if target, err := os.Readlink(link); err != nil || target != creating {
		t.Fatalf("startup touched a non-directory named like a tombstone: %q, %v", target, err)
	}
	stageImage(t, restarted, survivor, 1)
	requireOK(t, restarted.Provision(ctx, victim))
	requireError(t, restarted.Provision(ctx, Volume{ID: "third", SizeMiB: 1}), ErrQuotaExceeded)
}

type pausedLocalDelete struct {
	Store
	localDeleteCatalog
	reserved chan Volume
	resume   chan struct{}
}

func (s *pausedLocalDelete) UpdateVolumeState(ctx context.Context, id string, state VolumeState, revision uint64, now time.Time) (Volume, error) {
	v, err := s.Store.UpdateVolumeState(ctx, id, state, revision, now)
	if err == nil {
		s.reserved <- v
		select {
		case <-s.resume:
		case <-ctx.Done():
			return Volume{}, ctx.Err()
		}
	}
	return v, err
}

func TestLocalDeleteRetryCannotDestroyRecreatedVolume(t *testing.T) {
	for _, tc := range []struct {
		name string
		open func(*testing.T) Store
	}{{"sqlite", openTestSQLite}, {"postgres", openTestPostgres}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			store := tc.open(t)
			cfg := LocalDriverConfig{RootDir: t.TempDir(), SkipFormat: true}
			driver := localForTest(t, cfg)
			m, now := testManager(t, store, driver)
			spec := VolumeSpec{ID: "work", Name: "work", SizeMiB: 1}
			old, err := m.Create(ctx, spec)
			requireOK(t, err)
			gate := &pausedLocalDelete{store, store.(localDeleteCatalog), make(chan Volume, 1), make(chan struct{})}
			stale, _ := testManager(t, gate, localForTest(t, cfg))
			done := make(chan error, 1)
			go func() { done <- stale.Delete(ctx, old.ID, old.Revision) }()
			var deleting Volume
			select {
			case deleting = <-gate.reserved:
			case err := <-done:
				t.Fatalf("delete ended before reserving the volume: %v", err)
			}
			requireOK(t, m.Delete(ctx, old.ID, deleting.Revision))
			*now = now.Add(time.Second)
			replacement, err := m.Create(ctx, spec)
			requireOK(t, err)
			// Force an exact revision and state collision. Creation time is
			// the only catalog evidence distinguishing the two reservations.
			replacement, err = store.UpdateVolumeState(ctx, spec.ID, VolumeStateDeleting, replacement.Revision, *now)
			requireOK(t, err)
			if replacement.Revision != deleting.Revision {
				t.Fatal("fixture did not reuse the deleting revision")
			}
			close(gate.resume)
			requireError(t, <-done, ErrRevisionConflict)
			got, err := m.Get(ctx, spec.ID)
			requireOK(t, err)
			if !got.CreatedAt.Equal(replacement.CreatedAt) || got.State != VolumeStateDeleting {
				t.Fatalf("stale delete changed replacement: %+v", got)
			}
			stageImage(t, driver, replacement, 1)
		})
	}
}

func TestSQLiteRecreatedVolumeFenceSurvivesRestart(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "volumes.db")
	s, err := OpenSQLiteStore(ctx, path)
	requireOK(t, err)
	t.Cleanup(func() { _ = s.Close() })
	m, _ := testManager(t, s, nil)
	spec := VolumeSpec{ID: "work", Name: "work", SizeMiB: 1}
	bind := AttachSpec{VolumeID: spec.ID, SandboxID: "box", NodeID: "node"}
	_, err = m.Create(ctx, spec)
	requireOK(t, err)
	_, old, err := m.Attach(ctx, bind)
	requireOK(t, err)
	_, err = m.Detach(ctx, spec.ID, bind.SandboxID, old.FenceToken)
	requireOK(t, err)
	// Make a v0.9.2 catalog: the live row has a fence, but no tombstone table.
	_, err = s.db.ExecContext(ctx, `DROP TABLE IF EXISTS volume_fence`)
	requireOK(t, err)
	requireOK(t, s.Close())

	upgraded, err := OpenSQLiteStore(ctx, path)
	requireOK(t, err)
	t.Cleanup(func() { _ = upgraded.Close() })
	m, _ = testManager(t, upgraded, nil)
	requireOK(t, m.Delete(ctx, spec.ID, 0))
	// Deleting an unleased reincarnation must not erase the previous fence.
	_, err = m.Create(ctx, spec)
	requireOK(t, err)
	requireOK(t, m.Delete(ctx, spec.ID, 0))
	has, err := upgraded.HasData(ctx)
	requireOK(t, err)
	if has {
		t.Fatal("fence tombstones make an otherwise empty catalog nonempty")
	}
	requireOK(t, upgraded.Close())

	reopened, err := OpenSQLiteStore(ctx, path)
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, reopened.Close()) })
	m, _ = testManager(t, reopened, nil)
	_, err = m.Create(ctx, spec)
	requireOK(t, err)
	_, current, err := m.Attach(ctx, bind)
	requireOK(t, err)
	if current.FenceToken <= old.FenceToken {
		t.Fatalf("recreated volume reused fence: %d -> %d", old.FenceToken, current.FenceToken)
	}
	_, err = m.Detach(ctx, spec.ID, bind.SandboxID, old.FenceToken)
	requireError(t, err, ErrStaleFenceToken)
	got, err := reopened.GetAttachment(ctx, spec.ID, bind.SandboxID)
	requireOK(t, err)
	if got != current {
		t.Fatalf("stale detach changed the replacement attachment: %+v", got)
	}
}

func TestVolumeDeletingTransitionIsIdempotentButStillUsesCAS(t *testing.T) {
	ctx := t.Context()
	s := openTestSQLite(t)
	m, now := testManager(t, s, nil)
	v := createTestVolume(t, m)
	firstTime := now.Add(time.Second)
	deleting, err := s.UpdateVolumeState(ctx, v.ID, VolumeStateDeleting, v.Revision, firstTime)
	requireOK(t, err)
	if deleting.State != VolumeStateDeleting || deleting.Revision != v.Revision+1 || !deleting.UpdatedAt.Equal(firstTime) {
		t.Fatalf("initial transition did not advance the revision: %+v -> %+v", v, deleting)
	}
	retryTime := firstTime.Add(time.Second)
	_, err = s.UpdateVolumeState(ctx, v.ID, VolumeStateDeleting, v.Revision, retryTime)
	requireError(t, err, ErrRevisionConflict)
	for _, expected := range []uint64{deleting.Revision, 0} {
		retry, err := s.UpdateVolumeState(ctx, v.ID, VolumeStateDeleting, expected, retryTime)
		requireOK(t, err)
		if retry.Revision != deleting.Revision || !retry.UpdatedAt.Equal(firstTime) || retry.State != VolumeStateDeleting {
			t.Fatalf("retry mutated the existing deleting reservation: %+v", retry)
		}
	}
	persisted, err := m.Get(ctx, v.ID)
	requireOK(t, err)
	if persisted.Revision != deleting.Revision || !persisted.UpdatedAt.Equal(firstTime) || persisted.State != VolumeStateDeleting {
		t.Fatalf("retry changed the persisted deleting reservation: %+v", persisted)
	}
}
