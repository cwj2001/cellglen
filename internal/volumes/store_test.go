package volumes

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func openTestSQLite(t *testing.T) Store {
	t.Helper()
	s, err := OpenSQLiteStore(t.Context(), filepath.Join(t.TempDir(), "volumes.db"))
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, s.Close()) })
	return s
}

func openTestPostgres(t *testing.T) Store {
	t.Helper()
	pg := testpg.New(t)
	dsn, err := os.ReadFile(pg.DSNFile)
	if err != nil {
		t.Fatal("cannot read test PostgreSQL DSN file")
	}
	cfg, err := pgx.ParseConfig(strings.TrimSpace(string(dsn)))
	if err != nil {
		t.Fatal("invalid test PostgreSQL DSN")
	}
	cfg.RuntimeParams["search_path"] = `"` + pg.Schema + `"`
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(8)
	s, err := OpenPostgresStore(t.Context(), db)
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, s.Close()) })
	return s
}

func TestSQLiteStore(t *testing.T)   { testStoreContract(t, openTestSQLite) }
func TestPostgresStore(t *testing.T) { testStoreContract(t, openTestPostgres) }

func testStoreContract(t *testing.T, open func(*testing.T) Store) {
	for _, tc := range []struct {
		name string
		run  func(*testing.T, Store)
	}{
		{"ListCursorLabelsAndState", testListCursorLabelsAndState},
		{"CASAndUnavailableStates", testCASAndUnavailableStates},
		{"ReadOnlyExclusionAndFences", testReadOnlyExclusionAndFences},
		{"EvictionBoundaryAndSuspend", testEvictionBoundaryAndSuspend},
		{"ForceReleaseAttachments", testForceReleaseAttachments},
		{"ConcurrentWritableAttach", testConcurrentWritableAttach},
		{"StaleFence", testStaleFence},
		{"NodeDriveOrder", testNodeDriveOrder},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, open(t)) })
	}
	t.Run("ManagerLifecycle", func(t *testing.T) { testManagerLifecycle(t, open) })
	t.Run("ManagerSplitBrain", func(t *testing.T) { testManagerSplitBrain(t, open) })
}

func testForceReleaseAttachments(t *testing.T, s Store) {
	ctx := t.Context()
	m, now := testManager(t, s, nil)
	create := func(id string) Volume {
		t.Helper()
		v, err := m.Create(ctx, VolumeSpec{ID: id, Name: id, SizeMiB: 1})
		requireOK(t, err)
		return v
	}
	attach := func(volume, sandbox, node string, suspend bool) Attachment {
		t.Helper()
		_, a, err := m.Attach(ctx, AttachSpec{VolumeID: volume, SandboxID: sandbox, NodeID: node, ReadOnly: true})
		requireOK(t, err)
		if suspend {
			_, a, err = m.PrepareSuspend(ctx, volume, sandbox, a.FenceToken)
			requireOK(t, err)
		}
		return a
	}
	shared, other := create("a-shared"), create("z-exclusive")
	bound := attach(shared.ID, "first", "dead", true)
	remaining := attach(shared.ID, "second", "dead", true)
	third := attach(shared.ID, "third", "dead", false)
	survivor := attach(shared.ID, "fourth", "live", false)
	exclusive := attach(other.ID, "fifth", "dead", true)
	got, err := s.ForceReleaseVolumeAttachments(ctx, shared.ID, "live", bound.SandboxID, *now)
	requireError(t, err, ErrAttachmentNotFound)
	if len(got) != 0 {
		t.Fatalf("non-matching owner removed bindings: %+v", got)
	}
	got, err = m.ForceReleaseVolumeAttachments(ctx, shared.ID, "dead", bound.SandboxID)
	requireOK(t, err)
	if want := []EvictedAttachment{{Attachment: bound, NewFenceToken: survivor.FenceToken + 1}}; !slices.Equal(got, want) {
		t.Fatalf("scoped removal = %+v, want %+v", got, want)
	}
	_, _, err = m.ReattachOnResume(ctx, ReattachSpec{VolumeID: shared.ID, SandboxID: bound.SandboxID, NodeID: bound.NodeID, FenceToken: bound.FenceToken})
	requireError(t, err, ErrStaleFenceToken)

	got, err = m.ForceReleaseNodeAttachments(ctx, "dead")
	requireOK(t, err)
	want := []EvictedAttachment{
		{Attachment: remaining, NewFenceToken: survivor.FenceToken + 2},
		{Attachment: third, NewFenceToken: survivor.FenceToken + 2},
		{Attachment: exclusive, NewFenceToken: exclusive.FenceToken + 1},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("node removal = %+v, want %+v", got, want)
	}
	left, err := s.ListAttachments(ctx, shared.ID)
	requireOK(t, err)
	if !slices.Equal(left, []Attachment{survivor}) {
		t.Fatalf("unrelated reader was changed: %+v", left)
	}
	shared, err = m.Get(ctx, shared.ID)
	requireOK(t, err)
	other, err = m.Get(ctx, other.ID)
	requireOK(t, err)
	if shared.State != VolumeStateAttached || shared.FenceToken != survivor.FenceToken+2 ||
		other.State != VolumeStateAvailable || other.FenceToken != exclusive.FenceToken+1 {
		t.Fatalf("wrong parent states or fences after removal: shared=%+v other=%+v", shared, other)
	}
	_, err = m.RenewLease(ctx, shared.ID, survivor.SandboxID, survivor.FenceToken, time.Hour)
	requireOK(t, err)
}

func testStaleFence(t *testing.T, s Store) {
	ctx := t.Context()
	m, now := testManager(t, s, nil)
	v := createTestVolume(t, m)
	spec := AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "a"}
	_, first, err := s.AttachVolume(ctx, spec, *now)
	requireOK(t, err)
	_, err = s.DetachVolume(ctx, v.ID, spec.SandboxID, first.FenceToken, *now)
	requireOK(t, err)
	spec.NodeID = "b"
	_, next, err := s.AttachVolume(ctx, spec, *now)
	requireOK(t, err)
	if next.FenceToken <= first.FenceToken {
		t.Fatalf("reattach reused token: %+v -> %+v", first, next)
	}
	_, err = s.RenewLease(ctx, v.ID, spec.SandboxID, first.FenceToken, now.Add(time.Hour), *now)
	requireError(t, err, ErrStaleFenceToken)
	_, err = s.DetachVolume(ctx, v.ID, spec.SandboxID, first.FenceToken, *now)
	requireError(t, err, ErrStaleFenceToken)
	got, err := s.GetAttachment(ctx, v.ID, spec.SandboxID)
	requireOK(t, err)
	if got != next {
		t.Fatalf("stale caller changed replacement lease: %+v, want %+v", got, next)
	}
}

func testNodeDriveOrder(t *testing.T, s Store) {
	ctx := t.Context()
	m, _ := testManager(t, s, nil)
	attach := func(id, sandbox, node string) Attachment {
		t.Helper()
		_, err := m.Create(ctx, VolumeSpec{ID: id, Name: id, SizeMiB: 1})
		requireOK(t, err)
		_, a, err := m.Attach(ctx, AttachSpec{VolumeID: id, SandboxID: sandbox, NodeID: node})
		requireOK(t, err)
		return a
	}
	first := attach("z", "b", "node")
	second := attach("a", "b", "node")
	other := attach("c", "a", "node")
	attach("d", "a", "elsewhere")
	first, err := m.RenewLease(ctx, first.VolumeID, first.SandboxID, first.FenceToken, time.Hour)
	requireOK(t, err)
	got, err := s.ListNodeAttachments(ctx, "node")
	requireOK(t, err)
	if !slices.Equal(got, []Attachment{other, first, second}) {
		t.Fatalf("wrong drive order: %+v", got)
	}
}

func TestPostgresRecreatedVolumeFence(t *testing.T) {
	ctx := t.Context()
	s := openTestPostgres(t)
	m, _ := testManager(t, s, nil)
	spec := VolumeSpec{ID: "work", Name: "work", SizeMiB: 1}
	req := AttachSpec{VolumeID: spec.ID, SandboxID: "box", NodeID: "node"}
	_, err := m.Create(ctx, spec)
	requireOK(t, err)
	_, old, err := m.Attach(ctx, req)
	requireOK(t, err)
	_, err = m.Detach(ctx, spec.ID, req.SandboxID, old.FenceToken)
	requireOK(t, err)
	requireOK(t, m.Delete(ctx, spec.ID, 0))
	_, err = m.Create(ctx, spec)
	requireOK(t, err)
	_, current, err := m.Attach(ctx, req)
	requireOK(t, err)
	if current.FenceToken <= old.FenceToken {
		t.Fatalf("recreated volume reused fence: %+v -> %+v", old, current)
	}
	_, err = m.Detach(ctx, spec.ID, req.SandboxID, old.FenceToken)
	requireError(t, err, ErrStaleFenceToken)
}

func TestSQLiteHasData(t *testing.T) {
	ctx := t.Context()
	s := openTestSQLite(t).(*SQLiteStore)
	check := func(want bool) {
		t.Helper()
		got, err := s.HasData(ctx)
		requireOK(t, err)
		if got != want {
			t.Fatalf("HasData = %t, want %t", got, want)
		}
	}
	check(false)
	m, now := testManager(t, s, nil)
	v := createTestVolume(t, m)
	check(true)
	_, a, err := s.AttachVolume(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "sb", NodeID: "node"}, *now)
	requireOK(t, err)
	check(true)
	_, err = s.DetachVolume(ctx, v.ID, a.SandboxID, a.FenceToken, *now)
	requireOK(t, err)
	requireOK(t, s.DeleteVolume(ctx, v.ID, 0))
	check(false)
}

func TestSQLiteRestartAndPragmas(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "private", "volumes.db")
	store, err := OpenSQLiteStore(ctx, path)
	requireOK(t, err)
	for p, want := range map[string]os.FileMode{filepath.Dir(path): 0700, path: 0600} {
		info, err := os.Stat(p)
		requireOK(t, err)
		if info.Mode().Perm() != want {
			t.Fatalf("%s permissions %o, want %o", p, info.Mode().Perm(), want)
		}
	}
	m, err := NewManager(ManagerConfig{Store: store, DefaultLeaseTTL: time.Hour})
	requireOK(t, err)
	v, err := m.Create(ctx, VolumeSpec{Name: "first", SizeMiB: 3, Labels: map[string]string{"tier": "dev", "team": "infra"}})
	requireOK(t, err)
	other, err := m.Create(ctx, VolumeSpec{Name: "second", SizeMiB: 2, MountPath: "/mnt/cache"})
	requireOK(t, err)
	_, a, err := m.Attach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "s", NodeID: "n", MountPath: "/data/sub"})
	requireOK(t, err)
	if a.LeaseExpiresAt.Sub(a.CreatedAt) != time.Hour {
		t.Fatalf("wrong default lease: %+v", a)
	}
	bound, suspended, err := m.PrepareSuspend(ctx, v.ID, a.SandboxID, a.FenceToken)
	requireOK(t, err)
	other, reader, err := m.BeginAttach(ctx, AttachSpec{VolumeID: other.ID, SandboxID: "r", NodeID: "n2", ReadOnly: true})
	requireOK(t, err)
	requireOK(t, store.Close())

	reopened, err := NewSQLiteStore(path)
	requireOK(t, err)
	defer reopened.Close()
	for pragma, want := range map[string]string{"foreign_keys": "1", "journal_mode": "wal", "synchronous": "2", "busy_timeout": "5000"} {
		var got string
		requireOK(t, reopened.db.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got))
		if got != want {
			t.Fatalf("PRAGMA %s = %q, want %q", pragma, got, want)
		}
	}
	for _, want := range []Volume{bound, other} {
		got, err := reopened.GetVolume(ctx, want.ID)
		requireOK(t, err)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("after restart got %+v, want %+v", got, want)
		}
	}
	for _, want := range []Attachment{suspended, reader} {
		got, err := reopened.GetAttachment(ctx, want.VolumeID, want.SandboxID)
		requireOK(t, err)
		if got != want {
			t.Fatalf("after restart got %+v, want %+v", got, want)
		}
	}
	requireError(t, reopened.DeleteVolume(ctx, bound.ID, 0), ErrVolumeInUse)
	_, _, err = reopened.AttachVolume(ctx, AttachSpec{VolumeID: bound.ID, SandboxID: "other", NodeID: "n"}, time.Now())
	requireError(t, err, ErrVolumeBusy)
}

func testListCursorLabelsAndState(t *testing.T, s Store) {
	ctx := t.Context()
	m, now := testManager(t, s, nil)
	// Equal timestamps force the ID tiebreaker, including across page boundaries.
	for _, id := range []string{"d", "b", "c", "a", "e", "aa"} {
		labels := map[string]string{"team": "ops", "env": "prod"}
		switch id {
		case "c":
			labels["team"] = "ops%"
		case "e":
			labels["env"] = "Prod"
		case "aa":
			*now = now.Add(time.Nanosecond)
		}
		_, err := m.Create(ctx, VolumeSpec{ID: id, Name: id, SizeMiB: 1, Labels: labels})
		requireOK(t, err)
	}
	_, _, err := m.Attach(ctx, AttachSpec{VolumeID: "b", SandboxID: "sb", NodeID: "n"})
	requireOK(t, err)
	check := func(opts ListOptions, want ...string) {
		t.Helper()
		var ids []string
		for {
			page, err := m.List(ctx, opts)
			requireOK(t, err)
			for _, v := range page.Volumes {
				ids = append(ids, v.ID)
			}
			if len(page.Volumes) > opts.Limit || len(ids) > len(want) {
				t.Fatalf("bad page %+v, IDs %v", page, ids)
			}
			if page.NextCursor == "" {
				break
			}
			if len(page.Volumes) != opts.Limit || len(ids) >= len(want) || page.NextCursor == opts.Cursor {
				t.Fatalf("invalid continuation %+v", page)
			}
			opts.Cursor = page.NextCursor
		}
		if !slices.Equal(ids, want) {
			t.Fatalf("got IDs %v, want %v", ids, want)
		}
	}
	check(ListOptions{Limit: 2}, "a", "b", "c", "d", "e", "aa")
	labels := map[string]string{"team": "ops", "env": "prod"}
	check(ListOptions{Labels: labels, Limit: 1}, "a", "b", "d", "aa")
	check(ListOptions{State: VolumeStateAvailable, Labels: labels, Limit: 2}, "a", "d", "aa")
	check(ListOptions{State: VolumeStateAttached, Limit: 3}, "b")
	check(ListOptions{Labels: map[string]string{"team": "ops%"}, Limit: 1}, "c")
	check(ListOptions{Labels: map[string]string{"team": "' OR 1=1 --"}, Limit: 1})
	for _, opts := range []ListOptions{{Cursor: "not-base64!"}, {Cursor: "e30"}, {Limit: -1}, {Limit: 501}, {State: "bad"}} {
		_, err := m.List(ctx, opts)
		requireError(t, err, ErrInvalidInput)
	}
}

func testCASAndUnavailableStates(t *testing.T, store Store) {
	ctx := t.Context()
	m, now := testManager(t, store, nil)
	v := createTestVolume(t, m)
	_, err := m.Create(ctx, VolumeSpec{Name: v.Name, SizeMiB: 2})
	requireError(t, err, ErrAlreadyExists)
	_, err = m.Create(ctx, VolumeSpec{ID: v.ID, Name: "another", SizeMiB: 2})
	requireError(t, err, ErrAlreadyExists)
	req := AttachSpec{VolumeID: v.ID, SandboxID: "sb", NodeID: "n", ExpectedRevision: v.Revision + 1}
	_, _, err = m.Attach(ctx, req)
	requireError(t, err, ErrRevisionConflict)
	requireError(t, m.Delete(ctx, v.ID, v.Revision+1), ErrRevisionConflict)
	_, err = store.UpdateVolumeState(ctx, v.ID, VolumeStateError, v.Revision+1, *now)
	requireError(t, err, ErrRevisionConflict)
	req.ExpectedRevision = 0
	for _, state := range []VolumeState{VolumeStateError, VolumeStateDeleting} {
		updated, err := store.UpdateVolumeState(ctx, v.ID, state, v.Revision, *now)
		requireOK(t, err)
		if updated.Revision != v.Revision+1 || updated.FenceToken != v.FenceToken {
			t.Fatalf("wrong CAS epoch %+v", updated)
		}
		_, _, err = m.Attach(ctx, req)
		requireError(t, err, ErrUnsupportedState)
		requireError(t, m.Delete(ctx, v.ID, v.Revision), ErrRevisionConflict)
		v = updated
	}
	requireOK(t, m.Delete(ctx, v.ID, v.Revision))
	_, err = m.GetByName(ctx, v.Name)
	requireError(t, err, ErrNotFound)
}

func testReadOnlyExclusionAndFences(t *testing.T, s Store) {
	ctx := t.Context()
	m, now := testManager(t, s, nil)
	v := createTestVolume(t, m)
	request := func(sb string, ro bool) AttachSpec {
		return AttachSpec{VolumeID: v.ID, SandboxID: sb, NodeID: "node", ReadOnly: ro}
	}
	checkCanAttach := func(sb string, ro, want bool) {
		t.Helper()
		got, err := m.CanAttach(ctx, v.ID, sb, ro)
		requireOK(t, err)
		if got != want {
			t.Fatalf("CanAttach(%q, ro=%t) = %t, want %t", sb, ro, got, want)
		}
	}
	checkCanAttach("writer", false, true)
	_, a, err := m.Attach(ctx, request("a", true))
	requireOK(t, err)
	checkCanAttach("a", true, false)
	checkCanAttach("writer", false, false)
	checkCanAttach("b", true, true)
	_, b, err := m.Attach(ctx, request("b", true))
	requireOK(t, err)
	if a.FenceToken != 1 || b.FenceToken != 2 {
		t.Fatalf("readers got %+v and %+v", a, b)
	}
	_, _, err = m.Attach(ctx, request("a", true))
	requireError(t, err, ErrVolumeBusy)
	_, _, err = m.Attach(ctx, request("writer", false))
	requireError(t, err, ErrVolumeBusy)
	_, err = m.RenewLease(ctx, v.ID, "a", b.FenceToken, 0)
	requireError(t, err, ErrStaleFenceToken)
	_, err = m.Detach(ctx, v.ID, "a", 0)
	requireError(t, err, ErrStaleFenceToken)
	renewed, err := m.RenewLease(ctx, v.ID, "a", a.FenceToken, time.Hour)
	requireOK(t, err)
	if renewed.LeaseExpiresAt != now.Add(time.Hour) || renewed.FenceToken != a.FenceToken {
		t.Fatalf("renewed %+v", renewed)
	}
	one, err := m.Detach(ctx, v.ID, "b", b.FenceToken)
	requireOK(t, err)
	if one.State != VolumeStateAttached {
		t.Fatalf("remaining reader lost binding %+v", one)
	}
	requireError(t, m.Delete(ctx, v.ID, 0), ErrVolumeInUse)
	_, err = s.UpdateVolumeState(ctx, v.ID, VolumeStateDeleting, one.Revision, *now)
	requireError(t, err, ErrVolumeInUse)
	_, err = m.Detach(ctx, v.ID, "a", a.FenceToken)
	requireOK(t, err)
	_, w, err := m.Attach(ctx, request("writer", false))
	requireOK(t, err)
	if w.FenceToken != 3 {
		t.Fatalf("writer reused epoch: %+v", w)
	}
	checkCanAttach("c", true, false)
	_, _, err = m.Attach(ctx, request("c", true))
	requireError(t, err, ErrVolumeBusy)
	_, err = s.GetAttachment(ctx, v.ID, "missing")
	requireError(t, err, ErrAttachmentNotFound)
}

func testEvictionBoundaryAndSuspend(t *testing.T, s Store) {
	ctx := t.Context()
	m, now := testManager(t, s, nil)
	v := createTestVolume(t, m)
	attach := func(id string, ttl time.Duration) Attachment {
		t.Helper()
		_, a, err := m.BeginAttach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: id, NodeID: "n", ReadOnly: true, LeaseTTL: ttl})
		requireOK(t, err)
		if id != "attaching" {
			a, err = m.ConfirmAttach(ctx, v.ID, id, a.FenceToken)
			requireOK(t, err)
		}
		return a
	}
	bound := attach("bound", time.Minute)
	_, bound, err := m.PrepareSuspend(ctx, v.ID, bound.SandboxID, bound.FenceToken)
	requireOK(t, err)
	pending := attach("attaching", time.Minute)
	active := attach("attached", time.Minute)
	live := attach("live", time.Minute+time.Nanosecond)
	before, err := m.Get(ctx, v.ID)
	requireOK(t, err)
	*now = now.Add(time.Minute)
	evicted, err := m.ForceEvictExpiredAt(ctx, *now)
	requireOK(t, err)
	if len(evicted) != 2 || evicted[0].Attachment != active || evicted[1].Attachment != pending {
		t.Fatalf("evicted %+v", evicted)
	}
	after, err := m.Get(ctx, v.ID)
	requireOK(t, err)
	if after.State != VolumeStateAttached || after.FenceToken != before.FenceToken+1 || after.Revision != before.Revision+1 || evicted[0].NewFenceToken != after.FenceToken || evicted[1].NewFenceToken != after.FenceToken {
		t.Fatalf("before %+v, after %+v, evictions %+v", before, after, evicted)
	}
	remaining, err := s.ListAttachments(ctx, v.ID)
	requireOK(t, err)
	if !slices.Equal(remaining, []Attachment{bound, live}) {
		t.Fatalf("remaining %+v", remaining)
	}
	_, err = m.ConfirmAttach(ctx, v.ID, pending.SandboxID, pending.FenceToken)
	requireError(t, err, ErrStaleFenceToken)
	_, err = m.RenewLease(ctx, v.ID, live.SandboxID, live.FenceToken, time.Hour)
	requireOK(t, err)
	_, _, err = m.ReattachOnResume(ctx, ReattachSpec{VolumeID: v.ID, SandboxID: bound.SandboxID, NodeID: bound.NodeID})
	requireOK(t, err)
	resumed, err := s.GetAttachment(ctx, v.ID, bound.SandboxID)
	requireOK(t, err)
	if resumed.FenceToken != after.FenceToken+1 {
		t.Fatalf("nonpreserving resume reused epoch: %+v", resumed)
	}
}
