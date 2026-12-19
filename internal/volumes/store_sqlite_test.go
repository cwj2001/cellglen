package volumes

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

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

func TestSQLiteListCursorLabelsAndState(t *testing.T) {
	ctx := t.Context()
	m, _, now := testManager(t, nil)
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

func TestSQLiteCASAndUnavailableStates(t *testing.T) {
	ctx := t.Context()
	m, store, now := testManager(t, nil)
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

func TestSQLiteReadOnlyExclusionAndFences(t *testing.T) {
	ctx := t.Context()
	m, s, now := testManager(t, nil)
	v := createTestVolume(t, m)
	request := func(sb string, ro bool) AttachSpec {
		return AttachSpec{VolumeID: v.ID, SandboxID: sb, NodeID: "node", ReadOnly: ro}
	}
	_, a, err := m.Attach(ctx, request("a", true))
	requireOK(t, err)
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
	_, _, err = m.Attach(ctx, request("c", true))
	requireError(t, err, ErrVolumeBusy)
	_, err = s.GetAttachment(ctx, v.ID, "missing")
	requireError(t, err, ErrAttachmentNotFound)
}

func TestSQLiteEvictionBoundaryAndSuspend(t *testing.T) {
	ctx := t.Context()
	m, s, now := testManager(t, nil)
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
