package volumes

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func requireError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got error %v, want %v", err, want)
	}
}

func testManager(t *testing.T, s Store, driver Driver) (*Manager, *time.Time) {
	t.Helper()
	now := time.Date(2026, 1, 1, 12, 0, 0, 123, time.UTC)
	m, err := NewManager(ManagerConfig{Store: s, Driver: driver, Clock: func() time.Time { return now }})
	requireOK(t, err)
	return m, &now
}

func createTestVolume(t *testing.T, m *Manager) Volume {
	t.Helper()
	v, err := m.Create(t.Context(), VolumeSpec{Name: "project", SizeMiB: 1})
	requireOK(t, err)
	return v
}

func testConcurrentWritableAttach(t *testing.T, store Store) {
	ctx := t.Context()
	m, now := testManager(t, store, nil)
	v := createTestVolume(t, m)
	type result struct {
		a   Attachment
		err error
	}
	start := make(chan struct{})
	results := make(chan result, 16)
	for i := range 16 {
		go func() {
			<-start
			_, a, err := store.AttachVolume(ctx, AttachSpec{VolumeID: v.ID, SandboxID: fmt.Sprintf("sb-%d", i), NodeID: fmt.Sprintf("node-%d", i)}, *now)
			results <- result{a, err}
		}()
	}
	close(start)
	var wins, busy int
	for range 16 {
		r := <-results
		switch {
		case r.err == nil:
			wins++
			if r.a.FenceToken != 1 || r.a.State != AttachmentStateAttaching {
				t.Errorf("unexpected winning attachment: %+v", r.a)
			}
		case errors.Is(r.err, ErrVolumeBusy):
			busy++
		default:
			t.Errorf("unexpected attach failure: %v", r.err)
		}
	}
	leases, err := store.ListAttachments(ctx, v.ID)
	requireOK(t, err)
	if wins != 1 || busy != 15 || len(leases) != 1 || leases[0].FenceToken != 1 {
		t.Fatalf("wins=%d busy=%d persisted=%+v", wins, busy, leases)
	}
}

func testManagerSplitBrain(t *testing.T, open func(*testing.T) Store) {
	forEachDriver(t, func(t *testing.T, d Driver) {
		ctx := t.Context()
		m, now := testManager(t, open(t), d)
		v := createTestVolume(t, m)
		_, a, err := m.Attach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "sb-a", NodeID: "node-a", LeaseTTL: time.Minute})
		requireOK(t, err)
		if a.FenceToken != 1 {
			t.Fatalf("first epoch = %d", a.FenceToken)
		}
		stale, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
		requireOK(t, err)
		writeBlock(t, stale, 0, "node-a-stale-data")
		*now = now.Add(2 * time.Minute)
		gone, err := m.ForceEvictExpired(ctx)
		requireOK(t, err)
		if len(gone) != 1 || gone[0].Attachment != a || gone[0].NewFenceToken != 2 {
			t.Fatalf("evicted %+v", gone)
		}
		_, b, err := m.Attach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "sb-b", NodeID: "node-b"})
		requireOK(t, err)
		if b.FenceToken != 3 {
			t.Fatalf("replacement epoch = %d", b.FenceToken)
		}
		winner, err := m.StageVolume(ctx, v.ID, b.FenceToken, t.TempDir())
		requireOK(t, err)
		writeBlock(t, winner, 0, "node-b-committed-data")
		requireOK(t, m.SyncAndRelease(ctx, winner))
		requireError(t, m.SyncAndRelease(ctx, stale), ErrStaleFenceToken)
		_, err = os.Stat(stale.HostPath)
		requireError(t, err, os.ErrNotExist)
		_, err = m.RenewLease(ctx, v.ID, a.SandboxID, a.FenceToken, time.Minute)
		requireError(t, err, ErrStaleFenceToken)
		_, err = m.Detach(ctx, v.ID, a.SandboxID, a.FenceToken)
		requireError(t, err, ErrStaleFenceToken)
		_, err = m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
		requireError(t, err, ErrStaleFenceToken)
		fresh, err := m.Stage(ctx, v.ID, b.FenceToken, t.TempDir())
		requireOK(t, err)
		checkBlock(t, fresh, 0, "node-b-committed-data")
		requireOK(t, m.AbortStage(ctx, fresh))
	})
}

func TestManagerRetainsStageWhenLeaseLookupFails(t *testing.T) {
	ctx := t.Context()
	m, _ := testManager(t, openTestSQLite(t), localForTest(t, LocalDriverConfig{SkipFormat: true}))
	v := createTestVolume(t, m)
	_, a, err := m.Attach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "sb-a", NodeID: "node-a"})
	requireOK(t, err)
	dir := t.TempDir()
	staged, err := m.Stage(ctx, v.ID, a.FenceToken, dir)
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, staged.Release()) })
	writeBlock(t, staged, 0, "retained")
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	requireError(t, m.SyncAndRelease(canceled, staged), context.Canceled)
	checkBlock(t, staged, 0, "retained")
	_, err = m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
	requireError(t, err, ErrVolumeBusy)

	requireOK(t, m.SyncAndRelease(ctx, staged))
	fresh, err := m.Stage(ctx, v.ID, a.FenceToken, dir)
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, fresh.Release()) })
	checkBlock(t, fresh, 0, "retained")
}

func testManagerLifecycle(t *testing.T, open func(*testing.T) Store) {
	forEachDriver(t, func(t *testing.T, d Driver) {
		ctx := t.Context()
		m, now := testManager(t, open(t), d)
		v, err := m.Create(ctx, VolumeSpec{Name: "test-project", SizeMiB: 1, MountPath: "/mnt/work"})
		requireOK(t, err)
		if !regexp.MustCompile(`^vol_[0-9a-f]{24}$`).MatchString(v.ID) || v.State != VolumeStateAvailable || v.Revision != 1 || v.FenceToken != 0 || v.Filesystem != FilesystemExt4 {
			t.Fatalf("bad initial metadata %+v", v)
		}
		byName, err := m.GetByName(ctx, v.Name)
		requireOK(t, err)
		if byName.ID != v.ID {
			t.Fatalf("lookup returned %q", byName.ID)
		}
		request := AttachSpec{VolumeID: v.ID, SandboxID: "sandbox", NodeID: "node-1", ExpectedRevision: v.Revision}
		attached, a, err := m.Attach(ctx, request)
		requireOK(t, err)
		if a.State != AttachmentStateAttached || a.MountPath != v.MountPath || a.LeaseExpiresAt != now.Add(DefaultLeaseTTL) || attached.Revision <= v.Revision {
			t.Fatalf("attached %+v, %+v", attached, a)
		}
		requireError(t, m.Delete(ctx, v.ID, 0), ErrVolumeInUse)
		_, _, err = m.PrepareSuspend(ctx, v.ID, a.SandboxID, a.FenceToken+1)
		requireError(t, err, ErrStaleFenceToken)
		bound, suspended, err := m.PrepareSuspend(ctx, v.ID, a.SandboxID, a.FenceToken)
		requireOK(t, err)
		if suspended.State != AttachmentStateSuspendedBound || bound.State != VolumeStateAttached || bound.Revision <= attached.Revision {
			t.Fatalf("suspended %+v, %+v", bound, suspended)
		}
		requireError(t, m.Delete(ctx, v.ID, bound.Revision), ErrVolumeInUse)
		_, _, err = m.Attach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "other", NodeID: "node-2"})
		requireError(t, err, ErrVolumeBusy)
		*now = now.Add(2 * DefaultLeaseTTL)
		resume := ReattachSpec{VolumeID: v.ID, SandboxID: a.SandboxID, NodeID: a.NodeID, PreserveFenceToken: true, FenceToken: a.FenceToken}
		same, restored, err := m.ReattachOnResume(ctx, resume)
		requireOK(t, err)
		if restored.FenceToken != a.FenceToken || same.FenceToken != a.FenceToken || same.Revision <= bound.Revision || restored.LeaseExpiresAt != now.Add(DefaultLeaseTTL) || restored.State != AttachmentStateAttached || restored.MountPath != a.MountPath {
			t.Fatalf("same-node resume %+v, %+v", same, restored)
		}
		bound, _, err = m.SuspendBind(ctx, v.ID, a.SandboxID, a.FenceToken)
		requireOK(t, err)
		resume.NodeID, resume.MountPath = "node-2", "/data/new"
		resume.FenceToken++
		_, _, err = m.ReattachOnResume(ctx, resume)
		requireError(t, err, ErrStaleFenceToken)
		resume.FenceToken--
		moved, b, err := m.ReattachOnResume(ctx, resume)
		requireOK(t, err)
		if b.FenceToken <= a.FenceToken || moved.FenceToken != b.FenceToken || moved.Revision <= bound.Revision || b.NodeID != resume.NodeID || b.MountPath != resume.MountPath {
			t.Fatalf("cross-node resume %+v, %+v", moved, b)
		}
		_, err = m.Detach(ctx, v.ID, a.SandboxID, a.FenceToken)
		requireError(t, err, ErrStaleFenceToken)
		idle, err := m.Detach(ctx, v.ID, b.SandboxID, b.FenceToken)
		requireOK(t, err)
		if idle.State != VolumeStateAvailable || idle.Revision <= moved.Revision || idle.FenceToken != b.FenceToken {
			t.Fatalf("detached %+v", idle)
		}
		requireError(t, m.Delete(ctx, v.ID, moved.Revision), ErrRevisionConflict)
		requireOK(t, m.Delete(ctx, v.ID, idle.Revision))
		_, err = m.Get(ctx, v.ID)
		requireError(t, err, ErrNotFound)
		_, err = d.Stage(ctx, v, b.FenceToken, t.TempDir())
		requireError(t, err, ErrNotFound)
	})
}

func TestSplitAttachAndReadOnlyRelease(t *testing.T) {
	forEachDriver(t, func(t *testing.T, d Driver) {
		ctx := t.Context()
		m, _ := testManager(t, openTestSQLite(t), d)
		v := createTestVolume(t, m)
		_, a, err := m.BeginAttach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "sb", NodeID: "n", ReadOnly: true})
		requireOK(t, err)
		if a.State != AttachmentStateAttaching || a.MountPath != "/workspace" {
			t.Fatalf("reservation %+v", a)
		}
		stage, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
		requireOK(t, err)
		if !stage.ReadOnly {
			t.Fatal("read-only binding yielded a writable stage")
		}
		_, err = m.ConfirmAttach(ctx, v.ID, a.SandboxID, 0)
		requireError(t, err, ErrStaleFenceToken)
		confirmed, err := m.ConfirmAttach(ctx, v.ID, a.SandboxID, a.FenceToken)
		requireOK(t, err)
		if confirmed.State != AttachmentStateAttached {
			t.Fatalf("confirmed %+v", confirmed)
		}
		writeBlock(t, stage, 0, "bad")
		requireOK(t, m.SyncAndRelease(ctx, stage))
		fresh, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
		requireOK(t, err)
		checkBlock(t, fresh, 0, "\x00\x00\x00")
		requireOK(t, fresh.Release())
	})
}

func TestProvisionRollback(t *testing.T) {
	d, err := NewLocalDriver(LocalDriverConfig{RootDir: filepath.Join(t.TempDir(), "local"), MaxTotalBytes: mib, SkipFormat: true})
	requireOK(t, err)
	m, _ := testManager(t, openTestSQLite(t), d)
	_, err = m.Create(t.Context(), VolumeSpec{Name: "project", SizeMiB: 2})
	requireError(t, err, ErrQuotaExceeded)
	_, err = m.GetByName(t.Context(), "project")
	requireError(t, err, ErrNotFound)
	createTestVolume(t, m)
}

func TestMountPathValidation(t *testing.T) {
	for _, p := range []string{"/workspace", "/workspace/app", "/mnt", "/mnt/data", "/data", "/data/sub", "/volumes", "/volumes/v1", "/opt/volumes", "/opt/volumes/.cache", "/data/" + strings.Repeat("a", MaxMountPathLen-6)} {
		if err := ValidateMountPath(p); err != nil {
			t.Errorf("rejected %q: %v", p, err)
		}
	}
	for _, p := range []string{
		"", "relative/path", "/", "/workspace/", "/workspace//sub", "/workspace/../etc", "/workspace/./sub", "/workspace/.", "/workspace/..", "/mnt/../data", "/workspaceX", "/data2", "/opt", "/opt/volumes2",
		"/proc", "/proc/1", "/sys", "/sys/fs", "/dev", "/dev/null", "/etc", "/etc/passwd", "/run", "/run/secrets", "/usr", "/usr/bin", "/bin", "/bin/sh", "/sbin", "/sbin/init",
		"/lib", "/lib/x86_64", "/lib64", "/lib64/ld", "/boot", "/boot/grub", "/dataset", "/dataset/train", "/tmp", "/tmp/test", "/root", "/root/sub", "/var", "/var/log",
		"/workspace/\x00", "/data/\x01", "/mnt/x\ty", "/workspace/x\ny", "/data/\x7f", "/workspace/my file", "/data/a\\b", "/data/é", "/data/" + strings.Repeat("a", MaxMountPathLen-5),
	} {
		if err := ValidateMountPath(p); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("path %q: %v", p, err)
		}
	}
}

func TestValidateVolumeMounts(t *testing.T) {
	valid := []VolumeMountSpec{
		{VolumeID: "work", ReadOnly: true},
		{VolumeID: "data", MountPath: "/data/one"},
		{VolumeID: "more-data", MountPath: "/data/one-more"},
		{VolumeID: "mnt", MountPath: "/mnt"},
		{VolumeID: "volumes", MountPath: "/volumes"},
		{VolumeID: "opt", MountPath: "/opt/volumes"},
		{VolumeID: "two", MountPath: "/data/two"},
		{VolumeID: "three", MountPath: "/data/three"},
	}
	normalized, err := ValidateVolumeMounts(valid)
	requireOK(t, err)
	if len(normalized) != len(valid) ||
		normalized[0] != (VolumeMountSpec{VolumeID: "work", MountPath: DefaultMountPath, ReadOnly: true}) ||
		normalized[2] != valid[2] {
		t.Fatalf("unexpected normalized mounts: %+v", normalized)
	}
	normalized[1].MountPath = "/data/changed"
	if valid[0].MountPath != "" || valid[1].MountPath != "/data/one" {
		t.Fatalf("validation changed the input: %+v", valid)
	}

	for _, tc := range []struct {
		name   string
		mounts []VolumeMountSpec
	}{
		{"over limit", append(valid, VolumeMountSpec{VolumeID: "four", MountPath: "/data/four"})},
		{"invalid ID", []VolumeMountSpec{{VolumeID: "../escape"}}},
		{"duplicate ID", []VolumeMountSpec{{VolumeID: "same"}, {VolumeID: "same", MountPath: "/data"}}},
		{"duplicate path", []VolumeMountSpec{{VolumeID: "one"}, {VolumeID: "two", MountPath: "/workspace"}}},
		{"nested path", []VolumeMountSpec{{VolumeID: "one", MountPath: "/workspace"}, {VolumeID: "two", MountPath: "/workspace/sub"}}},
		{"nested path reversed", []VolumeMountSpec{{VolumeID: "one", MountPath: "/workspace/sub"}, {VolumeID: "two", MountPath: "/workspace"}}},
		{"home", []VolumeMountSpec{{VolumeID: "one", MountPath: "/home"}}},
		{"app", []VolumeMountSpec{{VolumeID: "one", MountPath: "/app"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateVolumeMounts(tc.mounts)
			requireError(t, err, ErrInvalidInput)
		})
	}
}

func TestSpecValidation(t *testing.T) {
	for _, name := range []string{"0", "app-01", "abc.d_e", strings.Repeat("a", 63)} {
		requireOK(t, ValidateVolumeName(name))
	}
	for _, name := range []string{"", "Upper", "_a", "a.", "a-", "a..b", "a/b", "a b", strings.Repeat("a", 64)} {
		requireError(t, ValidateVolumeName(name), ErrInvalidInput)
	}
	for _, id := range []string{"", ".", "..", "../id", "a/b", "a\\b", "a\x00b", "a b"} {
		for _, validate := range []func(string) error{ValidateVolumeID, ValidateSandboxID, ValidateNodeID} {
			requireError(t, validate(id), ErrInvalidInput)
		}
	}
	for _, n := range []int64{0, -1, MaxVolumeSizeMiB + 1} {
		requireError(t, ValidateSizeMiB(n), ErrInvalidInput)
	}
	requireOK(t, ValidateSizeMiB(1))
	requireOK(t, ValidateSizeMiB(MaxVolumeSizeMiB))
	requireOK(t, ValidateFilesystem(FilesystemExt4))
	requireError(t, ValidateFilesystem("xfs"), ErrInvalidInput)
	requireError(t, ValidateVolumeSpec(VolumeSpec{Name: "ok", SizeMiB: 1, MountPath: "/etc"}), ErrInvalidInput)
	requireError(t, ValidateVolumeSpec(VolumeSpec{Name: "ok", SizeMiB: 1, Filesystem: "btrfs"}), ErrInvalidInput)
	labels := make(map[string]string)
	for i := range MaxLabelCount {
		labels[fmt.Sprint(i)] = "ok"
	}
	requireOK(t, ValidateLabels(labels))
	labels["extra"] = ""
	requireError(t, ValidateLabels(labels), ErrInvalidInput)
	for _, bad := range []map[string]string{{"": "x"}, {"bad key": "a"}, {"a/b": "x"}, {strings.Repeat("a", MaxLabelKeyLen+1): "x"}, {"k": strings.Repeat("v", MaxLabelValueLen+1)}, {"k": "\x00"}} {
		requireError(t, ValidateLabels(bad), ErrInvalidInput)
	}
	requireOK(t, ValidateLabels(map[string]string{strings.Repeat("a", MaxLabelKeyLen): strings.Repeat("v", MaxLabelValueLen)}))
	for _, ttl := range []time.Duration{-1, MaxLeaseTTL + 1} {
		requireError(t, ValidateAttachSpec(AttachSpec{VolumeID: "v", SandboxID: "s", NodeID: "n", LeaseTTL: ttl}), ErrInvalidInput)
		requireError(t, ValidateReattachSpec(ReattachSpec{VolumeID: "v", SandboxID: "s", NodeID: "n", LeaseTTL: ttl}), ErrInvalidInput)
	}
}
