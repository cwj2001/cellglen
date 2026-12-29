package volumes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type provisionFailureObjects struct {
	*MemoryObjectClient
	failSuffix string
	late       func() error
	onDelete   func(string)
}

func (c *provisionFailureObjects) PutObject(ctx context.Context, key string, r io.Reader, size int64, opts PutOptions) (ObjectInfo, error) {
	if c.failSuffix == "" || !strings.HasSuffix(key, c.failSuffix) {
		return c.MemoryObjectClient.PutObject(ctx, key, r, size, opts)
	}
	if opts.IfNoneMatch != "*" || opts.IfMatch != "" {
		return ObjectInfo{}, errors.New("initial publication was not conditional")
	}
	if c.late != nil {
		data, err := io.ReadAll(r)
		if err != nil {
			return ObjectInfo{}, err
		}
		c.late = func() error {
			_, err := c.MemoryObjectClient.PutObject(context.WithoutCancel(ctx), key, bytes.NewReader(data), size, opts)
			return err
		}
	} else if _, err := c.MemoryObjectClient.PutObject(ctx, key, r, size, opts); err != nil {
		return ObjectInfo{}, err
	}
	return ObjectInfo{}, context.DeadlineExceeded
}

func (c *provisionFailureObjects) DeleteObject(ctx context.Context, key string) error {
	c.onDelete(key)
	return c.MemoryObjectClient.DeleteObject(ctx, key)
}

func TestProvisionUnknownCommitRetainsDeletionCustody(t *testing.T) {
	for _, tc := range []struct {
		name, suffix string
		late         bool
	}{
		{"lost-head-response", "/head.json", false},
		{"lost-manifest-response-with-no-head", ".json", false},
		{"head-put-completes-after-cleanup", "/head.json", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			store := openTestSQLite(t)
			const id = "work"
			var deleted []string
			client := &provisionFailureObjects{
				MemoryObjectClient: NewMemoryObjectClient(), failSuffix: tc.suffix,
				onDelete: func(key string) {
					v, err := store.GetVolume(ctx, id)
					requireOK(t, err)
					if v.State != VolumeStateDeleting || v.Revision <= 1 {
						t.Fatalf("deleted %q before reserving catalog custody: %+v", key, v)
					}
					deleted = append(deleted, key)
				},
			}
			if tc.late {
				client.late = func() error { return errors.New("no PUT was dispatched") }
			}
			// A private image with a nonzero block forces both a chunk and an
			// initial manifest to exist even when head.json was never written.
			formatter := filepath.Join(t.TempDir(), "format")
			requireOK(t, os.WriteFile(formatter, []byte("#!/bin/sh\nprintf partial >&3\n"), 0700))
			d, err := NewObjectStoreDriver(ObjectStoreDriverConfig{Client: client, Prefix: "test", ScratchDir: t.TempDir(), MkfsBinary: formatter})
			requireOK(t, err)
			m, _ := testManager(t, store, d)
			_, err = m.Create(ctx, VolumeSpec{ID: id, Name: id, SizeMiB: 1})
			requireError(t, err, context.DeadlineExceeded)
			prefix := d.prefix(id)
			v, err := m.Get(ctx, id)
			requireOK(t, err)
			if v.State != VolumeStateDeleting {
				t.Fatalf("unknown provision lost retryable deletion custody: %+v", v)
			}
			if len(deleted) != 3 || deleted[0] != prefix+"head.json" || !strings.HasPrefix(deleted[1], prefix+"chunks/") || !strings.HasPrefix(deleted[2], prefix+"manifests/") {
				t.Fatalf("expected head-first cleanup of manifest and chunk, got %v", deleted)
			}
			objects, err := client.ListObjects(ctx, prefix)
			requireOK(t, err)
			if len(objects) != 0 {
				t.Fatalf("provision cleanup left objects: %v", objects)
			}
			if tc.late {
				requireOK(t, client.late())
				_, err := client.StatObject(ctx, prefix+"head.json")
				requireOK(t, err)
			}
			_, _, err = m.BeginAttach(ctx, AttachSpec{VolumeID: id, SandboxID: "box", NodeID: "node"})
			requireError(t, err, ErrUnsupportedState)
			requireOK(t, m.Delete(ctx, id, v.Revision))
			_, err = m.Get(ctx, id)
			requireError(t, err, ErrNotFound)
			objects, err = client.ListObjects(ctx, prefix)
			requireOK(t, err)
			if len(objects) != 0 {
				t.Fatalf("retry left a late object: %v", objects)
			}
		})
	}
}

func TestProvisionKnownFailureLeavesExistingPrefixAlone(t *testing.T) {
	ctx := t.Context()
	client := NewMemoryObjectClient()
	d := objectForTest(t, client)
	m, _ := testManager(t, openTestSQLite(t), d)
	v := testImage()
	requireOK(t, d.Provision(ctx, v))
	head, etag, err := d.readHead(ctx, v.ID)
	requireOK(t, err)
	_, err = m.Create(ctx, VolumeSpec{ID: v.ID, Name: "new", SizeMiB: v.SizeMiB})
	requireError(t, err, ErrAlreadyExists)
	_, err = m.Get(ctx, v.ID)
	requireError(t, err, ErrNotFound)
	current, gotETag, err := d.readHead(ctx, v.ID)
	requireOK(t, err)
	if current != head || gotETag != etag {
		t.Fatalf("failed preflight changed preexisting head: %+v", current)
	}
	_, err = d.readManifest(ctx, current)
	requireOK(t, err)
}

// Insert an object after preflight but before the conditional PUT. In the
// lost-reply case this is the first successful request of a retried PUT.
type provisionPutRace struct {
	*MemoryObjectClient
	key     string
	before  func(context.Context, []byte) error
	readErr error
}

func (c *provisionPutRace) GetObject(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	if key == c.key && c.readErr != nil {
		return nil, ObjectInfo{}, c.readErr
	}
	return c.MemoryObjectClient.GetObject(ctx, key)
}

func (c *provisionPutRace) PutObject(ctx context.Context, key string, r io.Reader, size int64, opts PutOptions) (ObjectInfo, error) {
	if key == c.key {
		if opts.IfNoneMatch != "*" || opts.IfMatch != "" {
			return ObjectInfo{}, errors.New("initial publication was not conditional")
		}
		data, err := io.ReadAll(r)
		if err != nil {
			return ObjectInfo{}, err
		}
		if err := c.before(ctx, data); err != nil {
			return ObjectInfo{}, err
		}
		r = bytes.NewReader(data)
	}
	return c.MemoryObjectClient.PutObject(ctx, key, r, size, opts)
}

func TestProvisionConflictReadbackTimeoutRetainsCustody(t *testing.T) {
	for _, key := range []string{testPrefix + "head.json", manifestKey(testPrefix, 0, 1)} {
		t.Run(filepath.Base(key), func(t *testing.T) {
			ctx := t.Context()
			client := &provisionPutRace{MemoryObjectClient: NewMemoryObjectClient(), key: key, readErr: context.DeadlineExceeded}
			client.before = func(ctx context.Context, data []byte) error {
				_, err := client.MemoryObjectClient.PutObject(ctx, key, bytes.NewReader(data), int64(len(data)), PutOptions{IfNoneMatch: "*"})
				return err
			}
			m, _ := testManager(t, openTestSQLite(t), objectForTest(t, client))
			id := testImage().ID
			_, err := m.Create(ctx, VolumeSpec{ID: id, Name: "work", SizeMiB: 1})
			requireError(t, err, context.DeadlineExceeded)
			if errors.Is(err, ErrAlreadyExists) || errors.Is(err, ErrPreconditionFailed) {
				t.Fatalf("unreadable conflict reported as definitive: %v", err)
			}
			v, err := m.Get(ctx, id)
			requireOK(t, err)
			if v.State != VolumeStateDeleting {
				t.Fatalf("unresolved write left state %s", v.State)
			}
			_, err = client.StatObject(ctx, key)
			requireOK(t, err)
		})
	}
}

func TestProvisionInitialHeadConflict(t *testing.T) {
	for _, race := range []string{"lost-own-reply", "foreign-head", "head-timeout", "manifest-timeout", "head-and-read-timeout"} {
		t.Run(race, func(t *testing.T) {
			ctx := t.Context()
			v := testImage()
			client := &provisionPutRace{MemoryObjectClient: NewMemoryObjectClient()}
			d := objectForTest(t, client)
			client.key = d.prefix(v.ID) + "head.json"
			if race == "manifest-timeout" {
				client.key = manifestKey(d.prefix(v.ID), 0, 1)
			}
			if race == "head-and-read-timeout" {
				client.readErr = context.DeadlineExceeded
			}
			if race != "lost-own-reply" {
				peerObjects := NewMemoryObjectClient()
				peer := objectForTest(t, peerObjects)
				requireOK(t, peer.Provision(ctx, v))
				staged := stageImage(t, peer, v, 1)
				writeBlock(t, staged, 0, "foreign")
				requireOK(t, peer.SyncAndRelease(ctx, staged))
				objects, err := peerObjects.ListObjects(ctx, peer.prefix(v.ID))
				requireOK(t, err)
				client.before = func(ctx context.Context, _ []byte) error {
					for _, obj := range objects {
						if obj.Key == manifestKey(peer.prefix(v.ID), 0, 1) {
							continue // the peer head already points to a later generation
						}
						r, info, err := peerObjects.GetObject(ctx, obj.Key)
						if err != nil {
							return err
						}
						_, err = client.MemoryObjectClient.PutObject(ctx, obj.Key, r, info.Size, PutOptions{IfNoneMatch: "*"})
						if err := errors.Join(err, r.Close()); err != nil {
							return err
						}
					}
					if race != "foreign-head" {
						return context.DeadlineExceeded // No HTTP 412 reached the caller.
					}
					return nil
				}
			} else {
				client.before = func(ctx context.Context, data []byte) error {
					_, err := client.MemoryObjectClient.PutObject(ctx, client.key, bytes.NewReader(data), int64(len(data)), PutOptions{IfNoneMatch: "*"})
					return err
				}
			}
			m, _ := testManager(t, openTestSQLite(t), d)
			created, err := m.Create(ctx, VolumeSpec{ID: v.ID, Name: v.ID, SizeMiB: v.SizeMiB})
			if race != "lost-own-reply" {
				if race == "foreign-head" {
					requireError(t, err, ErrAlreadyExists)
					_, err = m.Get(ctx, v.ID)
					requireError(t, err, ErrNotFound)
				} else {
					requireError(t, err, context.DeadlineExceeded)
					retained, err := m.Get(ctx, v.ID)
					requireOK(t, err)
					if retained.State != VolumeStateDeleting {
						t.Fatalf("lost deletion custody: %+v", retained)
					}
					client.readErr = nil
				}
				checkBlock(t, stageImage(t, d, v, 1), 0, "foreign")
				return
			}
			requireOK(t, err)
			current, err := m.Get(ctx, created.ID)
			requireOK(t, err)
			if current.State != VolumeStateAvailable {
				t.Fatalf("committed provision has state %q", current.State)
			}
			head, _, err := d.readHead(ctx, v.ID)
			requireOK(t, err)
			_, err = d.readManifest(ctx, head)
			requireOK(t, err)
		})
	}
}

func TestProvisionPreservesConflictingInitialManifest(t *testing.T) {
	ctx := t.Context()
	v := testImage()
	client := &provisionPutRace{MemoryObjectClient: NewMemoryObjectClient()}
	d := objectForTest(t, client)
	client.key = manifestKey(d.prefix(v.ID), 0, 1)
	var foreignETag string
	client.before = func(ctx context.Context, data []byte) error {
		// Even the same image can be a different provisioning attempt.
		var foreign VolumeManifest
		if err := json.Unmarshal(data, &foreign); err != nil {
			return err
		}
		foreign.CreatedAt = foreign.CreatedAt.Add(-time.Second)
		data, err := json.Marshal(foreign)
		if err != nil {
			return err
		}
		info, err := client.MemoryObjectClient.PutObject(ctx, client.key, bytes.NewReader(data), int64(len(data)), PutOptions{IfNoneMatch: "*"})
		foreignETag = info.ETag
		return err
	}
	m, _ := testManager(t, openTestSQLite(t), d)
	_, err := m.Create(ctx, VolumeSpec{ID: v.ID, Name: v.ID, SizeMiB: v.SizeMiB})
	requireError(t, err, ErrAlreadyExists)
	_, err = m.Get(ctx, v.ID)
	requireError(t, err, ErrNotFound)
	_, err = client.StatObject(ctx, d.prefix(v.ID)+"head.json")
	requireError(t, err, ErrNotFound)
	info, err := client.StatObject(ctx, client.key)
	requireOK(t, err)
	if info.ETag != foreignETag {
		t.Fatal("conflicting provisioning changed the existing manifest")
	}
}

type provisionRaceCatalog struct {
	*SQLiteStore
	beforeReserve func(context.Context, string, uint64, time.Time) error
	afterConflict func()
}

func (s *provisionRaceCatalog) withObjectVolume(ctx context.Context, id string, access objectAccess, run func(Volume, func() ([]Attachment, error)) error) error {
	err := s.SQLiteStore.withObjectVolume(ctx, id, access, run)
	if s.afterConflict != nil && errors.Is(err, ErrAlreadyExists) {
		s.afterConflict()
	}
	return err
}

func (s *provisionRaceCatalog) MarkDeleting(ctx context.Context, expected Volume, now time.Time) (Volume, error) {
	if err := s.beforeReserve(ctx, expected.ID, expected.Revision, now); err != nil {
		return Volume{}, err
	}
	return s.SQLiteStore.MarkDeleting(ctx, expected, now)
}

func TestProvisionCleanupDoesNotDeleteRacedRevisionOrAttachment(t *testing.T) {
	for _, race := range []string{"attachment", "revision", "recreated"} {
		t.Run(race, func(t *testing.T) {
			ctx := t.Context()
			catalog := &provisionRaceCatalog{SQLiteStore: openTestSQLite(t).(*SQLiteStore)}
			const id = "work"
			catalog.beforeReserve = func(ctx context.Context, id string, revision uint64, now time.Time) error {
				if race == "attachment" {
					_, _, err := catalog.AttachVolume(ctx, AttachSpec{VolumeID: id, SandboxID: "box", NodeID: "node", LeaseTTL: DefaultLeaseTTL}, now)
					return err
				}
				if race == "recreated" {
					if err := catalog.DeleteVolume(ctx, id, revision); err != nil {
						return err
					}
					_, err := catalog.CreateVolume(ctx, Volume{ID: id, Name: "replacement", SizeMiB: 1, CreatedAt: now.Add(time.Second)})
					return err
				}
				_, err := catalog.SQLiteStore.UpdateVolumeState(ctx, id, VolumeStateAvailable, revision, now)
				return err
			}
			client := &provisionFailureObjects{MemoryObjectClient: NewMemoryObjectClient(), failSuffix: "/head.json",
				onDelete: func(key string) { t.Fatalf("deleted %q after losing catalog revision", key) }}
			d := objectForTest(t, client)
			m, _ := testManager(t, catalog, d)
			_, err := m.Create(ctx, VolumeSpec{ID: id, Name: id, SizeMiB: 1})
			requireError(t, err, context.DeadlineExceeded)
			requireError(t, err, ErrRevisionConflict)
			v, err := m.Get(ctx, id)
			requireOK(t, err)
			if v.State == VolumeStateDeleting || race != "recreated" && v.Revision <= 1 || race == "recreated" && (v.Revision != 1 || v.Name != "replacement") {
				t.Fatalf("provision rolled back someone else's catalog custody: %+v", v)
			}
			head, _, err := d.readHead(ctx, id)
			requireOK(t, err)
			_, err = d.readManifest(ctx, head)
			requireOK(t, err)
			if race == "attachment" {
				lease, err := catalog.GetAttachment(ctx, id, "box")
				requireOK(t, err)
				if lease.FenceToken == 0 || lease.NodeID != "node" {
					t.Fatalf("lost raced attachment: %+v", lease)
				}
			}
		})
	}
}

func TestProvisionRollbackPreservesRecreatedVolume(t *testing.T) {
	ctx := t.Context()
	catalog := &provisionRaceCatalog{SQLiteStore: openTestSQLite(t).(*SQLiteStore)}
	d := objectForTest(t, NewMemoryObjectClient())
	v := testImage()
	requireOK(t, d.Provision(ctx, v))
	m, now := testManager(t, catalog, d)
	recreatedAt := now.Add(time.Second)
	catalog.afterConflict = func() {
		// Reuse the same ID, name and initial revision before rollback.
		requireOK(t, catalog.DeleteVolume(ctx, v.ID, 1))
		_, err := catalog.CreateVolume(ctx, Volume{ID: v.ID, Name: v.ID, SizeMiB: v.SizeMiB, CreatedAt: recreatedAt})
		requireOK(t, err)
	}
	catalog.beforeReserve = func(context.Context, string, uint64, time.Time) error {
		t.Fatal("object conflict attempted to reserve prefix deletion")
		return nil
	}
	_, err := m.Create(ctx, VolumeSpec{ID: v.ID, Name: v.ID, SizeMiB: v.SizeMiB})
	requireError(t, err, ErrAlreadyExists)
	requireError(t, err, ErrRevisionConflict)
	got, err := m.Get(ctx, v.ID)
	requireOK(t, err)
	if got.Revision != 1 || got.State != VolumeStateAvailable || !got.CreatedAt.Equal(recreatedAt) {
		t.Fatalf("rollback changed the recreated volume: %+v", got)
	}
}

func TestPostgresVolumeDeleteHoldsExclusiveCustody(t *testing.T) {
	ctx := t.Context()
	store := openTestPostgres(t).(*PostgresStore)
	client := &provisionFailureObjects{MemoryObjectClient: NewMemoryObjectClient()}
	d := objectForTest(t, client)
	m, _ := testManager(t, store, d)
	v := createTestVolume(t, m)
	client.onDelete = func(key string) {
		if key != d.prefix(v.ID)+"head.json" {
			return
		}
		// This uses a second PostgreSQL connection while Delete holds the
		// first. A shared lock would allow a competing direct object operation.
		var id string
		err := store.db.QueryRowContext(ctx, `SELECT id FROM volume_catalog WHERE id=$1 FOR SHARE NOWAIT`, v.ID).Scan(&id)
		var sqlErr interface{ SQLState() string }
		if !errors.As(err, &sqlErr) || sqlErr.SQLState() != "55P03" {
			t.Fatalf("object deletion did not exclude direct access: %v", err)
		}
	}
	requireOK(t, m.Delete(ctx, v.ID, v.Revision))
	_, err := m.Get(ctx, v.ID)
	requireError(t, err, ErrNotFound)
}

type interruptedDeleteObjects struct {
	*MemoryObjectClient
	t         *testing.T
	fail      bool
	badCursor bool
	actions   []string
}

func (c *interruptedDeleteObjects) DeleteObject(ctx context.Context, key string) error {
	c.actions = append(c.actions, "delete "+key)
	return c.MemoryObjectClient.DeleteObject(ctx, key)
}

func (c *interruptedDeleteObjects) ListObjectsPage(ctx context.Context, prefix, after string, _ int) ([]ObjectInfo, string, error) {
	c.actions = append(c.actions, "list "+after)
	if c.fail && after != "" {
		return nil, "", context.DeadlineExceeded
	}
	objects, next, err := c.MemoryObjectClient.ListObjectsPage(ctx, prefix, after, 2)
	if c.badCursor && after != "" {
		next = after
	}
	return objects, next, err
}

func (c *interruptedDeleteObjects) ListObjects(context.Context, string) ([]ObjectInfo, error) {
	c.t.Fatal("paged client used an unbounded listing")
	return nil, ErrUnsupportedState
}

func TestDeleteInterruptedPagesKeepRetryableCustody(t *testing.T) {
	for _, cause := range []string{"cancelled-list", "stalled-cursor"} {
		t.Run(cause, func(t *testing.T) {
			ctx := t.Context()
			client := &interruptedDeleteObjects{MemoryObjectClient: NewMemoryObjectClient(), t: t, fail: cause == "cancelled-list", badCursor: cause == "stalled-cursor"}
			d := objectForTest(t, client)
			m, _ := testManager(t, openTestSQLite(t), d)
			v := createTestVolume(t, m)
			prefix := d.prefix(v.ID)
			for i := range 6 {
				key := fmt.Sprintf("%schunks/%02d", prefix, i)
				_, err := client.PutObject(ctx, key, strings.NewReader("p"), 1, PutOptions{})
				requireOK(t, err)
			}
			neighbor := d.prefix(v.ID+"-other") + "head.json"
			_, err := client.PutObject(ctx, neighbor, strings.NewReader("p"), 1, PutOptions{})
			requireOK(t, err)
			wantErr := ErrCorrupt
			if client.fail {
				wantErr = context.DeadlineExceeded
			}
			requireError(t, m.Delete(ctx, v.ID, v.Revision), wantErr)
			want := []string{"delete " + prefix + "head.json", "list ", "delete " + prefix + "chunks/00", "delete " + prefix + "chunks/01", "list " + prefix + "chunks/01"}
			if !slices.Equal(client.actions, want) {
				t.Fatalf("interrupted cleanup order: got %v want %v", client.actions, want)
			}
			deleting, err := m.Get(ctx, v.ID)
			requireOK(t, err)
			if deleting.State != VolumeStateDeleting {
				t.Fatalf("partial deletion dropped custody: %+v", deleting)
			}
			client.fail, client.badCursor = false, false
			requireOK(t, m.Delete(ctx, v.ID, deleting.Revision))
			_, err = m.Get(ctx, v.ID)
			requireError(t, err, ErrNotFound)
			remaining, err := client.MemoryObjectClient.ListObjects(ctx, prefix)
			requireOK(t, err)
			if len(remaining) != 0 {
				t.Fatalf("retry left partial inventory: %v", remaining)
			}
			_, err = client.StatObject(ctx, neighbor)
			requireOK(t, err)
		})
	}
}

type blockedLeaseCleanup struct {
	Store
	elapsed chan time.Duration
}

func (s blockedLeaseCleanup) ForceEvictExpired(ctx context.Context, _ time.Time) ([]EvictedAttachment, error) {
	started := time.Now()
	<-ctx.Done()
	s.elapsed <- time.Since(started)
	return nil, ctx.Err()
}

func TestLeaseCleanupTickHasOwnBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		elapsed := make(chan time.Duration, 1)
		m, _ := testManager(t, blockedLeaseCleanup{elapsed: elapsed}, nil)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		done := make(chan struct{})
		go func() {
			defer close(done)
			m.RunLeaseCleanup(ctx)
		}()
		defer func() { cancel(); <-done }()
		if got := <-elapsed; got != 15*time.Second {
			t.Fatalf("lease cleanup blocked the tick for %s", got)
		}
	})
}
