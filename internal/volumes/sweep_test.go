package volumes

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newSweepingManager(t *testing.T, catalog Store, d *ObjectStoreDriver) *Manager {
	t.Helper()
	m, err := NewManager(ManagerConfig{Store: catalog, Driver: d, ObjectSweep: true})
	requireOK(t, err)
	return m
}

func createSweepVolume(t *testing.T, m *Manager, id string) Volume {
	t.Helper()
	v, err := m.Create(t.Context(), VolumeSpec{ID: id, Name: id, SizeMiB: 1})
	requireOK(t, err)
	return v
}

func attachSweepVolume(t *testing.T, m *Manager, v Volume) Attachment {
	t.Helper()
	_, a, err := m.Attach(t.Context(), AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "another-node"})
	requireOK(t, err)
	return a
}

func publishSweepVolume(t *testing.T, m *Manager, v Volume, data string) {
	t.Helper()
	ctx := t.Context()
	a := attachSweepVolume(t, m, v)
	stage, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
	requireOK(t, err)
	defer stage.Release()
	writeBlock(t, stage, 0, data)
	requireOK(t, m.SyncAndRelease(ctx, stage))
	_, err = m.Detach(ctx, v.ID, a.SandboxID, a.FenceToken)
	requireOK(t, err)
}

func TestObjectSweepRetainsIdleLiveHeadsAndForeignVolumes(t *testing.T) {
	ctx := t.Context()
	c := NewMemoryObjectClient()
	d := objectForTest(t, c)
	m := newSweepingManager(t, openTestSQLite(t), d)
	old := time.Now().Add(-2 * objectSweepGrace)
	c.clock = func() time.Time { return old }
	v := createSweepVolume(t, m, "live")
	initial := readJSON[VolumeHead](t, c, d.prefix(v.ID)+"head.json")
	publishSweepVolume(t, m, v, "old!")
	prior := readJSON[VolumeHead](t, c, d.prefix(v.ID)+"head.json")
	previous := readJSON[VolumeManifest](t, c, prior.ManifestKey)
	publishSweepVolume(t, m, v, "live")
	leased := createSweepVolume(t, m, "leased")
	oldLeased := readJSON[VolumeHead](t, c, d.prefix(leased.ID)+"head.json")
	publishSweepVolume(t, m, leased, "suspend")
	a := attachSweepVolume(t, m, leased)
	_, _, err := m.PrepareSuspend(ctx, leased.ID, a.SandboxID, a.FenceToken)
	requireOK(t, err)

	// A prefix listing is not authority: this head belongs to another catalog.
	foreign := createSweepVolume(t, newSweepingManager(t, openTestSQLite(t), d), "foreign")
	foreignHead := readJSON[VolumeHead](t, c, d.prefix(foreign.ID)+"head.json")
	for i := range objectSweepObjects + 1 {
		key := fmt.Sprintf("%schunks/%064x.zst", d.prefix(v.ID), i)
		_, err := c.PutObject(ctx, key, strings.NewReader("x"), 1, PutOptions{})
		requireOK(t, err)
	}
	c.clock = time.Now
	young := d.prefix(v.ID) + "chunks/" + shaHex([]byte("young")) + ".zst"
	_, err = c.PutObject(ctx, young, strings.NewReader("x"), 1, PutOptions{})
	requireOK(t, err)
	requireOK(t, m.sweepObjectBatch(ctx, d, &objectSweepCursor{}))
	for _, key := range []string{initial.ManifestKey, prior.ManifestKey, previous.Chunks[0].BlobKey,
		fmt.Sprintf("%schunks/%064x.zst", d.prefix(v.ID), objectSweepObjects)} {
		_, err := c.StatObject(ctx, key)
		requireError(t, err, ErrNotFound)
	}
	for _, key := range []string{oldLeased.ManifestKey, foreignHead.ManifestKey, d.prefix(foreign.ID) + "head.json", young} {
		_, err := c.StatObject(ctx, key)
		requireOK(t, err)
	}
	a = attachSweepVolume(t, m, v)
	staged, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
	requireOK(t, err)
	defer staged.Release()
	checkBlock(t, staged, 0, "live")
}

func TestObjectSweepSkipsUnreadableImages(t *testing.T) {
	ctx := t.Context()
	c := NewMemoryObjectClient()
	d := objectForTest(t, c)
	m := newSweepingManager(t, openTestSQLite(t), d)
	old := time.Now().Add(-2 * objectSweepGrace)
	c.clock = func() time.Time { return old }
	v := createSweepVolume(t, m, "broken")
	head := readJSON[VolumeHead](t, c, d.prefix(v.ID)+"head.json")
	orphan := d.prefix(v.ID) + "chunks/" + shaHex([]byte("orphan")) + ".zst"
	for _, key := range []string{head.ManifestKey, orphan} {
		_, err := c.PutObject(ctx, key, strings.NewReader("bad"), 3, PutOptions{})
		requireOK(t, err)
	}
	requireError(t, m.sweepObjectBatch(ctx, d, &objectSweepCursor{}), ErrCorrupt)
	_, err := c.StatObject(ctx, orphan)
	requireOK(t, err)
}

func TestObjectSweepSkipsInFlightPublicationAfterLeaseEviction(t *testing.T) {
	ctx := t.Context()
	c := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
	d := objectForTest(t, c)
	path := filepath.Join(t.TempDir(), "volumes.db")
	catalog, err := OpenSQLiteStore(ctx, path)
	requireOK(t, err)
	defer catalog.Close()
	separateCatalog, err := OpenSQLiteStore(ctx, path)
	requireOK(t, err)
	defer separateCatalog.Close()
	m := newSweepingManager(t, catalog, d)
	collector := newSweepingManager(t, separateCatalog, objectForTest(t, c))
	old := time.Now().Add(-2 * objectSweepGrace)
	c.clock = func() time.Time { return old }
	v := createSweepVolume(t, m, "race")
	publishSweepVolume(t, m, v, "one")
	prior := readJSON[VolumeHead](t, c, d.prefix(v.ID)+"head.json")
	previous := readJSON[VolumeManifest](t, c, prior.ManifestKey)
	publishSweepVolume(t, m, v, "two")
	a := attachSweepVolume(t, m, v)
	staged, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
	requireOK(t, err)
	defer staged.Release()
	writeBlock(t, staged, 0, "one")
	c.beforeCAS = func() {
		evicted, err := collector.ForceEvictExpiredAt(ctx, a.LeaseExpiresAt)
		requireOK(t, err)
		if len(evicted) != 1 {
			t.Fatalf("expected the in-flight lease to be evicted: %+v", evicted)
		}
		requireOK(t, collector.sweepObjectBatch(ctx, collector.driver.(*ObjectStoreDriver), &objectSweepCursor{}))
		_, err = c.StatObject(ctx, previous.Chunks[0].BlobKey)
		requireOK(t, err)
	}
	requireOK(t, m.SyncAndRelease(ctx, staged))
	requireOK(t, collector.sweepObjectBatch(ctx, collector.driver.(*ObjectStoreDriver), &objectSweepCursor{}))
	a = attachSweepVolume(t, m, v)
	fresh, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
	requireOK(t, err)
	defer fresh.Release()
	checkBlock(t, fresh, 0, "one")
}

type interruptedHeadCAS struct {
	*MemoryObjectClient
	interrupt bool
}

func (c *interruptedHeadCAS) PutObject(ctx context.Context, key string, data io.Reader, size int64, opts PutOptions) (ObjectInfo, error) {
	if c.interrupt && opts.IfMatch != "" && strings.HasSuffix(key, "/head.json") {
		return ObjectInfo{}, context.DeadlineExceeded
	}
	return c.MemoryObjectClient.PutObject(ctx, key, data, size, opts)
}

func TestObjectSweepProtectsYoungInterruptedPublicationAndOldDeduplicatedChunks(t *testing.T) {
	ctx := t.Context()
	c := &interruptedHeadCAS{MemoryObjectClient: NewMemoryObjectClient()}
	d := objectForTest(t, c)
	m := newSweepingManager(t, openTestSQLite(t), d)
	old := time.Now().Add(-2 * objectSweepGrace)
	c.clock = func() time.Time { return old }
	v := createSweepVolume(t, m, "interrupted")
	publishSweepVolume(t, m, v, "one")
	earlier := readJSON[VolumeHead](t, c, d.prefix(v.ID)+"head.json")
	oldChunk := readJSON[VolumeManifest](t, c, earlier.ManifestKey).Chunks[0].BlobKey
	publishSweepVolume(t, m, v, "two")

	a := attachSweepVolume(t, m, v)
	staged, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
	requireOK(t, err)
	defer staged.Release()
	writeBlock(t, staged, 0, "one")
	c.clock = time.Now
	c.interrupt = true
	requireError(t, m.SyncAndRelease(ctx, staged), context.DeadlineExceeded)
	pending := staged.stage.pending
	if pending == nil {
		t.Fatal("interrupted CAS lost publication state")
	}
	newManifest := readJSON[VolumeManifest](t, c, pending.head.ManifestKey)
	if len(newManifest.Chunks) != 1 || newManifest.Chunks[0].BlobKey != oldChunk {
		t.Fatal("interrupted publication did not reuse the old chunk")
	}
	evicted, err := m.ForceEvictExpiredAt(ctx, a.LeaseExpiresAt)
	requireOK(t, err)
	if len(evicted) != 1 {
		t.Fatalf("expected the interrupted lease to be gone: %+v", evicted)
	}
	requireOK(t, m.sweepObjectBatch(ctx, d, &objectSweepCursor{}))
	for _, key := range []string{pending.head.ManifestKey, oldChunk} {
		_, err := c.StatObject(ctx, key)
		requireOK(t, err)
	}
	// Model the already-issued conditional request completing after the
	// collector. This is not a new application commit using the old lease.
	c.interrupt = false
	requireOK(t, d.putHead(ctx, pending.head, staged.stage.headETag))
	a = attachSweepVolume(t, m, v)
	fresh, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
	requireOK(t, err)
	defer fresh.Release()
	checkBlock(t, fresh, 0, "one")
}

func TestPostgresVolumePublicationHoldsLeaseAuthorityUntilHeadCAS(t *testing.T) {
	ctx := t.Context()
	c := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
	d := objectForTest(t, c)
	m := newSweepingManager(t, openTestPostgres(t), d)
	collector := newSweepingManager(t, m.store, objectForTest(t, c))
	old := time.Now().Add(-2 * objectSweepGrace)
	c.clock = func() time.Time { return old }
	v := createSweepVolume(t, m, "postgres")
	a := attachSweepVolume(t, m, v)
	staged, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
	requireOK(t, err)
	defer staged.Release()
	writeBlock(t, staged, 0, "commit")
	c.beforeCAS = func() {
		probe, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		_, err := collector.ForceEvictExpiredAt(probe, a.LeaseExpiresAt)
		if err == nil || probe.Err() != context.DeadlineExceeded {
			t.Fatalf("expiry did not wait on the publishing PostgreSQL transaction: %v", err)
		}
	}
	requireOK(t, m.SyncAndRelease(ctx, staged))
	evicted, err := collector.ForceEvictExpiredAt(ctx, a.LeaseExpiresAt)
	requireOK(t, err)
	if len(evicted) != 1 {
		t.Fatalf("publication guard outlived its object request: %+v", evicted)
	}
}

func TestObjectSweepSkipsInFlightStageAfterLeaseEviction(t *testing.T) {
	ctx := t.Context()
	c := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
	d := objectForTest(t, c)
	catalog := openTestSQLite(t)
	m := newSweepingManager(t, catalog, d)
	collector := newSweepingManager(t, catalog, objectForTest(t, c))
	old := time.Now().Add(-2 * objectSweepGrace)
	c.clock = func() time.Time { return old }
	v := createSweepVolume(t, m, "staging")
	earlier := readJSON[VolumeHead](t, c, d.prefix(v.ID)+"head.json")
	publishSweepVolume(t, m, v, "working")
	a := attachSweepVolume(t, m, v)
	c.beforeChunkGet = func(ctx context.Context, _ string) error {
		evicted, err := collector.ForceEvictExpiredAt(ctx, a.LeaseExpiresAt)
		if err != nil {
			return err
		}
		if len(evicted) != 1 {
			return fmt.Errorf("expected the staging lease to be evicted: %+v", evicted)
		}
		if err := collector.sweepObjectBatch(ctx, collector.driver.(*ObjectStoreDriver), &objectSweepCursor{}); err != nil {
			return err
		}
		_, err = c.StatObject(ctx, earlier.ManifestKey)
		return err
	}
	staged, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
	requireOK(t, err)
	defer staged.Release()
	checkBlock(t, staged, 0, "working")
	requireOK(t, collector.sweepObjectBatch(ctx, collector.driver.(*ObjectStoreDriver), &objectSweepCursor{}))
	_, err = c.StatObject(ctx, earlier.ManifestKey)
	requireError(t, err, ErrNotFound)
}

type sweepCatalogLossClient struct {
	*MemoryObjectClient
	disconnected func() error
}

func (c *sweepCatalogLossClient) ListObjectsPage(ctx context.Context, prefix, after string, limit int) ([]ObjectInfo, string, error) {
	objects, next, err := c.MemoryObjectClient.ListObjectsPage(ctx, prefix, after, limit)
	if err == nil {
		err = c.disconnected()
	}
	return objects, next, err
}

func TestObjectSweepFailsClosedWhenCatalogIsLostDuringListing(t *testing.T) {
	ctx := t.Context()
	catalog, err := OpenSQLiteStore(ctx, filepath.Join(t.TempDir(), "catalog.db"))
	requireOK(t, err)
	defer catalog.Close()
	c := &sweepCatalogLossClient{MemoryObjectClient: NewMemoryObjectClient(), disconnected: catalog.Close}
	d := objectForTest(t, c)
	m := newSweepingManager(t, catalog, d)
	old := time.Now().Add(-2 * objectSweepGrace)
	c.clock = func() time.Time { return old }
	v := createSweepVolume(t, m, "lost-catalog")
	earlier := readJSON[VolumeHead](t, c, d.prefix(v.ID)+"head.json")
	publishSweepVolume(t, m, v, "current")
	if err := m.sweepObjectBatch(ctx, d, &objectSweepCursor{}); err == nil {
		t.Fatal("sweep ignored loss of catalog authority")
	}
	_, err = c.StatObject(ctx, earlier.ManifestKey)
	requireOK(t, err)
}

type sweepCancelClient struct {
	*MemoryObjectClient
	listed chan struct{}
}

func (c *sweepCancelClient) ListObjectsPage(ctx context.Context, _, _ string, _ int) ([]ObjectInfo, string, error) {
	close(c.listed)
	<-ctx.Done()
	return nil, "", ctx.Err()
}

func TestObjectSweepRunnerCancelsBlockedListing(t *testing.T) {
	c := &sweepCancelClient{MemoryObjectClient: NewMemoryObjectClient(), listed: make(chan struct{})}
	d := objectForTest(t, c)
	m := newSweepingManager(t, openTestSQLite(t), d)
	v := createSweepVolume(t, m, "cancel")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		m.runObjectSweep(ctx, time.Millisecond)
		close(done)
	}()
	select {
	case <-c.listed:
	case <-time.After(time.Second):
		t.Fatal("runner did not list objects")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runner did not stop on cancellation")
	}
	a := attachSweepVolume(t, m, v)
	stage, err := m.Stage(t.Context(), v.ID, a.FenceToken, t.TempDir())
	requireOK(t, err)
	requireOK(t, stage.Release())
}
