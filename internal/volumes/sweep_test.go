package volumes

import (
	"strings"
	"testing"
	"time"
)

func TestSweepOrphanedObjects(t *testing.T) {
	ctx := t.Context()
	c := NewMemoryObjectClient()
	d := objectForTest(t, c)
	old := time.Now().Add(-2 * time.Hour)
	c.clock = func() time.Time { return old }
	v := testImage()
	requireOK(t, d.Provision(ctx, v))
	initial := readJSON[VolumeHead](t, c, testPrefix+"head.json")
	stage := stageImage(t, d, v, 1)
	writeBlock(t, stage, 0, "shared")
	writeBlock(t, stage, d.cfg.ChunkSize, "before")
	requireOK(t, d.SyncAndRelease(ctx, stage))
	previous := readJSON[VolumeHead](t, c, testPrefix+"head.json")
	m := readJSON[VolumeManifest](t, c, previous.ManifestKey)
	stage = stageImage(t, d, v, 1)
	writeBlock(t, stage, d.cfg.ChunkSize, "after!")
	requireOK(t, d.SyncAndRelease(ctx, stage))

	orphan := v
	orphan.ID = "gone"
	requireOK(t, d.Provision(ctx, orphan))
	stage = stageImage(t, d, orphan, 1)
	writeBlock(t, stage, 0, "orphan")
	requireOK(t, d.SyncAndRelease(ctx, stage))
	orphanObjects, err := c.ListObjects(ctx, d.prefix(orphan.ID))
	requireOK(t, err)
	put := func(key string) {
		t.Helper()
		_, err := c.PutObject(ctx, key, strings.NewReader("x"), 1, PutOptions{})
		requireOK(t, err)
	}
	put("test/v1/archives/unrelated")
	put(d.prefix("headless") + "chunks/abandoned.zst")
	c.clock = time.Now
	young := []string{d.prefix("new") + "chunks/orphan.zst", testPrefix + "chunks/uploading.zst"}
	for _, key := range young {
		put(key)
	}

	active := []string{v.ID}
	n, err := d.SweepOrphanedObjects(ctx, active, 3*time.Hour)
	requireOK(t, err)
	if n != 0 {
		t.Fatalf("deleted %d objects within grace", n)
	}
	n, err = d.SweepOrphanedObjects(ctx, active, time.Hour)
	requireOK(t, err)
	if want := len(orphanObjects) + 4; n != want {
		t.Fatalf("deleted %d objects, want %d", n, want)
	}
	for _, key := range []string{initial.ManifestKey, previous.ManifestKey, m.Chunks[1].BlobKey, d.prefix("headless") + "chunks/abandoned.zst"} {
		_, err := c.StatObject(ctx, key)
		requireError(t, err, ErrNotFound)
	}
	left, err := c.ListObjects(ctx, d.prefix(orphan.ID))
	requireOK(t, err)
	if len(left) != 0 {
		t.Fatalf("orphaned objects remain: %+v", left)
	}
	for _, key := range append(young, "test/v1/archives/unrelated") {
		_, err := c.StatObject(ctx, key)
		requireOK(t, err)
	}
	fresh := stageImage(t, d, v, 2)
	checkBlock(t, fresh, 0, "shared")
	checkBlock(t, fresh, d.cfg.ChunkSize, "after!")
}

func TestSweepSkipsUnreadableImages(t *testing.T) {
	ctx := t.Context()
	c := NewMemoryObjectClient()
	d := objectForTest(t, c)
	v := testImage()
	requireOK(t, d.Provision(ctx, v))
	head := readJSON[VolumeHead](t, c, testPrefix+"head.json")
	for _, key := range []string{head.ManifestKey, testPrefix + "chunks/stale", d.prefix("broken") + "head.json", d.prefix("broken") + "chunks/stale"} {
		_, err := c.PutObject(ctx, key, strings.NewReader("bad"), 3, PutOptions{})
		requireOK(t, err)
	}
	n, err := d.SweepOrphanedObjects(ctx, []string{v.ID}, 0)
	requireOK(t, err)
	if n != 0 {
		t.Fatalf("deleted %d objects with unreadable head or manifest", n)
	}
}

func TestSweepDuringPublication(t *testing.T) {
	ctx := t.Context()
	c := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
	d := objectForTest(t, c)
	v := testImage()
	old := time.Now().Add(-2 * time.Hour)
	c.clock = func() time.Time { return old }
	requireOK(t, d.Provision(ctx, v))
	publish := func(data string) {
		t.Helper()
		stage := stageImage(t, d, v, 1)
		writeBlock(t, stage, 0, data)
		requireOK(t, d.SyncAndRelease(ctx, stage))
	}
	publish("one")
	publish("two")
	c.clock = time.Now
	c.beforeCAS = func() {
		_, err := d.SweepOrphanedObjects(ctx, []string{v.ID}, time.Hour)
		requireOK(t, err)
	}
	publish("one") // the pending manifest references an old, deduplicated chunk
	checkBlock(t, stageImage(t, d, v, 2), 0, "one")
}
