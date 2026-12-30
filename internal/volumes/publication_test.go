package volumes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Embed only the node-facing Store interface. In particular, inspection must
// not keep a local database transaction open across the worker's chunk upload.
type testObjectBroker struct {
	Store
	controller *Manager
	node       string
}

func (b testObjectBroker) InspectNodeVolume(ctx context.Context, id string) (Volume, []Attachment, error) {
	v, err := b.Store.GetVolume(ctx, id)
	if err != nil {
		return Volume{}, nil, err
	}
	leases, err := b.Store.ListAttachments(ctx, id)
	v.FenceToken = 0
	leases = slices.DeleteFunc(leases, func(a Attachment) bool { return a.NodeID != b.node })
	return v, leases, err
}

func (b testObjectBroker) PublishHead(ctx context.Context, id, sandbox string, token uint64, p HeadPublication) error {
	return b.controller.PublishHead(ctx, b.node, id, sandbox, token, p)
}

type pagedTestObjectClient interface {
	ObjectClient
	objectPager
}

type immutableNodeObjects struct {
	pagedTestObjectClient
	beforeChunk func()
}

func (c immutableNodeObjects) PutObject(ctx context.Context, key string, data io.Reader, size int64, opts PutOptions) (ObjectInfo, error) {
	chunk := strings.Contains(key, "/chunks/")
	if !chunk && !strings.Contains(key, "/manifests/") || opts.IfNoneMatch != "*" || opts.IfMatch != "" {
		return ObjectInfo{}, errors.New("node attempted a mutable object write")
	}
	if chunk && c.beforeChunk != nil {
		c.beforeChunk()
	}
	return c.pagedTestObjectClient.PutObject(ctx, key, data, size, opts)
}

func TestBrokeredPublicationRejectsLateWriter(t *testing.T) {
	for _, tc := range []struct {
		name string
		open func(*testing.T) Store
	}{{"sqlite", openTestSQLite}, {"postgres", openTestPostgres}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			bucket := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
			d := objectForTest(t, bucket)
			controller, _ := testManager(t, tc.open(t), d)
			v := createTestVolume(t, controller)
			original, originalETag, err := d.readHead(ctx, v.ID)
			requireOK(t, err)
			attach := func(node string, pause func()) (*Manager, Attachment, *StagedVolume) {
				t.Helper()
				broker := testObjectBroker{Store: controller.store, controller: controller, node: node}
				m, _ := testManager(t, broker, objectForTest(t, immutableNodeObjects{bucket, pause}))
				_, lease, err := m.Attach(ctx, AttachSpec{VolumeID: v.ID, NodeID: node, SandboxID: "box-" + node})
				requireOK(t, err)
				stage, err := m.Stage(ctx, v.ID, lease.FenceToken, t.TempDir())
				requireOK(t, err)
				t.Cleanup(func() { requireOK(t, stage.Release()) })
				return m, lease, stage
			}
			started, resume := make(chan struct{}), make(chan struct{})
			ma, a, stale := attach("node-a", func() {
				close(started)
				select {
				case <-resume:
				case <-ctx.Done():
				}
			})
			writeBlock(t, stale, 0, "zombie")
			done := make(chan error, 1)
			go func() { done <- ma.SyncAndRelease(ctx, stale) }()
			released := false
			defer func() {
				if !released {
					close(resume)
					<-done
				}
			}()
			select {
			case <-started:
			case err := <-done:
				released = true
				t.Fatalf("writer stopped before chunk upload: %v", err)
			}
			_, err = controller.ForceReleaseVolumeAttachments(ctx, v.ID, a.NodeID, a.SandboxID)
			requireOK(t, err)
			mb, b, winner := attach("node-b", nil)
			if a.FenceToken != 1 || b.FenceToken <= a.FenceToken || winner.stage.headETag != originalETag {
				t.Fatal("replacement did not stage the unchanged head under a new lease")
			}
			close(resume)
			released = true
			requireError(t, <-done, ErrStaleFenceToken)
			head, etag, err := d.readHead(ctx, v.ID)
			requireOK(t, err)
			if head != original || etag != originalETag {
				t.Fatal("late writer changed the head after losing ownership")
			}
			if pg, ok := controller.store.(*PostgresStore); ok {
				bucket.beforeCAS = func() {
					// FOR SHARE conflicts with FOR UPDATE but not another FOR SHARE.
					var id string
					err := pg.db.QueryRowContext(ctx, `SELECT id FROM volume_catalog WHERE id=$1 FOR SHARE NOWAIT`, v.ID).Scan(&id)
					var sqlErr interface{ SQLState() string }
					if !errors.As(err, &sqlErr) || sqlErr.SQLState() != "55P03" {
						t.Fatalf("no exclusive parent lock during broker CAS: %v", err)
					}
				}
			}
			writeBlock(t, winner, 0, "committed")
			requireOK(t, mb.SyncAndRelease(ctx, winner))
			_, err = mb.Detach(ctx, v.ID, b.SandboxID, b.FenceToken)
			requireOK(t, err)
			fresh := stageImage(t, d, v, b.FenceToken)
			if fresh.Generation != original.Generation+1 {
				t.Fatalf("unexpected generation %d", fresh.Generation)
			}
			checkBlock(t, fresh, 0, "committed")
		})
	}
}

func TestBrokeredPublicationRequiresCurrentBindingAndParent(t *testing.T) {
	ctx := t.Context()
	d := objectForTest(t, NewMemoryObjectClient())
	m, now := testManager(t, openTestSQLite(t), d)
	v := createTestVolume(t, m)
	spec := AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "owner"}
	_, a, err := m.BeginAttach(ctx, spec)
	requireOK(t, err)
	parent, etag, err := d.readHead(ctx, v.ID)
	requireOK(t, err)
	p := HeadPublication{ExpectedHeadETag: etag, BaseGeneration: parent.Generation, ManifestSHA256: parent.ManifestSHA256, ImageSHA256: parent.ImageSHA256}
	publish := func(q HeadPublication) error { return m.PublishHead(ctx, a.NodeID, v.ID, a.SandboxID, a.FenceToken, q) }
	requireError(t, publish(p), ErrStaleFenceToken)
	a, err = m.ConfirmAttach(ctx, v.ID, a.SandboxID, a.FenceToken)
	requireOK(t, err)
	requireError(t, m.PublishHead(ctx, "other", v.ID, a.SandboxID, a.FenceToken, p), ErrAttachmentOwner)
	requireError(t, m.PublishHead(ctx, a.NodeID, v.ID, "other", a.FenceToken, p), ErrStaleFenceToken)
	bad := p
	bad.ExpectedHeadETag = "wrong"
	requireError(t, publish(bad), ErrPreconditionFailed)
	bad = p
	bad.BaseGeneration++
	requireError(t, publish(bad), ErrPreconditionFailed)
	requireError(t, publish(p), ErrCorrupt) // the next immutable manifest is absent
	*now = a.LeaseExpiresAt
	requireError(t, publish(p), ErrStaleFenceToken)
	*now = now.Add(-time.Second)
	_, _, err = m.PrepareSuspend(ctx, v.ID, a.SandboxID, a.FenceToken)
	requireOK(t, err)
	requireError(t, publish(p), ErrStaleFenceToken)
	_, err = m.Detach(ctx, v.ID, a.SandboxID, a.FenceToken)
	requireOK(t, err)
	spec.ReadOnly = true
	_, a, err = m.Attach(ctx, spec)
	requireOK(t, err)
	requireError(t, publish(p), ErrStaleFenceToken)
	got, gotETag, err := d.readHead(ctx, v.ID)
	requireOK(t, err)
	if got != parent || gotETag != etag {
		t.Fatal("rejected publication changed the head")
	}
}

func TestBrokeredPublicationRejectsWrongChunkSize(t *testing.T) {
	ctx := t.Context()
	client := NewMemoryObjectClient()
	d := objectForTest(t, client)
	m, _ := testManager(t, openTestSQLite(t), d)
	v := createTestVolume(t, m)
	_, a, err := m.Attach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "owner"})
	requireOK(t, err)
	parent, etag, err := d.readHead(ctx, v.ID)
	requireOK(t, err)
	manifest, err := d.readManifest(ctx, parent)
	requireOK(t, err)
	manifest.FenceToken, manifest.Generation, manifest.ParentManifestKey = a.FenceToken, parent.Generation+1, parent.ManifestKey
	key := manifestKey(d.prefix(v.ID), a.FenceToken, manifest.Generation)
	for _, size := range []int64{1, d.cfg.ChunkSize * 2} {
		manifest.ChunkSize = size
		data, err := json.Marshal(manifest)
		requireOK(t, err)
		_, err = client.PutObject(ctx, key, bytes.NewReader(data), int64(len(data)), PutOptions{})
		requireOK(t, err)
		err = m.PublishHead(ctx, a.NodeID, v.ID, a.SandboxID, a.FenceToken, HeadPublication{
			ExpectedHeadETag: etag, BaseGeneration: parent.Generation, ManifestSHA256: shaHex(data), ImageSHA256: manifest.ImageSHA256,
		})
		requireError(t, err, ErrCorrupt)
	}
}

type oversizedManifestClient struct {
	*MemoryObjectClient
	candidate string
	size      int64
	body      *strings.Reader
}

func (c *oversizedManifestClient) GetObject(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	if key == c.candidate {
		c.body = strings.NewReader("must not be read")
		return io.NopCloser(c.body), ObjectInfo{Key: key, Size: c.size}, nil
	}
	return c.MemoryObjectClient.GetObject(ctx, key)
}

func TestBrokeredPublicationBoundsManifest(t *testing.T) {
	for _, tc := range []struct {
		name     string
		open     func(*testing.T) Store
		sizeMiB  int64
		maxBytes int64
	}{
		{"small", openTestSQLite, 4, mib},
		{"1TiB", openTestSQLite, 1 << 20, objectSweepMaxManifest},
		{"1TiB-postgres", openTestPostgres, 1 << 20, objectSweepMaxManifest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			// Seed metadata only: even the largest volume needs no image I/O on the broker.
			store := tc.open(t)
			catalog, _ := testManager(t, store, nil)
			v, err := catalog.Create(ctx, VolumeSpec{Name: "project", SizeMiB: tc.sizeMiB})
			requireOK(t, err)
			_, a, err := catalog.Attach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "owner"})
			requireOK(t, err)
			client := &oversizedManifestClient{MemoryObjectClient: NewMemoryObjectClient(), size: tc.maxBytes + 1}
			d, err := NewObjectStoreDriver(ObjectStoreDriverConfig{Client: client, ChunkSize: 4096})
			requireOK(t, err)
			m, _ := testManager(t, store, d)
			parent := layoutFixture(t, d, VolumeManifest{Version: 1, VolumeID: v.ID, Generation: 1, SizeBytes: v.SizeMiB * mib,
				ChunkSize: d.cfg.ChunkSize, ImageSHA256: shaHex(nil), CreatedAt: v.CreatedAt})
			requireOK(t, d.putManifest(ctx, parent, false))
			requireOK(t, d.putHead(ctx, parent.head, ""))
			_, etag, err := d.readHead(ctx, v.ID)
			requireOK(t, err)
			client.candidate = manifestKey(d.prefix(v.ID), a.FenceToken, parent.head.Generation+1)
			err = m.PublishHead(ctx, a.NodeID, v.ID, a.SandboxID, a.FenceToken, HeadPublication{
				ExpectedHeadETag: etag, BaseGeneration: parent.head.Generation, ManifestSHA256: shaHex(nil), ImageSHA256: parent.head.ImageSHA256,
			})
			requireError(t, err, ErrCorrupt)
			if client.body == nil || int64(client.body.Len()) != client.body.Size() {
				t.Fatalf("broker did not reject candidate %q at the GET headers", client.candidate)
			}
			_, current, err := d.readHead(ctx, v.ID)
			requireOK(t, err)
			if current != etag {
				t.Fatal("oversized manifest changed the published head")
			}
		})
	}
}

func TestObjectManifestRetryAcrossRestart(t *testing.T) {
	for _, changed := range []bool{false, true} {
		name := "same image"
		if changed {
			name = "different image"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			client := &interruptedHeadCAS{MemoryObjectClient: NewMemoryObjectClient()}
			m, _ := testManager(t, openTestSQLite(t), objectForTest(t, client))
			v := createTestVolume(t, m)
			a := attachSweepVolume(t, m, v)
			stage, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
			requireOK(t, err)
			writeBlock(t, stage, 0, "pending")
			client.interrupt = true
			var pending ObjectManifestRef
			_, err = m.CommitStage(ctx, stage, func(ref ObjectManifestRef) error {
				pending = ref
				return nil
			})
			requireError(t, err, context.DeadlineExceeded)
			requireOK(t, stage.Close())
			client.interrupt = false
			d := objectForTest(t, client)
			restarted, _ := testManager(t, m.store, d)
			stage, err = restarted.RecoverStage(ctx, a, filepath.Dir(stage.HostPath))
			requireOK(t, err)
			defer stage.Release()
			onPrepared := func(ref ObjectManifestRef) error {
				if ref != pending {
					t.Fatalf("retry proposed a different manifest: got %+v, want %+v", ref, pending)
				}
				return nil
			}
			if changed {
				writeBlock(t, stage, 0, "different")
				_, err := restarted.CommitStage(ctx, stage, onPrepared)
				requireError(t, err, ErrPreconditionFailed)
				checkBlock(t, stage, 0, "different")
				checkBlock(t, stageImage(t, d, v, a.FenceToken), 0, "\x00")
				return
			}
			ref, err := restarted.CommitStage(ctx, stage, onPrepared)
			requireOK(t, err)
			head, _, err := d.readHead(ctx, v.ID)
			requireOK(t, err)
			if ref != pending || head.objectRef() != pending {
				t.Fatal("retry did not reference the original immutable manifest")
			}
			checkBlock(t, stage, 0, "pending")
			requireOK(t, restarted.DiscardStage(ctx, stage))
			checkBlock(t, stageImage(t, d, v, a.FenceToken), 0, "pending")
		})
	}
}
