package volumes

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func pinForHead(h VolumeHead) PinnedObjectManifest {
	return PinnedObjectManifest{ManifestKey: h.ManifestKey, ManifestSHA256: h.ManifestSHA256, ImageSHA256: h.ImageSHA256, SizeBytes: h.SizeBytes}
}

func requireStageRef(t *testing.T, stage *StagedVolume, want ObjectManifestRef) {
	t.Helper()
	if stage == nil {
		t.Fatal("missing staged volume")
	}
	got := ObjectManifestRef{ManifestKey: stage.ManifestKey, ManifestSHA256: stage.ManifestSHA256, ImageSHA256: stage.ImageSHA256, SizeBytes: stage.SizeBytes, Generation: stage.Generation}
	if got != want {
		t.Fatalf("stage reference = %+v, want %+v", got, want)
	}
}

func TestCommitStageOrdering(t *testing.T) {
	for _, brokered := range []bool{false, true} {
		mode := "direct"
		if brokered {
			mode = "brokered"
		}
		for _, readOnly := range []bool{false, true} {
			access := "writer"
			if readOnly {
				access = "reader"
			}
			t.Run(mode+"/"+access, func(t *testing.T) {
				ctx := t.Context()
				bucket := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
				d := objectForTest(t, bucket)
				controller, _ := testManager(t, openTestSQLite(t), d)
				v := createTestVolume(t, controller)
				m := controller
				if brokered {
					m, _ = testManager(t, testObjectBroker{Store: controller.store, controller: controller, node: "owner"}, objectForTest(t, immutableNodeObjects{pagedTestObjectClient: bucket}))
				}
				_, a, err := m.Attach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "owner", ReadOnly: readOnly})
				requireOK(t, err)
				stage, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
				requireOK(t, err)
				defer stage.Release()
				original, _, err := d.readHead(ctx, v.ID)
				requireOK(t, err)
				requireStageRef(t, stage, original.objectRef())
				writeBlock(t, stage, 0, "dirty image")
				if readOnly {
					puts, _ := bucket.counts()
					ref, err := m.CommitStage(ctx, stage, func(ObjectManifestRef) error {
						t.Fatal("prepared a read-only commit")
						return nil
					})
					requireOK(t, err)
					if after, _ := bucket.counts(); ref != original.objectRef() || puts != after {
						t.Fatalf("read-only commit returned %+v, attempted %d writes", ref, after-puts)
					}
				} else {
					journalErr := errors.New("journal unavailable")
					var pending ObjectManifestRef
					_, err := m.CommitStage(ctx, stage, func(ref ObjectManifestRef) error {
						info, err := bucket.StatObject(ctx, ref.ManifestKey)
						requireOK(t, err)
						if info.ETag != ref.ManifestSHA256 || ref.Generation != original.Generation+1 || ref.ImageSHA256 == original.ImageSHA256 {
							t.Fatalf("invalid proposed generation: %+v", ref)
						}
						requireStageRef(t, stage, original.objectRef())
						pending = ref
						return journalErr
					})
					requireError(t, err, journalErr)
					current, _, err := d.readHead(ctx, v.ID)
					requireOK(t, err)
					if current != original {
						t.Fatal("head changed despite failed preparation callback")
					}
					checkBlock(t, stage, 0, "dirty image")
					prepared := false
					bucket.beforeCAS = func() {
						if !prepared {
							t.Fatal("head CAS preceded the preparation callback")
						}
					}
					ref, err := m.CommitStage(ctx, stage, func(ref ObjectManifestRef) error {
						if ref != pending {
							t.Fatalf("retry changed the proposed ref: %+v != %+v", ref, pending)
						}
						prepared = true
						return nil
					})
					requireOK(t, err)
					current, _, err = d.readHead(ctx, v.ID)
					requireOK(t, err)
					if ref != pending || current.objectRef() != pending || current.FenceToken != a.FenceToken {
						t.Fatalf("committed %+v with head %+v, want %+v", ref, current, pending)
					}
					requireStageRef(t, stage, pending)
				}
				checkBlock(t, stage, 0, "dirty image")
				requireOK(t, m.DiscardStage(ctx, stage))
				_, err = os.Stat(stage.HostPath)
				requireError(t, err, os.ErrNotExist)
				lease, err := m.RenewLease(ctx, v.ID, a.SandboxID, a.FenceToken, time.Minute)
				requireOK(t, err)
				if lease.State != AttachmentStateAttached {
					t.Fatalf("discard consumed the lease: %+v", lease)
				}
			})
		}
	}
}

func TestCommitStageRequiresAttachedLease(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("readOnly=%t", readOnly), func(t *testing.T) {
			ctx := t.Context()
			store := openTestSQLite(t).(*SQLiteStore)
			bucket := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
			m, _ := testManager(t, store, objectForTest(t, bucket))
			v := createTestVolume(t, m)
			_, a, err := m.BeginAttach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "owner", ReadOnly: readOnly})
			requireOK(t, err)
			stage, err := m.Stage(ctx, v.ID, a.FenceToken, t.TempDir())
			requireOK(t, err)
			defer stage.Release()
			writeBlock(t, stage, 0, "uncommitted")
			checkRejected := func() {
				t.Helper()
				before, _ := bucket.counts()
				ref, err := m.CommitStage(ctx, stage, func(ObjectManifestRef) error {
					t.Fatal("prepared a commit outside an attached lease")
					return nil
				})
				requireError(t, err, ErrUnsupportedState)
				if after, _ := bucket.counts(); before != after || ref != (ObjectManifestRef{}) {
					t.Fatalf("invalid lease published data or returned a pin: %+v", ref)
				}
				checkBlock(t, stage, 0, "uncommitted")
			}
			checkRejected()
			_, err = m.ConfirmAttach(ctx, v.ID, a.SandboxID, a.FenceToken)
			requireOK(t, err)
			// Detaching is a persisted transition without a public entry point.
			_, err = store.db.ExecContext(ctx, `UPDATE volume_attachments SET state=? WHERE volume_id=? AND sandbox_id=?`, AttachmentStateDetaching, v.ID, a.SandboxID)
			requireOK(t, err)
			checkRejected()
		})
	}
}

type lostHeadACKBroker struct {
	testObjectBroker
	calls int
}

func (b *lostHeadACKBroker) PublishHead(ctx context.Context, id, sandbox string, token uint64, p HeadPublication) error {
	b.calls++
	if err := b.testObjectBroker.PublishHead(ctx, id, sandbox, token, p); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

func TestCommitStageLostBrokerACK(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart=%v", restart), func(t *testing.T) {
			ctx := t.Context()
			bucket := NewMemoryObjectClient()
			controller, _ := testManager(t, openTestSQLite(t), objectForTest(t, bucket))
			v := createTestVolume(t, controller)
			broker := &lostHeadACKBroker{testObjectBroker: testObjectBroker{Store: controller.store, controller: controller, node: "owner"}}
			driver := func() Driver { return objectForTest(t, immutableNodeObjects{pagedTestObjectClient: bucket}) }
			m, _ := testManager(t, broker, driver())
			_, a, err := m.Attach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "owner"})
			requireOK(t, err)
			dir := t.TempDir()
			stage, err := m.Stage(ctx, v.ID, a.FenceToken, dir)
			requireOK(t, err)
			defer stage.Release()
			writeBlock(t, stage, 0, "lost ack")
			var pending ObjectManifestRef
			_, err = m.CommitStage(ctx, stage, func(ref ObjectManifestRef) error { pending = ref; return nil })
			requireError(t, err, io.ErrUnexpectedEOF)
			checkBlock(t, stage, 0, "lost ack")
			if restart {
				requireOK(t, stage.Close())
				m, _ = testManager(t, broker, driver())
				stage, err = m.RecoverStage(ctx, a, dir)
				requireOK(t, err)
				defer stage.Release()
				ref, token, err := m.ReadCommittedHead(ctx, v.ID, a.SandboxID, a.NodeID, a.FenceToken)
				requireOK(t, err)
				if ref != pending || token != a.FenceToken {
					t.Fatalf("recovery got %+v at fence %d, want %+v at fence %d", ref, token, pending, a.FenceToken)
				}
			} else {
				for range 2 {
					ref, err := m.CommitStage(ctx, stage, func(ObjectManifestRef) error {
						t.Fatal("prepared another manifest after the head was already committed")
						return nil
					})
					requireOK(t, err)
					if ref != pending {
						t.Fatalf("idempotent commit got %+v, want %+v", ref, pending)
					}
				}
			}
			requireStageRef(t, stage, pending)
			checkBlock(t, stage, 0, "lost ack")
			if broker.calls != 1 {
				t.Fatalf("lost ACK issued %d Publications, want 1", broker.calls)
			}
			requireOK(t, m.DiscardStage(ctx, stage))
			remaining, err := m.RecoverStage(ctx, a, dir)
			requireOK(t, err)
			if remaining != nil {
				t.Fatal("discarded working file survived recovery")
			}
		})
	}
}

func TestReadCommittedHeadBindingAndValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		open func(*testing.T) Store
	}{
		{"local-sqlite", openTestSQLite}, {"postgres", openTestPostgres}, {"controller", openTestSQLite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			bucket := NewMemoryObjectClient()
			d := objectForTest(t, bucket)
			controller, now := testManager(t, tc.open(t), d)
			v := createTestVolume(t, controller)
			m := controller
			if tc.name == "controller" {
				m, now = testManager(t, testObjectBroker{Store: controller.store, controller: controller, node: "owner"}, d)
			}
			spec := AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "owner", ReadOnly: true}
			_, a, err := m.BeginAttach(ctx, spec)
			requireOK(t, err)
			read := func() (ObjectManifestRef, uint64, error) {
				return m.ReadCommittedHead(ctx, v.ID, a.SandboxID, a.NodeID, a.FenceToken)
			}
			_, _, err = read()
			requireError(t, err, ErrStaleFenceToken)
			a, err = m.ConfirmAttach(ctx, v.ID, a.SandboxID, a.FenceToken)
			requireOK(t, err)
			spec.SandboxID = "other-box"
			_, other, err := m.Attach(ctx, spec)
			requireOK(t, err)
			for _, wrong := range []struct {
				sandbox, node string
				token         uint64
			}{
				{other.SandboxID, a.NodeID, a.FenceToken}, {a.SandboxID, "stranger", a.FenceToken},
				{a.SandboxID, a.NodeID, other.FenceToken}, {a.SandboxID, a.NodeID, 0},
			} {
				_, _, err = m.ReadCommittedHead(ctx, v.ID, wrong.sandbox, wrong.node, wrong.token)
				requireError(t, err, ErrStaleFenceToken)
			}
			head, _, err := d.readHead(ctx, v.ID)
			requireOK(t, err)
			check := func() {
				t.Helper()
				ref, token, err := read()
				requireOK(t, err)
				if ref != head.objectRef() || token != head.FenceToken {
					t.Fatalf("got %+v at fence %d, want %+v", ref, token, head)
				}
			}
			check()
			originalTime := *now
			*now = a.LeaseExpiresAt
			_, _, err = read()
			requireError(t, err, ErrStaleFenceToken)
			*now = originalTime
			_, a, err = m.PrepareSuspend(ctx, v.ID, a.SandboxID, a.FenceToken)
			requireOK(t, err)
			*now = a.LeaseExpiresAt.Add(time.Second)
			check()
			for _, tc := range []struct {
				name string
				edit func(*VolumeHead)
				want error
			}{
				{"size", func(h *VolumeHead) { h.SizeBytes += mib }, ErrCorrupt},
				{"manifest key", func(h *VolumeHead) { h.ManifestKey += "/.." }, ErrCorrupt},
				{"manifest hash", func(h *VolumeHead) { h.ManifestSHA256 = "invalid" }, ErrCorrupt},
				{"image hash", func(h *VolumeHead) { h.ImageSHA256 = "g" + h.ImageSHA256[1:] }, ErrCorrupt},
				{"future fence", func(h *VolumeHead) {
					h.FenceToken = a.FenceToken + 1
					h.ManifestKey = manifestKey(d.prefix(v.ID), h.FenceToken, h.Generation)
				}, ErrStaleFenceToken},
				{"deleted", func(h *VolumeHead) { h.Deleted = true }, ErrNotFound},
			} {
				t.Run(tc.name, func(t *testing.T) {
					bad := head
					tc.edit(&bad)
					info, err := bucket.StatObject(ctx, d.prefix(v.ID)+"head.json")
					requireOK(t, err)
					requireOK(t, d.putHead(ctx, bad, info.ETag))
					ref, token, err := read()
					requireError(t, err, tc.want)
					if ref != (ObjectManifestRef{}) || token != 0 {
						t.Fatalf("invalid head returned usable metadata: %+v at fence %d", ref, token)
					}
				})
			}
		})
	}
}

type pinnedReadCounter struct {
	*MemoryObjectClient
	gets atomic.Int32
}

func (c *pinnedReadCounter) GetObject(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	c.gets.Add(1)
	return c.MemoryObjectClient.GetObject(ctx, key)
}

func TestStagePinnedRequiresExactHeadAndActiveLease(t *testing.T) {
	ctx := t.Context()
	bucket := &pinnedReadCounter{MemoryObjectClient: NewMemoryObjectClient()}
	d := objectForTest(t, bucket)
	m, _ := testManager(t, openTestSQLite(t), d)
	v := createTestVolume(t, m)
	_, a, err := m.Attach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "box", NodeID: "owner", ReadOnly: true})
	requireOK(t, err)
	head, _, err := d.readHead(ctx, v.ID)
	requireOK(t, err)
	pin := pinForHead(head)
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		edit func(*PinnedObjectManifest)
		want error
	}{
		{"other scope", func(p *PinnedObjectManifest) { p.ManifestKey = "wrong/" + p.ManifestKey }, ErrInvalidInput},
		{"unclean key", func(p *PinnedObjectManifest) { p.ManifestKey = d.prefix(v.ID) + "manifests/../x" }, ErrInvalidInput},
		{"non-hex manifest", func(p *PinnedObjectManifest) { p.ManifestSHA256 = "g" + p.ManifestSHA256[1:] }, ErrInvalidInput},
		{"non-hex image", func(p *PinnedObjectManifest) { p.ImageSHA256 = "g" + p.ImageSHA256[1:] }, ErrInvalidInput},
		{"uppercase manifest", func(p *PinnedObjectManifest) { p.ManifestSHA256 = "A" + p.ManifestSHA256[1:] }, ErrInvalidInput},
		{"uppercase image", func(p *PinnedObjectManifest) { p.ImageSHA256 = "F" + p.ImageSHA256[1:] }, ErrInvalidInput},
		{"unaligned size", func(p *PinnedObjectManifest) { p.SizeBytes++ }, ErrInvalidInput},
		{"zero size", func(p *PinnedObjectManifest) { p.SizeBytes = 0 }, ErrInvalidInput},
		{"wrong key", func(p *PinnedObjectManifest) { p.ManifestKey = manifestKey(d.prefix(v.ID), 0, head.Generation+1) }, ErrPreconditionFailed},
		{"wrong manifest", func(p *PinnedObjectManifest) { p.ManifestSHA256 = shaHex([]byte("other manifest")) }, ErrPreconditionFailed},
		{"wrong image", func(p *PinnedObjectManifest) { p.ImageSHA256 = shaHex([]byte("other image")) }, ErrPreconditionFailed},
		{"wrong size", func(p *PinnedObjectManifest) { p.SizeBytes += mib }, ErrPreconditionFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := pin
			before := bucket.gets.Load()
			tc.edit(&bad)
			_, err := m.StagePinned(ctx, v.ID, a.FenceToken, dir, bad)
			requireError(t, err, tc.want)
			if tc.want == ErrInvalidInput && bucket.gets.Load() != before {
				t.Fatal("invalid pin reached object storage")
			}
			entries, err := os.ReadDir(dir)
			requireOK(t, err)
			if len(entries) != 0 {
				t.Fatalf("rejected pin left staged files: %v", entries)
			}
		})
	}
	stage, err := m.StagePinned(ctx, v.ID, a.FenceToken, dir, pin)
	requireOK(t, err)
	requireStageRef(t, stage, head.objectRef())
	if !stage.ReadOnly {
		t.Fatal("staged reader has a writable binding")
	}
	requireOK(t, stage.Close())
	stage, err = m.RecoverStage(ctx, a, dir)
	requireOK(t, err)
	defer stage.Release()
	requireStageRef(t, stage, head.objectRef())
	_, _, err = m.PrepareSuspend(ctx, v.ID, a.SandboxID, a.FenceToken)
	requireOK(t, err)
	_, err = m.StagePinned(ctx, v.ID, a.FenceToken, dir, pin)
	requireError(t, err, ErrStaleFenceToken)
	_, err = m.CommitStage(ctx, stage, nil)
	requireError(t, err, ErrStaleFenceToken)
	checkBlock(t, stage, 0, "\x00") // split commit never discards a stage implicitly
}

func seededPinnedVolume(t *testing.T, d *ObjectStoreDriver) (Volume, VolumeHead) {
	t.Helper()
	v := testImage()
	requireOK(t, d.Provision(t.Context(), v))
	stage := stageImage(t, d, v, 1)
	writeBlock(t, stage, 0, "pinned image")
	requireOK(t, d.SyncAndRelease(t.Context(), stage))
	head, _, err := d.readHead(t.Context(), v.ID)
	requireOK(t, err)
	return v, head
}

func TestStagePinnedIncompleteAndCollision(t *testing.T) {
	ctx := t.Context()
	bucket := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
	d := objectForTest(t, bucket)
	v, head := seededPinnedVolume(t, d)
	pin := pinForHead(head)
	for _, collide := range []bool{false, true} {
		t.Run(fmt.Sprintf("collision=%v", collide), func(t *testing.T) {
			dir := t.TempDir()
			final := filepath.Join(dir, stagedImageName(v.ID, 2))
			bucket.beforeChunkGet = func(context.Context, string) error {
				if _, err := os.Stat(final); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("incomplete reconstruction visible under final name: %v", err)
				}
				if collide {
					return os.WriteFile(final, []byte("winner"), 0600)
				}
				return ErrNotFound
			}
			t.Cleanup(func() { bucket.beforeChunkGet = nil })
			_, err := d.StagePinned(ctx, v, 2, dir, pin)
			if collide {
				requireError(t, err, ErrVolumeBusy)
				image, err := os.ReadFile(final)
				requireOK(t, err)
				if string(image) != "winner" {
					t.Fatalf("winning image was clobbered: %q", image)
				}
				requireOK(t, os.Remove(final))
			} else {
				requireError(t, err, ErrCorrupt)
			}
			entries, err := os.ReadDir(dir)
			requireOK(t, err)
			if len(entries) != 0 {
				t.Fatalf("failed staging leaked files: %v", entries)
			}
		})
	}
	stage, err := d.StagePinned(ctx, v, 2, t.TempDir(), pin)
	requireOK(t, err)
	defer stage.Release()
	checkBlock(t, stage, 0, "pinned image")
}

func TestPinnedStageCrashRecovery(t *testing.T) {
	const env = "CELLGLEN_TEST_PINNED_STAGE_CRASH_DIR"
	const crashExitCode = 83
	ctx := t.Context()
	if dir := os.Getenv(env); dir != "" {
		bucket := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
		d := objectForTest(t, bucket)
		v, head := seededPinnedVolume(t, d)
		bucket.beforeChunkGet = func(context.Context, string) error {
			os.Exit(crashExitCode) // bypass all deferred stage cleanup
			return nil
		}
		_, err := d.StagePinned(ctx, v, 2, dir, pinForHead(head))
		t.Fatalf("expected crash during chunk download: %v", err)
	}

	root := t.TempDir()
	requireOK(t, os.Chmod(root, 0700))
	dir := filepath.Join(root, "box")
	requireOK(t, os.Mkdir(dir, 0700))
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPinnedStageCrashRecovery$")
	cmd.Env = append(os.Environ(), env+"="+dir, "TMPDIR="+t.TempDir())
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != crashExitCode {
		t.Fatalf("did not crash during download: %v\n%s", err, out)
	}

	d := objectForTest(t, NewMemoryObjectClient())
	v := testImage()
	m, _ := testManager(t, openTestSQLite(t), d)
	_, err = m.Create(ctx, VolumeSpec{ID: v.ID, Name: "project", SizeMiB: v.SizeMiB})
	requireOK(t, err)
	a := Attachment{SandboxID: "box", VolumeID: v.ID, FenceToken: 2, State: AttachmentStateAttached}
	entries, err := os.ReadDir(dir)
	requireOK(t, err)
	if len(entries) != 1 || !isPinnedStageTemp(entries[0].Name()) {
		t.Fatalf("crash left a recoverable image name or failed to leave a temp: %v", entries)
	}
	info, err := entries[0].Info()
	requireOK(t, err)
	if info.Mode().Perm() != 0600 || info.Size() != v.SizeMiB*mib {
		t.Fatalf("unexpected crash file size=%d mode=%o", info.Size(), info.Mode().Perm())
	}
	orphan := filepath.Join(dir, entries[0].Name())
	recovered, err := m.RecoverStage(ctx, a, dir)
	requireOK(t, err)
	if recovered != nil {
		t.Fatal("recovered a partially reconstructed image after crash")
	}
	alive := errors.New("native VM still running")
	err = DiscardOrphanStages(ctx, root, []Attachment{a}, func(context.Context, string) error { return alive })
	requireError(t, err, alive)
	_, err = os.Stat(orphan)
	requireOK(t, err)

	// Only regular, single-link staging files are eligible, and a live
	// binding retains its final image but not its incomplete download.
	owned := filepath.Join(dir, stagedImageName(a.VolumeID, a.FenceToken))
	unrelated := filepath.Join(dir, ".tmp-journal")
	linked := filepath.Join(dir, ".tmp-linked-fence-2-RANDOM")
	sym := filepath.Join(dir, ".tmp-symlink-fence-2-RANDOM")
	requireOK(t, os.WriteFile(owned, []byte("owned"), 0600))
	requireOK(t, os.WriteFile(unrelated, []byte("unrelated"), 0600))
	requireOK(t, os.Link(unrelated, linked))
	requireOK(t, os.Symlink(owned, sym))
	unowned := filepath.Join(dir, stagedImageName(a.VolumeID, a.FenceToken-1))
	requireOK(t, os.WriteFile(unowned, []byte("old"), 0600))
	proofs := 0
	requireOK(t, DiscardOrphanStages(ctx, root, []Attachment{a}, func(_ context.Context, id string) error {
		proofs++
		if id != a.SandboxID {
			return fmt.Errorf("requested proof for the wrong sandbox: %q", id)
		}
		return nil
	}))
	if proofs != 1 {
		t.Fatalf("performed %d stopped checks for one sandbox", proofs)
	}
	for _, path := range []string{orphan, unowned} {
		_, err := os.Lstat(path)
		requireError(t, err, os.ErrNotExist)
	}
	for _, path := range []string{owned, unrelated, linked, sym} {
		_, err := os.Lstat(path)
		requireOK(t, err)
	}
}
