package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/volumes"
	"github.com/cwj2001/cellglen/internal/worker"
)

type fenceDuringHeadPut struct {
	*volumes.MemoryObjectClient
	entered, cancelled, unwind chan struct{}
}

func (c *fenceDuringHeadPut) PutObject(ctx context.Context, key string, r io.Reader, size int64, opts volumes.PutOptions) (volumes.ObjectInfo, error) {
	if opts.IfMatch != "" && strings.HasSuffix(key, "/head.json") {
		close(c.entered)
		<-ctx.Done()
		close(c.cancelled)
		<-c.unwind
		return volumes.ObjectInfo{}, ctx.Err()
	}
	return c.MemoryObjectClient.PutObject(ctx, key, r, size, opts)
}

func TestFenceCancelsPublicationButNotStoppedVolumeCleanup(t *testing.T) {
	ctx := t.Context()
	objects := &fenceDuringHeadPut{
		MemoryObjectClient: volumes.NewMemoryObjectClient(),
		entered:            make(chan struct{}), cancelled: make(chan struct{}), unwind: make(chan struct{}),
	}
	unwind := sync.OnceFunc(func() { close(objects.unwind) })
	defer unwind()
	catalog, err := volumes.NewSQLiteStore(filepath.Join(t.TempDir(), "volume.sqlite"))
	mustOK(t, err)
	t.Cleanup(func() { catalog.Close() })
	driver, err := volumes.NewObjectStoreDriver(volumes.ObjectStoreDriverConfig{Client: objects, ScratchDir: t.TempDir(), SkipFormat: true})
	mustOK(t, err)
	manager, err := volumes.NewManager(volumes.ManagerConfig{Store: catalog, Driver: driver})
	mustOK(t, err)
	_, err = manager.Create(ctx, volumes.VolumeSpec{ID: "work", Name: "work", SizeMiB: 1})
	mustOK(t, err)

	h, _ := autoPauseHarness(t, 13000, 13009)
	h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
	h.start()
	a := h.agent
	const id = "box"
	drives, err := a.AttachSandboxVolumes(ctx, id, []VolumeAttachmentRequest{{VolumeID: "work"}})
	mustOK(t, err)
	drive := drives[0]
	writeVolumeMarker(t, drive.HostPath, "stopped")
	done := make(chan error, 1)
	go func() { done <- a.releaseSandboxVolumes(ctx, id, true, false) }()
	await := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case err := <-done:
			t.Fatalf("release returned before %s: %v", what, err)
		case <-time.After(3 * time.Second):
			t.Fatalf("waiting for %s", what)
		}
	}
	await(objects.entered, "conditional HEAD PUT")
	a.selfFenced.Store(true)
	a.stopVolumePublish()
	await(objects.cancelled, "publication cancellation")
	// Nothing native was started. Even with proven absence, the fence
	// must wait for publication to exit before taking the volume lock.
	if a.releaseFencedVolumeSet(ctx, id, true) {
		t.Fatal("settled the stage while the object request was unwinding")
	}
	unwind()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("release did not report the uncertain publication: %v", err)
	}
	positions, err := readVolumePositions(ctx, a.journal.db, id)
	mustOK(t, err)
	pending := positions["work"]
	if pending.PendingManifestKey == "" || pending.PendingManifestSHA256 == "" || pending.FenceToken != drive.FenceToken {
		t.Fatalf("publication cancellation lost exact pending custody: %+v", pending)
	}
	checkVolumeMarker(t, drive.HostPath, "stopped")
	lease, err := catalog.GetAttachment(ctx, "work", id)
	mustOK(t, err)
	if lease.FenceToken != drive.FenceToken {
		t.Fatalf("uncertain publication changed lease: %+v", lease)
	}

	_, err = a.journal.db.Exec(`CREATE TRIGGER fail_slot_cleanup BEFORE DELETE ON authority
		WHEN OLD.key='volume-slots:box' BEGIN SELECT RAISE(FAIL,'cleanup interrupted'); END`)
	mustOK(t, err)
	postFence, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if a.releaseFencedVolumeSet(postFence, id, true) {
		t.Fatal("reported settlement despite failed slot cleanup")
	}
	if _, err := catalog.GetAttachment(ctx, "work", id); !errors.Is(err, volumes.ErrAttachmentNotFound) {
		t.Fatalf("publication cancellation prevented post-fence lease cleanup: %v", err)
	}
	if _, err := os.Stat(drive.HostPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("publication cancellation prevented local disposal: %v", err)
	}
	if !a.volumeSummary(id).bound {
		t.Fatal("failed slot cleanup was not tracked after detaching the lease")
	}
	_, err = a.journal.db.Exec(`DROP TRIGGER fail_slot_cleanup`)
	mustOK(t, err)
	if !a.releaseFencedVolumeSet(ctx, id, true) || a.volumeSummary(id).bound {
		t.Fatal("retry did not settle post-fence cleanup")
	}
	positions, err = readVolumePositions(ctx, a.journal.db, id)
	mustOK(t, err)
	if len(positions) != 0 {
		t.Fatalf("retained stale volume slot records: %+v", positions)
	}
}

type interruptedVolumeHead struct {
	*volumes.MemoryObjectClient
	beforeFirstPut func(context.Context) error
	cut            string
	attempts       atomic.Int64
}

func (c *interruptedVolumeHead) PutObject(ctx context.Context, key string, r io.Reader, size int64, opts volumes.PutOptions) (volumes.ObjectInfo, error) {
	if key != "volumes/work/head.json" || opts.IfMatch == "" || c.attempts.Add(1) != 1 {
		return c.MemoryObjectClient.PutObject(ctx, key, r, size, opts)
	}
	if err := c.beforeFirstPut(ctx); err != nil {
		return volumes.ObjectInfo{}, err
	}
	if c.cut == "before-head" {
		return volumes.ObjectInfo{}, io.ErrUnexpectedEOF
	}
	info, err := c.MemoryObjectClient.PutObject(ctx, key, r, size, opts)
	if err == nil && c.cut == "lost-head-ack" {
		return volumes.ObjectInfo{}, io.ErrUnexpectedEOF
	}
	return info, err
}

func TestObjectVolumeDetachPublicationRestart(t *testing.T) {
	for _, operation := range []string{"remove", "live-detach"} {
		for _, cut := range []string{"before-head", "lost-head-ack", "after-commit-record"} {
			t.Run(operation+"/"+cut, func(t *testing.T) {
				ctx := t.Context()
				h, base := autoPauseHarness(t, 13000, 13009)
				e := &liveTestEngine{volumeEngine: &volumeEngine{suspensionStateEngine: base}, slots: 2}
				catalog, err := volumes.NewSQLiteStore(filepath.Join(t.TempDir(), "volumes.sqlite"))
				mustOK(t, err)
				t.Cleanup(func() { catalog.Close() })
				objects := &interruptedVolumeHead{MemoryObjectClient: volumes.NewMemoryObjectClient(), cut: cut}
				faults := &liveVolumeFaults{Store: catalog}
				openManager := func() *volumes.Manager {
					driver, err := volumes.NewObjectStoreDriver(volumes.ObjectStoreDriverConfig{Client: objects, ScratchDir: t.TempDir(), SkipFormat: true})
					mustOK(t, err)
					m, err := volumes.NewManager(volumes.ManagerConfig{Store: faults, Driver: driver})
					mustOK(t, err)
					return m
				}
				manager := openManager()
				for _, name := range []string{"work", "other"} {
					_, err := manager.Create(ctx, volumes.VolumeSpec{ID: name, Name: name, SizeMiB: 1})
					mustOK(t, err)
				}
				h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
				s := startRemoteSuspensionHarness(t, h, e, true)
				defer h.stop()
				q := h.request()
				if operation == "live-detach" {
					q.Volumes = []VolumeAttachmentRequest{{VolumeID: "other", ReadOnly: true}}
				} else {
					q.Volumes = []VolumeAttachmentRequest{{VolumeID: "work"}}
				}
				i, err := s.Create(ctx, q)
				mustOK(t, err)
				drive := e.drives[0]
				release := func() error { return s.Remove(ctx, i.ID) }
				wantFailure := io.ErrUnexpectedEOF
				if operation == "live-detach" {
					_, err = h.agent.AttachSandboxVolume(ctx, LiveVolumeAttachRequest{SandboxID: i.ID, VolumeID: "work", MountPath: "/data"})
					mustOK(t, err)
					drive = e.attached[0]
					release = func() error {
						return h.agent.DetachSandboxVolume(ctx, LiveVolumeDetachRequest{SandboxID: i.ID, VolumeID: "work"})
					}
				}
				baseHead, _, err := manager.ReadCommittedHead(ctx, "work", i.ID, h.cfg.ID, drive.FenceToken)
				mustOK(t, err)
				writeVolumeMarker(t, drive.HostPath, "detached writes")
				objects.beforeFirstPut = func(put context.Context) error {
					slots, err := readVolumePositions(put, h.agent.journal.db, i.ID)
					if err != nil {
						return err
					}
					p := slots["work"]
					if !p.Detached || p.FenceToken != drive.FenceToken || p.PendingManifestKey == "" || p.PendingManifestSHA256 == "" || p.CommittedManifestKey != "" {
						return fmt.Errorf("conditional HEAD PUT without durable detach and prepare intent: %+v", p)
					}
					if operation == "live-detach" && slots["other"].FenceToken != e.drives[0].FenceToken {
						return fmt.Errorf("prepare write lost the other drive: %+v", slots)
					}
					return nil
				}
				if cut == "after-commit-record" {
					wantFailure = errors.New("lease cleanup interrupted")
					faults.nextDetachErr = wantFailure
				}
				err = release()
				if operation == "remove" {
					requirePending(t, err)
				} else if !errors.Is(err, wantFailure) {
					t.Fatalf("detach did not reach the failure boundary: %v", err)
				}
				slots, err := readVolumePositions(ctx, h.agent.journal.db, i.ID)
				mustOK(t, err)
				p := slots["work"]
				lease, err := catalog.GetAttachment(ctx, "work", i.ID)
				mustOK(t, err)
				if !p.Detached || p.FenceToken != drive.FenceToken || lease.FenceToken != drive.FenceToken {
					t.Fatalf("release lost exact detached custody: slot %+v, lease %+v", p, lease)
				}
				if cut == "after-commit-record" {
					if p.PendingManifestKey != "" || p.CommittedManifestKey == "" {
						t.Fatalf("missing committed publication record: %+v", p)
					}
					if _, err := os.Stat(drive.HostPath); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("recorded stage was not disposed: %v", err)
					}
				} else {
					if p.PendingManifestKey == "" || p.CommittedManifestKey != "" {
						t.Fatalf("missing pending publication record: %+v", p)
					}
					checkVolumeMarker(t, drive.HostPath, "detached writes")
				}
				h.stop()
				h.cfg.Volumes.Manager = openManager()
				s = startRemoteSuspensionHarness(t, h, e, true)
				mustOK(t, release())
				if operation == "live-detach" {
					if len(e.detached) != 1 || e.detached[0] != drive {
						t.Fatalf("repeated native detach after restart: %+v", e.detached)
					}
					attached, err := h.agent.ListSandboxVolumes(ctx, i.ID)
					mustOK(t, err)
					if len(attached) != 1 || attached[0].VolumeID != "other" || attached[0].Slot != e.drives[0].Slot {
						t.Fatalf("live recovery changed the other attachment: %+v", attached)
					}
				}
				if _, err := catalog.GetAttachment(ctx, "work", i.ID); !errors.Is(err, volumes.ErrAttachmentNotFound) {
					t.Fatalf("recovered lease not detached: %v", err)
				}
				if _, err := os.Stat(drive.HostPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("recovered stage not removed: %v", err)
				}
				slots, err = readVolumePositions(ctx, h.agent.journal.db, i.ID)
				mustOK(t, err)
				if _, ok := slots["work"]; ok {
					t.Fatalf("released drive still has a slot: %+v", slots["work"])
				}

				wantPuts := int64(1)
				if cut == "before-head" {
					wantPuts++
				}
				if got := objects.attempts.Load(); got != wantPuts {
					t.Fatalf("conditional HEAD PUTs = %d, want %d", got, wantPuts)
				}
				manager = h.cfg.Volumes.Manager
				_, reader, err := manager.Attach(ctx, volumes.AttachSpec{VolumeID: "work", SandboxID: "reader", NodeID: h.cfg.ID, ReadOnly: true})
				mustOK(t, err)
				head, _, err := manager.ReadCommittedHead(ctx, "work", "reader", h.cfg.ID, reader.FenceToken)
				mustOK(t, err)
				if head.Generation != baseHead.Generation+1 {
					t.Fatalf("released generation = %d, want %d", head.Generation, baseHead.Generation+1)
				}
				wantKey, wantDigest := p.PendingManifestKey, p.PendingManifestSHA256
				if cut == "after-commit-record" {
					wantKey, wantDigest = p.CommittedManifestKey, p.CommittedManifestSHA256
				}
				if head.ManifestKey != wantKey || head.ManifestSHA256 != wantDigest {
					t.Fatalf("release committed a different manifest: %+v", head)
				}
				stage, err := manager.Stage(ctx, "work", reader.FenceToken, t.TempDir())
				mustOK(t, err)
				checkVolumeMarker(t, stage.HostPath, "detached writes")
				mustOK(t, manager.AbortStage(ctx, stage))
				_, err = manager.Detach(ctx, "work", "reader", reader.FenceToken)
				mustOK(t, err)
			})
		}
	}
}

func TestSuspendedObjectVolumeCommitRestart(t *testing.T) {
	for _, cut := range []string{"before-head", "after-head", "missing-image"} {
		t.Run(cut, func(t *testing.T) {
			ctx := t.Context()
			manager, _, objects := fenceTestObjectVolumes(t, nil, "work")
			h, _ := autoPauseHarness(t, 13000, 13009)
			h.cfg.Volumes = &VolumeNodeConfig{Manager: manager}
			h.start()
			const id = "box"
			drives, err := h.agent.AttachSandboxVolumes(ctx, id, []VolumeAttachmentRequest{{VolumeID: "work"}})
			mustOK(t, err)
			drive := drives[0]
			writeVolumeMarker(t, drive.HostPath, "frozen bytes")
			if cut == "after-head" {
				_, err = h.agent.journal.db.Exec(`CREATE TRIGGER reject_commit BEFORE INSERT ON authority
					WHEN NEW.key='volume-slots:box' AND json_extract(CAST(NEW.value AS TEXT),'$.work.committedManifestKey') IS NOT NULL
					BEGIN SELECT RAISE(FAIL,'commit interrupted'); END`)
				mustOK(t, err)
				if err := h.agent.releaseSandboxVolumes(ctx, id, true, false); err == nil {
					t.Fatal("discarded before SQLite commit")
				}
				_, err = h.agent.journal.db.Exec(`DROP TRIGGER reject_commit`)
				mustOK(t, err)
			} else {
				set, unlock := h.agent.lockVolumes(id)
				b := &set.bindings[0]
				interrupted := errors.New("interrupted before CAS")
				_, err = manager.CommitStage(ctx, b.staged, func(pending volumes.ObjectManifestRef) error {
					b.pending = pending
					if err := h.agent.saveVolumeSlots(ctx, id, set); err != nil {
						return err
					}
					return interrupted
				})
				unlock()
				if !errors.Is(err, interrupted) {
					t.Fatal(err)
				}
			}
			positions, err := readVolumePositions(ctx, h.agent.journal.db, id)
			mustOK(t, err)
			pending := positions["work"]
			if pending.PendingManifestKey == "" || pending.PendingManifestSHA256 == "" || pending.CommittedManifestKey != "" {
				t.Fatalf("lost prepare record: %+v", pending)
			}
			checkVolumeMarker(t, drive.HostPath, "frozen bytes")
			h.stop()
			if cut == "missing-image" {
				mustOK(t, os.Remove(drive.HostPath))
				if a, err := New(h.cfg, h.engine, h.resources); err == nil {
					a.Close()
					t.Fatal("accepted missing working image with uncommitted head")
				}
				return
			}
			before := objects.puts.Load()
			h.start()
			mustOK(t, h.agent.releaseSandboxVolumes(ctx, id, true, false))
			positions, err = readVolumePositions(ctx, h.agent.journal.db, id)
			mustOK(t, err)
			committed := positions["work"]
			if committed.PendingManifestKey != "" || committed.CommittedManifestKey != pending.PendingManifestKey || committed.CommittedManifestSHA256 != pending.PendingManifestSHA256 || committed.CommittedSizeBytes != 1<<20 {
				t.Fatalf("wrong recovered head: %+v", committed)
			}
			if cut == "after-head" && objects.puts.Load() != before {
				t.Fatal("replayed an acknowledged generation")
			}
			if _, err := os.Stat(drive.HostPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("committed working image was not discarded")
			}
			run, err := h.agent.resumeVolumes(ctx, id)
			mustOK(t, err)
			checkVolumeMarker(t, worker.VolumeDrivesFromContext(run)[0].HostPath, "frozen bytes")
			mustOK(t, h.agent.releaseSandboxVolumes(ctx, id, true, true))
			positions, err = readVolumePositions(ctx, h.agent.journal.db, id)
			mustOK(t, err)
			if positions["work"] != committed {
				t.Fatal("failed continuation dropped pin")
			}
			// Advance S3 under the same token outside this node's journal.
			// Continuation must not silently stage the newer generation.
			_, lease, err := manager.ReattachOnResume(ctx, volumes.ReattachSpec{VolumeID: "work", SandboxID: id, NodeID: h.cfg.ID, PreserveFenceToken: true, FenceToken: drive.FenceToken})
			mustOK(t, err)
			stage, err := manager.Stage(ctx, "work", lease.FenceToken, t.TempDir())
			mustOK(t, err)
			writeVolumeMarker(t, stage.HostPath, "changed")
			mustOK(t, manager.SyncAndRelease(ctx, stage))
			_, _, err = manager.PrepareSuspend(ctx, "work", id, lease.FenceToken)
			mustOK(t, err)
			if _, err := h.agent.resumeVolumes(ctx, id); !errors.Is(err, volumes.ErrPreconditionFailed) {
				t.Fatalf("mutable resume accepted: %v", err)
			}
		})
	}
}
