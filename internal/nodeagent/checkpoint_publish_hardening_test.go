package nodeagent

import (
	"database/sql"
	"errors"
	"math"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sys/unix"
)

func TestRangeMetaScratchLimit(t *testing.T) {
	for _, tc := range []struct{ max, archive, want int64 }{
		{256 << 20, 0, 256 << 20},
		{256 << 20, -1, 256 << 20},
		{256 << 20, 1 << 20, 64 << 20},
		{256 << 20, 64 << 20, 96 << 20},
		{32 << 20, 1 << 20, 32 << 20},
		{128 << 20, 100 << 20, 128 << 20},
		{math.MaxInt64, math.MaxInt64, math.MaxInt64},
	} {
		if got := rangeMetaScratchLimit(tc.max, tc.archive); got != tc.want {
			t.Errorf("scratch(max=%d, archive=%d)=%d, want %d", tc.max, tc.archive, got, tc.want)
		}
	}
}

func TestRangeScratchSmallDiffWithLargeParentAndFrozenRefs(t *testing.T) {
	ctx := t.Context()
	const maxArchive = 256 << 20
	a, backend, resources, _ := openDiskCheckpointTestAgent(t, t.TempDir(), maxArchive)
	const memBytes = 1 << 20
	// Incompressible non-RAM data makes the parent's metadata too large for
	// the 64 MiB estimate for the child, without needing large guest memory.
	const diskBytes = 65 << 20
	dir := t.TempDir()
	archive := func(name, magic string, full bool) (string, checkpointFile) {
		t.Helper()
		path := filepath.Join(dir, name)
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		mustOK(t, err)
		w, err := checkpointstore.NewArchiveWriterWithWorkers(file, []byte(`{}`), 3, magic, 1)
		mustOK(t, err)
		mustOK(t, w.BeginMember("rootfs.ext4", diskBytes, checkpointstore.ArchiveMemberModeReplace))
		if full {
			mustOK(t, w.WriteExtentFrom(0, diskBytes, rand.NewChaCha8([32]byte{1})))
		}
		mustOK(t, w.EndMember())
		mustOK(t, w.BeginMember("snapshot.mem", memBytes, checkpointstore.ArchiveMemberModeReplace))
		mustOK(t, w.EndMember())
		mustOK(t, w.BeginMember("snapshot.state", 4096, checkpointstore.ArchiveMemberModeReplace))
		mustOK(t, w.EndMember())
		mustOK(t, w.Close())
		mustOK(t, file.Close())
		ref, err := hashCheckpointFile(ctx, path, nil)
		mustOK(t, err)
		return path, ref
	}
	basePath, base := archive("base.fc", checkpointstore.ArchiveMagicFull, true)
	diffPath, diff := archive("diff.fc", checkpointstore.ArchiveMagicDiff, false)
	record := checkpointPublication{
		ArchivePath: diffPath, Archive: diff,
		Parent: &checkpointstore.ParentRef{CheckpointID: "template-" + strings.Repeat("a", 64), BaseArchiveBytes: base.Bytes, BaseArchiveSHA256: base.SHA256},
	}
	record.Captured.Spec.Runtime.MemoryMB = 1
	template := &stagedTemplateBase{path: basePath}

	// Admit both estimated reservations, but neither of the old archive-max
	// reservations. Only the already-staged template archive can be used.
	available := resources.Status().AvailableCacheBytes
	hold, err := resources.ReserveCache(ctx, "test:hold-range-bytes", worker.DiskCacheStaging, a.cfg.Worker.Home, available-(185<<20), 1)
	mustOK(t, err)
	t.Cleanup(func() { mustOK(t, hold.Release()) })
	before := resources.Status().CommittedCacheBytes
	prepare := func() *rangePublishCompanions {
		t.Helper()
		c, err := a.prepareRangeCompanions(ctx, backend, &record, template)
		mustOK(t, err)
		return c
	}
	var fs unix.Statfs_t
	mustOK(t, unix.Statfs(a.cfg.StateDir, &fs))
	block := max(int64(checkpointstore.SparsePageSize), int64(fs.Bsize), int64(fs.Frsize))
	round := func(n int64) int64 { return ((n-1)/block + 1) * block }
	chunks, err := rangeChunkFileBound(memBytes)
	mustOK(t, err)
	common := 2*block + round(memBytes) + round(chunks)
	checkQuota := func(child, parent int64) {
		t.Helper()
		if got, want := resources.Status().CommittedCacheBytes-before, common+round(child)+round(parent); got != want {
			t.Fatalf("range scratch charged %d bytes, want %d", got, want)
		}
	}
	func() {
		c := prepare()
		defer c.close()
		if c.ref.BaseMetaArchive.Bytes <= 64<<20 {
			t.Fatal("fixture did not require a larger base reservation than the diff")
		}
		checkQuota(64<<20, base.Bytes+base.Bytes/4+(16<<20))
		record.Captured.Spec.RangeRestore = &c.ref
	}()
	func() {
		c := prepare()
		defer c.close()
		frozen := record.Captured.Spec.RangeRestore
		if !frozen.Equal(&c.ref) {
			t.Fatal("retry regenerated different companion refs")
		}
		checkQuota(frozen.MetaArchive.Bytes, frozen.BaseMetaArchive.Bytes)
	}()
	if got := resources.Status().CommittedCacheBytes; got != before {
		t.Fatalf("range scratch remained charged after closing: %d != %d", got, before)
	}
}

func TestLegacyDeliveryMissingArchive(t *testing.T) {
	for _, mode := range []string{"committed", "conflict", "missing", "unavailable", "parent-retired", "committed-before-parent-retired", "retired"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			store := checkpointS3(t)
			h, model := checkpointHarness(t, store, "source-node")
			a := h.agent
			i, err := h.client.Create(ctx, h.request())
			mustOK(t, err)
			backend := &incrementalCheckpointModel{checkpointModel: model}
			if strings.Contains(mode, "parent-retired") {
				base, err := h.client.Capture(ctx, i.ID, "base")
				mustOK(t, err)
				backend.baseID = base.ID
				if out := a.publishCheckpoint(ctx, command{Operation: "checkpointPublish", Key: "publish:base", ID: base.ID}, backend); out.Checkpoint == nil {
					t.Fatalf("base publication: %+v", out)
				}
			}
			snap, err := h.client.Capture(ctx, i.ID, "child")
			mustOK(t, err)
			q := command{Operation: "checkpointPublish", ID: snap.ID, Key: "publish:legacy"}
			store.mu.Lock()
			store.beforeServe = func(w http.ResponseWriter, r *http.Request, key string) bool {
				if r.Method == http.MethodPut && strings.Contains(key, "/manifests/") {
					denyRangePublishRequest(w)
					return true
				}
				return false
			}
			store.mu.Unlock()
			if out := a.publishCheckpoint(ctx, q, backend); !out.Pending {
				t.Fatalf("failed to stage delivery: %+v", out)
			}
			store.mu.Lock()
			store.beforeServe = nil
			store.mu.Unlock()
			pub := remoteSuspensionPublication(t, h, q.Key)
			var committed checkpointstore.Receipt
			switch mode {
			case "committed", "retired", "conflict", "unavailable":
				if mode == "conflict" {
					mustOK(t, os.WriteFile(pub.ArchivePath, []byte("different delivery"), 0600))
				}
				committed, err = a.checkpoints.Publish(ctx, pub.ID, pub.ArchivePath, pub.Captured.Spec)
				mustOK(t, err)
				if mode == "retired" {
					_, err = a.checkpoints.Delete(ctx, pub.ID)
					mustOK(t, err)
				}
			case "parent-retired", "committed-before-parent-retired":
				if pub.Parent == nil {
					t.Fatal("expected an incremental publication")
				}
				if mode == "committed-before-parent-retired" {
					committed, err = a.checkpoints.PublishIncremental(ctx, pub.ID, pub.ArchivePath, pub.Captured.Spec, *pub.Parent)
					mustOK(t, err)
				}
				_, err = a.checkpoints.Delete(ctx, pub.Parent.CheckpointID)
				mustOK(t, err)
			}
			a.cleanupExportStaging(pub)
			if _, err := os.Lstat(pub.ArchivePath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("legacy archive still present: %v", err)
			}
			if mode == "unavailable" {
				store.mu.Lock()
				store.beforeServe = func(w http.ResponseWriter, _ *http.Request, _ string) bool {
					denyRangePublishRequest(w)
					return true
				}
				store.mu.Unlock()
			}
			out := a.publishCheckpoint(ctx, q, backend)
			var phase string
			err = a.journal.db.QueryRow("SELECT phase FROM checkpoint_publications WHERE key=?", q.Key).Scan(&phase)
			switch mode {
			case "committed", "committed-before-parent-retired":
				if err != nil || phase != "done" || out.Checkpoint == nil || *out.Checkpoint != committed {
					t.Fatalf("did not recover exact receipt: phase=%q err=%v out=%+v", phase, err, out)
				}
			case "missing", "unavailable":
				if err != nil || phase != "delivery" || !out.Pending {
					t.Fatalf("lost ambiguous delivery: phase=%q err=%v out=%+v", phase, err, out)
				}
			default:
				if !errors.Is(err, sql.ErrNoRows) || out.Pending || out.Code != "checkpoint_conflict" {
					t.Fatalf("terminal delivery survived: phase=%q err=%v out=%+v", phase, err, out)
				}
			}
		})
	}
}

func TestCheckpointPublicationRetiresTerminalFailuresButPreservesPendingDelivery(t *testing.T) {
	ctx := t.Context()
	store := checkpointS3(t)
	h, backend := checkpointHarness(t, store, "source-node")
	i, err := h.client.Create(ctx, h.request())
	mustOK(t, err)
	snap, err := h.client.Capture(ctx, i.ID, "retirement-capture")
	mustOK(t, err)
	a := h.agent
	q := command{Operation: "checkpointPublish", ID: snap.ID, Key: "publish:terminal-export"}
	path := func(key string) string {
		return filepath.Join(a.cfg.StateDir, "checkpoint-exports", digestPayload([]byte(key)), "archive.fc")
	}
	assertRetired := func(q command) {
		t.Helper()
		var phase string
		if err := a.journal.db.QueryRow("SELECT phase FROM checkpoint_publications WHERE key=?", q.Key).Scan(&phase); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("terminal %s still owns publication authority: phase=%s err=%v", q.Key, phase, err)
		}
		if _, err := os.Lstat(filepath.Dir(path(q.Key))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("terminal %s still owns staging: %v", q.Key, err)
		}
	}
	empty := &oversizedExportBackend{checkpointBackend: backend}
	// Make the first terminal retirement fail before the journal can commit.
	// Its input must remain available for the next attempt to settle it.
	_, err = a.journal.db.Exec(`CREATE TRIGGER reject_publication_delete BEFORE DELETE ON checkpoint_publications BEGIN SELECT RAISE(ABORT, 'injected delete failure'); END`)
	mustOK(t, err)
	if resp := a.publishCheckpoint(ctx, q, empty); !resp.Pending {
		t.Fatalf("unsettled export refusal was reported terminal: %+v", resp)
	}
	_, err = os.Stat(path(q.Key))
	mustOK(t, err)
	_, err = a.journal.db.Exec("DROP TRIGGER reject_publication_delete")
	mustOK(t, err)
	if resp := a.publishCheckpoint(ctx, q, empty); resp.Pending || resp.Code != "checkpoint_too_large" {
		t.Fatalf("terminal export refusal: %+v", resp)
	}
	assertRetired(q)

	q.Key = "publish:terminal-delivery"
	store.mu.Lock()
	store.beforeServe = func(w http.ResponseWriter, r *http.Request, key string) bool {
		if r.Method == http.MethodPut && strings.Contains(key, "/manifests/") {
			denyRangePublishRequest(w)
			return true
		}
		return false
	}
	store.mu.Unlock()
	if resp := a.publishCheckpoint(ctx, q, backend); !resp.Pending {
		t.Fatalf("unconfirmed delivery was reported terminal: %+v", resp)
	}
	pub := remoteSuspensionPublication(t, h, q.Key)
	var phase string
	mustOK(t, a.journal.db.QueryRow("SELECT phase FROM checkpoint_publications WHERE key=?", q.Key).Scan(&phase))
	if phase != "delivery" {
		t.Fatalf("pending publication phase=%s, want delivery", phase)
	}
	_, err = hashCheckpointFile(ctx, pub.ArchivePath, &pub.Archive)
	mustOK(t, err)
	mustOK(t, h.client.RemoveSnapshot(ctx, snap.ID))
	mustOK(t, h.client.Remove(ctx, i.ID))
	proof, err := ProveQuiescent(ctx, h.client)
	mustOK(t, err)
	if proof.Quiescent {
		t.Fatal("pending delivery lost quiescence custody")
	}

	store.mu.Lock()
	store.beforeServe = nil
	store.mu.Unlock()
	foreign := filepath.Join(t.TempDir(), "different.fc")
	mustOK(t, os.WriteFile(foreign, []byte("a different archive"), 0600))
	_, err = a.checkpoints.Publish(ctx, pub.ID, foreign, pub.Captured.Spec)
	mustOK(t, err)
	if resp := a.publishCheckpoint(ctx, q, backend); resp.Pending || resp.Code != "checkpoint_conflict" {
		t.Fatalf("terminal delivery refusal: %+v", resp)
	}
	assertRetired(q)
	proof, err = ProveQuiescent(ctx, h.client)
	mustOK(t, err)
	if !proof.Quiescent {
		t.Fatal("terminal refusal still blocks quiescence")
	}
}
