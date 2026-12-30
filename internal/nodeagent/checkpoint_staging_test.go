package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestStartupSweepsOnlyCheckpointScratchAndProjectedArchives(t *testing.T) {
	ctx := t.Context()
	a, engine, resources, _ := openDiskCheckpointTestAgent(t, t.TempDir(), 64<<10)
	cfg := a.cfg
	reserve := func(key string) {
		t.Helper()
		claim, err := resources.ReserveCache(ctx, key, worker.DiskCacheStaging, cfg.Worker.Home, 4096, 3)
		mustOK(t, err)
		mustOK(t, claim.MarkUnknown("crash"))
	}
	plant := func(path string) {
		t.Helper()
		mustOK(t, os.MkdirAll(filepath.Dir(path), 0700))
		mustOK(t, os.WriteFile(path, []byte("retained"), 0600))
	}
	volume := filepath.Join(cfg.StateDir, volumeStageDirectory, "live", "working.ext4")
	plant(volume)
	reserve("staging-volumes:live")
	reserve("staging-download:local")
	remoteID := strings.Repeat("p", 101)
	reserve("staging-remote-download:" + remoteID)
	reserve("staging-template-base:template-unrelated-to-random-suffix")
	reserve("staging-export:reserved-before-mkdir")
	downloads := filepath.Join(cfg.StateDir, "checkpoint-downloads")
	exports := filepath.Join(cfg.StateDir, "checkpoint-exports")
	local := filepath.Join(downloads, "dl-local")
	remote := filepath.Join(downloads, "dl-remote-"+remoteID)
	base := filepath.Join(exports, "tpl-base-13579")
	rangeDownload := filepath.Join(exports, "range-scratch-12345")
	blockedRange := filepath.Join(exports, "range-scratch-54321")
	missingRange := "range-scratch-112358"
	unrelatedExport := filepath.Join(exports, "range-scratch-unrelated", "file")
	reserve(templateBasePrefix + filepath.Base(base))
	reserve(rangeScratchPrefix + filepath.Base(rangeDownload))
	reserve(rangeScratchPrefix + filepath.Base(blockedRange))
	reserve(rangeScratchPrefix + missingRange)
	plant(filepath.Join(local, "checkpoint-1753", "archive.bin"))
	plant(filepath.Join(remote, "checkpoint-2468", "base.bin"))
	plant(filepath.Join(base, "archive.fc"))
	plant(filepath.Join(rangeDownload, "checkpoint-2468", "archive.bin"))
	plant(unrelatedExport)
	mustOK(t, os.Symlink(filepath.Dir(unrelatedExport), blockedRange))
	foreign := filepath.Join(downloads, "unrelated", "file")
	plant(foreign)
	reserve("staging-download:redirected")
	mustOK(t, os.Symlink(filepath.Dir(foreign), filepath.Join(downloads, "dl-redirected")))
	publication := func(phase string) (command, checkpointPublication) {
		q := command{Operation: "checkpointPublish", Key: "publish:" + phase, ID: "p-" + phase}
		id := "c" + digestPayload([]byte(cfg.ID+"\x00"+a.Incarnation()+"\x00"+q.Key))
		dir := filepath.Join(exports, digestPayload([]byte(q.Key)))
		rec := checkpointPublication{ID: id, SnapshotID: q.ID, Owner: a.owner(1), ArchivePath: filepath.Join(dir, "archive.fc")}
		rec.Captured.Spec = checkpointstore.ForkSpec{
			SourceID: "sb-source", Origin: rec.Owner, AccessToken: strings.Repeat("b", 32),
			StorageMode: "none", TemplateID: cfg.TemplateID,
			Runtime: checkpointstore.RuntimeIdentity{
				Architecture: "x86_64", Format: "firecracker.checkpoint/2",
				EngineSHA256: strings.Repeat("1", 64), FirmwareSHA256: strings.Repeat("2", 64), EnvdSHA256: strings.Repeat("3", 64),
				CPUCount: 1, MemoryMB: 512, DiskSizeMB: 1024, RAMBytes: 512 << 20,
			},
		}
		if phase == "done" {
			rec.Receipt = checkpointstore.Receipt{Version: 1, ID: rec.ID, ManifestSHA256: strings.Repeat("a", 64)}
		}
		raw, err := json.Marshal(rec)
		mustOK(t, err)
		_, err = a.journal.db.Exec("INSERT INTO checkpoint_publications VALUES(?,?,?,?)", q.Key, digest(q), phase, raw)
		mustOK(t, err)
		reserve("staging-export:" + id)
		plant(rec.ArchivePath)
		plant(filepath.Join(dir, ".fc-export-123", "snapshot.mem"))
		return q, rec
	}
	_, done := publication("done")
	q, pending := publication("delivery")
	pendingDir := filepath.Dir(pending.ArchivePath)
	legacyRange := filepath.Join(pendingDir, "checkpoint-"+strings.Repeat("1a", 16))
	legacySymlink := filepath.Join(pendingDir, "checkpoint-"+strings.Repeat("2b", 16))
	legacyUnrelated := filepath.Join(pendingDir, "checkpoint-"+strings.Repeat("3C", 16))
	plant(filepath.Join(legacyRange, "archive.bin"))
	plant(filepath.Join(legacyUnrelated, "file"))
	mustOK(t, os.Symlink(legacyUnrelated, legacySymlink))
	mustOK(t, a.Close())
	service, err := NewLocal(cfg, engine, resources)
	mustOK(t, err)
	defer service.Close()
	a = service.(*Agent)
	for _, absent := range []string{local, remote, base, rangeDownload, legacyRange, filepath.Dir(done.ArchivePath), filepath.Join(pendingDir, ".fc-export-123")} {
		if _, err := os.Lstat(absent); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("orphan still present: %s: %v", absent, err)
		}
	}
	for _, retained := range []string{foreign, volume, pending.ArchivePath, unrelatedExport, filepath.Join(legacySymlink, "file")} {
		if body, err := os.ReadFile(retained); err != nil || string(body) != "retained" {
			t.Fatalf("lost custody of %s: %v", retained, err)
		}
	}
	keys, err := resources.ListCacheKeys(cfg.Worker.Home, "staging-")
	mustOK(t, err)
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"staging-download:redirected", "staging-export:" + pending.ID, rangeScratchPrefix + filepath.Base(blockedRange), "staging-volumes:live"}) {
		t.Fatalf("wrong charges after restart: %v", keys)
	}
	mustOK(t, os.Remove(legacySymlink))
	mustOK(t, os.Remove(filepath.Join(legacyUnrelated, "file")))
	mustOK(t, os.Remove(legacyUnrelated))
	// Projection failure must retain the archive even after a known commit.
	pending.Receipt = checkpointstore.Receipt{Version: 1, ID: pending.ID, ManifestSHA256: strings.Repeat("b", 64)}
	plant(filepath.Join(filepath.Dir(pending.ArchivePath), ".fc-export-456", "rootfs.ext4"))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	a.projectCheckpointReceipt(cancelled, q, pending)
	_, err = os.Lstat(pending.ArchivePath)
	mustOK(t, err)
	a.projectCheckpointReceipt(ctx, q, pending)
	if _, err := os.Lstat(filepath.Dir(pending.ArchivePath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("projected archive or scratch retained: %v", err)
	}
	keys, err = resources.ListCacheKeys(cfg.Worker.Home, "staging-export:")
	mustOK(t, err)
	if len(keys) != 0 {
		t.Fatalf("projected archive still charged: %v", keys)
	}
}

func TestCheckpointSweepRetainsSuspensionBackings(t *testing.T) {
	a := &Agent{journal: newCacheJournal(t)}
	r := backingAuthorityFixture(t)
	_, err := a.journal.db.Exec("INSERT INTO authority VALUES('suspension:original',?)", fixtureJSON(t, r))
	mustOK(t, err)
	for _, id := range []string{r.Backings[0].SnapshotID, r.Backings[1].SnapshotID, "orphan"} {
		active, err := a.checkpointImportActive(t.Context(), id)
		mustOK(t, err)
		if active != (id != "orphan") {
			t.Fatalf("snapshot %q active=%t", id, active)
		}
	}
}

func TestRebootRetiresInterruptedRemoteDownload(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, e *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
		ctx := t.Context()
		i, err := s.Create(ctx, h.request())
		mustOK(t, err)
		_, err = s.(SuspensionService).Suspend(ctx, i.ID, "remote", "freeze")
		mustOK(t, err)
		store.mu.Lock()
		store.withholdLookup = true
		store.mu.Unlock()
		_, err = s.(SuspensionService).Resume(ctx, i.ID, "download")
		requirePending(t, err)
		r, err := h.agent.suspension(i.ID)
		mustOK(t, err)
		_, phase, err := h.agent.journal.instance(i.ID)
		mustOK(t, err)
		if phase != "suspension-pending" || r.Stage != "remote-materialize-intent" {
			t.Fatalf("wrong crash boundary: %s/%s", phase, r.Stage)
		}
		h.stop()
		store.mu.Lock()
		store.withholdLookup = false
		store.mu.Unlock()
		dir := filepath.Join(h.cfg.StateDir, "checkpoint-downloads", "dl-remote-"+r.SnapshotID)
		mustOK(t, os.MkdirAll(dir, 0700))
		mustOK(t, os.WriteFile(filepath.Join(dir, "archive.partial"), []byte("partial"), 0600))
		h.cfg.BootIDReader = func() (string, error) { return "abcdef01-1234-4123-8123-123456789abc", nil }
		startRemoteSuspensionHarness(t, h, e, local)
		_, phase, err = h.agent.journal.instance(i.ID)
		mustOK(t, err)
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) || phase != "removed" || e.model.importAttempts != 0 {
			t.Fatalf("reboot did not settle scratch and retire without replay: dir=%v phase=%s imports=%d", err, phase, e.model.importAttempts)
		}
	})
}

type settlingCheckpointModel struct{ *checkpointModel }

func (e settlingCheckpointModel) SettleCheckpointImportStaging(ctx context.Context, id string, fence worker.CheckpointImportFence, graph worker.CheckpointGraph) error {
	e.graphMu.Lock()
	defer e.graphMu.Unlock()
	if id != fence.ArtifactID || len(graph.Members) == 0 || e.publisherRunning {
		return errors.New("unproven staging")
	}
	e.stagingPresent = false
	return ctx.Err()
}

func TestCheckpointCleanupRequiresEffectAndIsolatesDownloads(t *testing.T) {
	h, model, _, record, _ := checkpointCleanupFixture(t, "empty-effect")
	ctx := t.Context()
	backend := settlingCheckpointModel{model}
	parent := filepath.Join(h.cfg.StateDir, "checkpoint-downloads")
	for _, name := range []string{"dl-other", "dl-remote-" + record.ID} {
		mustOK(t, os.MkdirAll(filepath.Join(parent, name), 0700))
	}
	model.graphMu.Lock()
	model.stagingPresent = true
	model.graphMu.Unlock()
	checkRetained := func() {
		model.graphMu.Lock()
		defer model.graphMu.Unlock()
		if !model.stagingPresent {
			t.Fatal("non-effectful or read-only cleanup mutated staging")
		}
	}
	for _, tc := range []struct {
		phase  string
		mutate bool
	}{{"accepted", true}, {"effect", false}} {
		if h.agent.proveCheckpointImportCleanup(ctx, backend, record, tc.phase, tc.mutate) == nil {
			t.Fatal("unproven staging accepted")
		}
		checkRetained()
	}
	volumesOnly := record
	volumesOnly.RestoreRequest.RestoreFidelity = checkpointstore.FidelityVolumesOnly
	if h.agent.proveCheckpointImportCleanup(ctx, backend, volumesOnly, "verified", true) == nil {
		t.Fatal("volumes-only cleanup skipped absence proof")
	}
	checkRetained()
	legacy := record
	legacy.Fence = worker.CheckpointImportFence{}
	if h.agent.proveCheckpointImportCleanup(ctx, backend, legacy, "effect", true) == nil {
		t.Fatal("unfenced effect was settled")
	}
	checkRetained()
	own := filepath.Join(parent, "dl-"+record.ID)
	mustOK(t, os.Symlink("missing", own))
	if h.agent.proveCheckpointImportCleanup(ctx, backend, record, "effect", true) == nil {
		t.Fatal("dangling download link proved absent")
	}
	checkRetained()
	mustOK(t, os.Remove(own))
	mustOK(t, os.Chmod(parent, 0755))
	if h.agent.proveDownloadAbsent(ctx, filepath.Base(own)) == nil {
		t.Fatal("non-private download parent accepted")
	}
	mustOK(t, os.Chmod(parent, 0700))
	mustOK(t, h.agent.proveCheckpointImportCleanup(ctx, backend, record, "effect", true))
	for _, name := range []string{"dl-other", "dl-remote-" + record.ID} {
		_, err := os.Stat(filepath.Join(parent, name))
		mustOK(t, err)
	}
}

type settlingRemoteEngine struct{ *remoteLifecycleEdgeEngine }

func (e *settlingRemoteEngine) SettleCheckpointImportStaging(ctx context.Context, id string, fence worker.CheckpointImportFence, graph worker.CheckpointGraph) error {
	return (settlingCheckpointModel{e.model}).SettleCheckpointImportStaging(ctx, id, fence, graph)
}

func TestRemoteImportStagingMutatesOnlyDuringExplicitRetirement(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, _ *remoteSuspensionStore, service Service, local bool) {
		ctx := t.Context()
		h.stop()
		e := &settlingRemoteEngine{newRemoteLifecycleEdgeEngine(base)}
		service = startRemoteSuspensionHarness(t, h, e, local)
		original, err := service.Create(ctx, h.request())
		mustOK(t, err)
		_, err = service.(SuspensionService).Suspend(ctx, original.ID, "remote", "stage-freeze")
		mustOK(t, err)
		e.mu.Lock()
		e.cleanRestoreOnce = true
		e.mu.Unlock()
		_, err = service.(SuspensionService).Resume(ctx, original.ID, "stage-restore")
		var failed *Error
		if !errors.As(err, &failed) || !failed.Cleaned {
			t.Fatalf("missing confirmed restore failure: %v", err)
		}
		i, _, err := h.agent.journal.instance(original.ID)
		mustOK(t, err)
		r, err := h.agent.suspension(i.ID)
		mustOK(t, err)
		e.model.graphMu.Lock()
		e.model.stagingPresent = true
		e.model.graphMu.Unlock()
		if h.agent.retireRemoteLocalSource(ctx, i, &r, false) == nil {
			t.Fatal("read-only recovery retired unsettled import")
		}
		parent := filepath.Join(h.cfg.StateDir, "checkpoint-downloads")
		own := filepath.Join(parent, "dl-remote-"+r.SnapshotID)
		sibling := filepath.Join(parent, "dl-"+r.SnapshotID)
		mustOK(t, os.MkdirAll(own, 0700))
		mustOK(t, os.MkdirAll(sibling, 0700))
		if h.agent.retireRemoteLocalSource(ctx, i, &r, true) == nil {
			t.Fatal("retired import with an active download")
		}
		e.model.graphMu.Lock()
		retained := e.model.stagingPresent
		e.model.graphMu.Unlock()
		if !retained {
			t.Fatal("read-only recovery or active download allowed settlement")
		}
		mustOK(t, os.Remove(own))
		mustOK(t, h.agent.retireRemoteLocalSource(ctx, i, &r, true))
		mustOK(t, e.ProveCheckpointGraphAbsent(ctx, r.SnapshotID))
		_, err = os.Stat(sibling)
		mustOK(t, err)
	})
}
