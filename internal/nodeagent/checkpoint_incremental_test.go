package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/worker"
)

// The native model stores its state as a single member. Use the real archive
// codecs so a missing, swapped or standalone file cannot pass a diff import.
type incrementalCheckpointModel struct {
	*checkpointModel
	baseID        string
	loseExportACK bool
}

func (e *incrementalCheckpointModel) DiffBaseSnapshotID(_ context.Context, s core.Snapshot, _ worker.CheckpointCapture) (string, bool, error) {
	return e.baseID, e.baseID != "" && e.baseID != s.ID, nil
}

func (e *incrementalCheckpointModel) ExportCheckpoint(ctx context.Context, s core.Snapshot, capture worker.CheckpointCapture, path string) error {
	return e.writeArchive(ctx, s, capture, path, false)
}

func (e *incrementalCheckpointModel) ExportDiffCheckpoint(ctx context.Context, s core.Snapshot, capture worker.CheckpointCapture, path string) error {
	return e.writeArchive(ctx, s, capture, path, true)
}

func (e *incrementalCheckpointModel) writeArchive(ctx context.Context, s core.Snapshot, capture worker.CheckpointCapture, path string, diff bool) error {
	e.graphMu.Lock()
	archive := e.archives[s.EngineRef]
	e.exports++
	e.graphMu.Unlock()
	head, ok := archive.Graph.Head()
	if !ok || archive.Evidence != capture {
		return errors.New("missing captured head")
	}
	// As in Firecracker, coalescing publishes one complete head.
	head.ParentID = ""
	archive.Graph.Members = []worker.CheckpointMember{head}
	graph, err := json.Marshal(archive.Graph)
	if err != nil {
		return err
	}
	state, err := json.Marshal(archive)
	if err != nil {
		return err
	}
	if err = checkpointtest.WriteArchive(ctx, path, graph, state, diff); err != nil {
		return err
	}
	if e.loseExportACK {
		return errors.New("export acknowledgement lost after archive install")
	}
	return nil
}

func (e *incrementalCheckpointModel) PrepareCheckpointArchive(ctx context.Context, file *os.File, _ string, capture worker.CheckpointCapture, _ int64) error {
	reader, err := checkpointstore.NewArchiveReader(file)
	if err != nil {
		return err
	}
	defer reader.Close()
	graph, err := e.InspectCheckpointArchive(ctx, reader, capture.Runtime)
	head, ok := graph.Head()
	if err != nil || !ok || head.ID != capture.NativeID || head.Digest != capture.NativeDigest {
		return errors.New("archive head differs from the capture")
	}
	return nil
}

func (e *incrementalCheckpointModel) InspectCheckpointArchive(ctx context.Context, reader checkpointstore.ArchiveReader, runtime checkpointstore.RuntimeIdentity) (worker.CheckpointGraph, error) {
	var graph worker.CheckpointGraph
	_, descriptor, _, err := checkpointstore.ReadArchiveEnvelope(ctx, reader)
	if err != nil || e.CheckpointCompatible(runtime) != nil || json.Unmarshal(descriptor, &graph) != nil {
		return graph, errors.New("invalid model descriptor")
	}
	return graph, nil
}

func (e *incrementalCheckpointModel) ImportIncrementalCheckpoint(ctx context.Context, baseFile, diffFile *os.File, id string, graph worker.CheckpointGraph, fence worker.CheckpointImportFence) error {
	base, err := checkpointstore.NewArchiveReader(baseFile)
	if err != nil {
		return err
	}
	defer base.Close()
	return e.importCoalescedCheckpoint(ctx, base, "", diffFile, id, graph, fence)
}

func (e *incrementalCheckpointModel) importCoalescedCheckpoint(ctx context.Context, base checkpointstore.ArchiveReader, baseDir string, diffFile *os.File, id string, graph worker.CheckpointGraph, fence worker.CheckpointImportFence) error {
	diff, err := checkpointstore.NewArchiveReader(diffFile)
	if err != nil {
		return err
	}
	defer diff.Close()
	dir, err := os.MkdirTemp(e.cfg.Home, "coalesce-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	opts := checkpointstore.CoalesceOptions{ExpectedMembers: []string{"state"}}
	if baseDir != "" {
		_, err = checkpointstore.CoalesceFromBaseDir(ctx, baseDir, diff, dir, opts)
	} else {
		_, err = checkpointstore.CoalesceArchivesToDir(ctx, base, diff, dir, opts)
	}
	if err != nil {
		return err
	}
	state, err := os.Open(filepath.Join(dir, "state"))
	if err != nil {
		return err
	}
	defer state.Close()
	return e.checkpointModel.ImportCheckpoint(ctx, state, id, graph, fence)
}

func TestCheckpointIncrementalPublicationRetriesAndRestore(t *testing.T) {
	ctx := t.Context()
	target, receiver, disk, store := openDiskCheckpointTestAgent(t, t.TempDir(), 1<<20)
	pool, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { pool.Close() })
	h := newHarnessConfig(t, pool, 12000, 12015)
	h.cfg.CheckpointStore, h.cfg.TemplateID = &store.config, target.cfg.TemplateID
	h.cfg.Worker.MemoryMB, h.cfg.Worker.DiskSizeMB = target.cfg.Worker.MemoryMB, target.cfg.Worker.DiskSizeMB
	h.engine.cfg = h.cfg.Worker
	producer := &incrementalCheckpointModel{checkpointModel: newCheckpointModel(h.engine)}
	source, err := NewLocal(h.cfg, producer, pool)
	mustOK(t, err)
	h.agent = source.(*Agent)
	req := h.request()
	req.StorageMode, req.StorageBindingID = "none", ""
	original, err := source.Create(ctx, req)
	mustOK(t, err)
	base, err := source.Capture(ctx, original.ID, "base")
	mustOK(t, err)
	child, err := source.Capture(ctx, original.ID, "diff")
	mustOK(t, err)
	producer.baseID = base.ID
	checkFallback := func(op string) {
		t.Helper()
		receipt, err := source.PublishCheckpoint(ctx, child.ID, op)
		mustOK(t, err)
		d, err := target.CheckpointInfo(ctx, receipt)
		mustOK(t, err)
		if receipt.Version != 1 || d.Version != 1 || d.ParentCheckpointID != "" || d.BaseArchiveBytes != 0 {
			t.Fatalf("%s: not standalone: %+v", op, d)
		}
	}
	checkFallback("unpublished-base")
	full, err := source.PublishCheckpoint(ctx, base.ID, "full")
	mustOK(t, err)
	fullDesc, err := target.CheckpointInfo(ctx, full)
	mustOK(t, err)
	producer.loseExportACK = true
	_, err = source.PublishCheckpoint(ctx, child.ID, "incremental")
	requirePending(t, err)
	producer.loseExportACK = false
	producer.baseID = "" // a retry cannot reselect the archive format
	store.mu.Lock()
	store.failManifest = true
	store.mu.Unlock()
	_, err = source.PublishCheckpoint(ctx, child.ID, "incremental")
	requirePending(t, err)
	store.mu.Lock()
	store.failManifest = false
	store.mu.Unlock()
	receipt, err := source.PublishCheckpoint(ctx, child.ID, "incremental")
	mustOK(t, err)
	d, err := target.CheckpointInfo(ctx, receipt)
	mustOK(t, err)
	if receipt.Version != 2 || d.Version != 2 || d.ParentCheckpointID != full.ID || d.BaseArchiveSHA256 != fullDesc.ArchiveSHA256 || d.BaseArchiveBytes != fullDesc.ArchiveBytes || producer.exports != 3 {
		t.Fatalf("retry lost diff identity or re-exported: %+v, exports=%d", d, producer.exports)
	}
	replayed, err := source.PublishCheckpoint(ctx, child.ID, "incremental")
	mustOK(t, err)
	if replayed != receipt {
		t.Fatal("completed publication changed its receipt")
	}
	_, err = target.checkpoints.Delete(ctx, full.ID)
	mustOK(t, err)
	producer.baseID = base.ID
	checkFallback("tombstoned-base")
	h.stop()

	id, err := target.newID(false)
	mustOK(t, err)
	request := &CreateRequest{ID: id, OperationID: "restore-diff", TemplateID: target.cfg.TemplateID, StorageMode: "none", TimeoutSeconds: 60}
	q := command{Operation: "checkpointRestore", Key: "checkpointRestore:" + request.OperationID, Create: request, Checkpoint: &receipt}
	backend := &incrementalCheckpointModel{checkpointModel: receiver}
	legacy := struct{ checkpointBackend }{backend}
	if out := target.restoreCheckpointOperation(ctx, q, legacy); out.Code != "checkpoint_incompatible" || receiver.importAttempts != 0 {
		t.Fatalf("unsupported diff import crossed the native fence: %s", out.Code)
	}
	receiver.importFence = func(string) error {
		if disk.Status().CommittedCacheBytes != d.ArchiveBytes+d.BaseArchiveBytes {
			return errors.New("download did not reserve both archives")
		}
		return nil
	}
	out := target.restoreCheckpoint(ctx, q, backend)
	if out.Pending || out.Code != "" || out.Instance == nil || out.Instance.ID != id || out.Instance.AccessToken == original.AccessToken || receiver.imports != 1 || receiver.restores != 1 {
		t.Fatalf("incremental restore: pending=%v code=%s imports=%d restores=%d", out.Pending, out.Code, receiver.imports, receiver.restores)
	}
	if disk.Status().CommittedCacheBytes != 0 {
		t.Fatal("incremental restore leaked its staging charge")
	}
	mustOK(t, target.Remove(ctx, id))
}

func TestRemoteSuspensionIncrementalCommitRecoveryAndResume(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, store *remoteSuspensionStore, s Service, local bool) {
		ctx := t.Context()
		original, err := s.Create(ctx, h.request())
		mustOK(t, err)
		snapshot, err := s.Capture(ctx, original.ID, "base")
		mustOK(t, err)
		h.stop()
		inc := &incrementalCheckpointModel{checkpointModel: base.model, baseID: snapshot.ID}
		base.checkpointBackend = inc
		engine := struct {
			*remoteSuspensionEngine
			incrementalExportBackend
			incrementalImportBackend
		}{base, inc, inc}
		s = startRemoteSuspensionHarness(t, h, engine, local)
		full, err := s.PublishCheckpoint(ctx, snapshot.ID, "base")
		mustOK(t, err)
		store.mu.Lock()
		store.loseCommitACK = true
		store.mu.Unlock()
		_, err = s.(SuspensionService).Suspend(ctx, original.ID, "remote", "diff")
		requirePending(t, err)
		objects, writes := remoteSuspensionObjects(store), store.writes()
		store.mu.Lock()
		store.withholdLookup = false
		store.mu.Unlock()
		suspended, err := s.(SuspensionService).Suspend(ctx, original.ID, "remote", "diff")
		mustOK(t, err)
		sameSuspensionIdentity(t, original, suspended, "remote-hibernated")
		r, err := h.agent.suspension(original.ID)
		mustOK(t, err)
		if r.Remote == nil || r.Remote.Receipt.Version != 2 || !r.Remote.LocalRetired || inc.exports != 2 {
			t.Fatal("uncertain commit did not resolve to the original incremental checkpoint")
		}
		requireRemoteArchivesRetained(t, store, objects, writes)
		mustOK(t, s.RemoveSnapshot(ctx, snapshot.ID))
		deleted, err := h.agent.checkpoints.Delete(ctx, full.ID)
		mustOK(t, err)
		report, err := h.agent.checkpoints.RunGC(ctx, checkpointstore.GCOptions{Now: func() time.Time { return deleted.DeletedAt.Add(25 * time.Hour) }})
		mustOK(t, err)
		if report.DeletedManifests != 1 || report.PinnedManifests != 1 || report.DeletedArchives != 0 {
			t.Fatalf("GC failed to retain the pinned child's full base: %+v", report)
		}
		running, err := s.(SuspensionService).Resume(ctx, original.ID, "resume")
		mustOK(t, err)
		sameSuspensionIdentity(t, original, running, "running")
		requireRemoteSuspensionBacking(t, h, base, s, original, r)
		mustOK(t, s.Remove(ctx, original.ID))
	})
}

type templateIncrementalCheckpointModel struct {
	*incrementalCheckpointModel
	templateID, baseDir                       string
	baseExports, localImports, archiveImports atomic.Int32
}

func (e *templateIncrementalCheckpointModel) LocalIncrementalBaseDir(_ context.Context, baseID, templateID string, runtime checkpointstore.RuntimeIdentity) (string, bool) {
	if baseID != e.baseID || templateID != e.templateID || e.CheckpointCompatible(runtime) != nil {
		return "", false
	}
	info, err := os.Stat(e.baseDir)
	if err != nil || !info.IsDir() {
		return "", false
	}
	return e.baseDir, true
}

func (e *templateIncrementalCheckpointModel) ExportTemplateBaseCheckpoint(ctx context.Context, baseID, templateID string, runtime checkpointstore.RuntimeIdentity, destination string) error {
	e.baseExports.Add(1)
	dir, ok := e.LocalIncrementalBaseDir(ctx, baseID, templateID, runtime)
	if !ok {
		return errors.New("model template base unavailable")
	}
	head := worker.CheckpointMember{ID: "snap_" + baseID[len("template-"):len("template-")+32], Digest: "sha256:" + digestPayload([]byte(baseID)), Name: "capture", Scope: "full"}
	descriptor, err := json.Marshal(worker.CheckpointGraph{HeadID: head.ID, CapturedAt: time.Unix(1, 0).UTC(), Members: []worker.CheckpointMember{head}})
	if err != nil {
		return err
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = checkpointstore.WriteFullArchive(ctx, out, descriptor, []checkpointstore.ArchiveSourceMember{{Name: "state", Path: filepath.Join(dir, "state")}})
	return errors.Join(err, out.Close())
}

func (e *templateIncrementalCheckpointModel) ImportIncrementalCheckpointFromBaseDir(ctx context.Context, baseDir string, diff *os.File, id string, graph worker.CheckpointGraph, fence worker.CheckpointImportFence) error {
	e.localImports.Add(1)
	if baseDir != e.baseDir {
		return errors.New("wrong model template base")
	}
	return e.importCoalescedCheckpoint(ctx, nil, baseDir, diff, id, graph, fence)
}

func (e *templateIncrementalCheckpointModel) ImportIncrementalCheckpoint(ctx context.Context, base, diff *os.File, id string, graph worker.CheckpointGraph, fence worker.CheckpointImportFence) error {
	e.archiveImports.Add(1)
	return e.incrementalCheckpointModel.ImportIncrementalCheckpoint(ctx, base, diff, id, graph, fence)
}

func TestRemoteSuspensionTemplateBaseAutoPublishAndLocalCoalesce(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, base *remoteSuspensionEngine, _ *remoteSuspensionStore, s Service, local bool) {
		ctx := t.Context()
		h.stop()
		store := &nodeCheckpointS3{objects: make(map[string][]byte)}
		requests := make(map[[2]string]int)
		store.config = checkpointtest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			store.mu.Lock()
			defer store.mu.Unlock()
			if strings.Contains(r.URL.Path, "/archives/") && (r.Method == http.MethodGet || r.Method == http.MethodPut) {
				requests[[2]string{r.Method, path.Base(r.URL.Path)}]++
			}
			checkpointtest.ServeObjects(w, r, store.objects)
		}))
		h.cfg.CheckpointStore = &store.config
		count := func(method, sha string) int {
			store.mu.Lock()
			defer store.mu.Unlock()
			return requests[[2]string{method, sha}]
		}

		baseID := "template-" + strings.Repeat("a", 64)
		inc := &templateIncrementalCheckpointModel{
			incrementalCheckpointModel: &incrementalCheckpointModel{checkpointModel: base.model, baseID: baseID},
			templateID:                 h.cfg.TemplateID, baseDir: t.TempDir(),
		}
		mustOK(t, os.WriteFile(filepath.Join(inc.baseDir, "state"), []byte(baseID), 0600))
		base.checkpointBackend = inc
		engine := struct {
			*remoteSuspensionEngine
			incrementalExportBackend
			incrementalImportBackend
			templateBaseExportBackend
			localBaseIncrementalImportBackend
		}{base, inc, inc, inc, inc}
		s = startRemoteSuspensionHarness(t, h, engine, local)
		suspension := s.(SuspensionService)

		suspend := func() (core.Instance, checkpointstore.Receipt) {
			t.Helper()
			original, err := s.Create(ctx, h.request())
			mustOK(t, err)
			suspended, err := suspension.Suspend(ctx, original.ID, "remote", original.ID)
			mustOK(t, err)
			sameSuspensionIdentity(t, original, suspended, "remote-hibernated")
			r, err := h.agent.suspension(original.ID)
			mustOK(t, err)
			if r.Remote == nil || !r.Remote.LocalRetired || r.Remote.Receipt.Version != 2 {
				t.Fatalf("remote suspension did not retire to a v2 receipt: %+v", r.Remote)
			}
			return original, r.Remote.Receipt
		}
		first, firstReceipt := suspend()
		baseReceipt, baseDesc, err := h.agent.checkpoints.LookupBase(ctx, baseID)
		mustOK(t, err)
		baseSHA := baseDesc.ArchiveSHA256
		if puts := count(http.MethodPut, baseSHA); baseReceipt.Version != 1 || baseDesc.Version != 1 || inc.baseExports.Load() != 1 || puts != 1 {
			t.Fatalf("first suspension: base version=%d/%d, exports=%d PUTs=%d", baseReceipt.Version, baseDesc.Version, inc.baseExports.Load(), puts)
		}
		second, secondReceipt := suspend()
		if puts := count(http.MethodPut, baseSHA); inc.baseExports.Load() != 1 || puts != 1 {
			t.Fatalf("second suspension republished the base: exports=%d PUTs=%d", inc.baseExports.Load(), puts)
		}
		for _, receipt := range []checkpointstore.Receipt{firstReceipt, secondReceipt} {
			d, err := s.CheckpointInfo(ctx, receipt)
			mustOK(t, err)
			if d.Version != 2 || d.ParentCheckpointID != baseID || d.BaseArchiveSHA256 != baseSHA || d.BaseArchiveBytes != baseDesc.ArchiveBytes {
				t.Fatalf("incremental receipt does not bind the published template base: %+v", d)
			}
		}

		// A fork gets a distinct execution owner; resume stays on the source.
		target, model := checkpointHarnessPorts(t, store, "target-node", h.cfg.HTTPPorts)
		target.stop()
		peer := &templateIncrementalCheckpointModel{
			incrementalCheckpointModel: &incrementalCheckpointModel{checkpointModel: model, baseID: baseID},
			templateID:                 target.cfg.TemplateID, baseDir: inc.baseDir,
		}
		forks := startRemoteSuspensionHarness(t, target, peer, local)
		checkImport := func(operation string, inc *templateIncrementalCheckpointModel, useLocal bool, run func()) {
			t.Helper()
			gets, localCalls, archiveCalls := count(http.MethodGet, baseSHA), inc.localImports.Load(), inc.archiveImports.Load()
			run()
			gets = count(http.MethodGet, baseSHA) - gets
			localCalls, archiveCalls = inc.localImports.Load()-localCalls, inc.archiveImports.Load()-archiveCalls
			if useLocal && (gets != 0 || localCalls != 1 || archiveCalls != 0) ||
				!useLocal && (gets < 1 || localCalls != 0 || archiveCalls != 1) {
				t.Fatalf("%s (local base=%t): base GETs=%d local imports=%d archive imports=%d", operation, useLocal, gets, localCalls, archiveCalls)
			}
		}
		resumeAndRestore := func(original core.Instance, receipt checkpointstore.Receipt, useLocal bool) {
			t.Helper()
			checkImport("resume", inc, useLocal, func() {
				running, err := suspension.Resume(ctx, original.ID, "resume")
				mustOK(t, err)
				sameSuspensionIdentity(t, original, running, "running")
			})
			checkImport("restore", peer, useLocal, func() {
				req := target.request()
				fork, err := forks.RestoreCheckpoint(ctx, receipt, req)
				mustOK(t, err)
				if fork.ID != req.ID || fork.AccessToken == original.AccessToken {
					t.Fatal("checkpoint restore did not produce a new execution identity")
				}
				mustOK(t, forks.Remove(ctx, fork.ID))
			})
			mustOK(t, s.Remove(ctx, original.ID))
		}
		resumeAndRestore(first, firstReceipt, true)
		mustOK(t, os.Rename(inc.baseDir, inc.baseDir+".unavailable"))
		resumeAndRestore(second, secondReceipt, false)
	})
}
