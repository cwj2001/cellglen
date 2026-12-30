package nodeagent

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Use the native sparse wire format around the lifecycle model's state. The
// receiver must actually unpack the right member set before crossing its fence.
type rangeImportModel struct {
	*templateIncrementalCheckpointModel
	fileBackend, gotReader bool
	dispatches             int
}

func newRangeImportModel(model *checkpointModel) *rangeImportModel {
	return &rangeImportModel{templateIncrementalCheckpointModel: &templateIncrementalCheckpointModel{
		incrementalCheckpointModel: &incrementalCheckpointModel{checkpointModel: model},
	}}
}

func (e *rangeImportModel) UsesUFFDMemoryBackend() bool { return !e.fileBackend }

func (e *rangeImportModel) InspectRemoteUFFDCheckpointArchive(ctx context.Context, source, template string, reader checkpointstore.ArchiveReader, runtime checkpointstore.RuntimeIdentity) (worker.CheckpointGraph, error) {
	graph, err := e.InspectCheckpointArchive(ctx, reader, runtime)
	if err != nil || len(graph.Members) != 1 || source == "" || template != e.templateID {
		return worker.CheckpointGraph{}, checkpointstore.ErrCorrupt
	}
	graph.Members[0].Scope = worker.CheckpointScopeRemoteUFFD
	return graph, nil
}

func (e *rangeImportModel) InspectRemoteUFFDBaseArchive(ctx context.Context, reader checkpointstore.ArchiveReader, runtime checkpointstore.RuntimeIdentity) error {
	graph, err := e.InspectCheckpointArchive(ctx, reader, runtime)
	head, ok := graph.Head()
	if err != nil || !ok || head.Scope != "full" {
		return checkpointstore.ErrCorrupt
	}
	return nil
}

func (e *rangeImportModel) ExportCheckpoint(_ context.Context, s core.Snapshot, _ worker.CheckpointCapture, path string) error {
	return e.exportSparse(s, path, checkpointstore.ArchiveMagicFull)
}

func (e *rangeImportModel) ExportDiffCheckpoint(_ context.Context, s core.Snapshot, _ worker.CheckpointCapture, path string) error {
	return e.exportSparse(s, path, checkpointstore.ArchiveMagicDiff)
}

func (e *rangeImportModel) exportSparse(s core.Snapshot, path, magic string) error {
	e.graphMu.Lock()
	archive := e.archives[s.EngineRef]
	e.graphMu.Unlock()
	head, _ := archive.Graph.Head()
	head.ParentID = ""
	archive.Graph.Members = []worker.CheckpointMember{head}
	descriptor, err := json.Marshal(archive.Graph)
	if err != nil {
		return err
	}
	state, err := json.Marshal(archive)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	w, err := checkpointstore.NewArchiveWriterWithWorkers(out, descriptor, 3, magic, 1)
	if err != nil {
		return err
	}
	defer w.Close()
	member := func(name string, size int64, data []byte, mode uint8) error {
		if err := w.BeginMember(name, size, mode); err != nil {
			return err
		}
		if err := w.WriteExtent(0, data); err != nil {
			return err
		}
		return w.EndMember()
	}
	if err := member("rootfs.ext4", 4096, bytes.Repeat([]byte{7}, 4096), checkpointstore.ArchiveMemberModeReplace); err != nil {
		return err
	}
	if err := member("snapshot.mem", int64(e.cfg.MemoryMB)<<20, bytes.Repeat([]byte{91}, 4096), checkpointstore.ArchiveMemberModeReplace); err != nil {
		return err
	}
	if err := member("snapshot.state", int64(len(state)), state, checkpointstore.ArchiveMemberModeReplace); err != nil {
		return err
	}
	return w.Close()
}

func (e *rangeImportModel) ImportCheckpoint(ctx context.Context, file *os.File, id string, graph worker.CheckpointGraph, fence worker.CheckpointImportFence) error {
	return e.importSparse(ctx, nil, "", file, id, graph, fence)
}

func (e *rangeImportModel) ImportIncrementalCheckpoint(ctx context.Context, base, file *os.File, id string, graph worker.CheckpointGraph, fence worker.CheckpointImportFence) error {
	return e.importSparse(ctx, base, "", file, id, graph, fence)
}

func (e *rangeImportModel) ImportIncrementalCheckpointFromBaseDir(ctx context.Context, dir string, file *os.File, id string, graph worker.CheckpointGraph, fence worker.CheckpointImportFence) error {
	return e.importSparse(ctx, nil, dir, file, id, graph, fence)
}

func (e *rangeImportModel) importSparse(ctx context.Context, base *os.File, local string, file *os.File, id string, graph worker.CheckpointGraph, fence worker.CheckpointImportFence) error {
	r, err := checkpointstore.NewArchiveReader(file)
	if err != nil {
		return err
	}
	defer r.Close()
	dir, err := os.MkdirTemp(e.cfg.Home, "range-import-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	opts := checkpointstore.CoalesceOptions{ExpectedMembers: []string{"rootfs.ext4", "snapshot.mem", "snapshot.state"}}
	if graph.Members[0].Scope == worker.CheckpointScopeRemoteUFFD {
		opts.ExpectedMembers = []string{"rootfs.ext4", "snapshot.state"}
	}
	switch {
	case base != nil:
		b, openErr := checkpointstore.NewArchiveReader(base)
		if openErr != nil {
			return openErr
		}
		defer b.Close()
		_, err = checkpointstore.CoalesceArchivesToDir(ctx, b, r, dir, opts)
	case local != "":
		_, err = checkpointstore.CoalesceFromBaseDir(ctx, local, r, dir, opts)
	default:
		_, err = checkpointstore.UnpackFullArchiveToDir(ctx, r, dir, opts)
	}
	if err != nil {
		return err
	}
	state, err := os.Open(filepath.Join(dir, "snapshot.state"))
	if err != nil {
		return err
	}
	defer state.Close()
	return e.checkpointModel.ImportCheckpoint(ctx, state, id, graph, fence)
}

func (e *rangeImportModel) RestoreCheckpoint(ctx context.Context, i core.Instance, storage core.Storage, s core.Snapshot, runtime checkpointstore.RuntimeIdentity) (core.LifecycleResult, error) {
	e.dispatches++
	if r := worker.TakeRemoteRangeReader(ctx); r != nil {
		defer r.Close()
		chunk, err := r.ReadChunk(ctx, 0)
		if err != nil || chunk[0] != 91 {
			return core.LifecycleResult{}, errors.New("missing authenticated guest memory")
		}
		e.gotReader = true
	}
	return e.checkpointModel.RestoreCheckpoint(ctx, i, storage, s, runtime)
}

type rangeRestoreFixture struct {
	*harness
	model    *rangeImportModel
	store    *nodeCheckpointS3
	receipt  checkpointstore.Receipt
	desc     checkpointstore.Descriptor
	ref      *checkpointstore.RangeRestoreRef
	claims   []int64
	heads    int
	failMeta bool
}

func rangeRestoreSetup(t *testing.T, diff bool) *rangeRestoreFixture {
	t.Helper()
	ctx := t.Context()
	cfg, receiver, resources, store := diskCheckpointTestConfig(t, t.TempDir(), 1<<20)
	cfg.EnableRangeUFFDRestore, cfg.Worker.MemoryMB = true, 2
	receiver.cfg, receiver.poolUUID = cfg.Worker, resources.Identity()
	model := newRangeImportModel(receiver)
	model.templateID = cfg.TemplateID
	h := &harness{t: t, cfg: cfg, resources: resources, engine: receiver.stateEngine}
	t.Cleanup(h.stop)
	startRemoteSuspensionHarness(t, h, model, true)

	pool, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
	mustOK(t, err)
	t.Cleanup(func() { pool.Close() })
	source := newHarnessConfig(t, pool, 12000, 12015)
	source.cfg.CheckpointStore, source.cfg.TemplateID, source.cfg.EnableRangeUFFDRestore = &store.config, cfg.TemplateID, true
	source.cfg.Worker.MemoryMB, source.cfg.Worker.DiskSizeMB = cfg.Worker.MemoryMB, cfg.Worker.DiskSizeMB
	source.engine.cfg = source.cfg.Worker
	publisher := newRangeImportModel(newCheckpointModel(source.engine))
	svc := startRemoteSuspensionHarness(t, source, publisher, true)
	request := source.request()
	request.StorageMode, request.StorageBindingID = "none", ""
	vm, err := svc.Create(ctx, request)
	mustOK(t, err)
	base, err := svc.Capture(ctx, vm.ID, "base")
	mustOK(t, err)
	receipt, err := svc.PublishCheckpoint(ctx, base.ID, "base")
	mustOK(t, err)
	if diff {
		publisher.baseID, model.baseID = base.ID, receipt.ID
		child, err := svc.Capture(ctx, vm.ID, "child")
		mustOK(t, err)
		receipt, err = svc.PublishCheckpoint(ctx, child.ID, "child")
		mustOK(t, err)
	}
	desc, spec, err := h.agent.checkpoints.InspectFork(ctx, receipt)
	mustOK(t, err)
	if (desc.Version == 2) != diff || spec.RangeRestore == nil || (spec.RangeRestore.BaseMetaArchive != nil) != diff {
		t.Fatal("publication missing range commitments or selected wrong archive version")
	}
	f := &rangeRestoreFixture{harness: h, model: model, store: store, receipt: receipt, desc: desc, ref: spec.RangeRestore}
	store.mu.Lock()
	store.archiveGets = 0
	store.beforeServe = f.observe
	store.mu.Unlock()
	return f
}

func (f *rangeRestoreFixture) observe(w http.ResponseWriter, r *http.Request, key string) bool {
	if strings.Contains(key, "/uffd2/") {
		if r.Method == http.MethodHead {
			f.heads++
		}
		if body := f.store.objects[key]; r.Method == http.MethodGet && body != nil {
			w.Header().Set("ETag", `"test-`+digestPayload(body)+`"`)
			http.ServeContent(w, r, key, time.Unix(1, 0), bytes.NewReader(body))
			return true
		}
	}
	meta := strings.Contains(key, "/uffd-meta/")
	if r.Method == http.MethodGet && (meta || strings.Contains(key, "/archives/")) {
		f.claims = append(f.claims, f.resources.Status().CommittedCacheBytes)
		if meta && f.failMeta {
			http.Error(w, "<Error><Code>ServiceUnavailable</Code></Error>", http.StatusServiceUnavailable)
			return true
		}
	}
	return false
}

func (f *rangeRestoreFixture) damage(kind, sha, mode string) {
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	key := f.store.config.Prefix + "/v1/" + kind + "/" + sha
	data := f.store.objects[key]
	switch mode {
	case "missing":
		delete(f.store.objects, key)
	case "short":
		f.store.objects[key] = data[:len(data)-1]
	case "corrupt":
		data[len(data)-1] ^= 1
	}
}

func TestAuthenticatedRangeImportStaging(t *testing.T) {
	for _, mode := range []string{"full", "diff", "cached", "file-backend", "disabled", "missing-range", "short-range", "corrupt-range", "missing-meta", "short-meta", "corrupt-meta", "missing-base", "corrupt-base"} {
		t.Run(mode, func(t *testing.T) {
			diff := mode == "diff" || mode == "cached" || strings.HasSuffix(mode, "-base")
			f := rangeRestoreSetup(t, diff)
			f.model.fileBackend = mode == "file-backend"
			f.agent.cfg.EnableRangeUFFDRestore = mode != "disabled"
			meta, full := f.ref.MetaArchive.Bytes, f.desc.ArchiveBytes
			if mode == "cached" {
				f.model.baseDir = t.TempDir()
				f.damage("uffd-meta", f.desc.BaseArchiveSHA256, "missing")
			} else if diff {
				meta += f.ref.BaseMetaArchive.Bytes
				full += f.desc.BaseArchiveBytes
			}
			fault, part, _ := strings.Cut(mode, "-")
			switch part {
			case "range":
				f.damage("uffd2", f.desc.ArchiveSHA256, fault)
			case "meta":
				f.damage("uffd-meta", f.desc.ArchiveSHA256, fault)
			case "base":
				f.damage("uffd-meta", f.desc.BaseArchiveSHA256, fault)
			}
			ctx := t.Context()
			vm, err := f.agent.RestoreCheckpoint(ctx, f.receipt, CreateRequest{TimeoutSeconds: 60})
			mustOK(t, err)
			record, phase, _ := checkpointCleanupState(t, f.harness, vm.ID)
			remote := mode == "full" || mode == "diff" || mode == "cached"
			if phase != "verified" || record.isRemoteUFFD() != remote || f.model.gotReader != remote {
				t.Fatalf("phase=%s scope=%s reader=%t", phase, record.Graph.Members[0].Scope, f.model.gotReader)
			}
			want, heads, archiveGets := []int64{meta}, 2, 0
			if mode == "diff" {
				want = append(want, meta)
			} else if !remote {
				want, heads, archiveGets = []int64{full}, 1, 1
				switch part {
				case "meta":
					want = []int64{meta, full}
				case "base":
					want, archiveGets = []int64{meta, meta, full, full}, 2
				case "range":
				default:
					heads = 0
				}
			}
			f.store.mu.Lock()
			defer f.store.mu.Unlock()
			if !slices.Equal(f.claims, want) || f.heads != heads || f.store.archiveGets != archiveGets || f.resources.Status().CommittedCacheBytes != 0 {
				t.Fatalf("claims=%v want %v, range probes=%d want %d, full GETs=%d want %d", f.claims, want, f.heads, heads, f.store.archiveGets, archiveGets)
			}
		})
	}
}

func TestAuthenticatedRangeImportReplay(t *testing.T) {
	for _, mode := range []string{"accepted", "accepted-full", "effect", "verified", "verified-missing", "verified-corrupt"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := rangeRestoreSetup(t, false)
			remote := mode != "accepted-full"
			f.agent.cfg.EnableRangeUFFDRestore = remote
			phase, _, _ := strings.Cut(mode, "-")
			switch phase {
			case "accepted":
				_, err := f.agent.journal.db.Exec(`CREATE TRIGGER stop_import BEFORE UPDATE ON checkpoint_imports WHEN NEW.phase='effect' BEGIN SELECT RAISE(FAIL,'interrupted'); END`)
				mustOK(t, err)
			case "effect":
				f.model.lostImportACK = true
			case "verified":
				f.model.importFence = func(string) error {
					f.agent.mu.Lock()
					f.agent.policy.Draining = true
					f.agent.mu.Unlock()
					return nil
				}
			}
			id, err := f.agent.newID(false)
			mustOK(t, err)
			request := CreateRequest{ID: id, TimeoutSeconds: 60}
			if _, err := f.agent.RestoreCheckpoint(ctx, f.receipt, request); err == nil {
				t.Fatal("interrupted restore succeeded")
			}
			record, saved, _ := checkpointCleanupState(t, f.harness, id)
			if saved != phase || record.isRemoteUFFD() != remote || f.model.dispatches != 0 {
				t.Fatalf("wrong recovery point %s, scope=%s", saved, record.Graph.Members[0].Scope)
			}
			if phase == "accepted" {
				_, err := f.agent.journal.db.Exec("DROP TRIGGER stop_import")
				mustOK(t, err)
			}
			f.stop()
			f.cfg.EnableRangeUFFDRestore = !remote
			startRemoteSuspensionHarness(t, f.harness, f.model, true)
			if mode == "accepted" {
				f.store.mu.Lock()
				f.failMeta = true
				f.store.mu.Unlock()
				_, err := f.agent.RestoreCheckpoint(ctx, f.receipt, request)
				requirePending(t, err)
				f.store.mu.Lock()
				f.failMeta = false
				f.store.mu.Unlock()
				if f.model.importAttempts != 0 || f.resources.Status().CommittedCacheBytes != 0 {
					t.Fatal("transient staging error changed scope or retained a claim")
				}
			}
			if strings.HasPrefix(mode, "verified-") {
				f.damage("uffd2", f.desc.ArchiveSHA256, strings.TrimPrefix(mode, "verified-"))
				_, err := f.agent.RestoreCheckpoint(ctx, f.receipt, request)
				if err == nil || f.model.dispatches != 0 {
					t.Fatalf("dispatched without authenticated memory: %v", err)
				}
				return
			}
			if remote {
				_, err = f.agent.checkpoints.Delete(ctx, f.receipt.ID)
				mustOK(t, err)
			}
			live, err := f.agent.RestoreCheckpoint(ctx, f.receipt, request)
			mustOK(t, err)
			if live.ID != id || f.model.gotReader != remote || f.model.importAttempts != 1 || f.model.dispatches != 1 {
				t.Fatal("replay changed scope or repeated native effects")
			}
			if !remote {
				return
			}
			if _, err = f.agent.capturedCheckpoint(record.ID); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("remote-memory artifact became a publishable capture")
			}
			if _, err = f.agent.RestoreSandbox(ctx, record.ID, CreateRequest{TimeoutSeconds: 60}); err == nil {
				t.Fatal("secondary restore reused a no-memory artifact")
			}
			replayed, err := f.agent.RestoreCheckpoint(ctx, f.receipt, request)
			mustOK(t, err)
			if replayed.ID != live.ID || f.model.dispatches != 1 {
				t.Fatal("secondary refusal disturbed the original live restore")
			}
		})
	}
}

func TestRangeProbeDoesNotDowngradeMissingCheckpoint(t *testing.T) {
	for _, fault := range []string{"tombstone", "tombstone-after-probe", "missing-manifest", "corrupt-manifest"} {
		t.Run(fault, func(t *testing.T) {
			f := rangeRestoreSetup(t, false)
			prefix := f.store.config.Prefix + "/v1/"
			manifest := prefix + "manifests/" + f.receipt.ID
			// Withdraw authority after InspectFork or during the probe's last
			// GET, before metadata staging can admit the checkpoint.
			wantHeads := 0
			if fault == "tombstone-after-probe" {
				wantHeads = 1
			}
			f.store.mu.Lock()
			f.store.beforeServe = func(w http.ResponseWriter, r *http.Request, key string) bool {
				if wantHeads == 0 && r.Method == http.MethodHead && key == prefix+"archives/"+f.desc.ArchiveSHA256 ||
					wantHeads == 1 && r.Method == http.MethodGet && key == prefix+"uffd2/"+f.desc.ArchiveSHA256 {
					switch fault {
					case "tombstone", "tombstone-after-probe":
						f.store.objects[prefix+"tombstones/"+f.receipt.ID+".json"] = []byte(`{}`)
					case "missing-manifest":
						delete(f.store.objects, manifest)
					case "corrupt-manifest":
						f.store.objects[manifest] = []byte(`{}`)
					}
				}
				return f.observe(w, r, key)
			}
			f.store.mu.Unlock()
			_, err := f.agent.RestoreCheckpoint(t.Context(), f.receipt, CreateRequest{TimeoutSeconds: 60})
			var failure *Error
			want := "checkpoint_not_found"
			if fault == "corrupt-manifest" {
				want = "checkpoint_conflict"
			}
			if !errors.As(err, &failure) || failure.Code != want || f.model.importAttempts != 0 || f.model.dispatches != 0 {
				t.Fatalf("checkpoint authority failure crossed admission: %v", err)
			}
			f.store.mu.Lock()
			defer f.store.mu.Unlock()
			if f.heads != wantHeads || len(f.claims) != 0 || f.resources.Status().CommittedCacheBytes != 0 {
				t.Fatal("missing checkpoint triggered a download or leaked staging quota")
			}
		})
	}
}

func TestRangeImportInspectsPinnedBaseBeforeAcceptance(t *testing.T) {
	ctx := t.Context()
	f := rangeRestoreSetup(t, true)
	_, spec, err := f.agent.checkpoints.InspectFork(ctx, f.receipt)
	mustOK(t, err)
	// Commit an authentic but inappropriate base descriptor. A byte-level
	// failure would exercise the ordinary missing-companion fallback instead.
	prefix := f.store.config.Prefix + "/v1/"
	baseKey := prefix + "uffd-meta/" + f.desc.BaseArchiveSHA256
	f.store.mu.Lock()
	original := f.store.objects[baseKey]
	foreign := bytes.Replace(original, []byte(`"scope":"full"`), []byte(`"scope":"disk"`), 1)
	f.store.objects[baseKey] = foreign
	diff := f.store.objects[prefix+"archives/"+f.desc.ArchiveSHA256]
	f.store.mu.Unlock()
	if bytes.Equal(original, foreign) {
		t.Fatal("fixture has no full base descriptor")
	}
	spec.RangeRestore.BaseMetaArchive.SHA256 = digestPayload(foreign)
	path := filepath.Join(t.TempDir(), "diff")
	mustOK(t, os.WriteFile(path, diff, 0600))
	parent := checkpointstore.ParentRef{CheckpointID: f.desc.ParentCheckpointID, BaseArchiveSHA256: f.desc.BaseArchiveSHA256, BaseArchiveBytes: f.desc.BaseArchiveBytes}
	receipt, err := f.agent.checkpoints.PublishIncremental(ctx, "foreign-base", path, spec, parent)
	mustOK(t, err)
	f.store.mu.Lock()
	f.claims = nil
	f.store.mu.Unlock()
	vm, err := f.agent.RestoreCheckpoint(ctx, receipt, CreateRequest{TimeoutSeconds: 60})
	mustOK(t, err)
	record, phase, _ := checkpointCleanupState(t, f.harness, vm.ID)
	if phase != "verified" || record.Graph.Members[0].Scope != "full" || f.model.gotReader || f.model.importAttempts != 1 || f.resources.Status().CommittedCacheBytes != 0 {
		t.Fatal("invalid base descriptor did not fall back before the import fence")
	}

	meta := f.ref.MetaArchive.Bytes + f.ref.BaseMetaArchive.Bytes
	full := f.desc.ArchiveBytes + f.desc.BaseArchiveBytes
	f.store.mu.Lock()
	if !slices.Equal(f.claims, []int64{meta, meta, full, full}) {
		t.Errorf("fallback did not independently reserve both archives: %v", f.claims)
	}
	f.store.objects[baseKey] = original
	delete(f.store.objects, prefix+"manifests/"+f.desc.ParentCheckpointID)
	f.store.mu.Unlock()
	_, err = f.agent.RestoreCheckpoint(ctx, f.receipt, CreateRequest{TimeoutSeconds: 60})
	mustOK(t, err)
	if !f.model.gotReader {
		t.Fatal("retired parent forced a full restore")
	}
}

func TestRemoteSuspensionLostACKRepairsRangeCompanions(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, backend *remoteSuspensionEngine, remote *remoteSuspensionStore, _ Service, local bool) {
		h.stop()
		h.cfg.EnableRangeUFFDRestore = true
		backend.checkpointBackend = newRangeImportModel(backend.model)
		s := startRemoteSuspensionHarness(t, h, backend, local)
		ctx := t.Context()
		live, err := s.Create(ctx, h.request())
		mustOK(t, err)
		remote.mu.Lock()
		remote.loseCommitACK = true
		remote.mu.Unlock()
		_, err = s.(SuspensionService).Suspend(ctx, live.ID, "remote", "lost-ack")
		requirePending(t, err)
		r, err := h.agent.suspension(live.ID)
		mustOK(t, err)
		pub := remoteSuspensionPublication(t, h, r.Remote.PublicationKey)
		store := remote.nodeCheckpointS3
		key := store.config.Prefix + "/v1/uffd2/" + pub.Archive.SHA256
		store.mu.Lock()
		original := store.objects[key]
		delete(store.objects, key)
		store.mu.Unlock()
		remote.mu.Lock()
		remote.withholdLookup = false
		remote.mu.Unlock()

		// A resolved manifest alone must not retire delivery bytes.
		if _, err := h.agent.resolveRemotePublication(ctx, live, r, true); !errors.Is(err, checkpointstore.ErrNotFound) {
			t.Fatalf("confirmed a publication with missing RAM: %v", err)
		}
		if _, err := os.Stat(pub.ArchivePath); err != nil {
			t.Fatalf("lost the only repair input: %v", err)
		}
		restored, err := s.(SuspensionService).Suspend(ctx, live.ID, "remote", "lost-ack")
		mustOK(t, err)
		sameSuspensionIdentity(t, live, restored, "remote-hibernated")
		store.mu.Lock()
		defer store.mu.Unlock()
		if len(original) == 0 || !bytes.Equal(store.objects[key], original) {
			t.Fatal("delivery replay did not repair the committed RAM image")
		}
	})
}

func TestRangeEnabledSuspensionPublishesCompanionsAndWakesFromFull(t *testing.T) {
	remoteSuspensionServices(t, func(t *testing.T, h *harness, backend *remoteSuspensionEngine, remote *remoteSuspensionStore, _ Service, local bool) {
		h.stop()
		h.cfg.EnableRangeUFFDRestore = true
		backend.checkpointBackend = newRangeImportModel(backend.model)
		s := startRemoteSuspensionHarness(t, h, backend, local)
		ctx := t.Context()
		live, err := s.Create(ctx, h.request())
		mustOK(t, err)
		_, err = s.(SuspensionService).Suspend(ctx, live.ID, "remote", "sleep")
		mustOK(t, err)
		r, err := h.agent.suspension(live.ID)
		mustOK(t, err)
		pub := remoteSuspensionPublication(t, h, r.Remote.PublicationKey)
		_, spec, err := h.agent.checkpoints.InspectFork(ctx, r.Remote.Receipt)
		mustOK(t, err)
		if spec.RangeRestore == nil || !spec.RangeRestore.Equal(pub.Captured.Spec.RangeRestore) {
			t.Fatal("remote publication did not commit its authenticated companions")
		}
		store := remote.nodeCheckpointS3
		target, receiver := checkpointHarnessPorts(t, store, "fork-receiver", h.cfg.HTTPPorts)
		target.cfg.EnableRangeUFFDRestore = true
		model := newRangeImportModel(receiver)
		model.templateID = target.cfg.TemplateID
		restartCheckpointHarness(t, target, model)
		f := rangeRestoreFixture{harness: target, store: store}
		store.mu.Lock()
		store.beforeServe, store.archiveGets = f.observe, 0
		store.mu.Unlock()
		_, err = target.client.RestoreCheckpoint(ctx, r.Remote.Receipt, target.request())
		mustOK(t, err)
		store.mu.Lock()
		forkGets := store.archiveGets
		store.mu.Unlock()
		if !model.gotReader || forkGets != 0 {
			t.Fatal("fork of a remote-hibernated checkpoint downloaded the full archive")
		}
		// Once full import starts, any legacy reader lookup would now fail.
		backend.model.graphMu.Lock()
		backend.model.importFence = func(string) error {
			remote.mu.Lock()
			remote.withholdLookup = true
			remote.mu.Unlock()
			return nil
		}
		backend.model.graphMu.Unlock()
		resumed, err := s.(SuspensionService).Resume(ctx, live.ID, "wake")
		mustOK(t, err)
		sameSuspensionIdentity(t, live, resumed, "running")
		store.mu.Lock()
		defer store.mu.Unlock()
		if store.archiveGets != 1 || f.heads != 2 {
			t.Fatalf("wake did not stay on the full path: archive GETs=%d range HEADs=%d", store.archiveGets, f.heads)
		}
	})
}
