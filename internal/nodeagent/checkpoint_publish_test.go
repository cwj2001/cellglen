package nodeagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/worker"
	"github.com/klauspost/compress/zstd"
)

type rangePublishLocalMemory struct {
	model *templateIncrementalCheckpointModel
}

func (e rangePublishLocalMemory) CloneVerifiedIncrementalBaseMemory(ctx context.Context, baseID, templateID string, runtime checkpointstore.RuntimeIdentity, dst *os.File) (bool, error) {
	dir, ok := e.model.LocalIncrementalBaseDir(ctx, baseID, templateID, runtime)
	if !ok {
		return false, nil
	}
	mem, err := os.Open(filepath.Join(dir, "snapshot.mem"))
	if err != nil {
		return false, err
	}
	defer mem.Close()
	err = checkpointstore.CloneFileCoW(ctx, mem, dst, int64(runtime.MemoryMB)<<20)
	return err == nil, err
}

// Keep the model's capture proof but export real Firecracker archive members.
type rangePublishEngine struct {
	*incrementalCheckpointModel
	full        []checkpointstore.ArchiveSourceMember
	diff        []checkpointstore.DiffSourceMember
	trailing    bool
	baseExports atomic.Int32
}

func (e *rangePublishEngine) ExportCheckpoint(ctx context.Context, s core.Snapshot, _ worker.CheckpointCapture, path string) error {
	return e.export(ctx, s, path, false)
}

func (e *rangePublishEngine) ExportDiffCheckpoint(ctx context.Context, s core.Snapshot, _ worker.CheckpointCapture, path string) error {
	return e.export(ctx, s, path, true)
}

func (e *rangePublishEngine) ExportTemplateBaseCheckpoint(ctx context.Context, baseID, _ string, _ checkpointstore.RuntimeIdentity, path string) error {
	e.baseExports.Add(1)
	return e.writeArchive(ctx, path, fmt.Appendf(nil, `{"sourceID":%q}`, baseID), false)
}

func (e *rangePublishEngine) export(ctx context.Context, s core.Snapshot, path string, diff bool) error {
	e.graphMu.Lock()
	graph := e.archives[s.EngineRef].Graph
	e.graphMu.Unlock()
	descriptor, err := json.Marshal(graph)
	if err != nil {
		return err
	}
	return e.writeArchive(ctx, path, descriptor, diff)
}

func (e *rangePublishEngine) writeArchive(ctx context.Context, path string, descriptor []byte, diff bool) error {
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if diff {
		err = checkpointstore.WriteDiffArchiveFromFiles(ctx, out, descriptor, e.diff)
		if err == nil && e.trailing {
			_, err = out.Write([]byte{1})
		}
	} else {
		err = checkpointstore.WriteFullArchive(ctx, out, descriptor, e.full)
	}
	return errors.Join(err, out.Close())
}

type rangePublishCommit struct {
	meta, ram, baseMeta bool
}

type rangePublishS3 struct {
	nodeCheckpointS3
	denyKind                  string
	loseManifestAck, withhold bool
	commits                   map[string]rangePublishCommit
	baseGets                  map[string]int
	beforeArchivePut          func()
}

func newRangePublishS3(t *testing.T) *rangePublishS3 {
	t.Helper()
	s := &rangePublishS3{commits: make(map[string]rangePublishCommit), baseGets: make(map[string]int)}
	s.objects = make(map[string][]byte)
	s.config = checkpointtest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		key := strings.TrimPrefix(r.URL.Path, "/private-checkpoints/")
		put := r.Method == http.MethodPut
		isManifest := put && strings.Contains(key, "/manifests/")
		if put && strings.Contains(key, "/archives/") && len(s.commits) != 0 && s.beforeArchivePut != nil {
			s.beforeArchivePut()
		}
		if sha := path.Base(key); r.Method == http.MethodGet && strings.Contains(key, "/archives/") {
			if _, alreadyCommitted := s.commits[sha]; alreadyCommitted {
				s.baseGets[sha]++
			}
		}
		// Inject a child upload failure, not a refresh of its existing base.
		if s.withhold || put && r.Header.Get("X-Amz-Copy-Source") == "" && s.denyKind != "" && strings.Contains(key, "/"+s.denyKind+"/") {
			denyRangePublishRequest(w)
			return
		}
		if strings.Contains(key, "/uffd2/") && r.Method == http.MethodGet && r.Header.Get("Range") != "" {
			if data := s.objects[key]; data != nil {
				w.Header().Set("ETag", `"test-`+digestPayload(data)+`"`)
				http.ServeContent(w, r, key, time.Unix(1, 0), bytes.NewReader(data))
				return
			}
		}
		if isManifest && s.loseManifestAck {
			checkpointtest.ServeObjects(httptest.NewRecorder(), r, s.objects)
			s.loseManifestAck, s.withhold = false, true
			denyRangePublishRequest(w)
		} else {
			checkpointtest.ServeObjects(w, r, s.objects)
		}
		if isManifest && s.objects[key] != nil {
			var m struct {
				Archive, BaseArchive checkpointFile
			}
			if err := json.Unmarshal(s.objects[key], &m); err != nil {
				t.Error(err)
				return
			}
			s.commits[m.Archive.SHA256] = rangePublishCommit{
				meta:     s.objects[s.key("uffd-meta", m.Archive.SHA256)] != nil,
				ram:      s.objects[s.key("uffd2", m.Archive.SHA256)] != nil,
				baseMeta: s.objects[s.key("uffd-meta", m.BaseArchive.SHA256)] != nil,
			}
		}
	}))
	return s
}

func (s *rangePublishS3) key(kind, sha string) string {
	return s.config.Prefix + "/v1/" + kind + "/" + sha
}

func denyRangePublishRequest(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusForbidden)
	io.WriteString(w, "<Error><Code>AccessDenied</Code></Error>")
}

func TestRangeCompanionUnlinkedAndBounded(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Join(state, "checkpoint-exports")
	mustOK(t, protectedDir(dir))
	var records [4]checkpointPublication
	for i := range records {
		file, err := os.CreateTemp(dir, "full-*")
		mustOK(t, err)
		w, err := checkpointstore.NewArchiveWriterWithWorkers(file, fmt.Appendf(nil, `{"id":%d}`, i), 3, checkpointstore.ArchiveMagicFull, 1)
		mustOK(t, err)
		for _, name := range []string{"rootfs.ext4", "snapshot.mem", "snapshot.state"} {
			mustOK(t, w.BeginMember(name, 1<<20, checkpointstore.ArchiveMemberModeReplace))
			mustOK(t, w.EndMember())
		}
		mustOK(t, w.Close())
		mustOK(t, file.Close())
		record := &records[i]
		record.ArchivePath = file.Name()
		record.Archive, err = hashCheckpointFile(t.Context(), file.Name(), nil)
		mustOK(t, err)
		record.Captured.Spec.Runtime.MemoryMB = 1
	}

	// Hold two uploads open so their metadata and chunk files still exist.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered := make(chan struct{}, 2*len(records))
	release := make(chan struct{})
	objects := make(map[string][]byte)
	var mu sync.Mutex
	cfg := checkpointtest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			entered <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
				return
			}
		}
		mu.Lock()
		defer mu.Unlock()
		checkpointtest.ServeObjects(w, r, objects)
	}))
	st, err := checkpointstore.Open(cfg)
	mustOK(t, err)
	a := &Agent{cfg: Config{StateDir: state, CheckpointStore: &cfg}, checkpoints: st}
	var wg sync.WaitGroup
	results := make(chan error, len(records))
	for _, record := range records {
		wg.Go(func() {
			c, err := a.prepareRangeCompanions(ctx, nil, &record, nil)
			if err == nil {
				err = a.ensureRangeCompanions(ctx, &record, c)
				c.close()
			}
			results <- err
		})
	}
	for range 2 {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("two companion uploads did not start")
		}
	}
	waiter, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	done := make(chan error, 1)
	wg.Go(func() {
		c, err := a.prepareRangeCompanions(waiter, nil, &records[0], nil)
		if c != nil {
			c.close()
		}
		done <- err
	})
	select {
	case <-entered:
		t.Error("more than two concurrent companion uploads")
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("blocked companion did not finish on cancellation: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("cancelled companion remained blocked")
	}
	entries, err := os.ReadDir(dir)
	mustOK(t, err)
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), rangeScratchDirPrefix) {
			continue
		}
		files, err := os.ReadDir(filepath.Join(dir, entry.Name()))
		mustOK(t, err)
		if len(files) != 0 {
			t.Errorf("linked companion scratch files during PUT: %v", files)
		}
	}
	fds, err := os.ReadDir("/proc/self/fd")
	mustOK(t, err)
	var meta, chunks int
	for _, fd := range fds {
		link, _ := os.Readlink(filepath.Join("/proc/self/fd", fd.Name()))
		if filepath.Dir(filepath.Dir(link)) != dir {
			continue
		}
		switch name := filepath.Base(link); {
		case strings.HasPrefix(name, "range-mem-"):
			t.Error("materialized RAM still open during upload")
		case strings.HasPrefix(name, "range-meta-"):
			meta++
		case strings.HasPrefix(name, "range-uffd-"):
			chunks++
		}
	}
	if meta != 2 || chunks != 2 {
		t.Errorf("open companion scratch files: meta=%d, chunks=%d", meta, chunks)
	}
	close(release)
	wg.Wait()
	close(results)
	for err := range results {
		mustOK(t, err)
	}
	if len(objects) != 2*len(records) {
		t.Fatalf("published %d of %d companions", len(objects), 2*len(records))
	}
}

func TestRangeArchiveFormatDistinguishesUnsupportedAndCorrupt(t *testing.T) {
	for _, tc := range []struct {
		body string
		err  error
	}{
		{`{"export":"model"}`, errRangeArchiveFormat},
		{"FCSPRS2\n", checkpointstore.ErrCorrupt},
		{"FCSDF2\n\x00", checkpointstore.ErrCorrupt}, // A full publication cannot deliver a diff.
		{"FCSPRS2x", checkpointstore.ErrCorrupt},
	} {
		state := t.TempDir()
		config := checkpointstore.Config{MaxArchiveBytes: 1 << 20}
		a := &Agent{cfg: Config{StateDir: state, CheckpointStore: &config}}
		record := checkpointPublication{ArchivePath: filepath.Join(state, "archive.fc")}
		record.Captured.Spec.Runtime.MemoryMB = 1
		mustOK(t, os.WriteFile(record.ArchivePath, []byte(tc.body), 0600))
		c, err := a.prepareRangeCompanions(t.Context(), nil, &record, nil)
		if c != nil {
			c.close()
		}
		if !errors.Is(err, tc.err) {
			t.Errorf("archive with header %q: got %v, want %v", tc.body, err, tc.err)
		}
	}
}

func TestStageTemplateBaseClaimsAreUnique(t *testing.T) {
	a, _, resources, _ := openDiskCheckpointTestAgent(t, t.TempDir(), 1<<20)
	ctx := t.Context()
	payload := filepath.Join(t.TempDir(), "state")
	mustOK(t, os.WriteFile(payload, []byte("pristine state"), 0600))
	backend := &rangePublishEngine{full: []checkpointstore.ArchiveSourceMember{{Name: "snapshot.state", Path: payload}}}
	id := "template-" + strings.Repeat("a", 64)
	first, err := a.stageTemplateBase(ctx, backend, id, checkpointstore.ForkSpec{})
	mustOK(t, err)
	defer func() {
		if first != nil {
			first.cleanup()
		}
	}()
	second, err := a.stageTemplateBase(ctx, backend, id, checkpointstore.ForkSpec{})
	mustOK(t, err)
	defer second.cleanup()
	keys, err := resources.ListCacheKeys(a.cfg.Worker.Home, templateBasePrefix)
	mustOK(t, err)
	if len(keys) != 2 || first.path == second.path {
		t.Fatalf("independent template exports shared staging: %v", keys)
	}
	first.cleanup()
	first = nil
	keys, err = resources.ListCacheKeys(a.cfg.Worker.Home, templateBasePrefix)
	mustOK(t, err)
	if len(keys) != 1 || keys[0] != templateBasePrefix+filepath.Base(filepath.Dir(second.path)) {
		t.Fatalf("cleaning first template interfered with second claim: %v", keys)
	}
	if _, err := os.Stat(second.path); err != nil {
		t.Fatalf("cleaning first template interfered with second archive: %v", err)
	}
}

func TestPublishRangeCompanions(t *testing.T) {
	const page = checkpointstore.SparsePageSize
	base := make([]byte, 2<<20)
	copy(base, bytes.Repeat([]byte{0x11}, 256<<10))
	base[len(base)-page] = 0x22
	want := bytes.Clone(base)
	copy(want[page:], bytes.Repeat([]byte{0x33}, 192<<10))
	clear(want[len(want)-page:]) // The overlay explicitly zeros the second chunk.

	// The model's verified clone offers RAM only; pinned or exported base
	// metadata must be used instead of cloning disk/state from this directory.
	baseDir, otherDir, targetDir := t.TempDir(), t.TempDir(), t.TempDir()
	var full []checkpointstore.ArchiveSourceMember
	var diff []checkpointstore.DiffSourceMember
	member := func(dir, name string, before, after []byte, mode uint8) {
		t.Helper()
		src, dst := filepath.Join(dir, name), filepath.Join(targetDir, name)
		mustOK(t, os.WriteFile(src, before, 0600))
		mustOK(t, os.WriteFile(dst, after, 0600))
		full = append(full, checkpointstore.ArchiveSourceMember{Name: name, Path: src})
		diff = append(diff, checkpointstore.DiffSourceMember{Name: name, BasePath: src, TargetPath: dst, Mode: mode})
	}
	member(otherDir, "rootfs.ext4", bytes.Repeat([]byte{1}, 256<<10), bytes.Repeat([]byte{2}, 256<<10), checkpointstore.ArchiveMemberModeOverlay)
	member(baseDir, "snapshot.mem", base, want, checkpointstore.ArchiveMemberModeOverlay)
	member(otherDir, "snapshot.state", []byte("base"), []byte("new state"), checkpointstore.ArchiveMemberModeReplace)

	for _, mode := range []string{"local", "remote", "legacy-base", "template", "disabled", "meta-put-error", "range-put-error", "lost-ack", "lost-ack-tombstoned", "lost-ack-rebuild-tombstoned", "known-receipt", "corrupt-pin-retry", "quota-base-download", "replace", "no-memory", "wrong-size", "trailing-data", "stale-import"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			store := newRangePublishS3(t)
			diskQuota := mode == "template" || mode == "meta-put-error" || mode == "quota-base-download"
			var h *harness
			var model *checkpointModel
			if diskQuota {
				cfg, diskModel, pool, _ := diskCheckpointTestConfig(t, t.TempDir(), store.config.MaxArchiveBytes)
				model = diskModel
				h = &harness{t: t, cfg: cfg, engine: model.stateEngine, resources: pool}
				t.Cleanup(h.stop)
			} else {
				pool, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
				mustOK(t, err)
				t.Cleanup(func() { pool.Close() })
				h = newHarnessConfig(t, pool, 12000, 12015)
				model = newCheckpointModel(h.engine)
			}
			h.cfg.CheckpointStore, h.cfg.EnableRangeUFFDRestore = &store.config, mode != "disabled" && mode != "legacy-base"
			h.cfg.Worker.MemoryMB = 2
			h.engine.cfg = h.cfg.Worker
			publisher := &rangePublishEngine{
				incrementalCheckpointModel: &incrementalCheckpointModel{checkpointModel: model},
				full:                       full, diff: append([]checkpointstore.DiffSourceMember(nil), diff...), trailing: mode == "trailing-data",
			}
			switch mode {
			case "replace":
				publisher.diff[1].Mode = checkpointstore.ArchiveMemberModeReplace
			case "no-memory":
				publisher.diff = []checkpointstore.DiffSourceMember{{Name: "state", TargetPath: diff[2].TargetPath}}
			case "wrong-size":
				publisher.diff[1].Mode = checkpointstore.ArchiveMemberModeReplace
				publisher.diff[1].TargetPath = diff[2].TargetPath
			}
			var engine worker.Engine = publisher
			local := &templateIncrementalCheckpointModel{
				incrementalCheckpointModel: &incrementalCheckpointModel{checkpointModel: model},
				templateID:                 h.cfg.TemplateID, baseDir: baseDir,
			}
			if mode == "local" || mode == "legacy-base" || mode == "template" {
				engine = struct {
					*rangePublishEngine
					rangePublishLocalMemory
				}{publisher, rangePublishLocalMemory{local}}
			}
			s := startRemoteSuspensionHarness(t, h, engine, true)
			request := h.request()
			if diskQuota {
				request.StorageMode, request.StorageBindingID = "none", ""
			}
			vm, err := s.Create(ctx, request)
			mustOK(t, err)

			var baseReceipt checkpointstore.Receipt
			var baseDesc checkpointstore.Descriptor
			var baseSpec checkpointstore.ForkSpec
			if mode == "template" {
				publisher.baseID = "template-" + strings.Repeat("a", 64)
				local.baseID = publisher.baseID
			} else {
				parent, err := s.Capture(ctx, vm.ID, "base")
				mustOK(t, err)
				baseReceipt, err = s.PublishCheckpoint(ctx, parent.ID, "full")
				mustOK(t, err)
				baseDesc, baseSpec, err = h.agent.checkpoints.InspectFork(ctx, baseReceipt)
				mustOK(t, err)
				if baseReceipt.Version != 1 {
					t.Fatalf("parent receipt version = %d, want 1", baseReceipt.Version)
				}
				assertRangePublish(t, store, h.agent.checkpoints, baseReceipt, baseDesc, baseSpec.RangeRestore, base, mode != "disabled" && mode != "legacy-base")
				publisher.baseID, local.baseID = parent.ID, baseReceipt.ID
			}
			if mode == "legacy-base" {
				h.agent.cfg.EnableRangeUFFDRestore = true
			}
			child, err := s.Capture(ctx, vm.ID, "child")
			mustOK(t, err)
			if mode == "stale-import" {
				// Model the existing imported full-capture journal record.
				capture, err := h.agent.capturedCheckpoint(child.ID)
				mustOK(t, err)
				capture.Spec.RangeRestore = baseSpec.RangeRestore
				encoded, err := json.Marshal(capture)
				mustOK(t, err)
				_, err = h.agent.journal.db.Exec("UPDATE checkpoint_captures SET payload=? WHERE id=?", encoded, child.ID)
				mustOK(t, err)
				h.agent.cfg.EnableRangeUFFDRestore = false
				publisher.baseID = "" // This will publish a new full archive.
			}
			if mode == "quota-base-download" {
				// Leave room for the export (8 inodes) and the RAM/chunks/
				// head scratch (4), but not the base materialization (3).
				hold, err := h.resources.ReserveCache(ctx, "test:hold", worker.DiskCacheStaging, h.cfg.Worker.Home, 4096, 52)
				mustOK(t, err)
				t.Cleanup(func() { _ = hold.Release() })
			}
			var archivePuts atomic.Int32
			store.mu.Lock()
			lostAck := strings.HasPrefix(mode, "lost-ack") || mode == "known-receipt" || mode == "corrupt-pin-retry"
			store.loseManifestAck = lostAck
			switch mode {
			case "meta-put-error":
				store.denyKind = "uffd-meta"
			case "range-put-error":
				store.denyKind = "uffd2"
			case "template":
				store.beforeArchivePut = func() {
					archivePuts.Add(1)
					assertRangeScratchAbsent(t, h)
				}
			}
			store.mu.Unlock()
			receipt, err := s.PublishCheckpoint(ctx, child.ID, "diff")
			switch mode {
			case "no-memory", "wrong-size", "trailing-data", "quota-base-download":
				wantCode := "checkpoint_corrupt"
				if mode == "quota-base-download" {
					wantCode = "node_capacity"
				}
				var refused *Error
				if !errors.As(err, &refused) || refused.Code != wantCode || refused.Pending {
					t.Fatalf("expected terminal %s, got %v", wantCode, err)
				}
				const key = "publish:diff"
				var exists bool
				mustOK(t, h.agent.journal.db.QueryRow("SELECT EXISTS(SELECT 1 FROM checkpoint_publications WHERE key=?)", key).Scan(&exists))
				if exists {
					t.Fatal("terminally rejected publication remains in the journal")
				}
				id := "c" + digestPayload([]byte(h.agent.cfg.ID+"\x00"+h.agent.Incarnation()+"\x00"+key))
				archivePath := filepath.Join(h.agent.cfg.StateDir, "checkpoint-exports", digestPayload([]byte(key)), "archive.fc")
				store.mu.Lock()
				committed := store.objects[store.key("manifests", id)] != nil
				baseGets := store.baseGets[baseDesc.ArchiveSHA256]
				store.mu.Unlock()
				if committed || mode == "quota-base-download" && baseGets != 0 {
					t.Fatalf("rejected publication reached delivery: manifest=%t base downloads=%d", committed, baseGets)
				}
				if _, err := os.Lstat(archivePath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("rejected archive retained: %v", err)
				}
				assertRangeScratchAbsent(t, h)
				return
			}
			var manifestSHA string
			var frozen *checkpointstore.RangeRestoreRef
			if lostAck || mode == "meta-put-error" || mode == "range-put-error" {
				requirePending(t, err)
				pub := remoteSuspensionPublication(t, h, "publish:diff")
				frozen = pub.Captured.Spec.RangeRestore
				var phase string
				mustOK(t, h.agent.journal.db.QueryRow("SELECT phase FROM checkpoint_publications WHERE key='publish:diff'").Scan(&phase))
				if phase != "delivery" || frozen == nil || frozen.BaseMetaArchive == nil {
					t.Fatalf("range refs not frozen in delivery: %s %+v", phase, frozen)
				}
				h.agent.cfg.EnableRangeUFFDRestore = false
				assertRangeScratchAbsent(t, h)
				if _, statErr := os.Stat(pub.ArchivePath); statErr != nil {
					t.Fatal(statErr)
				}
				store.mu.Lock()
				manifest := store.objects[store.key("manifests", pub.ID)]
				ramKey := store.key("uffd2", pub.Archive.SHA256)
				metaKey := store.key("uffd-meta", pub.Archive.SHA256)
				var goodMeta []byte
				if lostAck {
					if manifest == nil {
						t.Error("missing lost-ack commit")
					}
					manifestSHA = digestPayload(manifest)
					if mode == "lost-ack" {
						// An existing range object must not mask missing metadata.
						delete(store.objects, metaKey)
					}
					if mode == "lost-ack-rebuild-tombstoned" {
						// Repair needs both the omitted RAM pages and the full
						// base metadata, but no longer owns a live parent ID.
						delete(store.objects, ramKey)
						delete(store.objects, store.key("uffd-meta", baseDesc.ArchiveSHA256))
					}
					if mode == "corrupt-pin-retry" {
						goodMeta = store.objects[metaKey]
						if len(goodMeta) == 0 {
							store.mu.Unlock()
							t.Fatal("lost-ack commit did not publish its pinned metadata")
						}
						badMeta := bytes.Clone(goodMeta)
						badMeta[0] ^= 1
						store.objects[metaKey] = badMeta
					}
				} else if manifest != nil || (store.objects[metaKey] != nil) != (mode == "range-put-error") || (store.objects[ramKey] != nil) != (mode == "meta-put-error") {
					t.Error("a PUT failure either exposed the manifest or skipped the independent companion")
				}
				store.withhold, store.denyKind = mode == "known-receipt", ""
				store.mu.Unlock()
				switch mode {
				case "lost-ack-tombstoned", "lost-ack-rebuild-tombstoned":
					_, err := h.agent.checkpoints.Delete(ctx, baseReceipt.ID)
					mustOK(t, err)
				case "known-receipt":
					q := command{Operation: "checkpointPublish", Key: "publish:diff", ID: child.ID}
					confirmed := checkpointstore.Receipt{Version: 2, ID: pub.ID, ManifestSHA256: manifestSHA}
					_, err := h.agent.saveCompletion(q, pub.SnapshotID, core.Instance{}, core.Snapshot{ID: pub.SnapshotID, Owner: pub.Owner}, response{Checkpoint: &confirmed}, true)
					mustOK(t, err)
					mustOK(t, os.Remove(pub.ArchivePath))
				}
				receipt, err = s.PublishCheckpoint(ctx, child.ID, "diff")
				store.mu.Lock()
				store.withhold = false
				if mode == "corrupt-pin-retry" {
					store.objects[metaKey] = goodMeta
				}
				store.mu.Unlock()
				if mode == "corrupt-pin-retry" {
					requirePending(t, err)
					receipt, err = s.PublishCheckpoint(ctx, child.ID, "diff")
				}
			}
			mustOK(t, err)
			desc, spec, err := h.agent.checkpoints.InspectFork(ctx, receipt)
			mustOK(t, err)
			if manifestSHA != "" && receipt.ManifestSHA256 != manifestSHA || frozen != nil && !reflect.DeepEqual(frozen, spec.RangeRestore) {
				t.Fatal("replay changed the manifest or its frozen companion refs")
			}
			if mode == "template" {
				if archivePuts.Load() == 0 {
					t.Fatal("never observed the incremental archive PUT")
				}
				baseReceipt, baseDesc, err = h.agent.checkpoints.LookupBase(ctx, publisher.baseID)
				mustOK(t, err)
				_, baseSpec, err = h.agent.checkpoints.InspectFork(ctx, baseReceipt)
				mustOK(t, err)
				if baseSpec.RangeRestore != nil || publisher.baseExports.Load() != 1 {
					t.Fatal("pristine base gained its own range refs or was re-exported on first publication")
				}
				next, err := s.Capture(ctx, vm.ID, "another child")
				mustOK(t, err)
				nextReceipt, err := s.PublishCheckpoint(ctx, next.ID, "cached template")
				mustOK(t, err)
				nextDesc, nextSpec, err := h.agent.checkpoints.InspectFork(ctx, nextReceipt)
				mustOK(t, err)
				assertRangePublish(t, store, h.agent.checkpoints, nextReceipt, nextDesc, nextSpec.RangeRestore, want, true)
				if nextDesc.ParentCheckpointID != baseReceipt.ID {
					t.Fatal("cached template base was not selected")
				}

				// There is enough staging quota to download the small base,
				// but not enough to export another local template copy.
				hold, err := h.resources.ReserveCache(ctx, "test:hold-template", worker.DiskCacheStaging, h.cfg.Worker.Home, 4096, 47)
				mustOK(t, err)
				defer hold.Release()
				baseMetaKey := store.key("uffd-meta", baseDesc.ArchiveSHA256)
				store.mu.Lock()
				baseMeta := store.objects[baseMetaKey]
				delete(store.objects, baseMetaKey)
				store.mu.Unlock()
				refusedChild, err := s.Capture(ctx, vm.ID, "template stage quota")
				mustOK(t, err)
				_, err = s.PublishCheckpoint(ctx, refusedChild.ID, "template stage quota")
				store.mu.Lock()
				store.objects[baseMetaKey] = baseMeta
				store.mu.Unlock()
				var refused *Error
				if !errors.As(err, &refused) || refused.Code != "node_capacity" || refused.Pending {
					t.Fatalf("template staging quota refusal fell back to a download: %v", err)
				}
				assertRangeScratchAbsent(t, h)
			}
			if mode == "stale-import" {
				if receipt.Version != 1 || spec.RangeRestore != nil {
					t.Fatal("fresh full publication reused the imported source's refs")
				}
			} else if receipt.Version != 2 || desc.ParentCheckpointID != baseReceipt.ID {
				t.Fatalf("expected a v2 child of the full checkpoint, got %+v", desc)
			}
			pub := remoteSuspensionPublication(t, h, "publish:diff")
			if _, err := os.Stat(filepath.Dir(pub.ArchivePath)); !os.IsNotExist(err) {
				t.Fatalf("export staging not removed: %v", err)
			}
			store.mu.Lock()
			gets := store.baseGets[baseDesc.ArchiveSHA256]
			childGets := store.baseGets[desc.ArchiveSHA256]
			store.mu.Unlock()
			switch mode {
			case "remote", "legacy-base", "known-receipt":
				if gets != 1 || childGets != 0 {
					t.Fatalf("expected one full base download, got base=%d child=%d", gets, childGets)
				}
			case "lost-ack-rebuild-tombstoned":
				if childGets != 1 || gets != childGets+2 {
					t.Fatalf("expected one pinned-base rebuild: base=%d child=%d", gets, childGets)
				}
			case "lost-ack-tombstoned", "corrupt-pin-retry":
				// Resolve verifies both committed archives on replay. Only the
				// initial overlay preparation may download the base separately.
				if childGets != 1 || gets != childGets+1 {
					t.Fatalf("delivery replay repeated overlay preparation: base=%d child=%d", gets, childGets)
				}
			case "local", "template", "disabled", "replace":
				if gets != 0 {
					t.Fatalf("unexpected full base downloads: %d", gets)
				}
			}
			enabled := mode != "disabled" && mode != "stale-import"
			assertRangePublish(t, store, h.agent.checkpoints, receipt, desc, spec.RangeRestore, want, enabled)
		})
	}
}

func assertRangeScratchAbsent(t *testing.T, h *harness) {
	t.Helper()
	keys, err := h.resources.ListCacheKeys(h.cfg.Worker.Home, rangeScratchPrefix, templateBasePrefix)
	if err != nil || len(keys) != 0 {
		t.Errorf("staging charge after range preparation: %v %v", keys, err)
	}
	dir := filepath.Join(h.cfg.StateDir, "checkpoint-exports")
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Errorf("read export staging: %v", err)
	}
	for _, entry := range files {
		if strings.HasPrefix(entry.Name(), rangeScratchDirPrefix) || strings.HasPrefix(entry.Name(), templateBaseDirPrefix) {
			t.Errorf("temporary range/template staging retained: %s", entry.Name())
		}
	}
}

func assertRangePublish(t *testing.T, fixture *rangePublishS3, store *checkpointstore.Store, receipt checkpointstore.Receipt, desc checkpointstore.Descriptor, ref *checkpointstore.RangeRestoreRef, want []byte, enabled bool) {
	t.Helper()
	fixture.mu.Lock()
	present := fixture.commits[desc.ArchiveSHA256]
	meta := fixture.objects[fixture.key("uffd-meta", desc.ArchiveSHA256)]
	baseMeta := fixture.objects[fixture.key("uffd-meta", desc.BaseArchiveSHA256)]
	fixture.mu.Unlock()
	if present.meta != enabled || present.ram != enabled || (ref != nil) != enabled {
		t.Fatalf("archive version %d, enabled=%t, at manifest commit: %+v, refs: %+v", receipt.Version, enabled, present, ref)
	}
	if !enabled {
		return
	}
	if ref.FormatVersion != 2 || int64(len(meta)) != ref.MetaArchive.Bytes || digestPayload(meta) != ref.MetaArchive.SHA256 {
		t.Fatal("metadata archive does not match the published ref")
	}
	if receipt.Version == 2 {
		if !present.baseMeta || ref.BaseMetaArchive == nil || int64(len(baseMeta)) != ref.BaseMetaArchive.Bytes || digestPayload(baseMeta) != ref.BaseMetaArchive.SHA256 {
			t.Fatal("base metadata archive was not committed before the child under its pinned digest")
		}
	} else if ref.BaseMetaArchive != nil {
		t.Fatal("full archive unexpectedly pins a base")
	}
	reader, err := store.OpenRangeChunkV2ForReceipt(t.Context(), receipt, ref, true)
	mustOK(t, err)
	defer reader.Close()
	if reader.Key() != fixture.key("uffd2", desc.ArchiveSHA256) || reader.ChunkSize() != 1<<20 || reader.LogicalSize() != uint64(len(want)) {
		t.Fatal("missing or incorrectly sized companion")
	}
	for i, offset := 0, 0; offset < len(want); i, offset = i+1, offset+1<<20 {
		got, err := reader.ReadChunk(t.Context(), i)
		mustOK(t, err)
		if !bytes.Equal(got, want[offset:offset+1<<20]) {
			t.Fatalf("chunk %d differs from the complete target memory", i)
		}
	}
}

func TestRangeMetadataPreservesExtentBoundaries(t *testing.T) {
	const page = checkpointstore.SparsePageSize
	descriptor := []byte("{\n   \"capture\": \"descriptor whitespace\"\n}\n")
	root := bytes.Repeat([]byte{7}, 45*page+39)
	for _, magic := range []string{checkpointstore.ArchiveMagicFull, checkpointstore.ArchiveMagicDiff} {
		t.Run(fmt.Sprintf("%q", magic), func(t *testing.T) {
			emit := func(out io.Writer, withMemory bool) {
				t.Helper()
				count := 2
				if withMemory {
					count++
				}
				w, err := checkpointstore.NewArchiveWriterWithWorkers(out, descriptor, count, magic, 1)
				mustOK(t, err)
				mode := checkpointstore.ArchiveMemberModeReplace
				if magic == checkpointstore.ArchiveMagicDiff {
					mode = checkpointstore.ArchiveMemberModeOverlay
				}
				mustOK(t, w.BeginMember("rootfs.ext4", int64(len(root))+page, mode))
				// Two adjacent extents, the second spans the reader's buffer
				// and ends on an unaligned logical EOF. Neither may be split.
				mustOK(t, w.WriteExtent(page, root[:page]))
				mustOK(t, w.WriteExtent(2*page, root[page:]))
				mustOK(t, w.EndMember())
				if withMemory {
					mustOK(t, w.BeginMember("snapshot.mem", 1<<20, checkpointstore.ArchiveMemberModeReplace))
					mustOK(t, w.WriteExtent(0, root[:2*page]))
					mustOK(t, w.EndMember())
				}
				mustOK(t, w.BeginMember("snapshot.state", 5, checkpointstore.ArchiveMemberModeReplace))
				mustOK(t, w.WriteExtent(0, []byte("state")))
				mustOK(t, w.EndMember())
				mustOK(t, w.Close())
			}
			file, err := os.CreateTemp(t.TempDir(), "full-*")
			mustOK(t, err)
			emit(file, true)
			src, err := checkpointstore.NewArchiveReader(file)
			mustOK(t, err)
			mustOK(t, file.Close())
			defer src.Close()
			var got, repeat, want bytes.Buffer
			emit(&want, false)
			mustOK(t, checkpointstore.SplitRangeArchive(t.Context(), src, magic, 1<<20, &got, nil, nil))
			mustOK(t, checkpointstore.SplitRangeArchive(t.Context(), src, magic, 1<<20, &repeat, nil, nil))
			if !bytes.Equal(got.Bytes(), repeat.Bytes()) {
				t.Fatal("metadata archive bytes changed on repeat")
			}
			envelope := 16 + len(descriptor)
			if !bytes.Equal(got.Bytes()[:envelope], want.Bytes()[:envelope]) {
				t.Fatal("metadata archive changed the descriptor envelope")
			}
			decoder, err := zstd.NewReader(nil)
			mustOK(t, err)
			defer decoder.Close()
			actualMembers, err := decoder.DecodeAll(got.Bytes()[envelope:], nil)
			mustOK(t, err)
			expectedMembers, err := decoder.DecodeAll(want.Bytes()[envelope:], nil)
			mustOK(t, err)
			if !bytes.Equal(actualMembers, expectedMembers) {
				t.Fatal("metadata did not preserve member modes or exact extent boundaries")
			}
		})
	}
}
