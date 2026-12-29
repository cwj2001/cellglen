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
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent/checkpointtest"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Keep the model's capture proof but export real Firecracker archive members.
type rangePublishEngine struct {
	*incrementalCheckpointModel
	full     []checkpointstore.ArchiveSourceMember
	diff     []checkpointstore.DiffSourceMember
	trailing bool
}

func (e *rangePublishEngine) ExportCheckpoint(ctx context.Context, s core.Snapshot, _ worker.CheckpointCapture, path string) error {
	return e.export(ctx, s, path, false)
}

func (e *rangePublishEngine) ExportDiffCheckpoint(ctx context.Context, s core.Snapshot, _ worker.CheckpointCapture, path string) error {
	return e.export(ctx, s, path, true)
}

func (e *rangePublishEngine) export(ctx context.Context, s core.Snapshot, path string, diff bool) error {
	e.graphMu.Lock()
	graph := e.archives[s.EngineRef].Graph
	e.graphMu.Unlock()
	descriptor, err := json.Marshal(graph)
	if err != nil {
		return err
	}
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

type rangePublishS3 struct {
	nodeCheckpointS3
	baseSHA, rangePut                    string
	committed, presentAtCommit, withhold bool
}

func newRangePublishS3(t *testing.T, mode string) *rangePublishS3 {
	t.Helper()
	s := &rangePublishS3{}
	s.objects = make(map[string][]byte)
	s.config = checkpointtest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		key := strings.TrimPrefix(r.URL.Path, "/private-checkpoints/")
		put := r.Method == http.MethodPut
		if put && s.committed {
			t.Errorf("write after child manifest commit: %s", key)
		}
		if !s.committed && r.Method == http.MethodGet && strings.HasSuffix(key, "/archives/"+s.baseSHA) {
			s.archiveGets++
		}
		if put && s.baseSHA != "" && strings.Contains(key, "/manifests/") {
			s.committed = true
			s.presentAtCommit = s.objects[s.rangePut] != nil
			if mode == "lost-ack" {
				// Commit, but lose both the acknowledgement and immediate resolution.
				checkpointtest.ServeObjects(httptest.NewRecorder(), r, s.objects)
				s.withhold = true
			}
		}
		isRange := strings.Contains(key, "/uffd/")
		if isRange {
			if mode == "disabled" || s.baseSHA == "" {
				t.Errorf("unexpected companion request: %s %s", r.Method, key)
			}
			if put {
				if s.rangePut != "" {
					t.Error("repeated companion PUT")
				}
				s.rangePut = key
			}
			// The shared fixture serves whole objects. Honor the reader's pinned
			// byte ranges with the same ETag as its HEAD response.
			if data := s.objects[key]; data != nil && r.Method == http.MethodGet {
				w.Header().Set("ETag", `"test-`+digestPayload(data)+`"`)
				http.ServeContent(w, r, key, time.Unix(1, 0), bytes.NewReader(data))
				return
			}
		}
		if s.withhold || isRange && put && mode == "put-error" {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, "<Error><Code>AccessDenied</Code></Error>")
			return
		}
		checkpointtest.ServeObjects(w, r, s.objects)
	}))
	return s
}

func TestRangeCompanionUnlinkedAndBounded(t *testing.T) {
	dir := t.TempDir()
	var records [4]checkpointPublication
	for i := range records {
		file, err := os.CreateTemp(dir, "diff-*")
		mustOK(t, err)
		w, err := checkpointstore.NewDiffArchiveWriterWithWorkers(file, fmt.Appendf(nil, `{"id":%d}`, i), 1, 0)
		mustOK(t, err)
		mustOK(t, w.BeginMember("snapshot.mem", 1<<20, checkpointstore.ArchiveMemberModeReplace))
		mustOK(t, w.EndMember())
		mustOK(t, w.Close())
		mustOK(t, file.Close())
		record := &records[i]
		record.ArchivePath, record.Parent = file.Name(), &checkpointstore.ParentRef{}
		record.Archive, err = hashCheckpointFile(t.Context(), file.Name(), nil)
		mustOK(t, err)
		record.Captured.Spec.Runtime.MemoryMB = 1
	}

	// Hold PUTs open so both scratch files are live and no slot can be reused.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered := make(chan struct{}, len(records))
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
	a := &Agent{cfg: Config{EnableRangeUFFDRestore: true}, checkpoints: st}
	var wg sync.WaitGroup
	for _, record := range records {
		wg.Go(func() { a.maybePublishRangeChunkCompanion(ctx, nil, record) })
	}
	for range 2 {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("two companion uploads did not start")
		}
	}
	// A cancelled waiter must return without either upload releasing its slot.
	waiter, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	done := make(chan struct{})
	wg.Go(func() {
		a.maybePublishRangeChunkCompanion(waiter, nil, records[0])
		close(done)
	})
	select {
	case <-entered:
		t.Error("more than two concurrent companion uploads")
	case <-done:
		if !errors.Is(waiter.Err(), context.DeadlineExceeded) {
			t.Error("waiter returned before cancellation")
		}
	case <-ctx.Done():
		t.Fatal("cancelled companion remained blocked")
	}
	entries, err := os.ReadDir(dir)
	mustOK(t, err)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "range-mem-") || strings.HasPrefix(entry.Name(), "range-uffd-") {
			t.Errorf("linked companion scratch file during PUT: %s", entry.Name())
		}
	}
	close(release)
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(objects) != len(records) {
		t.Fatalf("published %d of %d companions", len(objects), len(records))
	}
}

func TestPublishIncrementalRangeChunkCompanion(t *testing.T) {
	const page = checkpointstore.SparsePageSize
	base := make([]byte, 2<<20)
	copy(base, bytes.Repeat([]byte{0x11}, 256<<10))
	base[len(base)-page] = 0x22
	want := bytes.Clone(base)
	copy(want[page:], bytes.Repeat([]byte{0x33}, 192<<10))
	clear(want[len(want)-page:]) // An explicit overlay zero makes the entire second chunk sparse.

	// The local resolver has RAM only. Neither disk nor state can be cloned from it.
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

	for _, mode := range []string{"local", "s3", "disabled", "put-error", "lost-ack", "replace", "no-memory", "wrong-size", "trailing-data"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			store := newRangePublishS3(t, mode)
			pool, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
			mustOK(t, err)
			t.Cleanup(func() { pool.Close() })
			h := newHarnessConfig(t, pool, 12000, 12015)
			h.cfg.CheckpointStore, h.cfg.EnableRangeUFFDRestore = &store.config, mode != "disabled"
			h.cfg.Worker.MemoryMB = 2
			h.engine.cfg = h.cfg.Worker
			model := newCheckpointModel(h.engine)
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
			if mode == "local" {
				engine = struct {
					*rangePublishEngine
					localBaseIncrementalImportBackend
				}{publisher, local}
			}
			s := startRemoteSuspensionHarness(t, h, engine, true)
			vm, err := s.Create(ctx, h.request())
			mustOK(t, err)
			parent, err := s.Capture(ctx, vm.ID, "base")
			mustOK(t, err)
			baseReceipt, err := s.PublishCheckpoint(ctx, parent.ID, "full")
			mustOK(t, err)
			baseDesc, err := s.CheckpointInfo(ctx, baseReceipt)
			mustOK(t, err)
			store.mu.Lock()
			store.baseSHA = baseDesc.ArchiveSHA256
			store.mu.Unlock()
			publisher.baseID, local.baseID = parent.ID, baseReceipt.ID
			child, err := s.Capture(ctx, vm.ID, "child")
			mustOK(t, err)
			receipt, err := s.PublishCheckpoint(ctx, child.ID, "diff")
			if mode == "lost-ack" {
				requirePending(t, err)
				store.mu.Lock()
				store.withhold = false
				store.mu.Unlock()
				receipt, err = s.PublishCheckpoint(ctx, child.ID, "diff")
			}
			mustOK(t, err)
			desc, err := s.CheckpointInfo(ctx, receipt)
			mustOK(t, err)
			if baseReceipt.Version != 1 || receipt.Version != 2 || desc.ParentCheckpointID != baseReceipt.ID {
				t.Fatalf("expected a v2 child of the full checkpoint, got %+v", desc)
			}
			pub := remoteSuspensionPublication(t, h, "publish:diff")
			if _, err := os.Stat(filepath.Dir(pub.ArchivePath)); !os.IsNotExist(err) {
				t.Fatalf("export staging not removed: %v", err)
			}
			key := store.config.Prefix + "/v1/uffd/" + desc.ArchiveSHA256
			store.mu.Lock()
			put, present, gets := store.rangePut, store.presentAtCommit, store.archiveGets
			store.mu.Unlock()
			published := mode == "local" || mode == "s3" || mode == "replace" || mode == "lost-ack"
			if present != published || (put == key) != (published || mode == "put-error") {
				t.Fatalf("companion PUT %q, present at commit=%t; expected key %q, published=%t", put, present, key, published)
			}
			if mode == "s3" && gets != 1 || (mode == "local" || mode == "disabled" || mode == "replace" || mode == "no-memory") && gets != 0 {
				t.Fatalf("unexpected base archive downloads: %d", gets)
			}
			bound, holder, err := h.agent.tryOpenRemoteRangeReader(ctx, receipt)
			mustOK(t, err)
			if !published {
				if holder != nil || worker.RemoteRangeReaderFromContext(bound) != nil {
					t.Fatal("missing companion did not fall back to the archive")
				}
				return
			}
			reader := worker.TakeRemoteRangeReader(bound)
			if reader == nil || reader.Key() != key || reader.ChunkSize() != 1<<20 || reader.LogicalSize() != uint64(len(want)) {
				t.Fatal("missing or incorrectly sized companion")
			}
			pager, err := worker.NewRangeChunkUFFDBacking(bound, reader, nil, false)
			mustOK(t, err)
			t.Cleanup(func() { mustOK(t, pager.Close()) })
			got := bytes.Repeat([]byte{0xff}, len(want))
			mustOK(t, pager.ReadAt(got, 0))
			if !bytes.Equal(got, want) {
				t.Fatal("base-free UFFD paging did not reproduce the complete target RAM")
			}
			zero, err := reader.ReadChunk(ctx, 1)
			mustOK(t, err)
			if !bytes.Equal(zero, want[1<<20:]) {
				t.Fatal("explicit overlay zero fell through to the base")
			}
		})
	}
}
