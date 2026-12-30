package checkpointstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestIncrementalParentAndBlobIntegrity(t *testing.T) {
	ctx := t.Context()
	f := newS3Fixture(t)
	s := f.open(t)
	spec := forkSpec()
	var base, diff bytes.Buffer
	if err := WriteFullArchive(ctx, &base, []byte(`{}`), []ArchiveSourceMember{{Name: "image", Path: privateArchive(t, []byte("data"))}}); err != nil {
		t.Fatal(err)
	}
	w, err := NewDiffArchiveWriterWithWorkers(&diff, []byte(`{}`), 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.BeginMember("image", 4, ArchiveMemberModeOverlay); err != nil {
		t.Fatal(err)
	}
	if err := w.EndMember(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	basePath, diffPath := privateArchive(t, base.Bytes()), privateArchive(t, diff.Bytes())
	parent := ParentRef{"parent", digest(base.Bytes()), int64(base.Len())}
	if _, err := s.Publish(ctx, parent.CheckpointID, basePath, spec); err != nil {
		t.Fatal(err)
	}
	r, err := s.PublishIncremental(ctx, "child", diffPath, spec, parent)
	if err != nil {
		t.Fatal(err)
	}
	baseKey := s.key("archives", parent.BaseArchiveSHA256)
	childKey := s.key("manifests", r.ID)
	parentKey := s.key("manifests", parent.CheckpointID)
	var childManifest, fullManifest manifest
	f.mu.Lock()
	childErr := json.Unmarshal(f.objects[childKey], &childManifest)
	parentErr := json.Unmarshal(f.objects[parentKey], &fullManifest)
	f.mu.Unlock()
	if err := errors.Join(childErr, parentErr); err != nil {
		t.Fatal(err)
	}
	replace := func(t *testing.T, key string, data []byte) {
		t.Helper()
		f.mu.Lock()
		old := f.objects[key]
		if data == nil {
			delete(f.objects, key)
		} else {
			f.objects[key] = data
		}
		f.mu.Unlock()
		t.Cleanup(func() {
			f.mu.Lock()
			f.objects[key] = old
			f.mu.Unlock()
		})
	}
	checkCorrupt := func(t *testing.T, receipt Receipt, badMetadata bool) {
		t.Helper()
		if _, err := s.Resolve(ctx, receipt.ID, receipt.ManifestSHA256); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("Resolve: %v", err)
		}
		if badMetadata {
			if _, err := s.Inspect(ctx, receipt); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Inspect: %v", err)
			}
		}
		stage := privateDestination(t)
		if _, err := s.Materialize(ctx, receipt, stage); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("Materialize: %v", err)
		}
		assertEmptyStageParent(t, stage)
	}
	t.Run("invalid publication", func(t *testing.T) {
		wrongRuntime := spec
		wrongRuntime.Runtime.CPUCount++
		wrongDigest := parent
		wrongDigest.BaseArchiveSHA256 = digest([]byte("foreign"))
		wrongSize := parent
		wrongSize.BaseArchiveBytes++
		for _, tc := range []struct {
			path string
			spec ForkSpec
			base ParentRef
		}{
			{basePath, spec, parent}, {diffPath, wrongRuntime, parent}, {diffPath, spec, wrongDigest}, {diffPath, spec, wrongSize},
			{diffPath, spec, ParentRef{"missing", parent.BaseArchiveSHA256, parent.BaseArchiveBytes}},
			{diffPath, spec, ParentRef{r.ID, digest(diff.Bytes()), int64(diff.Len())}},
		} {
			if _, err := s.PublishIncremental(ctx, "rejected", tc.path, tc.spec, tc.base); err == nil {
				t.Fatalf("accepted invalid publication against %s", tc.base.CheckpointID)
			}
		}
		if _, err := s.Resolve(ctx, "rejected", ""); !errors.Is(err, ErrNotFound) {
			t.Fatalf("invalid publication left a manifest: %v", err)
		}
	})
	t.Run("missing base", func(t *testing.T) {
		replace(t, baseKey, nil)
		checkCorrupt(t, r, true)
		if _, err := s.PublishIncremental(ctx, "missing-base", diffPath, spec, parent); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("publication skipped base stat: %v", err)
		}
	})
	t.Run("truncated base", func(t *testing.T) {
		replace(t, baseKey, base.Bytes()[:base.Len()-1])
		checkCorrupt(t, r, true)
	})
	for _, blob := range []struct {
		name, key string
		data      []byte
	}{{"base", baseKey, base.Bytes()}, {"diff", s.key("archives", digest(diff.Bytes())), diff.Bytes()}} {
		t.Run("same-size tampered "+blob.name, func(t *testing.T) {
			data := bytes.Clone(blob.data)
			data[len(data)-1] ^= 1
			replace(t, blob.key, data)
			checkCorrupt(t, r, false)
			if blob.key == baseKey {
				stage := privateDestination(t)
				if _, err := s.MaterializePinnedBase(ctx, parent, stage); !errors.Is(err, ErrCorrupt) {
					t.Fatalf("companion repair accepted tampered base: %v", err)
				}
				assertEmptyStageParent(t, stage)
			}
			if _, err := s.PublishIncremental(ctx, r.ID, diffPath, spec, parent); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("replay skipped blob verification: %v", err)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*manifest)
	}{
		{"mismatched parent", func(m *manifest) { m.Archive.Bytes++ }},
		{"incremental parent", func(m *manifest) { m.Version = 2; m.ParentCheckpointID = "ancestor"; m.BaseArchive = &m.Archive }},
		{"parent runtime changed", func(m *manifest) { m.Runtime.CPUCount++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := fullManifest
			tc.change(&m)
			data, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			replace(t, parentKey, data)
			checkCorrupt(t, r, true)
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*manifest)
	}{
		{"v1 with parent", func(m *manifest) { m.Version = 1; m.BaseArchive = nil }},
		{"v1 with base", func(m *manifest) { m.Version = 1; m.ParentCheckpointID = "" }},
		{"unknown version", func(m *manifest) { m.Version = 3 }},
		{"self parent", func(m *manifest) { m.ParentCheckpointID = m.ID }},
		{"unsafe parent", func(m *manifest) { m.ParentCheckpointID = "../other" }},
		{"missing base reference", func(m *manifest) { m.BaseArchive = nil }},
		{"invalid base digest", func(m *manifest) { m.BaseArchive.SHA256 = "bad" }},
		{"zero base", func(m *manifest) { m.BaseArchive.Bytes = 0 }},
		{"oversized base", func(m *manifest) { m.BaseArchive.Bytes = s.config.MaxArchiveBytes + 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := childManifest
			m.BaseArchive = &objectRef{parent.BaseArchiveSHA256, parent.BaseArchiveBytes}
			tc.change(&m)
			data, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			replace(t, childKey, data)
			checkCorrupt(t, Receipt{Version: 1, ID: r.ID, ManifestSHA256: digest(data)}, true)
		})
	}
	for _, invalid := range []string{"diff", "base"} {
		t.Run("authenticated wrong "+invalid+" magic", func(t *testing.T) {
			m := childManifest
			if invalid == "diff" {
				m.Archive = fullManifest.Archive
			} else {
				replace(t, parentKey, nil)
				m.BaseArchive = &m.Archive
			}
			data, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			replace(t, childKey, data)
			stage := privateDestination(t)
			if _, err := s.Materialize(ctx, Receipt{Version: 2, ID: r.ID, ManifestSHA256: digest(data)}, stage); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("accepted wrong %s magic: %v", invalid, err)
			}
			assertEmptyStageParent(t, stage)
		})
	}
	t.Run("both allocations precede archive GET", func(t *testing.T) {
		stage := privateDestination(t)
		requireArchiveAllocation(t, stage, int64(base.Len()+1))
		cfg := f.config
		cfg.PreallocateMaterializedArchive = true
		prealloc, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var observed error
		f.mu.Lock()
		f.archiveGets = 0
		f.onArchiveGet = func() {
			if f.archiveGets != 1 {
				return
			}
			entries, err := os.ReadDir(stage)
			if err != nil || len(entries) != 1 {
				observed = fmt.Errorf("staging directories: %v, %v", entries, err)
				return
			}
			for name, size := range map[string]int{"base.bin": base.Len(), "archive.bin": diff.Len()} {
				info, err := os.Stat(filepath.Join(stage, entries[0].Name(), name))
				if err != nil || info.Size() != 0 || info.Sys().(*syscall.Stat_t).Blocks*512 < int64(size+1) {
					observed = fmt.Errorf("%s not allocated before download: %v, %v", name, info, err)
				}
			}
		}
		f.mu.Unlock()
		b, err := prealloc.Materialize(ctx, r, stage)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.onArchiveGet = nil
		if f.archiveGets != 2 || observed != nil {
			t.Fatalf("GETs=%d: %v", f.archiveGets, observed)
		}
	})
	t.Run("tombstoned child", func(t *testing.T) {
		if _, err := s.Delete(ctx, r.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PublishIncremental(ctx, r.ID, diffPath, spec, parent); !errors.Is(err, ErrConflict) {
			t.Fatalf("republished tombstoned child: %v", err)
		}
		if _, err := s.Resolve(ctx, r.ID, ""); !errors.Is(err, ErrNotFound) {
			t.Fatalf("tombstoned child still visible: %v", err)
		}
		b, err := s.Materialize(ctx, r, privateDestination(t))
		if err != nil {
			t.Fatalf("admitted incremental restore failed during grace: %v", err)
		}
		if err := b.Close(); err != nil {
			t.Fatal(err)
		}
	})
}
