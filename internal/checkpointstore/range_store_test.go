package checkpointstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCaptureV4PinsOnlyCompanionSpecs(t *testing.T) {
	s := newS3Fixture(t).open(t)
	ref := RangeRestoreRef{
		FormatVersion: 2, MetaArchive: objectRef{digest([]byte("metadata")), 1024},
		RangeObject: objectRef{digest([]byte("memory")), 2048}, IndexSHA256: digest([]byte("index")),
	}
	spec := workspaceVolumeTestSpec(t)
	spec.RequiredLabels = map[string]string{"rack": "one"}
	for _, volumes := range []bool{true, false} {
		if !volumes {
			spec.WorkspaceLeases, spec.WorkspaceVolumes, spec.RequiredLabels = WorkspaceFree, nil, nil
		}
		legacy := workspaceTestJSON(t, spec)
		spec.RangeRestore = &ref
		wire := workspaceTestJSON(t, spec)
		var decoded ForkSpec
		if !strings.HasPrefix(wire, `{"captureVersion":4,`) || strings.Count(wire, `"rangeRestore":`) != 1 ||
			json.Unmarshal([]byte(wire), &decoded) != nil || !reflect.DeepEqual(spec, decoded) {
			t.Fatal("capture v4 lost fork, placement, workspace or range pins")
		}
		for _, bad := range []string{
			strings.Replace(wire, `"captureVersion":4`, `"captureVersion":3`, 1),
			strings.Replace(wire, `"formatVersion":2`, `"formatVersion":1`, 1),
			strings.Replace(wire, `"formatVersion":2`, `"formatVersion":2,"formatVersion":2`, 1),
			strings.Replace(wire, `"bytes":1024`, `"bytes":0`, 1),
			strings.Replace(wire, ref.RangeObject.SHA256, "not-a-digest", 1),
			strings.Replace(wire, ref.IndexSHA256, "", 1),
			strings.Replace(wire, workspaceTestJSON(t, ref), "null", 1),
		} {
			if err := json.Unmarshal([]byte(bad), &decoded); !errors.Is(err, ErrCorrupt) {
				t.Fatal("accepted malformed or unpinned range reference")
			}
		}
		if err := json.Unmarshal([]byte(legacy), &decoded); err != nil || decoded.RangeRestore != nil || workspaceTestJSON(t, decoded) != legacy {
			t.Fatal("legacy capture retained new pins or changed bytes")
		}
		spec.RangeRestore = nil
	}

	spec.RangeRestore = &ref
	sha := digest([]byte("full"))
	receipt, err := s.ExpectedReceipt("capture", sha, 4, spec)
	if err != nil {
		t.Fatal(err)
	}
	wire := workspaceTestJSON(t, spec)
	manifest := fmt.Sprintf(`{"version":1,"id":"capture","archive":{"sha256":"%s","bytes":4},"spec":{"sha256":"%s","bytes":%d},"runtime":%s}`, sha, digest([]byte(wire)), len(wire), workspaceTestJSON(t, spec.Runtime))
	if receipt.ManifestSHA256 != digest([]byte(manifest)) {
		t.Fatal("v4 changed the canonical v1 manifest layout")
	}
	ref.IndexSHA256 = digest([]byte("other index"))
	if changed, err := s.ExpectedReceipt("capture", sha, 4, spec); err != nil || changed == receipt {
		t.Fatal("index digest is not covered by the receipt")
	}
	parent := ParentRef{"parent", sha, 4}
	if _, err := s.ExpectedIncrementalReceipt("capture", sha, 4, spec, parent); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted incremental pins without base metadata")
	}
	ref.BaseMetaArchive = &ref.MetaArchive
	if _, err := s.ExpectedReceipt("capture", sha, 4, spec); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted standalone pins with a spurious base")
	}
}

func TestRangeReceiptPinsAndDeletionGrace(t *testing.T) {
	ctx := t.Context()
	f := newS3Fixture(t)
	s := f.open(t)
	ram := bytes.Repeat([]byte("memory-1"), 1<<17)
	file := unlinkedRangeFile(t)
	n, sum, index, err := EncodeRangeChunkedV2ToFile(ctx, bytes.NewReader(ram), file, int64(len(ram)), 1<<20, EncodeRangeChunkOptions{Zstd: true})
	if err != nil {
		t.Fatal(err)
	}
	archive := []byte("full archive")
	sha := digest(archive)
	if err := s.PutRangeChunkV2File(ctx, sha, file, n, sum); err != nil {
		t.Fatal(err)
	}
	spec := forkSpec()
	spec.Runtime.MemoryMB, spec.Runtime.RAMBytes = 1, 1<<20
	ref := &RangeRestoreRef{FormatVersion: 2, MetaArchive: objectRef{digest(nil), 120}, RangeObject: objectRef{sum, n}, IndexSHA256: index}
	spec.RangeRestore = ref
	receipt, err := s.Publish(ctx, "range", privateArchive(t, archive), spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*RangeRestoreRef){
		func(r *RangeRestoreRef) { r.IndexSHA256 = digest(nil) },
		func(r *RangeRestoreRef) { r.RangeObject.Bytes++ },
		func(r *RangeRestoreRef) { r.RangeObject.SHA256 = digest(nil) },
		func(r *RangeRestoreRef) { r.MetaArchive.Bytes++ },
		func(r *RangeRestoreRef) { r.BaseMetaArchive = &r.MetaArchive },
	} {
		other := *ref
		mutate(&other)
		if r, err := s.OpenRangeChunkV2ForReceipt(ctx, receipt, &other, false); r != nil || !errors.Is(err, ErrCorrupt) {
			t.Fatalf("accepted different caller pins: %v", err)
		}
	}
	if err := s.PutRangeChunkObject(ctx, sha, newRangeTestClient(t, rangeTestPages(1), EncodeRangeChunkOptions{}).data); err != nil {
		t.Fatal(err)
	}
	if r, _, _, err := s.OpenRangeChunkForReceipt(ctx, receipt, RangeChunkReaderOptions{}); r != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("opened a legacy object for an authenticated capture: %v", err)
	}
	spec.Runtime.MemoryMB, spec.Runtime.RAMBytes = 2, 2<<20
	wrong, err := s.Publish(ctx, "wrong-size", privateArchive(t, archive), spec)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := s.OpenRangeChunkV2ForReceipt(ctx, wrong, ref, true); r != nil || !errors.Is(err, ErrCorrupt) {
		t.Fatalf("accepted mismatched logical size: %v", err)
	}
	if _, err := s.Delete(ctx, receipt.ID); err != nil {
		t.Fatal(err)
	}
	if r, err := s.OpenRangeChunkV2ForReceipt(ctx, receipt, ref, true); r != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("new admission after deletion: %v", err)
	}
	r, err := s.OpenRangeChunkV2ForReceipt(ctx, receipt, ref, false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if data, err := r.ReadChunk(ctx, 0); err != nil || !bytes.Equal(data, ram) {
		t.Fatalf("admitted restore lost RAM during deletion grace: %v", err)
	}
}

func TestVerifyRangeCompanionsRefreshesPinnedDelivery(t *testing.T) {
	ctx := t.Context()
	f := newS3Fixture(t)
	s := f.open(t)
	pages := rangeTestPages(2)
	wire, ref, logicalSize := encodeRangeV2TestObject(t, pages, EncodeRangeChunkOptions{})
	sha := digest([]byte("child"))
	parent := ParentRef{CheckpointID: "retired", BaseArchiveSHA256: digest([]byte("parent")), BaseArchiveBytes: 6}
	ref.MetaArchive = objectRef{digest([]byte("diff")), 4}
	ref.BaseMetaArchive = &objectRef{digest([]byte("base")), 4}
	key := s.key("uffd2", sha)
	objects := map[string][]byte{
		key:                     wire.data,
		s.key("uffd-meta", sha): []byte("diff"),
		s.key("uffd-meta", parent.BaseArchiveSHA256): []byte("base"),
	}
	f.mu.Lock()
	for k, data := range objects {
		f.putObject(k, data)
		f.lastMod[k] = time.Now().Add(-MinGCGracePeriod)
	}
	f.mu.Unlock()
	reader, err := OpenRangeChunkV2(ctx, s.RangeClient(), key, RangeChunkReaderOptions{}, &ref, logicalSize)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	before := reader.ETag()
	if err := s.VerifyRangeCompanions(ctx, sha, &parent, &ref); err != nil {
		t.Fatal(err)
	}
	// The signed range GET races an actual CopyObject in the S3 fixture.
	got, err := reader.ReadChunk(ctx, 0)
	if err != nil || !bytes.Equal(got, pages[0]) || reader.ETag() == before {
		t.Fatalf("active reader did not reauthenticate refreshed bytes: %v", err)
	}
	f.mu.Lock()
	for k := range objects {
		if f.puts[k] != 2 || time.Since(f.lastMod[k]) >= immutableRefreshAge {
			t.Errorf("stale committed companion not refreshed: %s", k)
		}
	}
	delete(f.objects, s.key("uffd-meta", sha))
	f.mu.Unlock()
	if err := s.VerifyRangeCompanions(ctx, sha, &parent, &ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing metadata did not require regeneration: %v", err)
	}
	f.mu.Lock()
	f.objects[key][0] ^= 1
	f.mu.Unlock()
	if err := s.VerifyRangeCompanions(ctx, sha, &parent, &ref); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("missing metadata masked same-sized RAM corruption: %v", err)
	}
}

func TestCompanionReuseVerifiesAndRefreshes(t *testing.T) {
	ctx := t.Context()
	f := newS3Fixture(t)
	s := f.open(t)
	body := bytes.Repeat([]byte{0xa7}, 256)
	file := unlinkedRangeFile(t)
	if _, err := file.Write(body); err != nil {
		t.Fatal(err)
	}
	for kind, put := range map[string]func(context.Context, string, *os.File, int64, string) error{
		"uffd": s.PutRangeChunkFile, "uffd2": s.PutRangeChunkV2File, "uffd-meta": s.PutRangeMetaFile,
	} {
		for _, mode := range []string{"HEAD", "412"} {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				sha := digest([]byte(mode))
				key := s.key(kind, sha)
				seed := func() {
					f.objects[key] = bytes.Clone(body)
					f.lastMod[key] = time.Now().Add(-MinGCGracePeriod)
				}
				f.mu.Lock()
				if mode == "HEAD" {
					seed()
				} else {
					f.beforePut = func(_ context.Context, k string) {
						f.mu.Lock()
						defer f.mu.Unlock()
						if k == key {
							seed()
							f.beforePut = nil
						}
					}
				}
				f.mu.Unlock()
				for range 2 {
					if err := put(ctx, sha, file, int64(len(body)), digest(body)); err != nil {
						t.Fatal(err)
					}
				}
				f.mu.Lock()
				copies, modified := f.puts[key], f.lastMod[key]
				seed()
				f.objects[key][0] ^= 1
				f.mu.Unlock()
				if copies != 1 || time.Since(modified) >= immutableRefreshAge {
					t.Fatalf("expected one refresh of old bytes, got %d writes at %v", copies, modified)
				}
				if err := put(ctx, sha, file, int64(len(body)), digest(body)); !errors.Is(err, ErrCorrupt) {
					t.Fatalf("accepted same-sized corrupt companion: %v", err)
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				if f.puts[key] != copies {
					t.Fatal("refreshed corrupt companion")
				}
			})
		}
	}
}
