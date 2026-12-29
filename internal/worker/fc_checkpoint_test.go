package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
)

func writeFCDescriptor(dir, sourceID string) error {
	return writeFCTemplateDescriptor(dir, sourceID, "")
}

func writeFCTemplateDescriptor(dir, sourceID, templateID string) error {
	return writeFCSizedDescriptor(dir, sourceID, templateID, nil)
}

func writeFCSizedDescriptor(dir, sourceID, templateID string, sizes map[string]int64) error {
	return (fcCheckpointDescriptor{SourceID: sourceID, TemplateID: templateID, Sizes: sizes}).write(dir)
}

// fcCheckpointFixture builds a Firecracker worker with pinned VMM/kernel files
// and one published capture; it returns the worker and the capture snapshot.
func fcCheckpointFixture(t *testing.T) (*Firecracker, core.Snapshot) {
	t.Helper()
	f, _, i, _ := fcSuspensionFixture(t)
	c, _ := fcTemplateFixture(t, 8)
	c.Home = f.Config().Home
	if err := os.Chmod(c.Home, 0700); err != nil {
		t.Fatal(err)
	}
	meta, cache, err := loadFCTemplate(c)
	if err != nil {
		t.Fatal(err)
	}
	f.w.config, f.template, f.validatedTemplate = c, cache, meta
	snapshot := core.Snapshot{ID: "p-capture", SourceID: i.ID, EngineRef: "platform-p-capture:capture"}
	capture := filepath.Join(f.Config().Home, "snapshots", snapshot.ID)
	if err := os.MkdirAll(capture, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"rootfs.ext4": "disk" + strings.Repeat("\x00", 4096), "snapshot.mem": "memory", "snapshot.state": "state"} {
		if err := os.WriteFile(filepath.Join(capture, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fcSparseDisk(t, filepath.Join(capture, "rootfs.ext4"), int64(c.DiskSizeMB)<<20)
	if err := writeFCDescriptor(capture, i.ID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(capture, "complete"), []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return f, snapshot
}

func TestFirecrackerCaptureIgnoresRetiredLifecycleHooks(t *testing.T) {
	f, _, i := fcCycleFixture(t)
	const hooks = `{"beforeSnapshot":["/bin/false"],"afterRestore":["/bin/false"]}`
	f.validatedTemplate.LifecycleHooks = hooks
	for _, id := range []string{"legacy-manifest", "legacy-metadata"} {
		t.Run(id, func(t *testing.T) {
			if id == "legacy-metadata" {
				f.validatedTemplate.LifecycleHooks = ""
				i.Metadata = map[string]string{"cellglen.lifecycleHooks": hooks}
			}
			ref, err := f.Capture(t.Context(), i, id)
			fcMust(t, err)
			if ref != "platform-"+id+":capture" {
				t.Fatalf("capture returned %q", ref)
			}
			_, descriptor, err := readFCDescriptor(filepath.Join(f.Config().Home, "snapshots", id))
			fcMust(t, err)
			if bytes.Contains(descriptor, []byte("lifecycleHooks")) {
				t.Fatalf("new checkpoint propagated retired hooks: %s", descriptor)
			}
		})
	}
}

func fcAddRetiredCheckpointHooks(t *testing.T, f *Firecracker, id string) []byte {
	t.Helper()
	path := filepath.Join(f.Config().Home, "snapshots", id, fcDescriptorName)
	encoded := bytes.TrimSpace(fcBytes(t, path))
	encoded = append(encoded[:len(encoded)-1], `,"lifecycleHooks":{"afterRestore":["/bin/false"]}}`...)
	fcMust(t, os.WriteFile(path, encoded, 0600))
	return encoded
}

func fcAssertRetiredCheckpointHooksRefused(t *testing.T, err error) {
	t.Helper()
	var startup *StartupError
	if !errors.Is(err, ErrRetiredCheckpointHooks) || !errors.As(err, &startup) || startup.NativeStarted() || !startup.CleanupComplete() || startup.StartupStage() != "retired lifecycle hooks" {
		t.Fatalf("expected clean pre-native refusal for retired lifecycle hooks, got %v", err)
	}
}

func TestLegacyCheckpointHookDescriptorRetainsOriginalIdentity(t *testing.T) {
	dir := t.TempDir()
	const legacy = `{"schema":"firecracker.checkpoint/2","sourceID":"source","captureID":"0123456789abcdef0123456789abcdef","sizes":{"rootfs.ext4":1048576,"snapshot.mem":134217728,"snapshot.state":256},"lifecycleHooks":{"afterRestore":["/bin/false"]}}`
	fcMust(t, os.WriteFile(filepath.Join(dir, fcDescriptorName), []byte(legacy), 0600))

	d, encoded, err := readFCDescriptor(dir)
	fcMust(t, err)
	if d.SourceID != "source" || !d.matchesDisk(1) || string(encoded) != legacy {
		t.Fatalf("legacy checkpoint identity changed: %+v; original bytes: %q", d, encoded)
	}
	freshDir := t.TempDir()
	fcMust(t, d.write(freshDir))
	_, fresh, err := readFCDescriptor(freshDir)
	fcMust(t, err)
	if bytes.Contains(fresh, []byte("lifecycleHooks")) {
		t.Fatalf("new checkpoint propagated retired hooks: %s", fresh)
	}
}

func TestFirecrackerCheckpointDescriptorInit(t *testing.T) {
	const legacy = `{"schema":"firecracker.checkpoint/2","sourceID":"source","captureID":"0123456789abcdef0123456789abcdef","sizes":{"rootfs.ext4":1,"snapshot.mem":1,"snapshot.state":1}}`
	dir := t.TempDir()
	path := filepath.Join(dir, fcDescriptorName)
	fcMust(t, os.WriteFile(path, []byte(legacy), 0600))
	d, _, err := readFCDescriptor(dir)
	fcMust(t, err)
	encoded, err := json.Marshal(d)
	fcMust(t, err)
	if d.Init != "" || string(encoded) != legacy {
		t.Fatalf("legacy descriptor changed: %s", encoded)
	}
	for _, tc := range []struct {
		init string
		ok   bool
	}{
		{"/.cellglen-envd", true},
		{"/init.sh", false},
		{"/bin/sh", false},
		{"/.cellglen-envd init=/bin/sh", false},
	} {
		d.Init = tc.init
		encoded, err := json.Marshal(d)
		fcMust(t, err)
		fcMust(t, os.WriteFile(path, encoded, 0600))
		got, _, err := readFCDescriptor(dir)
		if tc.ok && (err != nil || got.Init != tc.init) || !tc.ok && err == nil {
			t.Errorf("reading descriptor init %q: got %q, %v", tc.init, got.Init, err)
		}
	}
}

func TestFirecrackerCheckpointRefusesUnverifiedRawDiskGeometry(t *testing.T) {
	f, snapshot := fcCheckpointFixture(t)
	evidence, _, err := f.fcCaptureEvidence(snapshot.SourceID, snapshot.ID)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := readFCDescriptor(filepath.Join(f.Config().Home, "snapshots", snapshot.ID))
	if err != nil {
		t.Fatal(err)
	}
	buildArchive := func() string {
		t.Helper()
		encoded, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		var members []fcTestMember
		for _, name := range fcCheckpointFiles {
			members = append(members, fcTestMember{name: name, size: uint64(d.Sizes[name]), terminated: true})
		}
		return fcTestArchive(t, encoded, uint64(len(members)), members, true, nil)
	}
	// An otherwise valid all-hole sparse archive proves structure/decode errors
	// cannot mask a missing disk-geometry check in either admission or import.
	valid := buildArchive()
	if _, err = f.InspectCheckpointArchive(context.Background(), openArchive(t, valid), evidence.Runtime); err != nil {
		t.Fatalf("valid checkpoint admission failed: %v", err)
	}
	if _, _, err = fcReadArchive(context.Background(), openArchive(t, valid), evidence.Runtime, t.TempDir()); err != nil {
		t.Fatalf("valid checkpoint import failed: %v", err)
	}
	d.Sizes["rootfs.ext4"]--
	path := buildArchive()
	if _, err = f.InspectCheckpointArchive(context.Background(), openArchive(t, path), evidence.Runtime); err == nil {
		t.Fatal("checkpoint admission accepted a descriptor with mismatched disk capacity")
	}
	destination := t.TempDir()
	if _, _, err = fcReadArchive(context.Background(), openArchive(t, path), evidence.Runtime, destination); err == nil {
		t.Fatal("checkpoint import accepted mismatched disk capacity")
	}
	entries, err := os.ReadDir(destination)
	if err != nil || len(entries) != 0 {
		t.Fatalf("disk geometry refusal wrote import members: %v %v", entries, err)
	}
}

func TestFirecrackerCheckpointIdentityIgnoresMutableSourceMetadata(t *testing.T) {
	f, _ := fcCheckpointFixture(t)
	before, err := f.runtimeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(f.Config().TemplateDir, "template.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	after, err := f.runtimeIdentity()
	if err != nil || after != before {
		t.Fatalf("validated template identity changed with source metadata: before=%+v after=%+v err=%v", before, after, err)
	}
}

func fcExport(t *testing.T, f *Firecracker, snapshot core.Snapshot) (CheckpointCapture, string) {
	t.Helper()
	evidence, _, err := f.fcCaptureEvidence(snapshot.SourceID, snapshot.ID)
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	if err = os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(parent, "archive")
	if err = f.ExportCheckpoint(context.Background(), snapshot, evidence, out); err != nil {
		t.Fatal(err)
	}
	return evidence, out
}

func openArchive(t *testing.T, path string) checkpointstore.ArchiveReader {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, err := checkpointstore.NewArchiveReader(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	return reader
}

// The inspected head must equal the producer's capture evidence: this is what
// binds the remote manifest to the exact local Full.
func TestFirecrackerCheckpointArchiveHeadMatchesCapture(t *testing.T) {
	f, snapshot := fcCheckpointFixture(t)
	evidence, archive := fcExport(t, f, snapshot)
	graph, err := f.InspectCheckpointArchive(context.Background(), openArchive(t, archive), evidence.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	head, ok := graph.Head()
	if !ok || len(graph.Members) != 1 || head.ID != evidence.NativeID || head.Digest != evidence.NativeDigest || head.Name != "capture" || head.Scope != "full" {
		t.Fatalf("archive head %+v differs from capture %+v", graph, evidence)
	}
}

// A capture changed after evidence was recorded must not be exported under
// the old identity.
func TestFirecrackerCheckpointExportRefusesChangedCapture(t *testing.T) {
	f, snapshot := fcCheckpointFixture(t)
	evidence, _, err := f.fcCaptureEvidence(snapshot.SourceID, snapshot.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(f.Config().Home, "snapshots", snapshot.ID, "snapshot.mem"), []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = f.ExportCheckpoint(context.Background(), snapshot, evidence, filepath.Join(t.TempDir(), "archive")); err == nil {
		t.Fatal("export accepted a capture whose content changed after evidence")
	}
}

// A receiver with a different VMM must refuse the archive before any import.
func TestFirecrackerCheckpointRefusesForeignRuntime(t *testing.T) {
	f, snapshot := fcCheckpointFixture(t)
	evidence, archive := fcExport(t, f, snapshot)
	foreign := evidence.Runtime
	foreign.EngineSHA256 = digestBytes([]byte("other vmm"))
	if _, err := f.InspectCheckpointArchive(context.Background(), openArchive(t, archive), foreign); err == nil {
		t.Fatal("inspection accepted an archive for a different VMM")
	}
}

// Import materializes exactly the exported graph and a second import of the
// same artifact is refused rather than overwriting the published capture.
func TestFirecrackerCheckpointImportPublishesProvenGraphOnce(t *testing.T) {
	f, snapshot := fcCheckpointFixture(t)
	evidence, archive := fcExport(t, f, snapshot)
	graph, err := f.InspectCheckpointArchive(context.Background(), openArchive(t, archive), evidence.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	sha, err := fileSHA256Hex(archive)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := NewCheckpointImportFence("p-imported", f.w.resources.Identity(), f.Config().Home, sha, graph)
	if err != nil {
		t.Fatal(err)
	}
	importOnce := func() error {
		file, err := os.Open(archive)
		if err != nil {
			t.Fatal(err)
		}
		return f.ImportCheckpoint(context.Background(), file, "p-imported", graph, fence)
	}
	if err = importOnce(); err != nil {
		t.Fatal(err)
	}
	if err = f.ProveCheckpointGraph(context.Background(), "p-imported", graph); err != nil {
		t.Fatal(err)
	}
	if err = f.ProveCheckpointImportSettled(context.Background(), fence, graph); err != nil {
		t.Fatal(err)
	}
	if err = importOnce(); err == nil {
		t.Fatal("second import replaced an already published graph")
	}
	if err = f.RemoveCheckpointGraph(context.Background(), "p-imported", graph); err != nil {
		t.Fatal(err)
	}
	if err = f.ProveCheckpointGraphAbsent(context.Background(), "p-imported"); err != nil {
		t.Fatal(err)
	}
}

func fileSHA256Hex(path string) (string, error) {
	b, err := os.ReadFile(path)
	return digestBytes(b), err
}

// A deliberately small encoder lets malformed sparse records exercise the
// production parser, without sharing its validation logic.
type fcTestExtent struct {
	offset, length uint64
	body           []byte
}

type fcTestMember struct {
	name       string
	size       uint64
	extents    []fcTestExtent
	terminated bool
}

func fcTestArchive(t *testing.T, descriptor []byte, count uint64, members []fcTestMember, end bool, trailing []byte) string {
	t.Helper()
	var archive, payload bytes.Buffer
	if err := fcWriteArchiveDescriptor(&archive, descriptor); err != nil {
		t.Fatal(err)
	}
	put := func(v uint64) {
		t.Helper()
		if err := fcWriteUint64(&payload, v); err != nil {
			t.Fatal(err)
		}
	}
	put(count)
	for _, member := range members {
		put(uint64(len(member.name)))
		payload.WriteString(member.name)
		put(member.size)
		for _, extent := range member.extents {
			put(extent.offset)
			put(extent.length)
			payload.Write(extent.body)
		}
		if member.terminated {
			put(fcExtentEnd)
			put(0)
		}
	}
	if end {
		put(fcArchiveEnd)
	}
	payload.Write(trailing)
	encoder, err := zstd.NewWriter(&archive)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = encoder.Write(payload.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err = encoder.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "archive")
	if err = os.WriteFile(path, archive.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFirecrackerSparseArchiveRejectsMalformedMembers(t *testing.T) {
	f, snapshot := fcCheckpointFixture(t)
	_, descriptor, err := f.fcCaptureEvidence(snapshot.SourceID, snapshot.ID)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := readFCDescriptor(filepath.Join(f.Config().Home, "snapshots", snapshot.ID))
	if err != nil {
		t.Fatal(err)
	}
	// The fixture's MiB-aligned raw rootfs leaves room for multiple valid
	// pages, so geometry/alignment cannot mask the bound each case exercises.
	identity, err := f.runtimeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		change func(*[]fcTestMember, *uint64, *bool, *[]byte)
	}{
		{"out-of-order", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			(*m)[0].extents = []fcTestExtent{{4096, 4096, make([]byte, 4096)}, {0, 4096, make([]byte, 4096)}}
		}},
		{"overlap", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			(*m)[0].extents = []fcTestExtent{{0, 8192, make([]byte, 8192)}, {4096, 4096, make([]byte, 4096)}}
		}},
		{"duplicate-offset", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			(*m)[0].extents = []fcTestExtent{{0, 4096, make([]byte, 4096)}, {0, 4096, make([]byte, 4096)}}
		}},
		{"out-of-bounds-offset", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			(*m)[0].extents = []fcTestExtent{{uint64(d.Sizes["rootfs.ext4"]) + 1, 1, []byte{1}}}
		}},
		{"out-of-bounds-length", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			(*m)[0].extents = []fcTestExtent{{uint64(d.Sizes["rootfs.ext4"]), 1, []byte{1}}}
		}},
		{"overflow", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			(*m)[0].extents = []fcTestExtent{{4096, ^uint64(0), nil}}
		}},
		{"zero-length", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			(*m)[0].extents = []fcTestExtent{{0, 0, nil}}
		}},
		{"total-beyond-size", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			n := uint64(d.Sizes["rootfs.ext4"])
			(*m)[0].extents = []fcTestExtent{{0, n, make([]byte, n)}, {n, 1, []byte{1}}}
		}},
		{"missing-terminator", func(m *[]fcTestMember, _ *uint64, end *bool, _ *[]byte) {
			*m = (*m)[:1]
			(*m)[0].terminated, *end = false, false
		}},
		{"invalid-terminator-length", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			(*m)[0].extents = []fcTestExtent{{fcExtentEnd, 1, []byte{1}}}
		}},
		{"trailing-bytes", func(_ *[]fcTestMember, _ *uint64, _ *bool, trailing *[]byte) {
			*trailing = []byte("trailing")
		}},
		{"wrong-member-count", func(_ *[]fcTestMember, count *uint64, _ *bool, _ *[]byte) {
			*count++
		}},
		{"missing-member", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			*m = (*m)[:2]
		}},
		{"unknown-member", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			(*m)[0].name = "foreign.img"
		}},
		{"oversized-member-name", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			(*m)[0].name = strings.Repeat("x", 64)
		}},
		{"wrong-member-order", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			(*m)[0], (*m)[1] = (*m)[1], (*m)[0]
		}},
		{"descriptor-size-mismatch", func(m *[]fcTestMember, _ *uint64, _ *bool, _ *[]byte) {
			(*m)[0].size++
		}},
		{"missing-archive-end", func(_ *[]fcTestMember, _ *uint64, end *bool, _ *[]byte) {
			*end = false
		}},
		{"wrong-archive-end", func(_ *[]fcTestMember, _ *uint64, end *bool, trailing *[]byte) {
			*end = false
			*trailing = make([]byte, 8)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var members []fcTestMember
			for _, name := range fcCheckpointFiles {
				members = append(members, fcTestMember{name: name, size: uint64(d.Sizes[name]), terminated: true})
			}
			count, end, trailing := uint64(len(members)), true, []byte(nil)
			test.change(&members, &count, &end, &trailing)
			path := fcTestArchive(t, descriptor, count, members, end, trailing)
			if _, _, err := fcReadArchive(context.Background(), openArchive(t, path), identity, t.TempDir()); err == nil {
				t.Fatal("accepted malformed sparse archive")
			}
		})
	}
}

// Invalid bounds must be refused before consuming any payload, not merely
// rejected later by EOF, pwrite failure, or an overflowing integer conversion.
func TestFirecrackerSparseExtentBoundsBeforePayload(t *testing.T) {
	for _, test := range []struct {
		name           string
		offset, length uint64
		prefix         bool
	}{
		{"offset", 16384, 4096, false},
		{"length", 12288, 4096, false},
		{"overflow", 4096, ^uint64(0), false},
		{"zero", 0, 0, false},
		{"invalid-terminator", fcExtentEnd, 1, false},
		{"overlap", 4096, 4096, true},
		{"out-of-order", 0, 4096, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var b bytes.Buffer
			if test.prefix {
				fcWriteUint64(&b, 0)
				fcWriteUint64(&b, 8192)
				b.Write(make([]byte, 8192))
			}
			fcWriteUint64(&b, test.offset)
			fcWriteUint64(&b, test.length)
			payload := bytes.Repeat([]byte{0x55}, 64)
			b.Write(payload)
			r := bytes.NewReader(b.Bytes())
			out, err := os.CreateTemp(t.TempDir(), "member")
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			if err = fcReadExtents(r, out, 12288, make([]byte, fcArchiveBufferSize)); err == nil {
				t.Fatal("accepted invalid extent")
			}
			if r.Len() != len(payload) {
				t.Fatal("consumed payload before rejecting invalid extent")
			}
		})
	}
}

type fcDescriptorOnlyReader struct {
	checkpointstore.ArchiveReader
	limit int64
}

func (r fcDescriptorOnlyReader) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > r.limit {
		return 0, io.ErrUnexpectedEOF
	}
	return r.ArchiveReader.ReadAt(p, off)
}

func TestFirecrackerCheckpointInspectDoesNotReadMembers(t *testing.T) {
	f, snapshot := fcCheckpointFixture(t)
	evidence, descriptor, err := f.fcCaptureEvidence(snapshot.SourceID, snapshot.ID)
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err = fcWriteArchiveDescriptor(&archive, descriptor); err != nil {
		t.Fatal(err)
	}
	limit := int64(archive.Len())
	archive.WriteString("not a zstd member stream")
	path := filepath.Join(t.TempDir(), "archive")
	if err = os.WriteFile(path, archive.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	reader := fcDescriptorOnlyReader{openArchive(t, path), limit}
	graph, err := f.InspectCheckpointArchive(context.Background(), reader, evidence.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err = f.PrepareCheckpointArchive(context.Background(), file, path, evidence, 1<<20); err != nil {
		t.Fatal(err)
	}
	fence, err := NewCheckpointImportFence("p-corrupt", f.w.resources.Identity(), f.Config().Home, digestBytes(archive.Bytes()), graph)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.ImportCheckpoint(context.Background(), file, "p-corrupt", graph, fence); err == nil {
		t.Fatal("import accepted corrupt member stream")
	}
	if info, err := os.Stat(f.importStaging("p-corrupt")); err != nil || !info.IsDir() {
		t.Fatal("failed import did not retain staging")
	}
	if _, err = os.Stat(filepath.Join(f.Config().Home, "snapshots", "p-corrupt", "complete")); !os.IsNotExist(err) {
		t.Fatal("failed import published complete")
	}
}

func TestFirecrackerCheckpointSparseRoundTrip(t *testing.T) {
	f, snapshot := fcCheckpointFixture(t)
	source := filepath.Join(f.Config().Home, "snapshots", snapshot.ID)
	if err := os.Remove(filepath.Join(source, fcDescriptorName)); err != nil {
		t.Fatal(err)
	}
	const size = 8<<20 + 137
	for _, name := range fcCheckpointFiles {
		file, err := os.OpenFile(filepath.Join(source, name), os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			t.Fatal(err)
		}
		memberSize := int64(size)
		if name == "rootfs.ext4" {
			memberSize = int64(f.Config().DiskSizeMB) << 20
		}
		if err = file.Truncate(memberSize); err != nil {
			t.Fatal(err)
		}
		if name != "snapshot.state" {
			// Explicit zero pages within allocated data, a large hole, and
			// a non-page-aligned nonzero tail.
			data := make([]byte, 3*4096)
			copy(data, []byte("first page"))
			copy(data[2*4096:], []byte("third page"))
			if _, err = file.WriteAt(data, 0); err != nil {
				t.Fatal(err)
			}
			if _, err = file.WriteAt([]byte("unaligned tail"), memberSize-14); err != nil {
				t.Fatal(err)
			}
		} else {
			// This member is logically all zero even though its source blocks
			// are allocated; export must omit them rather than just seek holes.
			if _, err = file.WriteAt(make([]byte, size), 0); err != nil {
				t.Fatal(err)
			}
		}
		if err = file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeFCDescriptor(source, snapshot.SourceID); err != nil {
		t.Fatal(err)
	}
	evidence, path := fcExport(t, f, snapshot)
	graph, err := f.InspectCheckpointArchive(context.Background(), openArchive(t, path), evidence.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	sha, err := fileSHA256Hex(path)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := NewCheckpointImportFence("p-sparse", f.w.resources.Identity(), f.Config().Home, sha, graph)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.ImportCheckpoint(context.Background(), file, "p-sparse", graph, fence); err != nil {
		t.Fatal(err)
	}
	for _, name := range fcCheckpointFiles {
		want, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(f.Config().Home, "snapshots", "p-sparse", name)
		got, err := os.ReadFile(dest)
		if err != nil || !bytes.Equal(want, got) {
			t.Fatalf("member %s changed in sparse round trip: %v", name, err)
		}
		info, err := os.Stat(dest)
		if err != nil {
			t.Fatal(err)
		}
		if info.Sys().(*syscall.Stat_t).Blocks*512 >= size/8 {
			t.Fatalf("member %s lost sparsity", name)
		}
		if info.Mode().Perm() != 0644 {
			t.Fatalf("member %s has restore-incompatible mode %o", name, info.Mode().Perm())
		}
	}
}

func TestFirecrackerSparseArchiveRejectsCompressedTrailingData(t *testing.T) {
	f, snapshot := fcCheckpointFixture(t)
	evidence, path := fcExport(t, f, snapshot)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// A valid empty frame would otherwise be invisible at decompressed EOF.
	empty, err := zstd.NewWriter(nil, zstd.WithZeroFrames(true))
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	for _, trailing := range [][]byte{[]byte("garbage"), empty.EncodeAll(nil, nil), {0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0}} {
		if err = os.WriteFile(path, append(append([]byte(nil), original...), trailing...), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err = fcReadArchive(context.Background(), openArchive(t, path), evidence.Runtime, t.TempDir()); err == nil {
			t.Fatal("accepted compressed data after the single zstd frame")
		}
	}
}

func TestFirecrackerCheckpointDescriptorBounds(t *testing.T) {
	f, snapshot := fcCheckpointFixture(t)
	evidence, descriptor, err := f.fcCaptureEvidence(snapshot.SourceID, snapshot.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		size uint64
		body []byte
	}{
		{"empty", 0, nil},
		{"too-large", 65537, append(append([]byte(nil), descriptor...), bytes.Repeat([]byte(" "), 65537-len(descriptor))...)},
		{"truncated", uint64(len(descriptor)), descriptor[:len(descriptor)-1]},
		{"invalid-json", 1, []byte("{")},
	} {
		t.Run(test.name, func(t *testing.T) {
			var b bytes.Buffer
			b.WriteString(fcArchiveMagic)
			fcWriteUint64(&b, test.size)
			b.Write(test.body)
			path := filepath.Join(t.TempDir(), "archive")
			if err := os.WriteFile(path, b.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := f.InspectCheckpointArchive(context.Background(), openArchive(t, path), evidence.Runtime); err == nil {
				t.Fatal("inspection accepted invalid descriptor")
			}
		})
	}
	foreign := evidence.Runtime
	foreign.Format = "firecracker.checkpoint/1"
	_, path := fcExport(t, f, snapshot)
	if _, err = f.InspectCheckpointArchive(context.Background(), openArchive(t, path), foreign); err == nil {
		t.Fatal("inspection accepted an obsolete runtime format")
	}
}

func TestFirecrackerSparseExtentRequiresTerminator(t *testing.T) {
	var b bytes.Buffer
	fcWriteUint64(&b, 0)
	fcWriteUint64(&b, 4096)
	b.Write(make([]byte, 4096))
	out, err := os.CreateTemp(t.TempDir(), "member")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err = fcReadExtents(&b, out, 8192, make([]byte, fcArchiveBufferSize)); err == nil {
		t.Fatal("accepted extent stream without a terminator")
	}
}

func TestFirecrackerCheckpointExportCrashRetryPublishesOnlyCompleteArchive(t *testing.T) {
	f, snapshot := fcCheckpointFixture(t)
	evidence, descriptor, err := f.fcCaptureEvidence(snapshot.SourceID, snapshot.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, stale := range [][]byte{nil, []byte("truncated previous export")} {
		parent := t.TempDir()
		if err = os.Chmod(parent, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(parent, "archive")
		if stale != nil {
			if err = os.WriteFile(path+".partial", stale, 0600); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err = f.ExportCheckpoint(ctx, snapshot, evidence, path); err == nil {
			t.Fatal("cancelled export reported success")
		}
		if _, err = os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("failed export exposed an incomplete publication path")
		}
		partial, err := os.ReadFile(path + ".partial")
		if err != nil || len(partial) < 16+len(descriptor) {
			t.Fatalf("crash simulation did not leave a descriptor-bearing partial: %v", err)
		}
		if err = f.ExportCheckpoint(context.Background(), snapshot, evidence, path); err != nil {
			t.Fatal(err)
		}
		if _, err = os.Lstat(path + ".partial"); !os.IsNotExist(err) {
			t.Fatal("successful retry retained partial output")
		}
		_, graph, err := fcReadArchive(context.Background(), openArchive(t, path), evidence.Runtime, t.TempDir())
		if err != nil {
			t.Fatalf("retry published truncated bytes: %v", err)
		}
		if head, ok := graph.Head(); !ok || head.ID != evidence.NativeID || head.Digest != evidence.NativeDigest {
			t.Fatal("retried export changed captured head")
		}
	}
}

func TestFirecrackerSparseExtentAlignment(t *testing.T) {
	for _, test := range []struct {
		name                 string
		offset, length, size uint64
		valid                bool
	}{
		{"unaligned-offset", 1, 4096, 8192, false},
		{"unaligned-non-tail-length", 0, 1, 8192, false},
		{"aligned-page", 0, 4096, 8192, true},
		{"unaligned-tail", 4096, 7, 4103, true},
		{"subpage-member-tail", 0, 3, 3, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var b bytes.Buffer
			fcWriteUint64(&b, test.offset)
			fcWriteUint64(&b, test.length)
			body := bytes.Repeat([]byte{0x55}, int(test.length))
			b.Write(body)
			fcWriteUint64(&b, fcExtentEnd)
			fcWriteUint64(&b, 0)
			r := bytes.NewReader(b.Bytes())
			out, err := os.CreateTemp(t.TempDir(), "member")
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			err = fcReadExtents(r, out, test.size, make([]byte, fcArchiveBufferSize))
			if !test.valid {
				if err == nil {
					t.Fatal("accepted unaligned non-tail extent")
				}
				if r.Len() != len(body)+16 {
					t.Fatal("consumed payload before rejecting unaligned extent")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(body))
				if _, err = out.ReadAt(got, int64(test.offset)); err != nil || !bytes.Equal(got, body) {
					t.Fatalf("accepted extent changed bytes: %v", err)
				}
			}
		})
	}
}

func TestFirecrackerCheckpointImportAndRemoveReleasesDiskCache(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	if err := os.MkdirAll(filepath.Join(home, "snapshots"), 0700); err != nil {
		t.Fatal(err)
	}
	diskCfg := testDiskConfig(base)
	diskCfg.PoolBytes = 4 << 30
	diskCfg.MaxSandboxDiskBytes = 2 << 30
	diskCfg.CacheBudgetBytes = 4 << 30
	diskCfg.CacheBudgetInodes = 128
	n, _ := openDiskNumeric(t, filepath.Join(base, "resources"), diskCfg, testDiskFrame(), Guaranteed)

	f, snapshot := fcCheckpointFixture(t)
	f.w.config.Home = home
	f.w.resources = n
	if err := os.MkdirAll(filepath.Join(home, "snapshots", snapshot.ID), 0700); err != nil {
		t.Fatal(err)
	}
	// Copy fixture capture into quota-backed home so export/import share one root.
	oldCapture := filepath.Join(filepath.Dir(f.template), "..", "snapshots", snapshot.ID)
	entries, err := os.ReadDir(oldCapture)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(oldCapture, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, "snapshots", snapshot.ID, entry.Name()), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	makeExt4File(t, filepath.Join(home, "snapshots", snapshot.ID, "rootfs.ext4"), int64(f.Config().DiskSizeMB)<<20, 1024)
	evidence, archive := fcExport(t, f, snapshot)
	graph, err := f.InspectCheckpointArchive(context.Background(), openArchive(t, archive), evidence.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	sha, err := fileSHA256Hex(archive)
	if err != nil {
		t.Fatal(err)
	}
	const importID = "p-import-quota"
	fence, err := NewCheckpointImportFence(importID, n.Identity(), home, sha, graph)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.ImportCheckpoint(context.Background(), file, importID, graph, fence); err != nil {
		t.Fatalf("ImportCheckpoint with disk quota failed: %v", err)
	}
	if st := n.Status(); st.CommittedCacheBytes == 0 {
		t.Fatalf("expected committed cache bytes after import, got %+v", st)
	}
	if retained, err := n.HasResponsibility(); err != nil || !retained {
		t.Fatalf("expected active disk_cache responsibility after import: retained=%t err=%v", retained, err)
	}
	if err := f.RemoveCheckpointGraph(context.Background(), importID, graph); err != nil {
		t.Fatalf("RemoveCheckpointGraph failed: %v", err)
	}
	if st := n.Status(); st.CommittedCacheBytes != 0 || st.CommittedCacheInodes != 0 {
		t.Fatalf("disk_cache leaked after RemoveCheckpointGraph: %+v", st)
	}
	if retained, err := n.HasResponsibility(); err != nil || retained {
		t.Fatalf("node resources still retained responsibility after RemoveCheckpointGraph: retained=%t err=%v", retained, err)
	}
	var remaining int
	if err := n.db.QueryRow("SELECT COUNT(*) FROM disk_cache WHERE key=?", "snapshot:"+importID).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("disk_cache row remained in sqlite after RemoveCheckpointGraph: count=%d err=%v", remaining, err)
	}
}
