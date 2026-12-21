package checkpointstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

type incrementalArchives struct {
	baseDir                    string
	full, diff                 []byte
	original, want, descriptor []byte
}

func newIncrementalArchives(t *testing.T) incrementalArchives {
	t.Helper()
	ctx := t.Context()
	baseDir := privateDestination(t)
	mem := filepath.Join(baseDir, "memory")
	state := filepath.Join(baseDir, "state")
	original := make([]byte, 256<<10+73)
	rand.NewChaCha8([32]byte{42}).Read(original)
	if err := os.WriteFile(mem, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte("longer obsolete state"), 0600); err != nil {
		t.Fatal(err)
	}
	var full, diff bytes.Buffer
	if err := WriteFullArchive(ctx, &full, []byte(`{"capture":"base"}`), []ArchiveSourceMember{
		{Name: "memory", Path: mem}, {Name: "state", Path: state},
	}); err != nil {
		t.Fatal(err)
	}
	want := bytes.Clone(original)
	clear(want[4096:8192]) // explicitly erase a page, not a hole in the overlay
	want[len(want)-1] ^= 1
	descriptor := []byte(`{"capture":"changed"}`)
	if err := WriteDiffArchiveFromFiles(ctx, &diff, descriptor, []DiffSourceMember{
		{Name: "memory", TargetPath: privateArchive(t, want), BasePath: mem, Mode: ArchiveMemberModeOverlay},
		{Name: "state", TargetPath: privateArchive(t, []byte("new state")), Mode: ArchiveMemberModeReplace},
	}); err != nil {
		t.Fatal(err)
	}
	if diff.Len()*16 >= full.Len() {
		t.Fatalf("diff %d bytes vs full %d bytes", diff.Len(), full.Len())
	}
	return incrementalArchives{
		baseDir: baseDir, full: full.Bytes(), diff: diff.Bytes(),
		original: original, want: want, descriptor: descriptor,
	}
}

func TestCoalesceSingleMemberRetainsItsFullBaseAndOverlay(t *testing.T) {
	archives := newIncrementalArchives(t)
	dest := privateDestination(t)
	opts := CoalesceOptions{
		ExpectedMembers: []string{"memory", "state"},
		OutputMember:    "memory",
		WriteDescriptor: true,
	}
	descriptor, err := CoalesceArchivesToDir(t.Context(), codecArchiveReader{bytes.NewReader(archives.full)}, codecArchiveReader{bytes.NewReader(archives.diff)}, dest, opts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "memory"))
	if err != nil || !bytes.Equal(got, archives.want) {
		t.Fatalf("selected member lost unchanged base bytes or changed overlay bytes: %v", err)
	}
	if !bytes.Equal(descriptor, archives.descriptor) {
		t.Fatalf("coalesced descriptor = %q, want %q", descriptor, archives.descriptor)
	}
	if _, err := os.Lstat(filepath.Join(dest, "state")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unselected member was retained: %v", err)
	}
}

func TestIncrementalPublicationAndRestore(t *testing.T) {
	ctx := t.Context()
	f, wire := newExpectedReceiptFixture(t)
	s := f.open(t)
	archives := newIncrementalArchives(t)
	full, diff := archives.full, archives.diff
	base := ParentRef{CheckpointID: "base", BaseArchiveSHA256: digest(full), BaseArchiveBytes: int64(len(full))}
	spec := forkSpec()
	baseReceipt, err := s.Publish(ctx, base.CheckpointID, privateArchive(t, full), spec)
	if err != nil {
		t.Fatal(err)
	}
	// The original v1 layout is frozen, including field order and absence of lineage.
	runtime, _ := json.Marshal(spec.Runtime)
	fork, _ := json.Marshal(spec)
	legacy := fmt.Sprintf(`{"version":1,"id":"base","archive":{"sha256":"%s","bytes":%d},"spec":{"sha256":"%s","bytes":%d},"runtime":%s}`, base.BaseArchiveSHA256, len(full), digest(fork), len(fork), runtime)
	if baseReceipt.Version != 1 || baseReceipt.ManifestSHA256 != digest([]byte(legacy)) {
		t.Fatalf("v1 commitment changed: %+v", baseReceipt)
	}
	if d, err := s.Inspect(ctx, baseReceipt); err != nil || d.Version != 1 || d.ParentCheckpointID != "" || d.BaseArchiveBytes != 0 || d.BaseArchiveSHA256 != "" {
		t.Fatalf("v1 descriptor: %+v, %v", d, err)
	}
	wrongVersion := baseReceipt
	wrongVersion.Version = 2
	if _, err := s.Inspect(ctx, wrongVersion); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("v2 receipt accepted a full manifest: %v", err)
	}
	spec.SourceID = "source-2"
	requests, writes := wire.requests.Load(), wire.writes.Load()
	expected, err := s.ExpectedIncrementalReceipt("child", digest(diff), int64(len(diff)), spec, base)
	if err != nil || expected.Version != 2 || wire.requests.Load() != requests {
		t.Fatalf("expected receipt: %+v, %v, requests=%d", expected, err, wire.requests.Load()-requests)
	}
	f.mu.Lock()
	f.archiveGets, f.specGets = 0, 0
	f.dropManifestACK = true
	f.mu.Unlock()
	diffPath := privateArchive(t, diff)
	receipt, err := s.PublishIncremental(ctx, "child", diffPath, spec, base)
	if err != nil || receipt != expected || wire.writes.Load()-writes != 3 {
		t.Fatalf("incremental lost-ACK publication: %+v, %v, writes=%d", receipt, err, wire.writes.Load()-writes)
	}
	legacyCaller := receipt
	legacyCaller.Version = 1
	d, err := s.Inspect(ctx, legacyCaller)
	if err != nil || d.Version != 2 || d.ParentCheckpointID != base.CheckpointID || d.BaseArchiveBytes != base.BaseArchiveBytes || d.BaseArchiveSHA256 != base.BaseArchiveSHA256 || d.ArchiveSHA256 != digest(diff) || d.ArchiveBytes != int64(len(diff)) {
		t.Fatalf("incremental descriptor: %+v, %v", d, err)
	}
	f.mu.Lock()
	gets, specGets := f.archiveGets, f.specGets
	f.mu.Unlock()
	if gets != 1 || specGets != 2 {
		t.Fatalf("publication and Inspect: archive GETs=%d spec GETs=%d, want 1 and 2", gets, specGets)
	}
	if replay, err := s.PublishIncremental(ctx, receipt.ID, diffPath, spec, base); err != nil || replay != receipt || wire.writes.Load()-writes != 3 {
		t.Fatalf("incremental replay: %+v, %v", replay, err)
	}
	page, err := s.List(ctx, ListOptions{Cursor: base.CheckpointID})
	if err != nil || len(page.Items) != 1 || page.Items[0].Version != 2 || page.Items[0].ParentCheckpointID != base.CheckpointID || page.Items[0].BaseArchiveBytes != d.BaseArchiveBytes || page.Items[0].TotalBytes != d.ArchiveBytes+d.BaseArchiveBytes {
		t.Fatalf("incremental summary: %+v, %v", page, err)
	}
	if resolved, err := s.Resolve(ctx, receipt.ID, ""); err != nil || resolved != receipt {
		t.Fatalf("incremental discovery: %+v, %v", resolved, err)
	}
	staging := privateDestination(t)
	b, err := s.Materialize(ctx, legacyCaller, staging)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if !b.IsIncremental() || b.Spec.SourceID != spec.SourceID {
		t.Fatal("lost incremental identity or loaded parent fork instead of child")
	}
	for _, open := range []func() (*os.File, error){b.NativeArchive, b.BaseArchive} {
		file, err := open()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.WriteAt([]byte("modified"), 0); err == nil {
			t.Fatal("materialized file was not sealed read-only")
		}
	}
	opts := CoalesceOptions{MaxMemberBytes: 1 << 20, ExpectedMembers: []string{"memory", "state"}, WriteDescriptor: true, FileMode: 0644}
	checkRestore := func(t *testing.T, b *Bundle, localBase bool) {
		t.Helper()
		dest := privateDestination(t)
		var got []byte
		var err error
		if localBase {
			got, err = b.CoalesceFromBaseDir(ctx, archives.baseDir, dest, opts)
		} else {
			got, err = b.CoalesceToDir(ctx, dest, opts)
		}
		if err != nil || !bytes.Equal(got, archives.descriptor) {
			t.Fatalf("coalesced descriptor = %q, %v", got, err)
		}
		for name, data := range map[string][]byte{"memory": archives.want, "state": []byte("new state"), "descriptor.json": archives.descriptor} {
			path := filepath.Join(dest, name)
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("%s bytes differ: %v", name, err)
			}
			mode := opts.FileMode
			if name == "descriptor.json" {
				mode = 0600
			}
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
				t.Fatalf("%s permissions: %v, %v", name, info, err)
			}
		}
	}
	checkRestore(t, b, false)
	checkRestore(t, b, true)
	if got, err := os.ReadFile(filepath.Join(archives.baseDir, "memory")); err != nil || !bytes.Equal(archives.original, got) {
		t.Fatalf("local base was modified: %v", err)
	}
	borrow, err := b.OpenBaseReader(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer borrow.Close()
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	assertEmptyStageParent(t, staging)
	if got, err := io.ReadAll(io.NewSectionReader(borrow, 0, borrow.Size())); err != nil || !bytes.Equal(got, full) {
		t.Fatalf("borrow lost verified base after close: %v", err)
	}
	if _, err := b.BaseArchive(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed bundle lent base: %v", err)
	}

	deleted, err := s.Delete(ctx, base.CheckpointID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PublishIncremental(ctx, "new-child", diffPath, spec, base); !errors.Is(err, ErrConflict) {
		t.Fatalf("tombstoned parent admitted new child: %v", err)
	}
	now := deleted.DeletedAt.Add(DefaultGCGracePeriod + time.Second)
	report, err := s.RunGC(ctx, GCOptions{Now: func() time.Time { return now }})
	if err != nil || report.DeletedManifests != 1 || report.DeletedTombstones != 1 {
		t.Fatalf("parent GC: %+v, %v", report, err)
	}
	if resolved, err := s.Resolve(ctx, receipt.ID, receipt.ManifestSHA256); err != nil || resolved != receipt {
		t.Fatalf("parent GC broke Resolve: %+v, %v", resolved, err)
	}
	if _, err := s.Inspect(ctx, receipt); err != nil {
		t.Fatalf("parent GC broke Inspect: %v", err)
	}
	after, err := s.Materialize(ctx, receipt, staging)
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	checkRestore(t, after, false)
	// Close must leave a caller's replacement alone, including for base.bin.
	if err := os.Rename(after.baseArchivePath, after.baseArchivePath+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(after.baseArchivePath, []byte("caller"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := after.Close(); !errors.Is(err, ErrPrivatePath) {
		t.Fatalf("replaced base not detected: %v", err)
	}
	if data, err := os.ReadFile(after.baseArchivePath); err != nil || string(data) != "caller" {
		t.Fatalf("Close removed or modified replacement: %v", err)
	}
}

func TestLookupBaseAndMaterializeDiff(t *testing.T) {
	ctx := t.Context()
	f, wire := newExpectedReceiptFixture(t)
	s := f.open(t)
	if _, _, err := s.LookupBase(ctx, "../base"); err != ErrInvalid || wire.requests.Load() != 0 {
		t.Fatalf("invalid base lookup: %v, requests=%d", err, wire.requests.Load())
	}
	if _, _, err := s.LookupBase(ctx, "base"); err != ErrNotFound {
		t.Fatalf("missing base lookup: %v", err)
	}

	archives := newIncrementalArchives(t)
	spec := forkSpec()
	base, err := s.Publish(ctx, "base", privateArchive(t, archives.full), spec)
	if err != nil {
		t.Fatal(err)
	}
	wantDesc, err := s.Inspect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	gets := f.archiveGets
	f.mu.Unlock()
	found, d, err := s.LookupBase(ctx, base.ID)
	if err != nil || found != base || !reflect.DeepEqual(d, wantDesc) || len(d.GuestPorts) != 1 || d.GuestPorts[0] != core.EnvdPort {
		t.Fatalf("LookupBase = %+v, %+v, %v; want %+v, %+v with historical guest ports", found, d, err, base, wantDesc)
	}
	f.mu.Lock()
	lookupGets := f.archiveGets - gets
	f.mu.Unlock()
	if lookupGets != 0 {
		t.Fatalf("LookupBase performed %d archive GETs", lookupGets)
	}

	staging := privateDestination(t)
	if _, err := s.MaterializeDiff(ctx, base, staging); err != ErrInvalid {
		t.Fatalf("MaterializeDiff accepted a full checkpoint: %v", err)
	}
	assertEmptyStageParent(t, staging)
	parent := ParentRef{CheckpointID: base.ID, BaseArchiveSHA256: d.ArchiveSHA256, BaseArchiveBytes: d.ArchiveBytes}
	child, err := s.PublishIncremental(ctx, "child", privateArchive(t, archives.diff), spec, parent)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LookupBase(ctx, child.ID); err != ErrConflict {
		t.Fatalf("LookupBase accepted an incremental checkpoint: %v", err)
	}
	full, err := s.Materialize(ctx, child, staging)
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()

	// The local base is sufficient even when the remote base blob is absent.
	f.mu.Lock()
	delete(f.objects, s.key("archives", d.ArchiveSHA256))
	gets = f.archiveGets
	f.mu.Unlock()
	if _, _, err := s.LookupBase(ctx, base.ID); err != ErrCorrupt {
		t.Fatalf("LookupBase accepted a missing archive: %v", err)
	}
	diff, err := s.MaterializeDiff(ctx, child, staging)
	if err != nil {
		t.Fatal(err)
	}
	defer diff.Close()
	f.mu.Lock()
	diffGets := f.archiveGets - gets
	f.mu.Unlock()
	if diffGets != 1 || !diff.IsIncremental() {
		t.Fatalf("diff-only bundle: archive GETs=%d, incremental=%t; want 1 and true", diffGets, diff.IsIncremental())
	}
	if _, err := diff.BaseArchive(); err != ErrInvalid {
		t.Fatalf("diff-only bundle exposed a base: %v", err)
	}
	file, err := diff.NativeArchive()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte("modified"), 0); err == nil {
		t.Fatal("materialized diff was not sealed read-only")
	}

	opts := CoalesceOptions{MaxMemberBytes: 1 << 20, ExpectedMembers: []string{"memory", "state"}, WriteDescriptor: true}
	fullDest, diffDest := privateDestination(t), privateDestination(t)
	fullDescriptor, err := full.CoalesceToDir(ctx, fullDest, opts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := diff.CoalesceFromBaseDir(ctx, archives.baseDir, diffDest, opts)
	if err != nil || !bytes.Equal(got, fullDescriptor) {
		t.Fatalf("diff-only descriptor = %q, %v; want %q", got, err, fullDescriptor)
	}
	for _, name := range []string{"memory", "state", "descriptor.json"} {
		got, diffErr := os.ReadFile(filepath.Join(diffDest, name))
		want, fullErr := os.ReadFile(filepath.Join(fullDest, name))
		if err := errors.Join(diffErr, fullErr); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s differs between diff-only and full materialization: %v", name, err)
		}
	}

	if _, err := s.Delete(ctx, base.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LookupBase(ctx, base.ID); err != ErrConflict {
		t.Fatalf("LookupBase accepted a tombstoned checkpoint: %v", err)
	}
}

func TestExpectedIncrementalReceiptInvalidInputHasNoIO(t *testing.T) {
	f, wire := newExpectedReceiptFixture(t)
	s := f.open(t)
	const sha = expectedReceiptArchiveSHA256
	for _, invalid := range []ParentRef{
		{"child", sha, 3}, {"../parent", sha, 3}, {"parent", "", 3}, {"parent", strings.ToUpper(sha), 3},
		{"parent", sha, 0}, {"parent", sha, -1}, {"parent", sha, f.config.MaxArchiveBytes + 1},
	} {
		if r, err := s.ExpectedIncrementalReceipt("child", sha, 3, forkSpec(), invalid); !errors.Is(err, ErrInvalid) || r != (Receipt{}) {
			t.Fatalf("invalid parent produced receipt %+v: %v", r, err)
		}
		if _, err := s.PublishIncremental(t.Context(), "child", "", forkSpec(), invalid); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid parent reached archive handling: %v", err)
		}
	}
	parent := ParentRef{"parent", sha, 3}
	for _, tc := range []struct {
		id, hash string
		bytes    int64
		spec     ForkSpec
	}{
		{"..", sha, 3, forkSpec()}, {"child", "bad", 3, forkSpec()}, {"child", sha, 0, forkSpec()},
		{"child", sha, f.config.MaxArchiveBytes + 1, forkSpec()}, {"child", sha, 3, ForkSpec{}},
	} {
		if _, err := s.ExpectedIncrementalReceipt(tc.id, tc.hash, tc.bytes, tc.spec, parent); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid diff identity accepted: %v", err)
		}
	}
	if wire.requests.Load() != 0 {
		t.Fatal("invalid incremental receipt reached S3")
	}
}
