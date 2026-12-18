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
	"strings"
	"testing"
	"time"
)

func TestIncrementalPublicationAndRestore(t *testing.T) {
	ctx := t.Context()
	f, wire := newExpectedReceiptFixture(t)
	s := f.open(t)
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
	base := ParentRef{CheckpointID: "base", BaseArchiveSHA256: digest(full.Bytes()), BaseArchiveBytes: int64(full.Len())}
	spec := forkSpec()
	baseReceipt, err := s.Publish(ctx, base.CheckpointID, privateArchive(t, full.Bytes()), spec)
	if err != nil {
		t.Fatal(err)
	}
	// The original v1 layout is frozen, including field order and absence of lineage.
	runtime, _ := json.Marshal(spec.Runtime)
	fork, _ := json.Marshal(spec)
	legacy := fmt.Sprintf(`{"version":1,"id":"base","archive":{"sha256":"%s","bytes":%d},"spec":{"sha256":"%s","bytes":%d},"runtime":%s}`, base.BaseArchiveSHA256, full.Len(), digest(fork), len(fork), runtime)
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
	expected, err := s.ExpectedIncrementalReceipt("child", digest(diff.Bytes()), int64(diff.Len()), spec, base)
	if err != nil || expected.Version != 2 || wire.requests.Load() != requests {
		t.Fatalf("expected receipt: %+v, %v, requests=%d", expected, err, wire.requests.Load()-requests)
	}
	f.mu.Lock()
	f.archiveGets, f.specGets = 0, 0
	f.dropManifestACK = true
	f.mu.Unlock()
	diffPath := privateArchive(t, diff.Bytes())
	receipt, err := s.PublishIncremental(ctx, "child", diffPath, spec, base)
	if err != nil || receipt != expected || wire.writes.Load()-writes != 3 {
		t.Fatalf("incremental lost-ACK publication: %+v, %v, writes=%d", receipt, err, wire.writes.Load()-writes)
	}
	legacyCaller := receipt
	legacyCaller.Version = 1
	d, err := s.Inspect(ctx, legacyCaller)
	if err != nil || d.Version != 2 || d.ParentCheckpointID != base.CheckpointID || d.BaseArchiveBytes != base.BaseArchiveBytes || d.BaseArchiveSHA256 != base.BaseArchiveSHA256 || d.ArchiveSHA256 != digest(diff.Bytes()) || d.ArchiveBytes != int64(diff.Len()) {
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
			got, err = b.CoalesceFromBaseDir(ctx, baseDir, dest, opts)
		} else {
			got, err = b.CoalesceToDir(ctx, dest, opts)
		}
		if err != nil || !bytes.Equal(got, descriptor) {
			t.Fatalf("coalesced descriptor = %q, %v", got, err)
		}
		for name, data := range map[string][]byte{"memory": want, "state": []byte("new state"), "descriptor.json": descriptor} {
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
	if got, err := os.ReadFile(mem); err != nil || !bytes.Equal(original, got) {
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
	if got, err := io.ReadAll(io.NewSectionReader(borrow, 0, borrow.Size())); err != nil || !bytes.Equal(got, full.Bytes()) {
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
