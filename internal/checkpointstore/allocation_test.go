package checkpointstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// Probe only the test-owned destination, with the same modest range as the
// fixture. A skipped unsupported filesystem is not allocation evidence.
func requireArchiveAllocation(t *testing.T, parent string, length int64) {
	t.Helper()
	file, err := os.CreateTemp(parent, "allocation-probe-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := unix.Fallocate(int(file.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, length); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
			t.Skipf("destination filesystem does not support KEEP_SIZE preallocation: %v", err)
		}
		t.Fatalf("destination preallocation probe: %v", err)
	}
}

func assertEmptyStageParent(t *testing.T, parent string) {
	t.Helper()
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatalf("owned staging remains: entries=%d err=%v", len(entries), err)
	}
}

func TestMaterializePreallocatedArchiveBeforeGET(t *testing.T) {
	f := newS3Fixture(t)
	f.config.PreallocateMaterializedArchive = true
	store := f.open(t)
	// A whole filesystem block boundary makes the overflow byte observable in
	// st_blocks rather than hiding it in the last partially allocated block.
	data := bytes.Repeat([]byte("full-archive-ram!"), 4096)
	r, err := store.Publish(context.Background(), "preallocated", privateArchive(t, data), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	parent := privateDestination(t)
	requireArchiveAllocation(t, parent, int64(len(data))+1)
	var before os.FileInfo
	var observeErr error
	f.mu.Lock()
	f.archiveGets = 0
	f.onArchiveGet = func() {
		entries, err := os.ReadDir(parent)
		if err != nil || len(entries) != 1 {
			observeErr = fmt.Errorf("before GET: staging count=%d err=%v", len(entries), err)
			return
		}
		before, observeErr = os.Stat(filepath.Join(parent, entries[0].Name(), "archive.bin"))
	}
	f.mu.Unlock()
	bundle, err := store.Materialize(context.Background(), r, parent)
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()
	f.mu.Lock()
	gets, info, observation := f.archiveGets, before, observeErr
	f.mu.Unlock()
	if gets != 1 || observation != nil || info == nil {
		t.Fatalf("pre-transfer observation: GETs=%d err=%v info=%v", gets, observation, info)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Size() != 0 || stat.Blocks*512 < int64(len(data))+1 {
		t.Fatalf("archive was not allocated with logical size zero before GET: size=%d stat=%+v", info.Size(), info.Sys())
	}
	after, err := bundle.archive.Stat()
	if err != nil || !os.SameFile(info, after) || after.Size() != int64(len(data)) {
		t.Fatalf("allocation did not retain the verified inode and exact size: %v", err)
	}
	got, err := io.ReadAll(bundle.archive)
	if err != nil || !bytes.Equal(got, data) || digest(got) != digest(data) {
		t.Fatalf("materialized content/hash differs: %v", err)
	}
	if !privateFile(bundle.archive, false) || !privateFile(bundle.stage, true) {
		t.Fatal("materialized inode lost its private single-link ownership")
	}
	if _, err := bundle.archive.Write([]byte("must-not-write")); err == nil {
		t.Fatal("verified archive FD is writable")
	}
	if err := bundle.Close(); err != nil {
		t.Fatal(err)
	}
	if err := bundle.Close(); err != nil {
		t.Fatal(err)
	}
	assertEmptyStageParent(t, parent)
}

func TestMaterializePreallocatedConcurrent(t *testing.T) {
	f := newS3Fixture(t)
	f.config.PreallocateMaterializedArchive = true
	store := f.open(t)
	data := bytes.Repeat([]byte("concurrent-full-archive"), 2048)
	r, err := store.Publish(context.Background(), "preallocated-concurrent", privateArchive(t, data), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	parent := privateDestination(t)
	requireArchiveAllocation(t, parent, int64(len(data))+1)
	const count = 4
	type result struct {
		bundle *Bundle
		err    error
	}
	results := make(chan result, count)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range count {
		wg.Go(func() {
			<-start
			bundle, err := store.Materialize(context.Background(), r, parent)
			results <- result{bundle, err}
		})
	}
	close(start)
	wg.Wait()
	close(results)
	var bundles []*Bundle
	for result := range results {
		if result.err != nil {
			t.Error(result.err)
			continue
		}
		defer result.bundle.Close()
		bundles = append(bundles, result.bundle)
	}
	if len(bundles) != count {
		t.Fatalf("only %d independent materializations completed", len(bundles))
	}
	seen := make(map[uint64]bool, count)
	for _, bundle := range bundles {
		info, err := bundle.archive.Stat()
		if err != nil {
			t.Fatal(err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || seen[stat.Ino] {
			t.Fatal("concurrent materializations share a staging inode")
		}
		seen[stat.Ino] = true
		got, err := io.ReadAll(bundle.archive)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("concurrent materialization content differs: %v", err)
		}
	}
	for _, bundle := range bundles {
		if err := bundle.Close(); err != nil {
			t.Fatal(err)
		}
	}
	assertEmptyStageParent(t, parent)
}

func TestMaterializePreallocatedCancellationAndCorruption(t *testing.T) {
	for _, fault := range []string{"canceled-stream", "corrupt-hash"} {
		t.Run(fault, func(t *testing.T) {
			f := newS3Fixture(t)
			f.config.PreallocateMaterializedArchive = true
			store := f.open(t)
			data := bytes.Repeat([]byte("private-full-archive"), 2048)
			r, err := store.Publish(context.Background(), "preallocated-failure", privateArchive(t, data), forkSpec())
			if err != nil {
				t.Fatal(err)
			}
			parent := privateDestination(t)
			requireArchiveAllocation(t, parent, int64(len(data))+1)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			want := ErrCorrupt
			f.mu.Lock()
			f.archiveGets = 0
			if fault == "canceled-stream" {
				f.onArchiveGet = cancel
				want = context.Canceled
			} else {
				// Keep the declared length intact so preallocation cannot conceal
				// a same-size object whose SHA256 is no longer the committed one.
				f.objects[store.key("archives", digest(data))][0] ^= 1
			}
			f.mu.Unlock()
			bundle, err := store.Materialize(ctx, r, parent)
			if bundle != nil {
				bundle.Close()
				t.Fatal("failed materialization returned a bundle")
			}
			if !errors.Is(err, want) {
				t.Fatalf("failure misclassified: got=%v want=%v", err, want)
			}
			f.mu.Lock()
			gets := f.archiveGets
			f.mu.Unlock()
			if gets != 1 {
				t.Fatalf("fault did not reach allocated archive transfer: GETs=%d", gets)
			}
			assertEmptyStageParent(t, parent)
		})
	}
}

func TestArchiveAllocationCanceledBeforeSyscall(t *testing.T) {
	parent := privateDestination(t)
	bundle, err := newStage(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := bundle.allocateArchive(ctx, 65537); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-allocation cancellation ignored: %v", err)
	}
	info, err := bundle.archive.Stat()
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Size() != 0 || stat.Blocks != 0 {
		t.Fatal("canceled allocation changed staging")
	}
	if err := bundle.Close(); err != nil {
		t.Fatal(err)
	}
	assertEmptyStageParent(t, parent)
}
