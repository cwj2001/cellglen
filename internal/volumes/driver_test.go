package volumes

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"golang.org/x/sys/unix"
)

func localForTest(t *testing.T, cfg LocalDriverConfig) *LocalDriver {
	t.Helper()
	if cfg.RootDir == "" {
		cfg.RootDir = filepath.Join(t.TempDir(), "root")
	}
	d, err := NewLocalDriver(cfg)
	requireOK(t, err)
	return d
}

func objectForTest(t *testing.T, client ObjectClient) *ObjectStoreDriver {
	t.Helper()
	d, err := NewObjectStoreDriver(ObjectStoreDriverConfig{Client: client, Prefix: "test", SkipFormat: true, ScratchDir: t.TempDir()})
	requireOK(t, err)
	return d
}

func forEachDriver(t *testing.T, fn func(*testing.T, Driver)) {
	t.Helper()
	t.Run("local", func(t *testing.T) { fn(t, localForTest(t, LocalDriverConfig{SkipFormat: true})) })
	t.Run("object", func(t *testing.T) { fn(t, objectForTest(t, NewMemoryObjectClient())) })
}

func testImage() Volume {
	return Volume{ID: "vol_test", SizeMiB: 1, Filesystem: FilesystemExt4}
}

func stageImage(t *testing.T, d Driver, v Volume, token uint64) *StagedVolume {
	t.Helper()
	staged, err := d.Stage(t.Context(), v, token, t.TempDir())
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, staged.Release()) })
	return staged
}

func writeBlock(t *testing.T, staged *StagedVolume, offset int64, data string) {
	t.Helper()
	f, err := os.OpenFile(staged.HostPath, os.O_WRONLY, 0)
	requireOK(t, err)
	_, err = f.WriteAt([]byte(data), offset)
	requireOK(t, err)
	requireOK(t, f.Close())
}

func checkBlock(t *testing.T, staged *StagedVolume, offset int64, want string) {
	t.Helper()
	f, err := os.Open(staged.HostPath)
	requireOK(t, err)
	defer f.Close()
	got := make([]byte, len(want))
	_, err = f.ReadAt(got, offset)
	requireOK(t, err)
	if string(got) != want {
		t.Fatalf("offset %d: got %q, want %q", offset, got, want)
	}
}

func checkExt4(t *testing.T, path string, size int64) {
	t.Helper()
	f, err := os.Open(path)
	requireOK(t, err)
	defer f.Close()
	info, err := f.Stat()
	requireOK(t, err)
	if info.Size() != size || info.Mode().Perm() != 0600 {
		t.Fatalf("image size=%d mode=%o", info.Size(), info.Mode().Perm())
	}
	var magic [2]byte
	_, err = f.ReadAt(magic[:], 1024+56)
	requireOK(t, err)
	if binary.LittleEndian.Uint16(magic[:]) != 0xef53 {
		t.Fatalf("wrong ext4 magic %x", magic)
	}
}

func TestRealExt4Provision(t *testing.T) {
	v := testImage()
	v.SizeMiB = 16
	t.Run("local", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "local")
		d := localForTest(t, LocalDriverConfig{RootDir: root})
		requireOK(t, d.Provision(t.Context(), v))
		image := filepath.Join(root, "volumes", v.ID, "image.ext4")
		checkExt4(t, image, 16*mib)
		var st unix.Stat_t
		requireOK(t, unix.Stat(image, &st))
		if st.Blocks*512 >= st.Size {
			t.Fatal("image was fully allocated, expected sparse file")
		}
		checkExt4(t, stageImage(t, d, v, 1).HostPath, 16*mib)
	})
	t.Run("object", func(t *testing.T) {
		client := NewMemoryObjectClient()
		d, err := NewObjectStoreDriver(ObjectStoreDriverConfig{Client: client})
		requireOK(t, err)
		requireOK(t, d.Provision(t.Context(), v))
		staged := stageImage(t, d, v, 1)
		checkExt4(t, staged.HostPath, 16*mib)
		if staged.Generation != 1 || staged.SizeBytes != 16*mib {
			t.Fatalf("initial snapshot %+v", staged)
		}
	})
}

func TestLocalQuotaRecoveryAndFailure(t *testing.T) {
	ctx := t.Context()
	cfg := LocalDriverConfig{RootDir: filepath.Join(t.TempDir(), "local"), MaxTotalBytes: 2 * mib, SkipFormat: true}
	d := localForTest(t, cfg)
	a, b, c := testImage(), testImage(), testImage()
	b.ID, c.ID = "b", "c"
	requireOK(t, d.Provision(ctx, a))
	requireOK(t, d.Provision(ctx, b))
	requireError(t, d.Provision(ctx, c), ErrQuotaExceeded)
	requireError(t, d.Provision(ctx, a), ErrAlreadyExists)
	restarted := localForTest(t, cfg)
	requireError(t, restarted.Provision(ctx, c), ErrQuotaExceeded)
	requireOK(t, restarted.Delete(ctx, b))
	requireOK(t, restarted.Delete(ctx, b))
	broken := cfg
	broken.SkipFormat, broken.MkfsBinary = false, filepath.Join(t.TempDir(), "missing-mkfs")
	if err := localForTest(t, broken).Provision(ctx, c); err == nil || errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("format error = %v", err)
	}
	requireOK(t, d.Provision(ctx, c))
	requireError(t, restarted.Provision(ctx, b), ErrQuotaExceeded)
	requireOK(t, restarted.Delete(ctx, a))
	requireOK(t, restarted.Provision(ctx, b))
}

func TestLocalConcurrentProvision(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"success", nil},
		{"duplicate", ErrAlreadyExists},
		{"shared-quota", ErrQuotaExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Only the first invocation blocks, without changing the live driver's config.
			mkfs := filepath.Join(t.TempDir(), "mkfs")
			requireOK(t, os.WriteFile(mkfs, []byte(`#!/bin/sh
if mkdir "$0.ready" 2>/dev/null; then
    while [ ! -e "$0.release" ]; do sleep 0.01; done
fi
`), 0700))
			cfg := LocalDriverConfig{RootDir: filepath.Join(t.TempDir(), "local"), MaxTotalBytes: 2 * mib, MkfsBinary: mkfs}
			d := localForTest(t, cfg)
			slow, fast, extra := testImage(), testImage(), testImage()
			fast.ID, extra.ID = "fast", "extra"
			if tc.want == ErrAlreadyExists {
				fast.ID = slow.ID
			}

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			done := make(chan struct{})
			var slowErr error
			go func() {
				defer close(done)
				slowErr = d.Provision(ctx, slow)
			}()
			defer func() { cancel(); <-done }()
			for {
				if _, err := os.Stat(mkfs + ".ready"); err == nil {
					break
				}
				select {
				case <-done:
					t.Fatalf("mkfs exited before signaling readiness: %v", slowErr)
				case <-time.After(10 * time.Millisecond):
				}
			}

			requireOK(t, d.Provision(ctx, fast))
			requireError(t, d.Provision(ctx, extra), ErrQuotaExceeded)
			switch tc.want {
			case nil:
				requireOK(t, d.Delete(ctx, fast))
			case ErrQuotaExceeded:
				// A second driver sees published volumes, not the first driver's reservation.
				requireOK(t, localForTest(t, cfg).Provision(ctx, extra))
			}
			select {
			case <-done:
				t.Fatalf("slow provision returned before release: %v", slowErr)
			default:
			}
			requireOK(t, os.WriteFile(mkfs+".release", nil, 0600))
			<-done
			requireError(t, slowErr, tc.want)
			entries, err := os.ReadDir(d.volumes)
			requireOK(t, err)
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), ".create-") {
					t.Fatalf("left staging directory %s", entry.Name())
				}
			}
			if d.pending != 0 || d.allocated != int64(len(entries))*mib {
				t.Fatalf("pending=%d allocated=%d volumes=%d", d.pending, d.allocated, len(entries))
			}
		})
	}
}

func TestLocalConcurrentStageContention(t *testing.T) {
	ctx := t.Context()
	cfg := LocalDriverConfig{RootDir: filepath.Join(t.TempDir(), "local"), SkipFormat: true}
	d, other := localForTest(t, cfg), localForTest(t, cfg)
	v := testImage()
	requireOK(t, d.Provision(ctx, v))
	type result struct {
		stage *StagedVolume
		err   error
	}
	start := make(chan struct{})
	done := make(chan result, 2)
	for _, driver := range []*LocalDriver{d, other} {
		target := t.TempDir()
		go func() {
			<-start
			staged, err := driver.Stage(ctx, v, 1, target)
			done <- result{staged, err}
		}()
	}
	close(start)
	winner, loser := <-done, <-done
	if winner.err != nil {
		winner, loser = loser, winner
	}
	requireOK(t, winner.err)
	requireError(t, loser.err, ErrVolumeBusy)
	requireOK(t, winner.stage.Release())
	again := stageImage(t, other, v, 1)
	writeBlock(t, again, 0, "ok")
	requireOK(t, other.SyncAndRelease(ctx, again))
	checkBlock(t, stageImage(t, d, v, 1), 0, "ok")
}

func TestDriverPreemptionAndStaleStage(t *testing.T) {
	forEachDriver(t, func(t *testing.T, d Driver) {
		ctx := t.Context()
		v := testImage()
		requireOK(t, d.Provision(ctx, v))
		requireError(t, d.Provision(ctx, v), ErrAlreadyExists)
		a := stageImage(t, d, v, 1)
		writeBlock(t, a, 0, "node-a-stale-data")
		b := stageImage(t, d, v, 2)
		checkBlock(t, b, 0, "\x00\x00")
		writeBlock(t, b, 0, "node-b-committed-data")
		requireOK(t, d.SyncAndRelease(ctx, b))
		requireError(t, d.SyncAndRelease(ctx, a), ErrStaleFenceToken)
		for _, file := range []string{a.HostPath, b.HostPath} {
			_, err := os.Stat(file)
			requireError(t, err, os.ErrNotExist)
		}
		_, err := d.Stage(ctx, v, 1, t.TempDir())
		requireError(t, err, ErrStaleFenceToken)
		fresh := stageImage(t, d, v, 2)
		if fresh.Generation != 2 || fresh.ImageSHA256 == a.ImageSHA256 {
			t.Fatalf("bad committed generation %+v", fresh)
		}
		checkBlock(t, fresh, 0, "node-b-committed-data")
	})
}

func TestHostPathProtection(t *testing.T) {
	ctx := t.Context()
	base := t.TempDir()
	real := filepath.Join(base, "real")
	link := filepath.Join(base, "link")
	requireOK(t, os.MkdirAll(filepath.Join(real, "child"), 0700))
	requireOK(t, os.Symlink(real, link))
	paths := []string{link, filepath.Join(link, "child"), real + "/../real", "relative"}
	for _, p := range paths {
		_, err := NewLocalDriver(LocalDriverConfig{RootDir: p})
		requireError(t, err, ErrInvalidInput)
	}
	forEachDriver(t, func(t *testing.T, d Driver) {
		v := testImage()
		requireOK(t, d.Provision(ctx, v))
		for _, p := range paths {
			_, err := d.Stage(ctx, v, 1, p)
			requireError(t, err, ErrInvalidInput)
		}
		_, err := d.Stage(ctx, v, 0, t.TempDir())
		requireError(t, err, ErrInvalidInput)
		_, err = d.Stage(ctx, Volume{ID: "../outside"}, 1, t.TempDir())
		requireError(t, err, ErrInvalidInput)
		dir := t.TempDir()
		victim := filepath.Join(dir, "victim")
		requireOK(t, os.WriteFile(victim, []byte("untouched"), 0600))
		requireOK(t, os.Symlink(victim, filepath.Join(dir, v.ID+"-fence-1.ext4")))
		if _, err := d.Stage(ctx, v, 1, dir); err == nil {
			t.Fatal("followed symlink at working file")
		}
		data, err := os.ReadFile(victim)
		requireOK(t, err)
		if string(data) != "untouched" {
			t.Fatalf("overwrote symlink target: %q", data)
		}
	})
}

// recordingClient observes actual PUT attempts (including failed conditional
// writes). The hook runs outside the mutex so it can publish a competing head.
type recordingClient struct {
	*MemoryObjectClient
	mu             sync.Mutex
	puts           []string
	chunkStats     atomic.Int32
	beforeCAS      func()
	beforeChunkPut func(context.Context, string) error
	beforeChunkGet func(context.Context, string) error
}

func (c *recordingClient) PutObject(ctx context.Context, key string, r io.Reader, size int64, opts PutOptions) (ObjectInfo, error) {
	c.mu.Lock()
	c.puts = append(c.puts, key)
	var hook func()
	if opts.IfMatch != "" && strings.HasSuffix(key, "/head.json") {
		hook, c.beforeCAS = c.beforeCAS, nil
	}
	c.mu.Unlock()
	if hook != nil {
		hook()
	}
	if c.beforeChunkPut != nil && strings.Contains(key, "/chunks/") {
		if err := c.beforeChunkPut(ctx, key); err != nil {
			return ObjectInfo{}, err
		}
	}
	return c.MemoryObjectClient.PutObject(ctx, key, r, size, opts)
}

func (c *recordingClient) StatObject(ctx context.Context, key string) (ObjectInfo, error) {
	if strings.Contains(key, "/chunks/") {
		c.chunkStats.Add(1)
	}
	return c.MemoryObjectClient.StatObject(ctx, key)
}

func (c *recordingClient) GetObject(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	if c.beforeChunkGet != nil && strings.Contains(key, "/chunks/") {
		if err := c.beforeChunkGet(ctx, key); err != nil {
			return nil, ObjectInfo{}, err
		}
	}
	return c.MemoryObjectClient.GetObject(ctx, key)
}

func (c *recordingClient) counts() (all, chunks int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, key := range c.puts {
		if strings.Contains(key, "/chunks/") {
			chunks++
		}
	}
	return len(c.puts), chunks
}

func readJSON[T any](t *testing.T, c ObjectClient, key string) T {
	t.Helper()
	r, _, err := c.GetObject(t.Context(), key)
	requireOK(t, err)
	defer r.Close()
	var v T
	requireOK(t, json.NewDecoder(r).Decode(&v))
	return v
}

const testPrefix = "test/volumes/vol_test/"

func TestValidChunkSize(t *testing.T) {
	for _, size := range []int64{-1, 0, 1, 2, 2048, 4097, 128 * mib} {
		if validChunkSize(size) {
			t.Errorf("accepted chunk size %d", size)
		}
	}
	for _, size := range []int64{4096, 3 * 4096, 64 * mib} {
		if !validChunkSize(size) {
			t.Errorf("rejected chunk size %d", size)
		}
	}
}

func TestObjectChunkUploadStatsOnlyOnConflict(t *testing.T) {
	c := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
	d := objectForTest(t, c)
	u := &chunkUpload{raw: []byte("immutable chunk")}
	digest := shaHex(u.raw)
	first, err := d.uploadChunk(t.Context(), testPrefix, digest, u)
	requireOK(t, err)
	if _, puts := c.counts(); puts != 1 || c.chunkStats.Load() != 0 {
		t.Fatalf("new chunk: %d PUTs, %d HEADs", puts, c.chunkStats.Load())
	}
	again, err := d.uploadChunk(t.Context(), testPrefix, digest, u)
	requireOK(t, err)
	if _, puts := c.counts(); puts != 2 || c.chunkStats.Load() != 1 || again != first {
		t.Fatalf("existing chunk: %d cumulative PUTs, %d HEADs, got %+v want %+v", puts, c.chunkStats.Load(), again, first)
	}
}

func TestObjectParallelChunks(t *testing.T) {
	// A serial implementation cannot finish its first request before the deadline.
	overlap := func() func(context.Context, string) error {
		var calls atomic.Int32
		second := make(chan struct{})
		return func(ctx context.Context, _ string) error {
			switch calls.Add(1) {
			case 1:
				select {
				case <-second:
				case <-ctx.Done():
					return ctx.Err()
				}
			case 2:
				close(second)
			}
			return nil
		}
	}
	c := &recordingClient{MemoryObjectClient: NewMemoryObjectClient(), beforeChunkGet: overlap()}
	d := objectForTest(t, c)
	v := testImage()
	v.SizeMiB = 5
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	requireOK(t, d.Provision(ctx, v))
	seed := stageImage(t, d, v, 1)
	const block = 256 * 1024
	want := make([]byte, v.SizeMiB*mib)
	for i := 1; i < 19; i++ {
		if i != 9 { // leading, interior, and trailing holes
			want[i*block] = byte(i)
		}
	}
	want[4*block] = want[3*block] // one duplicate among 17 nonzero chunks
	requireOK(t, os.WriteFile(seed.HostPath, want, 0600))

	// Let a competing writer win one conditional PUT before our upload.
	wait := overlap()
	raw := want[block : 2*block]
	key := testPrefix + "chunks/" + shaHex(raw) + ".zst"
	c.beforeChunkPut = func(ctx context.Context, k string) error {
		if err := wait(ctx, k); err != nil || k != key {
			return err
		}
		data := d.encoder.EncodeAll(raw, nil)
		_, err := c.MemoryObjectClient.PutObject(ctx, k, bytes.NewReader(data), int64(len(data)), PutOptions{IfNoneMatch: "*"})
		return err
	}
	requireOK(t, d.SyncAndRelease(ctx, seed))
	// Singleflight coalesces overlapping uploads. A later duplicate instead
	// loses its conditional PUT, leaving the same 16 immutable objects.
	objects, err := c.ListObjects(ctx, testPrefix+"chunks/")
	requireOK(t, err)
	if len(objects) != 16 {
		t.Fatalf("got %d distinct chunks, want 16", len(objects))
	}
	fresh, err := d.Stage(ctx, v, 2, t.TempDir())
	requireOK(t, err)
	defer fresh.Release()
	got, err := os.ReadFile(fresh.HostPath)
	requireOK(t, err)
	if !bytes.Equal(got, want) || fresh.ImageSHA256 != shaHex(want) {
		t.Fatalf("restored image or digest differs: %s", fresh.ImageSHA256)
	}

	// Failure in a later slot must cancel an earlier, blocked download.
	first := make(chan struct{})
	c.beforeChunkGet = func(ctx context.Context, key string) error {
		switch key {
		case fresh.stage.base.Chunks[0].BlobKey:
			close(first)
			<-ctx.Done()
			return ctx.Err()
		case fresh.stage.base.Chunks[1].BlobKey:
			<-first
			return ErrNotFound
		}
		return nil
	}
	_, err = d.Stage(ctx, v, 3, t.TempDir())
	requireError(t, err, ErrCorrupt)
	requireOK(t, ctx.Err())
}

func TestObjectSparseDeltaAndDeletion(t *testing.T) {
	ctx := t.Context()
	c := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
	d := objectForTest(t, c)
	v := testImage()
	requireOK(t, d.Provision(ctx, v))
	if all, chunks := c.counts(); all != 2 || chunks != 0 {
		t.Fatalf("empty image: %d PUTs (%d chunks)", all, chunks)
	}
	initial := readJSON[VolumeHead](t, c, testPrefix+"head.json")
	if initial.Generation != 1 || initial.FenceToken != 0 || initial.ManifestKey != testPrefix+"manifests/00000000000000000000-00000000000000000001.json" {
		t.Fatalf("initial head %+v", initial)
	}
	const block = 256 * 1024
	seed := stageImage(t, d, v, 1)
	writeBlock(t, seed, 0, "unchanged")
	writeBlock(t, seed, 2*block, "before")
	requireOK(t, d.SyncAndRelease(ctx, seed))
	if _, chunks := c.counts(); chunks != 2 {
		t.Fatalf("seed uploaded %d chunks, want two", chunks)
	}
	parent := readJSON[VolumeHead](t, c, testPrefix+"head.json")
	modified := stageImage(t, d, v, 1)
	writeBlock(t, modified, 2*block, "after!")
	before, _ := c.counts()
	requireOK(t, d.SyncAndRelease(ctx, modified))
	if all, chunks := c.counts(); all-before != 3 || chunks != 3 {
		t.Fatalf("one dirty block: %d PUTs and %d cumulative chunks", all-before, chunks)
	}
	head := readJSON[VolumeHead](t, c, testPrefix+"head.json")
	m := readJSON[VolumeManifest](t, c, head.ManifestKey)
	if head.Generation != 3 || m.ParentManifestKey != parent.ManifestKey || len(m.Chunks) != 2 || m.Chunks[0].Index != 0 || m.Chunks[1].Index != 2 || m.ChunkSize != block {
		t.Fatalf("unexpected delta %+v", m)
	}
	fresh := stageImage(t, d, v, 2)
	checkBlock(t, fresh, 0, "unchanged")
	checkBlock(t, fresh, block, "\x00\x00")
	checkBlock(t, fresh, 2*block, "after!")
	writeBlock(t, fresh, 0, strings.Repeat("\x00", len("unchanged")))
	writeBlock(t, fresh, 2*block, "before") // already stored in an older generation
	requireOK(t, d.SyncAndRelease(ctx, fresh))
	if _, chunks := c.counts(); chunks != 4 {
		t.Fatalf("expected one conditional PUT for the historical chunk, got %d cumulative PUTs", chunks)
	}
	reverted := stageImage(t, d, v, 2)
	checkBlock(t, reverted, 0, "\x00\x00")
	checkBlock(t, reverted, 2*block, "before")
	requireOK(t, reverted.Release())
	other := v
	other.ID += "2"
	requireOK(t, d.Provision(ctx, other))
	requireOK(t, d.Delete(ctx, v))
	requireOK(t, d.Delete(ctx, v))
	left, err := c.ListObjects(ctx, testPrefix)
	requireOK(t, err)
	if len(left) != 0 {
		t.Fatalf("objects remain after delete: %+v", left)
	}
	checkBlock(t, stageImage(t, d, other, 1), 0, "\x00")
}

func TestObjectRecoverStage(t *testing.T) {
	ctx := t.Context()
	store, client := openTestSQLite(t), NewMemoryObjectClient()
	m, _ := testManager(t, store, objectForTest(t, client))
	v := createTestVolume(t, m)
	_, a, err := m.BeginAttach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "sb", NodeID: "node"})
	requireOK(t, err)
	dir := t.TempDir()
	staged, err := m.Stage(ctx, v.ID, a.FenceToken, dir)
	requireOK(t, err)
	a, err = m.ConfirmAttach(ctx, v.ID, a.SandboxID, a.FenceToken)
	requireOK(t, err)

	// Leave one clean chunk and dirty a previously published chunk.
	writeBlock(t, staged, 0, "prior")
	writeBlock(t, staged, 512*1024, "clean")
	requireOK(t, m.SyncAndRelease(ctx, staged))
	staged, err = m.Stage(ctx, v.ID, a.FenceToken, dir)
	requireOK(t, err)
	writeBlock(t, staged, 0, "dirty")
	requireOK(t, staged.Close())

	d := objectForTest(t, client)
	restarted, _ := testManager(t, store, d)
	recovered, err := restarted.RecoverStage(ctx, a, dir)
	requireOK(t, err)
	if recovered == nil || recovered.HostPath != staged.HostPath || recovered.Generation != staged.Generation ||
		recovered.ImageSHA256 != staged.ImageSHA256 || recovered.ReadOnly != a.ReadOnly {
		t.Fatalf("recovered %+v, want %+v", recovered, staged)
	}
	checkBlock(t, recovered, 0, "dirty")
	requireOK(t, restarted.SyncAndRelease(ctx, recovered))
	missing, err := restarted.RecoverStage(ctx, a, dir)
	requireOK(t, err)
	if missing != nil {
		t.Fatalf("recovered an already released stage: %+v", missing)
	}

	fresh, err := restarted.Stage(ctx, v.ID, a.FenceToken, dir)
	requireOK(t, err)
	if fresh.Generation != staged.Generation+1 {
		t.Fatalf("published generation %d, want %d", fresh.Generation, staged.Generation+1)
	}
	checkBlock(t, fresh, 0, "dirty")
	checkBlock(t, fresh, 512*1024, "clean")
	requireOK(t, fresh.Close())

	winner := stageImage(t, d, v, a.FenceToken+1)
	requireOK(t, d.SyncAndRelease(ctx, winner))
	_, err = restarted.RecoverStage(ctx, a, dir)
	requireError(t, err, ErrStaleFenceToken)
	checkBlock(t, fresh, 0, "dirty")
}

func TestObjectRecoverAttachingStage(t *testing.T) {
	ctx := t.Context()
	m, _ := testManager(t, openTestSQLite(t), objectForTest(t, NewMemoryObjectClient()))
	v := createTestVolume(t, m)
	_, a, err := m.BeginAttach(ctx, AttachSpec{VolumeID: v.ID, SandboxID: "sb", NodeID: "node", ReadOnly: true})
	requireOK(t, err)
	dir := t.TempDir()
	staged, err := m.Stage(ctx, v.ID, a.FenceToken, dir)
	requireOK(t, err)
	requireOK(t, staged.stage.file.Truncate(0)) // interrupted before sizing the image
	requireOK(t, staged.Close())
	recovered, err := m.RecoverStage(ctx, a, dir)
	requireOK(t, err)
	if recovered == nil || !recovered.ReadOnly {
		t.Fatalf("recovered read-only reservation: %+v", recovered)
	}
	requireOK(t, m.AbortStage(ctx, recovered))
	_, err = os.Stat(staged.HostPath)
	requireError(t, err, os.ErrNotExist)
}

func TestObjectRecoverStageSize(t *testing.T) {
	ctx := t.Context()
	d := objectForTest(t, NewMemoryObjectClient())
	v := testImage()
	requireOK(t, d.Provision(ctx, v))
	a := Attachment{VolumeID: v.ID, FenceToken: 1, State: AttachmentStateAttached}
	staged := stageImage(t, d, v, a.FenceToken)
	dir := filepath.Dir(staged.HostPath)
	requireOK(t, staged.Close())

	v.SizeMiB++
	_, err := d.recoverStage(ctx, v, a, dir)
	requireError(t, err, ErrCorrupt)
	v.SizeMiB = 0
	recovered, err := d.recoverStage(ctx, v, a, dir)
	requireOK(t, err)
	if recovered.SizeBytes != staged.SizeBytes {
		t.Fatalf("recovered size %d, want %d", recovered.SizeBytes, staged.SizeBytes)
	}
	requireOK(t, recovered.stage.file.Truncate(0))
	requireOK(t, recovered.Close())
	_, err = d.recoverStage(ctx, v, a, dir)
	requireError(t, err, ErrCorrupt)
}

func TestObjectSplitBrainCAS(t *testing.T) {
	for _, race := range []string{"pre-upload", "mid-commit"} {
		t.Run(race, func(t *testing.T) {
			ctx := t.Context()
			c := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
			d := objectForTest(t, c)
			v := testImage()
			requireOK(t, d.Provision(ctx, v))
			a, b := stageImage(t, d, v, 1), stageImage(t, d, v, 2)
			writeBlock(t, a, 0, "node-a-stale-data")
			writeBlock(t, b, 0, "node-b-committed-data")
			var winningHead VolumeHead
			commitB := func() {
				requireOK(t, d.SyncAndRelease(ctx, b))
				winningHead = readJSON[VolumeHead](t, c, testPrefix+"head.json")
			}
			if race == "mid-commit" {
				c.beforeCAS = commitB
			} else {
				commitB()
			}
			before, _ := c.counts()
			requireError(t, d.SyncAndRelease(ctx, a), ErrStaleFenceToken)
			if after, _ := c.counts(); race == "pre-upload" && after != before {
				t.Fatalf("stale writer attempted %d uploads", after-before)
			}
			head := readJSON[VolumeHead](t, c, testPrefix+"head.json")
			if head != winningHead || head.FenceToken != 2 || head.Generation != 2 {
				t.Fatalf("winning head %+v overwritten by %+v", winningHead, head)
			}
			checkBlock(t, stageImage(t, d, v, 2), 0, "node-b-committed-data")
		})
	}
}

type interruptedPublicationClient struct {
	*MemoryObjectClient
	loseResponseFor string
}

func (c *interruptedPublicationClient) PutObject(ctx context.Context, key string, r io.Reader, size int64, opts PutOptions) (ObjectInfo, error) {
	info, err := c.MemoryObjectClient.PutObject(ctx, key, r, size, opts)
	if err == nil && key == c.loseResponseFor {
		c.loseResponseFor = ""
		return ObjectInfo{}, io.ErrUnexpectedEOF
	}
	return info, err
}

func TestObjectRetryAfterInterruptedPublication(t *testing.T) {
	ctx := t.Context()
	c := &interruptedPublicationClient{MemoryObjectClient: NewMemoryObjectClient()}
	d := objectForTest(t, c)
	v := testImage()
	requireOK(t, d.Provision(ctx, v))
	stage := stageImage(t, d, v, 1)
	writeBlock(t, stage, 0, "durable-retry")

	c.loseResponseFor = manifestKey(testPrefix, 1, 2)
	requireError(t, d.SyncAndRelease(ctx, stage), io.ErrUnexpectedEOF)
	checkBlock(t, stage, 0, "durable-retry")
	c.loseResponseFor = testPrefix + "head.json"
	requireError(t, d.SyncAndRelease(ctx, stage), io.ErrUnexpectedEOF)
	checkBlock(t, stage, 0, "durable-retry")

	requireOK(t, d.SyncAndRelease(ctx, stage))
	_, err := os.Stat(stage.HostPath)
	requireError(t, err, os.ErrNotExist)
	fresh := stageImage(t, d, v, 1)
	if fresh.Generation != 2 {
		t.Fatalf("retry published generation %d, want one commit", fresh.Generation)
	}
	checkBlock(t, fresh, 0, "durable-retry")
}

func TestObjectSameFenceLostUpdate(t *testing.T) {
	ctx := t.Context()
	d := objectForTest(t, NewMemoryObjectClient())
	v := testImage()
	requireOK(t, d.Provision(ctx, v))
	a, b := stageImage(t, d, v, 1), stageImage(t, d, v, 1)
	writeBlock(t, a, 0, "winner")
	writeBlock(t, b, 0, "loser!")
	requireOK(t, d.SyncAndRelease(ctx, a))
	requireError(t, d.SyncAndRelease(ctx, b), ErrPreconditionFailed)
	checkBlock(t, stageImage(t, d, v, 1), 0, "winner")
}

func TestObjectCorruption(t *testing.T) {
	for _, kind := range []string{"blob", "manifest", "image-hash", "order", "bounds", "digest", "key", "raw-size", "compressed-size"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			c := &recordingClient{MemoryObjectClient: NewMemoryObjectClient()}
			d := objectForTest(t, c)
			v := testImage()
			requireOK(t, d.Provision(ctx, v))
			stage := stageImage(t, d, v, 1)
			writeBlock(t, stage, 0, "original")
			requireOK(t, d.SyncAndRelease(ctx, stage))
			head := readJSON[VolumeHead](t, c, testPrefix+"head.json")
			m := readJSON[VolumeManifest](t, c, head.ManifestKey)
			working := stageImage(t, d, v, 2)
			requireOK(t, working.Close())
			put := func(key string, data []byte) ObjectInfo {
				info, err := c.PutObject(ctx, key, bytes.NewReader(data), int64(len(data)), PutOptions{})
				requireOK(t, err)
				return info
			}
			switch kind {
			case "blob":
				put(m.Chunks[0].BlobKey, make([]byte, m.Chunks[0].CompressedBytes))
			case "manifest":
				put(head.ManifestKey, []byte(`{"version":1}`))
			default:
				// Give the malformed manifest a valid digest.
				if kind == "image-hash" {
					m.Chunks = nil
				} else {
					bad := m.Chunks[0]
					bad.Index = 1
					switch kind {
					case "order":
						bad.Index = 0
					case "bounds":
						bad.Index = m.SizeBytes / m.ChunkSize
					case "digest":
						bad.RawSHA256 = "short"
						bad.BlobKey = testPrefix + "chunks/short.zst"
					case "key":
						bad.BlobKey = testPrefix + "head.json"
					case "raw-size":
						bad.RawBytes--
					case "compressed-size":
						bad.CompressedBytes = bad.RawBytes*2 + 1025
					}
					m.Chunks = append(m.Chunks, bad)
					c.beforeChunkGet = func(context.Context, string) error {
						t.Error("fetched a chunk before validating the entire manifest")
						return ErrCorrupt
					}
				}
				data, err := json.Marshal(m)
				requireOK(t, err)
				head.ManifestSHA256 = put(head.ManifestKey, data).ETag
				data, err = json.Marshal(head)
				requireOK(t, err)
				put(testPrefix+"head.json", data)
			}
			dir := t.TempDir()
			_, err := d.Stage(ctx, v, 2, dir)
			requireError(t, err, ErrCorrupt)
			files, err := os.ReadDir(dir)
			requireOK(t, err)
			if len(files) != 0 {
				t.Fatalf("failed stage left files: %v", files)
			}
			if kind != "blob" && kind != "image-hash" {
				a := Attachment{VolumeID: v.ID, FenceToken: working.FenceToken, State: AttachmentStateAttached}
				_, err := d.recoverStage(ctx, v, a, filepath.Dir(working.HostPath))
				requireError(t, err, ErrCorrupt)
				checkBlock(t, working, 0, "original")
			}
		})
	}
}

func TestMemoryObjectConditionalWrites(t *testing.T) {
	ctx := t.Context()
	c := NewMemoryObjectClient()
	_, _, err := c.GetObject(ctx, "head")
	requireError(t, err, ErrNotFound)
	put := func(data string, opts PutOptions) (ObjectInfo, error) {
		return c.PutObject(ctx, "head", strings.NewReader(data), int64(len(data)), opts)
	}
	create := PutOptions{IfNoneMatch: "*"}
	first, err := put("one", create)
	requireOK(t, err)
	_, err = put("bad", create)
	requireError(t, err, ErrPreconditionFailed)
	reader, info, err := c.GetObject(ctx, "head")
	requireOK(t, err)
	defer reader.Close()
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, value := range []string{"two", "three"} {
		go func() {
			<-start
			_, err := put(value, PutOptions{IfMatch: first.ETag})
			results <- err
		}()
	}
	close(start)
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	requireOK(t, a)
	requireError(t, b, ErrPreconditionFailed)
	data, err := io.ReadAll(reader)
	requireOK(t, err)
	if info != first || string(data) != "one" {
		t.Fatalf("read did not preserve version: %+v %q", info, data)
	}
}

func TestMinIOConditionalHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/bucket/head.json" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("If-None-Match") == "*" {
			w.Header().Set("ETag", `"first"`)
			return
		}
		if r.Header.Get("If-Match") != `"first"` {
			t.Errorf("incorrect conditions: %v", r.Header)
		}
		w.WriteHeader(http.StatusPreconditionFailed)
		io.WriteString(w, "<Error><Code>PreconditionFailed</Code></Error>")
	}))
	defer server.Close()
	client, err := minio.New(strings.TrimPrefix(server.URL, "http://"), &minio.Options{Region: "us-east-1", BucketLookup: minio.BucketLookupPath})
	requireOK(t, err)
	adapter, err := NewMinIOObjectClient(client, "bucket")
	requireOK(t, err)
	info, err := adapter.PutObject(t.Context(), "head.json", strings.NewReader("{}"), 2, PutOptions{IfNoneMatch: "*"})
	requireOK(t, err)
	if info.ETag != "first" {
		t.Fatalf("unexpected ETag %q", info.ETag)
	}
	_, err = adapter.PutObject(t.Context(), "head.json", strings.NewReader("{}"), 2, PutOptions{IfMatch: info.ETag})
	requireError(t, err, ErrPreconditionFailed)
}
