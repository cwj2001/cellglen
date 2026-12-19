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
	"testing"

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
	mu        sync.Mutex
	puts      []string
	beforeCAS func()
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
	return c.MemoryObjectClient.PutObject(ctx, key, r, size, opts)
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
	if _, chunks := c.counts(); chunks != 3 {
		t.Fatalf("zero or historical data re-uploaded: %d PUTs", chunks)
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
	for _, kind := range []string{"blob", "manifest", "image-hash"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			c := NewMemoryObjectClient()
			d := objectForTest(t, c)
			v := testImage()
			requireOK(t, d.Provision(ctx, v))
			stage := stageImage(t, d, v, 1)
			writeBlock(t, stage, 0, "original")
			requireOK(t, d.SyncAndRelease(ctx, stage))
			head := readJSON[VolumeHead](t, c, testPrefix+"head.json")
			m := readJSON[VolumeManifest](t, c, head.ManifestKey)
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
			case "image-hash":
				// Give the manifest a valid digest but omit nonzero data.
				m.Chunks = nil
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
