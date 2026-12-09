package checkpointstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestConcurrentDifferentContentsOnlyOneCommit(t *testing.T) {
	f := newS3Fixture(t)
	store := f.open(t)
	paths := []string{privateArchive(t, []byte("first-full")), privateArchive(t, []byte("second-full"))}
	type result struct {
		receipt Receipt
		err     error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, path := range paths {
		wg.Go(func() {
			<-start
			r, err := store.Publish(context.Background(), "single-winner", path, forkSpec())
			results <- result{r, err}
		})
	}
	close(start)
	wg.Wait()
	close(results)
	var success, conflict int
	for result := range results {
		if result.err == nil {
			success++
			if _, err := store.Resolve(context.Background(), result.receipt.ID, result.receipt.ManifestSHA256); err != nil {
				t.Error(err)
			}
		} else if errors.Is(result.err, ErrConflict) {
			conflict++
		} else {
			t.Error(result.err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("commits=%d conflicts=%d", success, conflict)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.puts[store.key("manifests", "single-winner")] != 1 {
		t.Error("multiple manifest commits")
	}
}

func TestCanceledAndOversizedInputCannotPublish(t *testing.T) {
	f := newS3Fixture(t)
	store := f.open(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.Publish(ctx, "canceled", privateArchive(t, []byte("full")), forkSpec()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation ignored: %v", err)
	}
	spec := forkSpec()
	spec.EnvVars = map[string]string{"SECRET": strings.Repeat("x", int(maxSpecBytes)+1)}
	if _, err := store.Publish(context.Background(), "oversized-spec", privateArchive(t, []byte("full")), spec); !errors.Is(err, ErrInvalid) {
		t.Fatal("unbounded spec accepted")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.objects) != 0 {
		t.Error("invalid/canceled input reached publication")
	}
}

func TestPrivateDestinationAndAncestorSymlink(t *testing.T) {
	f := newS3Fixture(t)
	store := f.open(t)
	archive := privateArchive(t, []byte("full"))
	r, err := store.Publish(context.Background(), "private-destination", archive, forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Materialize(context.Background(), r, parent); !errors.Is(err, ErrPrivatePath) {
		t.Fatal("nonprivate destination accepted")
	}
	link := filepath.Join(t.TempDir(), "ancestor")
	if err := os.Symlink(filepath.Dir(archive), link); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish(context.Background(), "ancestor", filepath.Join(link, filepath.Base(archive)), forkSpec()); !errors.Is(err, ErrPrivatePath) {
		t.Fatal("symlink ancestor accepted")
	}
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(parent, filepath.Join(filepath.Dir(link), "destination")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Materialize(context.Background(), r, filepath.Join(filepath.Dir(link), "destination")); !errors.Is(err, ErrPrivatePath) {
		t.Fatal("symlink destination accepted")
	}
}

func TestCloseNeverRemovesReplacedCallerFile(t *testing.T) {
	f := newS3Fixture(t)
	store := f.open(t)
	r, err := store.Publish(context.Background(), "close-owned", privateArchive(t, []byte("full")), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Materialize(context.Background(), r, privateDestination(t))
	if err != nil {
		t.Fatal(err)
	}
	original := bundle.archivePath + ".retained"
	if err := os.Rename(bundle.archivePath, original); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundle.archivePath, []byte("caller-content"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := bundle.Close(); !errors.Is(err, ErrPrivatePath) {
		t.Fatal("replaced file was not detected")
	}
	data, err := os.ReadFile(bundle.archivePath)
	if err != nil || !bytes.Equal(data, []byte("caller-content")) {
		t.Fatal("Close removed unrelated replacement")
	}
}

func TestPrivateSpecAndManifestCodecRejectsExtensions(t *testing.T) {
	for _, target := range []string{"spec", "manifest"} {
		t.Run(target, func(t *testing.T) {
			f := newS3Fixture(t)
			store := f.open(t)
			r, err := store.Publish(context.Background(), "codec", privateArchive(t, []byte("full")), forkSpec())
			if err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			manifestKey := store.key("manifests", r.ID)
			var m manifest
			json.Unmarshal(f.objects[manifestKey], &m)
			if target == "spec" {
				data := f.objects[store.key("specs", m.Spec.SHA256)]
				data = append(append(append([]byte(nil), data[:len(data)-1]...), []byte(`,"sourceCredentialsFile":"/host/private/operator.json"`)...), '}')
				m.Spec = objectRef{digest(data), int64(len(data))}
				f.objects[store.key("specs", m.Spec.SHA256)] = data
				f.objects[manifestKey], _ = json.Marshal(m)
			} else {
				data := f.objects[manifestKey]
				f.objects[manifestKey] = append(append(append([]byte(nil), data[:len(data)-1]...), []byte(`,"archiveURL":"https://foreign.invalid/private"`)...), '}')
			}
			r.ManifestSHA256 = digest(f.objects[manifestKey])
			f.mu.Unlock()
			if _, err := store.Materialize(context.Background(), r, privateDestination(t)); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("unknown portable field accepted: %v", err)
			}
		})
	}
}

func TestUnknownLostACKCanBeResolvedWithoutRepublish(t *testing.T) {
	f := newS3Fixture(t)
	f.dropManifestACK = true
	f.failResolveAfterACK = true
	store := f.open(t)
	if _, err := store.Publish(context.Background(), "unknown-ack", privateArchive(t, []byte("full")), forkSpec()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown ACK misclassified: %v", err)
	}
	f.mu.Lock()
	manifestData := append([]byte(nil), f.objects[store.key("manifests", "unknown-ack")]...)
	commits := f.puts[store.key("manifests", "unknown-ack")]
	f.mu.Unlock()
	if len(manifestData) == 0 || commits != 1 {
		t.Fatal("fixture did not commit before lost ACK")
	}
	r, err := store.Resolve(context.Background(), "unknown-ack", digest(manifestData))
	if err != nil || r.ID != "unknown-ack" {
		t.Fatalf("same-ID recovery failed: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.puts[store.key("manifests", "unknown-ack")] != 1 {
		t.Fatal("resolution rewrote publication")
	}
}

func TestCorruptUploadCannotCommit(t *testing.T) {
	for _, kind := range []string{"archives", "specs"} {
		t.Run(kind, func(t *testing.T) {
			f := newS3Fixture(t)
			f.corruptUploadKind = kind
			store := f.open(t)
			if _, err := store.Publish(context.Background(), "corrupt-upload", privateArchive(t, []byte("full")), forkSpec()); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("corrupt upload accepted: %v", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if _, exists := f.objects[store.key("manifests", "corrupt-upload")]; exists {
				t.Fatal("corrupt predecessor published")
			}
		})
	}
}

func TestTruncatedWireStreamFailsAndRemovesStaging(t *testing.T) {
	f := newS3Fixture(t)
	store := f.open(t)
	r, err := store.Publish(context.Background(), "wire-truncated", privateArchive(t, []byte("complete-full-archive")), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.truncateArchiveStream = true
	f.mu.Unlock()
	parent := privateDestination(t)
	if _, err := store.Materialize(context.Background(), r, parent); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("short stream accepted: %v", err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatal("short stream leaked staging")
	}
}
