package templatebuild

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"golang.org/x/sys/unix"
)

func fixtureBundleUpload(t *testing.T) (BundleManifest, string, []byte) {
	t.Helper()
	_, _, m, data := fixtureTemplateBundle(t, true)
	path := filepath.Join(t.TempDir(), "prepared.zst")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return m, path, data
}

func assertStoredBundle(t *testing.T, store ArtifactStore, m BundleManifest, archive []byte) {
	t.Helper()
	fromGet, err := store.GetManifest(t.Context(), m.TemplateID, m.BuildID)
	if err != nil || !reflect.DeepEqual(fromGet, m) {
		t.Fatalf("GetManifest: got %+v, error %v; want %+v", fromGet, err, m)
	}
	r, fromOpen, err := store.OpenBundle(t.Context(), m.TemplateID, m.BuildID)
	if err != nil {
		t.Fatal(err)
	}
	data, readErr := io.ReadAll(r)
	if err := errors.Join(readErr, r.Close()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fromOpen, m) || !bytes.Equal(data, archive) {
		t.Fatalf("OpenBundle returned a different manifest or archive for %s/%s", m.TemplateID, m.BuildID)
	}
}

func TestLocalArtifactStoreAtomicPublishOpenAndDelete(t *testing.T) {
	ctx := t.Context()
	m, source, archive := fixtureBundleUpload(t)
	root := filepath.Join(t.TempDir(), "artifact-store")
	store, err := OpenStore(StoreConfig{LocalDir: root})
	if err != nil {
		t.Fatal(err)
	}
	bad := m
	bad.BundleSHA256 = strings.Repeat("f", 64)
	if err := store.Publish(ctx, bad.TemplateID, bad.BuildID, bad, source); err == nil {
		t.Fatal("publishing bundle with wrong SHA256 succeeded")
	}
	if _, err := store.GetManifest(ctx, bad.TemplateID, bad.BuildID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("partial publish exposed a manifest: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(root, m.TemplateID)); err != nil || len(entries) != 0 {
		t.Fatalf("partial publish left staging debris: %v, %v", entries, err)
	}

	results := make(chan error, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			results <- store.Publish(ctx, m.TemplateID, m.BuildID, m, source)
		}()
	}
	close(start)
	a, b := <-results, <-results
	if !((a == nil && errors.Is(b, ErrConflict)) || (b == nil && errors.Is(a, ErrConflict))) {
		t.Fatalf("concurrent publication: want one commit and one conflict, got %v and %v", a, b)
	}
	assertStoredBundle(t, store, m, archive)
	neighbor := m
	neighbor.TemplateID += "-neighbor"
	if err := store.Publish(ctx, neighbor.TemplateID, neighbor.BuildID, neighbor, source); err != nil {
		t.Fatal(err)
	}
	// A link below the deletion scope must not remove its live target.
	if err := os.Symlink(filepath.Join(root, neighbor.TemplateID), filepath.Join(root, m.TemplateID, "neighbor-link")); err != nil {
		t.Fatal(err)
	}
	otherBuild := m
	otherBuild.BuildID = "build-18"
	if err := store.Publish(ctx, otherBuild.TemplateID, otherBuild.BuildID, otherBuild, source); err != nil {
		t.Fatal(err)
	}
	owned := filepath.Join(root, m.TemplateID, m.BuildID)
	extra := filepath.Join(owned, "foreign")
	if err := os.WriteFile(extra, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := store.Delete(ctx, m.TemplateID, m.BuildID); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{bundleManifestName, bundleObjectName} {
		if _, err := os.Stat(filepath.Join(owned, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("owned artifact %q not deleted: %v", name, err)
		}
	}
	if data, err := os.ReadFile(extra); err != nil || string(data) != "keep" {
		t.Fatalf("foreign object affected: %s, %v", data, err)
	}
	assertStoredBundle(t, store, otherBuild, archive)
	assertStoredBundle(t, store, neighbor, archive)
	if err := store.Delete(ctx, neighbor.TemplateID, neighbor.BuildID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, neighbor.TemplateID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty template directory retained: %v", err)
	}
}

func TestLocalArtifactStoreRejectsUnsafePaths(t *testing.T) {
	m, source, _ := fixtureBundleUpload(t)
	ctx := t.Context()
	for _, path := range []string{"relative-store", "/", t.TempDir() + "/.."} {
		if _, err := OpenStore(StoreConfig{LocalDir: path}); err == nil {
			t.Fatalf("accepted noncanonical local store path %q", path)
		}
	}
	for _, kind := range []string{"root-symlink", "parent-symlink", "retargeted-parent", "template-symlink", "build-symlink", "manifest-symlink", "bundle-symlink", "bundle-hardlink", "bundle-fifo"} {
		t.Run(kind, func(t *testing.T) {
			base, external := t.TempDir(), t.TempDir()
			parent := filepath.Join(base, "parent")
			root := filepath.Join(parent, "shared")
			if kind == "root-symlink" || kind == "parent-symlink" {
				link := root
				if kind == "parent-symlink" {
					link = parent
				} else if err := os.Mkdir(parent, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(external, link); err != nil {
					t.Fatal(err)
				}
				if _, err := OpenStore(StoreConfig{LocalDir: root}); err == nil {
					t.Fatal("opened a symlinked store root")
				}
				return
			}
			store, err := OpenStore(StoreConfig{LocalDir: root})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Publish(ctx, "../escape", m.BuildID, m, source); !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("publish with traversal: %v", err)
			}
			if err := store.Delete(ctx, "../escape", m.BuildID); !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("delete with template traversal: %v", err)
			}
			if err := store.Delete(ctx, m.TemplateID, "../escape"); !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("delete with build traversal: %v", err)
			}
			if err := store.Publish(ctx, m.TemplateID, m.BuildID, m, source); err != nil {
				t.Fatal(err)
			}
			template := filepath.Join(root, m.TemplateID)
			build := filepath.Join(template, m.BuildID)
			victim := filepath.Join(build, bundleObjectName)
			switch kind {
			case "retargeted-parent":
				victim = parent
			case "template-symlink":
				victim = template
			case "build-symlink":
				victim = build
			case "manifest-symlink":
				victim = filepath.Join(build, bundleManifestName)
			}
			donor := filepath.Join(external, filepath.Base(victim))
			if err := os.Rename(victim, donor); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "bundle-hardlink":
				err = os.Link(donor, victim)
			case "bundle-fifo":
				err = unix.Mkfifo(victim, 0600)
			default:
				err = os.Symlink(donor, victim)
			}
			if err != nil {
				t.Fatal(err)
			}
			if r, _, err := store.OpenBundle(ctx, m.TemplateID, m.BuildID); err == nil {
				r.Close()
				t.Fatalf("OpenBundle followed %s", kind)
			}
			if kind == "template-symlink" || kind == "build-symlink" || kind == "retargeted-parent" {
				if err := store.Delete(ctx, m.TemplateID, m.BuildID); err == nil {
					t.Fatalf("Delete traversed %s", kind)
				}
			}
			if _, err := os.Stat(donor); err != nil {
				t.Fatalf("external target affected: %v", err)
			}
		})
	}
}

func TestLocalArtifactStoreRejectsMismatchedStoredManifest(t *testing.T) {
	m, source, _ := fixtureBundleUpload(t)
	root := t.TempDir()
	store, err := OpenStore(StoreConfig{LocalDir: root})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Publish(t.Context(), m.TemplateID, m.BuildID, m, source); err != nil {
		t.Fatal(err)
	}
	m.BuildID = "other-build"
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, m.TemplateID, artifactTestBuild, bundleManifestName), data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetManifest(t.Context(), m.TemplateID, artifactTestBuild); err == nil {
		t.Fatal("GetManifest accepted a copied manifest from a different build")
	}
}

type fixtureArtifactS3 struct {
	mu             sync.Mutex
	objects        map[string][]byte
	puts           []string
	deletes        []string
	lists          int
	logPutRequests int
	manifestFail   bool
	redirect       string
}

const fixtureArtifactBucket = "template-test-bucket"

func fixtureArtifactS3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>test fixture</Message></Error>", code)
}

func (s *fixtureArtifactS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		fixtureArtifactS3Error(w, 403, "AccessDenied")
		return
	}
	if s.redirect != "" {
		w.Header().Set("Location", s.redirect)
		fixtureArtifactS3Error(w, http.StatusTemporaryRedirect, "TemporaryRedirect")
		return
	}
	if r.Method == http.MethodGet && r.URL.Query().Has("list-type") {
		s.lists++
		fixtureArtifactS3Error(w, 403, "AccessDenied")
		return
	}
	key, ok := strings.CutPrefix(r.URL.Path, "/"+fixtureArtifactBucket+"/")
	if !ok {
		fixtureArtifactS3Error(w, 400, "InvalidRequest")
		return
	}
	data, exists := s.objects[key]
	w.Header().Set("ETag", `"fixture-etag"`)
	switch r.Method {
	case http.MethodPut:
		name := filepath.Base(key)
		if name == buildLogsLiveObject || name == buildLogsFinalObject {
			s.logPutRequests++
			if r.Header.Get("Content-Type") != "application/json" {
				fixtureArtifactS3Error(w, 400, "InvalidRequest")
				return
			}
		}
		conditional := r.Header.Get("If-None-Match") == "*"
		if !conditional && name != buildLogsLiveObject {
			fixtureArtifactS3Error(w, 400, "MissingConditional")
			return
		}
		if exists && conditional {
			fixtureArtifactS3Error(w, 412, "PreconditionFailed")
			return
		}
		if s.manifestFail && strings.HasSuffix(key, "/"+bundleManifestName) {
			fixtureArtifactS3Error(w, 503, "ServiceUnavailable")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxStoredBuildLogsBytes+1))
		if err != nil {
			fixtureArtifactS3Error(w, 400, "IncompleteBody")
			return
		}
		if len(body) > maxStoredBuildLogsBytes {
			fixtureArtifactS3Error(w, http.StatusRequestEntityTooLarge, "EntityTooLarge")
			return
		}
		s.objects[key] = body
		s.puts = append(s.puts, key)
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		if !exists {
			fixtureArtifactS3Error(w, 404, "NoSuchKey")
			return
		}
		w.Header().Set("Last-Modified", time.Unix(1, 0).UTC().Format(http.TimeFormat))
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
	case http.MethodDelete:
		s.deletes = append(s.deletes, key)
		if !exists {
			fixtureArtifactS3Error(w, 404, "NoSuchKey")
			return
		}
		delete(s.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		fixtureArtifactS3Error(w, 405, "MethodNotAllowed")
	}
}

func newArtifactS3Fixture(t *testing.T) (*fixtureArtifactS3, checkpointstore.Config) {
	t.Helper()
	wire := &fixtureArtifactS3{objects: make(map[string][]byte)}
	server := httptest.NewTLSServer(wire)
	t.Cleanup(server.Close)
	dir := t.TempDir()
	credentials := filepath.Join(dir, "operator.json")
	if err := os.WriteFile(credentials, []byte(`{"accessKey":"operator-test","secretKey":"operator-test-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0644); err != nil {
		t.Fatal(err)
	}
	return wire, checkpointstore.Config{Endpoint: server.URL, Bucket: fixtureArtifactBucket, Region: "us-east-1",
		CredentialsFile: credentials, CAFile: ca, Addresses: []string{"127.0.0.1"}, MaxArchiveBytes: 1 << 20}
}

func TestS3ArtifactStoreRoundTripAndExactBuildDelete(t *testing.T) {
	ctx := t.Context()
	wire, cfg := newArtifactS3Fixture(t)
	// Use a DNS name on the test cert with no ambient DNS dependence.
	u, err := url.Parse(cfg.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = "example.com:" + u.Port()
	cfg.Endpoint = u.String()
	const prefix = "org/templates"
	store, err := OpenStore(StoreConfig{S3: &cfg, Prefix: prefix})
	if err != nil {
		t.Fatal(err)
	}
	m, source, archive := fixtureBundleUpload(t)
	if err := store.Publish(ctx, m.TemplateID, m.BuildID, m, source); err != nil {
		t.Fatal(err)
	}
	if err := store.Publish(ctx, m.TemplateID, m.BuildID, m, source); !errors.Is(err, ErrConflict) {
		t.Fatalf("republishing same build did not conflict: %v", err)
	}
	assertStoredBundle(t, store, m, archive)
	wire.mu.Lock()
	firstPuts := append([]string(nil), wire.puts...)
	wire.mu.Unlock()
	key := prefix + "/" + m.TemplateID + "/" + m.BuildID + "/"
	if !reflect.DeepEqual(firstPuts, []string{key + bundleObjectName, key + bundleManifestName}) {
		t.Fatalf("unexpected commit sequence: %v", firstPuts)
	}
	logs := store.(artifactLogStore)
	live := encodeTestBuildLogs(t, m.TemplateID, m.BuildID, "running")
	final := encodeTestBuildLogs(t, m.TemplateID, m.BuildID, "finished")
	putTestBuildLogs(t, logs, m.TemplateID, m.BuildID, live, final)
	neighbor := m
	neighbor.TemplateID += "-neighbor"
	if err := store.Publish(ctx, neighbor.TemplateID, neighbor.BuildID, neighbor, source); err != nil {
		t.Fatal(err)
	}
	other := m
	other.BuildID = "build-18"
	if err := store.Publish(ctx, other.TemplateID, other.BuildID, other, source); err != nil {
		t.Fatal(err)
	}
	wire.mu.Lock()
	wire.objects[key+"foreign"] = []byte("keep")
	wire.mu.Unlock()
	if err := store.Delete(ctx, m.TemplateID, "../escape"); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("unsafe S3 build address: %v", err)
	}
	for range 2 {
		if err := store.Delete(ctx, m.TemplateID, m.BuildID); err != nil {
			t.Fatal(err)
		}
	}
	assertBuildLogsBytes(t, logs, m.TemplateID, m.BuildID, nil, nil)
	assertStoredBundle(t, store, other, archive)
	assertStoredBundle(t, store, neighbor, archive)
	wire.mu.Lock()
	defer wire.mu.Unlock()
	want := []string{key + bundleManifestName, key + bundleObjectName, key + buildLogsFinalObject, key + buildLogsLiveObject}
	if wire.lists != 0 || !reflect.DeepEqual(wire.deletes, append(want, want...)) || string(wire.objects[key+"foreign"]) != "keep" {
		t.Fatalf("incorrect deletion scope: %d lists, deletes=%v", wire.lists, wire.deletes)
	}
	if _, exists := wire.objects[key+bundleObjectName]; exists {
		t.Fatal("owned S3 bundle not removed")
	}
	if _, exists := wire.objects[key+bundleManifestName]; exists {
		t.Fatal("owned S3 manifest not removed")
	}
}

func TestS3ArtifactStoreDoesNotExposeUncommittedUpload(t *testing.T) {
	wire, cfg := newArtifactS3Fixture(t)
	store, err := OpenStore(StoreConfig{S3: &cfg})
	if err != nil {
		t.Fatal(err)
	}
	m, source, _ := fixtureBundleUpload(t)
	wire.mu.Lock()
	wire.manifestFail = true
	wire.mu.Unlock()
	if err := store.Publish(t.Context(), m.TemplateID, m.BuildID, m, source); err == nil {
		t.Fatal("publish unexpectedly succeeded when manifest commit was rejected")
	}
	if _, _, err := store.OpenBundle(t.Context(), m.TemplateID, m.BuildID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("uncommitted archive was visible: %v", err)
	}
	if err := store.Delete(t.Context(), m.TemplateID, m.BuildID); err != nil {
		t.Fatal(err)
	}
	wire.mu.Lock()
	puts := append([]string(nil), wire.puts...)
	remaining := len(wire.objects)
	wire.mu.Unlock()
	want := "templates/" + m.TemplateID + "/" + m.BuildID + "/" + bundleObjectName
	if !reflect.DeepEqual(puts, []string{want}) || remaining != 0 {
		t.Fatalf("orphaned data not cleaned from default prefix: puts %v, objects remaining %d", puts, remaining)
	}
}

func TestArtifactStoreBuildFailureMarker(t *testing.T) {
	for _, kind := range []string{"local", "s3"} {
		t.Run(kind, func(t *testing.T) {
			cfg := StoreConfig{}
			if kind == "local" {
				cfg.LocalDir = t.TempDir()
			} else {
				_, s3 := newArtifactS3Fixture(t)
				cfg.S3 = &s3
			}
			ctx := t.Context()
			store, err := OpenStore(cfg)
			if err != nil {
				t.Fatal(err)
			}
			m, source, archive := fixtureBundleUpload(t)
			failed := m.BuildID + "-failed"
			logs := store.(artifactLogStore)
			live := encodeTestBuildLogs(t, m.TemplateID, failed, "building")
			final := encodeTestBuildLogs(t, m.TemplateID, failed, "build failed")
			putTestBuildLogs(t, logs, m.TemplateID, failed, live, final)
			markers := store.(artifactFailureStore)
			if err := markers.markBuildFailed(ctx, m.TemplateID, failed); err != nil {
				t.Fatal(err)
			}
			if _, err := store.GetManifest(ctx, m.TemplateID, failed); !errors.Is(err, ErrNotFound) || !errors.Is(err, ErrBuildFailed) {
				t.Fatalf("expected distinct miss for failed generation: %v", err)
			}
			if _, _, err := store.OpenBundle(ctx, m.TemplateID, failed); !errors.Is(err, ErrBuildFailed) {
				t.Fatalf("failed generation can be opened: %v", err)
			}
			if err := store.Publish(ctx, m.TemplateID, m.BuildID, m, source); err != nil {
				t.Fatal(err)
			}
			if err := markers.markBuildFailed(ctx, m.TemplateID, m.BuildID); !errors.Is(err, ErrConflict) {
				t.Fatalf("failure marker can overwrite a committed archive: %v", err)
			}
			for range 2 {
				if err := markers.deleteBuildFailure(ctx, m.TemplateID, failed); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := store.GetManifest(ctx, m.TemplateID, failed); !errors.Is(err, ErrNotFound) || errors.Is(err, ErrBuildFailed) {
				t.Fatalf("deletion did not remove the failure marker: %v", err)
			}
			assertBuildLogsBytes(t, logs, m.TemplateID, failed, live, final)
			if err := markers.deleteBuildFailure(ctx, m.TemplateID, m.BuildID); err != nil {
				t.Fatal(err)
			}
			assertStoredBundle(t, store, m, archive)
			if cfg.LocalDir != "" {
				if _, err := os.Stat(filepath.Join(cfg.LocalDir, m.TemplateID, failed)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("failed build directory remains: %v", err)
				}
				const markerOnly = "marker-only"
				if err := markers.markBuildFailed(ctx, markerOnly, failed); err != nil {
					t.Fatal(err)
				}
				if err := markers.deleteBuildFailure(ctx, markerOnly, failed); err != nil {
					t.Fatal(err)
				}
				if entries, err := os.ReadDir(filepath.Join(cfg.LocalDir, markerOnly)); err != nil || len(entries) != 0 {
					t.Fatalf("marker cleanup should preserve an empty template parent: %v, %v", entries, err)
				}
			}
			if err := store.Delete(ctx, m.TemplateID, failed); err != nil {
				t.Fatal(err)
			}
			assertBuildLogsBytes(t, logs, m.TemplateID, failed, nil, nil)
		})
	}
}

func TestS3ArtifactStoreRejectsUnsafeConfigAndCredentials(t *testing.T) {
	_, cfg := newArtifactS3Fixture(t)
	for _, tc := range []struct {
		name string
		edit func(*checkpointstore.Config)
	}{
		{"plaintext-without-opt-in", func(cfg *checkpointstore.Config) { cfg.Endpoint, cfg.CAFile = "http://127.0.0.1", "" }},
		{"plaintext-with-CA", func(cfg *checkpointstore.Config) { cfg.Endpoint, cfg.AllowInsecureHTTP = "http://127.0.0.1", true }},
		{"endpoint-path", func(cfg *checkpointstore.Config) { cfg.Endpoint += "/redirect" }},
		{"untrusted-address-name", func(cfg *checkpointstore.Config) { cfg.Addresses = []string{"proxy.invalid"} }},
		{"missing-limit", func(cfg *checkpointstore.Config) { cfg.MaxArchiveBytes = 0 }},
		{"missing-credentials", func(cfg *checkpointstore.Config) { cfg.CredentialsFile = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := cfg
			tc.edit(&bad)
			if _, err := OpenStore(StoreConfig{S3: &bad}); err == nil {
				t.Fatal("opened an S3 store with unsafe fields")
			}
		})
	}
	for _, prefix := range []string{"../foreign", "//absolute", "ends/"} {
		if _, err := OpenStore(StoreConfig{S3: &cfg, Prefix: prefix}); err == nil {
			t.Fatalf("accepted unsafe prefix %q", prefix)
		}
	}
	t.Run("credential-parent-symlink", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(filepath.Dir(cfg.CredentialsFile), parent); err != nil {
			t.Fatal(err)
		}
		bad := cfg
		bad.CredentialsFile = filepath.Join(parent, filepath.Base(cfg.CredentialsFile))
		if _, err := OpenStore(StoreConfig{S3: &bad}); !errors.Is(err, checkpointstore.ErrPrivatePath) {
			t.Fatalf("credential parent symlink was not rejected: %v", err)
		}
	})
	t.Run("credential-mode", func(t *testing.T) {
		bad := cfg
		bad.CredentialsFile = filepath.Join(t.TempDir(), "operator.json")
		if err := os.WriteFile(bad.CredentialsFile, []byte(`{"accessKey":"test","secretKey":"test-secret"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(bad.CredentialsFile, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStore(StoreConfig{S3: &bad}); !errors.Is(err, checkpointstore.ErrPrivatePath) {
			t.Fatalf("shared credentials were not rejected: %v", err)
		}
	})
	t.Run("CA-symlink", func(t *testing.T) {
		bad := cfg
		bad.CAFile = filepath.Join(t.TempDir(), "ca.pem")
		if err := os.Symlink(cfg.CAFile, bad.CAFile); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStore(StoreConfig{S3: &bad}); !errors.Is(err, checkpointstore.ErrPrivatePath) {
			t.Fatalf("symlinked CA was not rejected: %v", err)
		}
	})
}

func TestS3ArtifactStoreIAMDoesNotFallBackToAmbientKeys(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "ambient-access")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret")
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("template store contacted S3 without valid IAM credentials")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer s3.Close()
	cfg := checkpointstore.Config{
		Endpoint: s3.URL, Bucket: "private-artifacts", Region: "us-east-1", MaxArchiveBytes: 1,
		AllowInsecureHTTP: true, AuthMode: "iam", RoleARN: "arn:aws:iam::123456789012:role/template-artifacts",
		WebIdentityTokenFile: filepath.Join(t.TempDir(), "not-yet-projected"),
	}
	store, err := OpenStore(StoreConfig{S3: &cfg})
	if err != nil {
		t.Fatalf("artifact store did not accept on-demand IRSA credentials: %v", err)
	}
	if _, err := store.GetManifest(t.Context(), "template", "build"); !errors.Is(err, checkpointstore.ErrUnavailable) {
		t.Fatalf("template request with missing identity did not fail closed: %v", err)
	}
}

func TestS3ArtifactStorePinsTLSNameAndRejectsRedirect(t *testing.T) {
	wire, cfg := newArtifactS3Fixture(t)
	u, err := url.Parse(cfg.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	bad := cfg
	bad.Endpoint = "https://wrong-name.invalid:" + u.Port()
	store, err := OpenStore(StoreConfig{S3: &bad})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetManifest(t.Context(), artifactTestTemplate, artifactTestBuild); !errors.Is(err, checkpointstore.ErrUnavailable) {
		t.Fatalf("request with wrong TLS name reached configured address: %v", err)
	}
	var redirected atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Add(1)
		w.WriteHeader(200)
	}))
	t.Cleanup(destination.Close)
	wire.mu.Lock()
	wire.redirect = destination.URL
	wire.mu.Unlock()
	store, err = OpenStore(StoreConfig{S3: &cfg})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetManifest(t.Context(), artifactTestTemplate, artifactTestBuild); !errors.Is(err, checkpointstore.ErrUnavailable) || redirected.Load() != 0 {
		t.Fatalf("redirect crossed endpoint/scheme boundary: err=%v, hits=%d", err, redirected.Load())
	}
}
