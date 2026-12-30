package checkpointstore

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
)

// This is a stateful S3 wire-protocol fault fixture, not a replacement Store.
// Every assertion crosses Open and the real pinned minio-go signed HTTP path.
// Real MinIO/native cross-node qualification remains an integration-owner check.
type s3Fixture struct {
	mu                    sync.Mutex
	objects               map[string][]byte
	puts                  map[string]int
	lastMod               map[string]time.Time
	etag                  map[string]string
	nextETag              int
	deletes               []string
	ifMatches             map[string]int
	listPageSize          int
	beforePut             func(context.Context, string)
	beforeObjectRequest   func(*http.Request, string)
	failKind              string
	corruptUploadKind     string
	truncateArchiveStream bool
	failResolveAfterACK   bool
	manifestReadsToFail   int
	archiveGets           int
	manifestGets          int
	specGets              int
	onArchiveGet          func()
	dropManifestACK       bool
	omitConditional       bool
	server                *httptest.Server
	config                Config
	multipart             *multipartFixture
}

func newS3Fixture(t *testing.T) *s3Fixture {
	t.Helper()
	f := &s3Fixture{}
	f.initObjects()
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	root := t.TempDir()
	credentials := filepath.Join(root, "operator.json")
	if err := os.WriteFile(credentials, []byte(`{"accessKey":"operator-test","secretKey":"operator-test-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(root, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	f.config = Config{Endpoint: f.server.URL, Bucket: "private-checkpoints", Region: "us-east-1", Prefix: "operator", CredentialsFile: credentials, CAFile: ca, MaxArchiveBytes: 1024 * 1024}
	return f
}
func (f *s3Fixture) serve(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		w.WriteHeader(403)
		return
	}
	f.mu.Lock()
	multipart, beforePut, beforeObjectRequest := f.multipart, f.beforePut, f.beforeObjectRequest
	f.mu.Unlock()
	query := r.URL.Query()
	if multipart != nil && multipart.serve(w, r, query) {
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/private-checkpoints/")
	if beforeObjectRequest != nil {
		beforeObjectRequest(r, key)
	}
	if r.Method == http.MethodPut && beforePut != nil {
		beforePut(r.Context(), key)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.initObjects()
	if r.Method == http.MethodGet {
		switch {
		case query.Get("list-type") == "2":
			f.listObjects(w, query)
			return
		case query.Has("uploads"):
			var uploads map[string]*multipartSession
			if multipart != nil {
				uploads = multipart.uploads
			}
			listMultipartUploads(w, query, uploads, f.listLimit(query, "max-uploads"))
			return
		}
	}
	if r.Method == http.MethodGet && strings.Contains(key, "/manifests/") {
		f.manifestGets++
	}
	if r.Method == http.MethodGet && strings.Contains(key, "/specs/") {
		f.specGets++
	}
	if r.Method == http.MethodGet && strings.Contains(key, "/archives/") {
		f.archiveGets++
		if f.onArchiveGet != nil {
			f.onArchiveGet()
		}
	}
	data, exists := f.objects[key]
	match := r.Header.Get("If-Match")
	if exists {
		f.ensureObjectMetadata(key)
	}
	if match != "" {
		f.ifMatches[key]++
		if !exists || (match != "*" && match != f.quotedETag(key)) {
			s3Error(w, 412, "PreconditionFailed")
			return
		}
	}
	switch r.Method {
	case http.MethodPut:
		if strings.Contains(key, "/"+f.failKind+"/") && f.failKind != "" {
			s3Error(w, 503, "ServiceUnavailable")
			return
		}
		if src := r.Header.Get("X-Amz-Copy-Source"); src != "" {
			if src != f.config.Bucket+"/"+key || r.Header.Get("X-Amz-Metadata-Directive") != "REPLACE" || r.Header.Get("Content-Type") != "application/octet-stream" {
				s3Error(w, 400, "InvalidRequest")
				return
			}
			if !exists || r.Header.Get("X-Amz-Copy-Source-If-Match") != f.quotedETag(key) {
				s3Error(w, 412, "PreconditionFailed")
				return
			}
			f.putObject(key, data)
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, `<CopyObjectResult><ETag>%s</ETag><LastModified>%s</LastModified></CopyObjectResult>`, f.quotedETag(key), f.lastMod[key].Format(time.RFC3339))
			return
		}
		if match == "" && r.Header.Get("If-None-Match") != "*" {
			f.omitConditional = true
			s3Error(w, 400, "InvalidRequest")
			return
		}
		if exists && r.Header.Get("If-None-Match") == "*" {
			s3Error(w, 412, "PreconditionFailed")
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
		if err != nil {
			s3Error(w, 400, "IncompleteBody")
			return
		}
		if r.Header.Get("X-Amz-Content-Sha256") == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" {
			data, err = decodeAWSChunked(data)
			if err != nil {
				s3Error(w, 400, "InvalidChunkedBody")
				return
			}
		}
		if f.corruptUploadKind != "" && strings.Contains(key, "/"+f.corruptUploadKind+"/") && len(data) > 0 {
			data[0] ^= 1
		}
		f.putObject(key, data)
		if f.dropManifestACK && strings.Contains(key, "/manifests/") {
			f.dropManifestACK = false
			if f.failResolveAfterACK {
				f.manifestReadsToFail = 1
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		w.Header().Set("ETag", f.quotedETag(key))
		w.WriteHeader(http.StatusOK)
	case http.MethodGet, http.MethodHead:
		if f.manifestReadsToFail > 0 && strings.Contains(key, "/manifests/") {
			f.manifestReadsToFail--
			s3Error(w, 503, "ServiceUnavailable")
			return
		}
		if !exists {
			s3Error(w, 404, "NoSuchKey")
			return
		}
		w.Header().Set("ETag", f.quotedETag(key))
		if r.Method == http.MethodGet && r.Header.Get("Range") != "" && (strings.Contains(key, "/uffd/") || strings.Contains(key, "/uffd2/")) {
			http.ServeContent(w, r, key, f.lastMod[key], bytes.NewReader(data))
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Last-Modified", f.lastMod[key].UTC().Format(http.TimeFormat))
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(200)
		if f.truncateArchiveStream && strings.Contains(key, "/archives/") && r.Method == http.MethodGet {
			w.Write(data[:len(data)/2])
			return
		}
		if r.Method == http.MethodGet {
			w.Write(data)
		}
	case http.MethodDelete:
		f.deletes = append(f.deletes, key)
		delete(f.objects, key)
		delete(f.etag, key)
		delete(f.lastMod, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		s3Error(w, 405, "MethodNotAllowed")
	}
}

// Call these with mu held once the server is running.
func (f *s3Fixture) initObjects() {
	if f.objects == nil {
		f.objects = make(map[string][]byte)
	}
	if f.puts == nil {
		f.puts = make(map[string]int)
	}
	if f.lastMod == nil {
		f.lastMod = make(map[string]time.Time)
	}
	if f.etag == nil {
		f.etag = make(map[string]string)
	}
	if f.ifMatches == nil {
		f.ifMatches = make(map[string]int)
	}
}

func (f *s3Fixture) ensureObjectMetadata(key string) {
	if f.etag[key] == "" {
		f.nextETag++
		f.etag[key] = "opaque-" + strconv.Itoa(f.nextETag)
	}
	if f.lastMod[key].IsZero() {
		f.lastMod[key] = time.Now().UTC().Truncate(time.Second)
	}
}

func (f *s3Fixture) putObject(key string, data []byte) {
	f.initObjects()
	f.objects[key] = data
	f.puts[key]++
	delete(f.etag, key)
	delete(f.lastMod, key)
	f.ensureObjectMetadata(key)
}

func (f *s3Fixture) quotedETag(key string) string {
	return `"` + strings.Trim(f.etag[key], `"`) + `"`
}

func (f *s3Fixture) listObjects(w http.ResponseWriter, query url.Values) {
	type object struct {
		Key          string
		ETag         string
		LastModified time.Time
		Size         int
	}
	prefix := query.Get("prefix")
	after := query.Get("continuation-token")
	if after == "" {
		after = query.Get("start-after")
	}
	limit := f.listLimit(query, "max-keys")
	keys := make([]string, 0, len(f.objects))
	for key := range f.objects {
		if key > after && strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	result := struct {
		XMLName               xml.Name `xml:"ListBucketResult"`
		Name                  string
		EncodingType          string `xml:",omitempty"`
		IsTruncated           bool
		NextContinuationToken string   `xml:",omitempty"`
		Contents              []object `xml:"Contents"`
	}{Name: "private-checkpoints"}
	if limit > 0 && len(keys) > limit {
		result.IsTruncated = true
		result.NextContinuationToken = keys[limit-1]
	}
	if len(keys) > limit {
		keys = keys[:limit]
	}
	if query.Get("encoding-type") == "url" {
		result.EncodingType = "url"
	}
	for _, key := range keys {
		f.ensureObjectMetadata(key)
		item := object{key, f.quotedETag(key), f.lastMod[key].UTC(), len(f.objects[key])}
		if result.EncodingType == "url" {
			item.Key = strings.ReplaceAll(url.QueryEscape(key), "+", "%20")
		}
		result.Contents = append(result.Contents, item)
	}
	writeS3XML(w, result)
}

func (f *s3Fixture) listLimit(query url.Values, name string) int {
	limit := 1000
	if requested, err := strconv.Atoi(query.Get(name)); err == nil && requested >= 0 && requested < limit {
		limit = requested
	}
	if f.listPageSize > 0 && f.listPageSize < limit {
		limit = f.listPageSize
	}
	return limit
}

func writeS3XML(w http.ResponseWriter, result any) {
	w.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(w).Encode(result)
}

func s3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>fixture fault</Message></Error>", code)
}

func decodeAWSChunked(raw []byte) ([]byte, error) {
	var out bytes.Buffer
	rest := raw
	for {
		idx := bytes.Index(rest, []byte("\r\n"))
		if idx < 0 {
			return nil, errors.New("missing chunk header")
		}
		header := string(rest[:idx])
		sizeHex, _, _ := strings.Cut(header, ";")
		n, err := strconv.ParseInt(strings.TrimSpace(sizeHex), 16, 64)
		if err != nil || n < 0 {
			return nil, errors.New("invalid chunk size")
		}
		rest = rest[idx+2:]
		if n == 0 {
			return out.Bytes(), nil
		}
		if int64(len(rest)) < n+2 {
			return nil, errors.New("truncated chunk payload")
		}
		out.Write(rest[:n])
		if rest[n] != '\r' || rest[n+1] != '\n' {
			return nil, errors.New("missing chunk terminator")
		}
		rest = rest[n+2:]
	}
}
func (f *s3Fixture) open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(f.config)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func privateArchive(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "full.bin")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func forkSpec() ForkSpec {
	return ForkSpec{SourceID: "source-1", Origin: core.ExecutionOwner{NodeID: "source-node", Incarnation: "incarnation-1", Generation: 1}, AccessToken: "private-captured-token", StorageBindingID: "readonly-business-binding", Endpoint: "https://business.example", Bucket: "business", TemplateID: "full-template", Metadata: map[string]string{"note": "private-value"}, EnvVars: map[string]string{"PRIVATE_ENV": "private-secret"}, Runtime: RuntimeIdentity{Architecture: "amd64", Format: "full-with-image-and-parents-v1", EngineSHA256: strings.Repeat("a", 64), FirmwareSHA256: strings.Repeat("b", 64), EnvdSHA256: strings.Repeat("c", 64), CPUCount: 2, MemoryMB: 256, DiskSizeMB: 1024, RAMBytes: 256 * 1024 * 1024}}
}

func TestStorageModePortableCanonicalCompatibility(t *testing.T) {
	legacy := forkSpec()
	// This is the pre-storageMode private schema. Retain its field order as
	// well as tags: existing content-addressed canonical bytes cannot change.
	type legacySpec struct {
		SourceID         string              `json:"sourceID"`
		Origin           core.ExecutionOwner `json:"origin"`
		AccessToken      string              `json:"accessToken"`
		StorageBindingID string              `json:"storageBindingID"`
		Endpoint         string              `json:"endpoint"`
		Bucket           string              `json:"bucket"`
		TemplateID       string              `json:"templateID"`
		Metadata         map[string]string   `json:"metadata"`
		EnvVars          map[string]string   `json:"envVars"`
		Runtime          RuntimeIdentity     `json:"runtime"`
	}
	old := legacySpec{legacy.SourceID, legacy.Origin, legacy.AccessToken, legacy.StorageBindingID, legacy.Endpoint, legacy.Bucket, legacy.TemplateID, legacy.Metadata, legacy.EnvVars, legacy.Runtime}
	expected, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := json.Marshal(legacy)
	if err != nil || !bytes.Equal(canonical, expected) {
		t.Fatal("legacy portable canonical bytes changed")
	}
	fixture := newS3Fixture(t)
	store := fixture.open(t)
	archive := privateArchive(t, []byte("held full archive bytes"))
	for _, mode := range []string{"", "binding", "none"} {
		t.Run("mode-"+mode, func(t *testing.T) {
			spec := legacy
			spec.StorageMode = mode
			if mode == "none" {
				spec.StorageBindingID, spec.Endpoint, spec.Bucket = "", "", ""
			}
			id := "mode-legacy"
			if mode != "" {
				id = "mode-" + mode
			}
			receipt, err := store.Publish(context.Background(), id, archive, spec)
			if err != nil {
				t.Fatal(err)
			}
			if receipt.Version != 1 {
				t.Fatal("mode unnecessarily changed portable manifest version")
			}
			parent := t.TempDir()
			if err := os.Chmod(parent, 0700); err != nil {
				t.Fatal(err)
			}
			bundle, err := store.Materialize(context.Background(), receipt, parent)
			if err != nil {
				t.Fatal(err)
			}
			defer bundle.Close()
			encoded, err := json.Marshal(bundle.Spec)
			if err != nil || bundle.Spec.StorageMode != mode || bundle.Spec.StorageBindingID != spec.StorageBindingID {
				t.Fatal("materialization changed captured storage")
			}
			var oldReader legacySpec
			err = decodeStrict(encoded, &oldReader)
			if (err == nil) != (mode == "") {
				t.Fatal("legacy strict reader silently interpreted a new explicit mode")
			}
			if mode == "" && !bytes.Equal(encoded, expected) {
				t.Fatal("legacy publication/materialization rewrote absent mode")
			}
		})
	}
}

func TestPortableStorageModeRejectsConflictWithoutPublication(t *testing.T) {
	fixture := newS3Fixture(t)
	store := fixture.open(t)
	archive := privateArchive(t, []byte("archive"))
	for _, change := range []func(*ForkSpec){
		func(s *ForkSpec) { s.StorageMode = "future" },
		func(s *ForkSpec) { s.StorageMode = "none" },
		func(s *ForkSpec) { s.StorageMode = "none"; s.StorageBindingID = ""; s.Endpoint = "" },
		func(s *ForkSpec) { s.StorageMode = "binding"; s.StorageBindingID = "" },
	} {
		spec := forkSpec()
		change(&spec)
		if _, err := store.Publish(context.Background(), "invalid-mode", archive, spec); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid mode reached publication: %v", err)
		}
		encoded, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		var decoded ForkSpec
		if err := json.Unmarshal(encoded, &decoded); !errors.Is(err, ErrCorrupt) {
			t.Fatal("persisted private fork decoder accepted invalid storage selection")
		}
	}
	encoded, err := json.Marshal(forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded[:len(encoded)-1], []byte(`,"credentials":{"accessKey":"must-not-be-portable"}}`)...)
	var decoded ForkSpec
	if err := json.Unmarshal(encoded, &decoded); !errors.Is(err, ErrCorrupt) {
		t.Fatal("private fork decoder accepted unknown credential authority")
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if len(fixture.objects) != 0 {
		t.Fatal("rejected storage selection wrote immutable checkpoint content")
	}
}
func TestPublishVerifiesArchiveOnce(t *testing.T) {
	f := newS3Fixture(t)
	store := f.open(t)
	ctx := context.Background()
	receipt, err := store.Publish(ctx, "one-verification", privateArchive(t, []byte("checkpoint archive")), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	gets, specGets := f.archiveGets, f.specGets
	f.mu.Unlock()
	if gets != 1 || specGets != 1 {
		t.Fatalf("Publish made %d archive and %d spec GETs, want 1 of each", gets, specGets)
	}

	if _, err := store.Resolve(ctx, receipt.ID, receipt.ManifestSHA256); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	gets, specGets = f.archiveGets, f.specGets
	f.mu.Unlock()
	if gets != 2 || specGets != 2 {
		t.Fatalf("Resolve made %d archive and %d spec GETs, want 1 of each", gets-1, specGets-1)
	}
}

func TestPublishRefreshesBlobsMarkedForGC(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	ctx := t.Context()
	archive := []byte("orphaned checkpoint")
	path := privateArchive(t, archive)
	spec := forkSpec()
	data, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	report := GCReport{ScannedAt: time.Now().UTC().Truncate(time.Second), GracePeriod: DefaultGCGracePeriod}
	old := report.ScannedAt.Add(-2 * report.GracePeriod)
	archiveKey, specKey := s.key("archives", digest(archive)), s.key("specs", digest(data))
	gone := s.key("archives", digest([]byte("gone")))
	f.mu.Lock()
	f.objects[archiveKey], f.lastMod[archiveKey] = archive, old
	f.objects[specKey], f.lastMod[specKey] = data, old
	f.objects[gone], f.lastMod[gone] = []byte("gone"), old
	f.mu.Unlock()
	plan, err := s.markGC(ctx, DefaultGCConcurrency, &report)
	if err != nil || report.ReclaimableArchives != 2 || report.ReclaimableSpecs != 1 {
		t.Fatalf("mark: %+v (%v)", report, err)
	}
	f.mu.Lock()
	delete(f.objects, gone)
	f.mu.Unlock()
	receipt, err := s.Publish(ctx, "reused", path, spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.sweepGC(ctx, plan, &report, ctx.Err); err != nil || report.DeletedArchives != 0 || report.DeletedSpecs != 0 || report.ReclaimedBytes != 0 {
		t.Fatalf("sweep: %+v (%v)", report, err)
	}
	if _, err := s.Resolve(ctx, receipt.ID, receipt.ManifestSHA256); err != nil {
		t.Fatalf("sweep broke the new checkpoint: %v", err)
	}
	if _, err := s.Publish(ctx, "recent", path, spec); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, key := range []string{archiveKey, specKey} {
		if f.lastMod[key].Before(report.ScannedAt) || f.puts[key] != 1 {
			t.Errorf("%s: last modified %v, copies %d, want one refresh", key, f.lastMod[key], f.puts[key])
		}
	}
}

func TestPublishRefreshRequiresVerifiedETag(t *testing.T) {
	f := newS3Fixture(t)
	s := f.open(t)
	data := []byte("old archive")
	key := s.key("archives", digest(data))
	f.mu.Lock()
	f.objects[key], f.lastMod[key] = data, time.Now().Add(-2*time.Hour)
	f.beforePut = func(_ context.Context, target string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if target == key && f.archiveGets == 1 {
			f.putObject(key, []byte("changed"))
		}
	}
	f.mu.Unlock()
	if _, err := s.Publish(t.Context(), "stale", privateArchive(t, data), forkSpec()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("copy with a stale ETag: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.objects[s.key("manifests", "stale")] != nil || string(f.objects[key]) != "changed" {
		t.Fatal("committed a manifest or overwrote the changed source")
	}
}

func TestRefreshImmutableMultipart(t *testing.T) {
	m := newMultipartFixture(t, false)
	f := m.base
	s := f.open(t)
	data := []byte("multipart source")
	ref := objectRef{digest(data), int64(len(data))}
	key := s.key("archives", ref.SHA256)
	f.mu.Lock()
	f.objects[key], f.lastMod[key] = data, time.Now().Add(-2*time.Hour)
	f.mu.Unlock()
	info, err := s.verifyObject(t.Context(), key, ref, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	// Select multipart copy; the SDK's HEAD still sizes parts from the small fixture.
	info.Size = 5<<30 + 1
	held, release, err := s.blobLease(t.Context(), key, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := s.copyImmutable(held, key, info); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if m.completionAttempts != 1 || !bytes.Equal(f.objects[key], data) || !f.lastMod[key].After(info.LastModified) {
		t.Fatal("multipart refresh did not preserve and refresh the archive")
	}
}

func TestPublishConcurrentReplayAndConflict(t *testing.T) {
	f := newS3Fixture(t)
	store := f.open(t)
	archive := privateArchive(t, bytes.Repeat([]byte("native-full-archive"), 1000))
	const count = 8
	var wg sync.WaitGroup
	receipts := make(chan Receipt, count)
	errs := make(chan error, count)
	for range count {
		wg.Go(func() {
			r, err := store.Publish(context.Background(), "checkpoint-1", archive, forkSpec())
			if err != nil {
				errs <- err
			} else {
				receipts <- r
			}
		})
	}
	wg.Wait()
	close(errs)
	close(receipts)
	for err := range errs {
		t.Error(err)
	}
	var first Receipt
	for receipt := range receipts {
		if first.ID == "" {
			first = receipt
		}
		if receipt != first {
			t.Error("concurrent replay diverged")
		}
	}
	if first.ID == "" {
		t.Fatal("nothing committed")
	}
	if _, err := store.Publish(context.Background(), "checkpoint-1", privateArchive(t, []byte("different")), forkSpec()); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.omitConditional || f.puts[store.key("manifests", "checkpoint-1")] != 1 {
		t.Error("manifest was not single conditional commit")
	}
	data, _ := json.Marshal(first)
	for _, secret := range []string{"private-captured-token", "private-secret", "private-value", f.config.CredentialsFile} {
		if bytes.Contains(data, []byte(secret)) {
			t.Error("receipt leaked private data")
		}
	}
}
func TestPublishLostAcknowledgmentResolvesSameIdentity(t *testing.T) {
	f := newS3Fixture(t)
	f.dropManifestACK = true
	store := f.open(t)
	r, err := store.Publish(context.Background(), "lost-ack", privateArchive(t, []byte("complete")), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := store.Resolve(context.Background(), r.ID, r.ManifestSHA256)
	if err != nil || resolved != r {
		t.Fatalf("resolution failed: %v", err)
	}
	if _, err := store.Resolve(context.Background(), r.ID, strings.Repeat("d", 64)); !errors.Is(err, ErrConflict) {
		t.Fatal("wrong digest accepted")
	}
}
func TestPublishPartialNeverCommitsManifest(t *testing.T) {
	for _, kind := range []string{"archives", "specs", "manifests"} {
		t.Run(kind, func(t *testing.T) {
			f := newS3Fixture(t)
			f.failKind = kind
			store := f.open(t)
			if _, err := store.Publish(context.Background(), "partial", privateArchive(t, []byte("complete")), forkSpec()); err == nil {
				t.Fatal("partial publication succeeded")
			}
			if _, err := store.Resolve(context.Background(), "partial", ""); !errors.Is(err, ErrNotFound) {
				t.Fatalf("partial visible: %v", err)
			}
			f.mu.Lock()
			_, exists := f.objects[store.key("manifests", "partial")]
			f.mu.Unlock()
			if exists {
				t.Fatal("manifest committed after predecessor failure")
			}
		})
	}
}
func TestMaterializePrivateHeldInodeAndCleanup(t *testing.T) {
	f := newS3Fixture(t)
	store := f.open(t)
	data := bytes.Repeat([]byte("full-private-ram"), 1000)
	r, err := store.Publish(context.Background(), "materialize", privateArchive(t, data), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	d, err := store.Inspect(context.Background(), r)
	if err != nil || d.TemplateID != forkSpec().TemplateID || d.ArchiveBytes != int64(len(data)) || d.ArchiveSHA256 != digest(data) {
		t.Fatalf("descriptor: %v", err)
	}
	parent := privateDestination(t)
	callerPath := filepath.Join(parent, "caller-owned")
	callerData := []byte("caller content must survive bundle cleanup")
	if err := os.WriteFile(callerPath, callerData, 0600); err != nil {
		t.Fatal(err)
	}
	b, err := store.Materialize(context.Background(), r, parent)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.Spec.AccessToken != forkSpec().AccessToken || b.Spec.EnvVars["PRIVATE_ENV"] != "private-secret" {
		t.Error("private fork spec was lost")
	}
	if !privateFile(b.archive, false) || !privateFile(b.stage, true) {
		t.Error("unsafe materialized files")
	}
	if _, err := b.archive.Write([]byte("must-not-write")); err == nil {
		t.Fatal("verified archive FD is writable")
	}
	// Replacing the pathname cannot replace the verified held FD.
	original := b.archivePath + ".moved"
	if err := os.Rename(b.archivePath, original); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.archivePath, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(b.archive)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("held inode changed")
	}
	if err := os.Remove(b.archivePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(original, b.archivePath); err != nil {
		t.Fatal(err)
	}
	// A downstream consumer owns a duplicate, not another pathname open.
	ownedArchive := b.archive
	fd, err := syscall.Dup(int(ownedArchive.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	reader := os.NewFile(uintptr(fd), "downstream-checkpoint-archive")
	defer reader.Close()
	if _, err := reader.Write([]byte("must-not-write")); err == nil {
		t.Fatal("duplicated archive FD is writable")
	}
	before, err := reader.Stat()
	if err != nil {
		t.Fatal(err)
	}
	pathInfo, err := os.Stat(b.archivePath)
	if err != nil || !os.SameFile(before, pathInfo) || before.Size() != int64(len(data)) {
		t.Fatalf("downstream reader does not hold the materialized inode: %v", err)
	}
	if stat, ok := before.Sys().(*syscall.Stat_t); ok && stat.Nlink != 1 {
		t.Fatalf("materialized archive has %d links, want 1", stat.Nlink)
	}
	// Dup shares the offset consumed above; rewind before the owner closes.
	if _, err := reader.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	archivePath := b.archivePath
	stagePath := filepath.Dir(archivePath)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ownedArchive.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Bundle.Close did not close its archive handle: %v", err)
	}
	for _, path := range []string{archivePath, stagePath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("owned materialization path remains at %s: %v", path, err)
		}
	}
	after, err := reader.Stat()
	if err != nil || !os.SameFile(before, after) || after.Size() != before.Size() {
		t.Fatalf("Bundle.Close changed or closed the downstream inode: %v", err)
	}
	if stat, ok := after.Sys().(*syscall.Stat_t); ok && stat.Nlink != 0 {
		t.Fatalf("unlinked downstream archive has %d links, want 0", stat.Nlink)
	}
	got, err = io.ReadAll(reader)
	if err != nil || !bytes.Equal(got, data) || digest(got) != d.ArchiveSHA256 {
		t.Fatalf("downstream archive bytes/SHA256 changed after Bundle.Close and unlink: %v", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 1 || entries[0].Name() != "caller-owned" {
		t.Fatalf("cleanup left staging or removed caller content: entries=%v err=%v", entries, err)
	}
	got, err = os.ReadFile(callerPath)
	if err != nil || !bytes.Equal(got, callerData) {
		t.Fatalf("Bundle.Close changed caller-owned content: %v", err)
	}
}
func TestMaterializeCorruptionAndBounds(t *testing.T) {
	for _, fault := range []string{"archive-missing", "archive-truncated", "archive-corrupt", "spec-missing", "spec-corrupt", "manifest-oversize", "archive-oversize"} {
		t.Run(fault, func(t *testing.T) {
			f := newS3Fixture(t)
			store := f.open(t)
			r, err := store.Publish(context.Background(), "corrupt", privateArchive(t, []byte("complete-archive")), forkSpec())
			if err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			var m manifest
			json.Unmarshal(f.objects[store.key("manifests", r.ID)], &m)
			switch fault {
			case "archive-missing":
				delete(f.objects, store.key("archives", m.Archive.SHA256))
			case "archive-truncated":
				f.objects[store.key("archives", m.Archive.SHA256)] = []byte("short")
			case "archive-corrupt":
				f.objects[store.key("archives", m.Archive.SHA256)] = []byte("Complete-archive")
			case "spec-missing":
				delete(f.objects, store.key("specs", m.Spec.SHA256))
			case "spec-corrupt":
				f.objects[store.key("specs", m.Spec.SHA256)][0] = '!'
			case "manifest-oversize":
				f.objects[store.key("manifests", r.ID)] = bytes.Repeat([]byte("x"), int(maxManifestBytes)+1)
			case "archive-oversize":
				m.Archive.Bytes = store.config.MaxArchiveBytes + 1
				encoded, _ := json.Marshal(m)
				f.objects[store.key("manifests", r.ID)] = encoded
				r.ManifestSHA256 = digest(encoded)
			}
			f.mu.Unlock()
			parent := privateDestination(t)
			if _, err := store.Materialize(context.Background(), r, parent); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("corruption accepted or misclassified: %v", err)
			}
			entries, _ := os.ReadDir(parent)
			if len(entries) != 0 {
				t.Error("failed materialization leaked staging")
			}
		})
	}
}

func TestCheckpointStoreConfigJSON(t *testing.T) {
	fields := []struct{ pascal, camel, value string }{
		{"Endpoint", "endpoint", `"https://checkpoints.example"`},
		{"Bucket", "bucket", `"private-checkpoints"`},
		{"Region", "region", `"test-region"`},
		{"Prefix", "prefix", `"node/checkpoints"`},
		{"CredentialsFile", "credentialsFile", `"/private/operator.json"`},
		{"CAFile", "caFile", `"/private/checkpoint-ca.pem"`},
		{"Addresses", "addresses", `["192.0.2.15","2001:db8::15"]`},
		{"MaxArchiveBytes", "maxArchiveBytes", `1073741824`},
		{"PreallocateMaterializedArchive", "preallocateMaterializedArchive", `true`},
		{"allowInsecureHttp", "allowInsecureHttp", `true`},
		{"parallelZstdWorkers", "parallelZstdWorkers", `4`},
	}
	want := Config{
		Endpoint: "https://checkpoints.example", Bucket: "private-checkpoints",
		Region: "test-region", Prefix: "node/checkpoints",
		CredentialsFile: "/private/operator.json", CAFile: "/private/checkpoint-ca.pem",
		Addresses: []string{"192.0.2.15", "2001:db8::15"}, MaxArchiveBytes: 1 << 30,
		PreallocateMaterializedArchive: true, AllowInsecureHTTP: true, ParallelZstdWorkers: 4,
	}
	for _, style := range []string{"pascal", "camel", "mixed"} {
		t.Run(style, func(t *testing.T) {
			var pairs []string
			for i, field := range fields {
				key := field.pascal
				if style == "camel" || style == "mixed" && i%2 == 1 {
					key = field.camel
				}
				pairs = append(pairs, strconv.Quote(key)+":"+field.value)
			}
			body := "{" + strings.Join(pairs, ",") + "}"
			var cfg Config
			if err := json.Unmarshal([]byte(body), &cfg); err != nil || !reflect.DeepEqual(cfg, want) {
				t.Fatalf("direct config = %+v, err = %v", cfg, err)
			}
			var nested struct {
				CheckpointStore *Config `json:"checkpointStore"`
			}
			d := json.NewDecoder(strings.NewReader(`{"checkpointStore":` + body + `}`))
			d.DisallowUnknownFields()
			if err := d.Decode(&nested); err != nil || nested.CheckpointStore == nil || !reflect.DeepEqual(*nested.CheckpointStore, want) {
				t.Fatalf("nested config = %+v, err = %v", nested.CheckpointStore, err)
			}
		})
	}

	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var legacy map[string]json.RawMessage
	if err := json.Unmarshal(data, &legacy); err != nil {
		t.Fatal(err)
	}
	if len(legacy) != len(fields) {
		t.Fatalf("legacy JSON fields changed: %s", data)
	}
	for _, field := range fields {
		if value := string(legacy[field.pascal]); value != field.value {
			t.Errorf("legacy key %s = %s, want %s", field.pascal, value, field.value)
		}
		duplicate := func(first, second string) {
			t.Helper()
			body := fmt.Sprintf("{%q:%s,%q:%s}", first, field.value, second, field.value)
			var cfg Config
			if err := json.Unmarshal([]byte(body), &cfg); err == nil {
				t.Errorf("accepted duplicate logical field: %s", body)
			}
		}
		duplicate(field.pascal, field.pascal)
		if field.pascal != field.camel {
			duplicate(field.camel, field.camel)
			duplicate(field.pascal, field.camel)
			duplicate(field.camel, field.pascal)
		}
	}

	cfg := Config{MaxArchiveBytes: 4096, Addresses: []string{"192.0.2.15"}}
	if err := json.Unmarshal([]byte(`{"bucket":"private-checkpoints","addresses":null}`), &cfg); err != nil ||
		cfg.Bucket != want.Bucket || cfg.MaxArchiveBytes != 4096 || cfg.Addresses != nil {
		t.Fatalf("decoding did not preserve defaults or clear nullable addresses: %+v, %v", cfg, err)
	}
}

func TestCheckpointStoreConfigJSONRejectsInvalidFields(t *testing.T) {
	for _, test := range []struct{ name, data string }{
		{"unknown", `{"unexpected":true}`},
		{"unlisted case", `{"ENDPOINT":"https://checkpoints.example"}`},
		{"unlisted acronym case", `{"cAFile":"/private/checkpoint-ca.pem"}`},
		{"unlisted tagged case", `{"AllowInsecureHTTP":true}`},
		{"escaped duplicate", `{"bucket":"one","\u0062ucket":"two"}`},
		{"null scalar", `{"preallocateMaterializedArchive":null}`},
		{"wrong scalar", `{"region":false}`},
		{"wrong boolean", `{"allowInsecureHttp":"true"}`},
		{"wrong array", `{"addresses":"192.0.2.15"}`},
		{"wrong address element", `{"addresses":[17]}`},
		{"null address element", `{"addresses":[null]}`},
		{"integer overflow", `{"maxArchiveBytes":9223372036854775808}`},
		{"worker integer overflow", `{"parallelZstdWorkers":9223372036854775808}`},
		{"fractional integer", `{"maxArchiveBytes":1.5}`},
		{"wrong object type", `[]`},
		{"invalid syntax", `{"bucket":}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var direct Config
			if err := json.Unmarshal([]byte(test.data), &direct); err == nil {
				t.Fatalf("direct decoding accepted %s", test.data)
			}
			var nested struct {
				CheckpointStore *Config `json:"checkpointStore"`
			}
			d := json.NewDecoder(strings.NewReader(`{"checkpointStore":` + test.data + `}`))
			d.DisallowUnknownFields()
			if err := d.Decode(&nested); err == nil {
				t.Fatalf("strict nested decoding accepted %s", test.data)
			}
		})
	}
}

func TestStrictTLSAndConfiguration(t *testing.T) {
	f := newS3Fixture(t)
	for _, mutate := range []func(*Config){func(c *Config) { c.Endpoint = strings.Replace(c.Endpoint, "https:", "http:", 1) }, func(c *Config) { c.Endpoint += "/foreign" }, func(c *Config) { c.Prefix = "../escape" }, func(c *Config) { c.Addresses = []string{"host.invalid"} }, func(c *Config) { c.MaxArchiveBytes = 0 }} {
		config := f.config
		mutate(&config)
		if _, err := Open(config); !errors.Is(err, ErrInvalid) {
			t.Error("invalid configuration accepted")
		}
	}
	for _, wrongHost := range []bool{false, true} {
		config := f.config
		if wrongHost {
			u, _ := url.Parse(config.Endpoint)
			config.Endpoint = "https://wrong.invalid:" + u.Port()
			config.Addresses = []string{"127.0.0.1"}
		} else {
			config.CAFile = ""
		}
		store, err := Open(config)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Resolve(context.Background(), "not-present", ""); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("untrusted TLS accepted: %v", err)
		}
	}
}
func TestPrivateFilesystemAndInputGuards(t *testing.T) {
	f := newS3Fixture(t)
	store := f.open(t)
	archive := privateArchive(t, []byte("complete"))
	directory := filepath.Dir(archive)
	link := filepath.Join(directory, "symlink")
	if err := os.Symlink(archive, link); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(directory, "hardlink")
	if err := os.Link(archive, hard); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, hard, archive, directory, filepath.Join(directory, "missing"), "relative"} {
		if _, err := store.Publish(context.Background(), "private", path, forkSpec()); !errors.Is(err, ErrPrivatePath) {
			t.Fatalf("unsafe path accepted: %v", err)
		}
	}
	if err := os.Remove(hard); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(archive, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish(context.Background(), "private", archive, forkSpec()); !errors.Is(err, ErrPrivatePath) {
		t.Fatal("nonprivate archive accepted")
	}
	if err := os.Chmod(archive, 0600); err != nil {
		t.Fatal(err)
	}
	store.config.MaxArchiveBytes = 3
	if _, err := store.Publish(context.Background(), "oversize", archive, forkSpec()); !errors.Is(err, ErrInvalid) {
		t.Fatal("oversize archive accepted")
	}
	if _, err := store.Resolve(context.Background(), "../escape", ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("traversal accepted")
	}
	if err := os.Chmod(f.config.CredentialsFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f.config); !errors.Is(err, ErrPrivatePath) {
		t.Fatal("public credential file accepted")
	}
}

func TestPragmaticTLS12AndPublicCAFile(t *testing.T) {
	f := &s3Fixture{objects: map[string][]byte{}, puts: map[string]int{}}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)

	root := t.TempDir()
	credsDir := filepath.Join(root, "private")
	if err := os.Mkdir(credsDir, 0700); err != nil {
		t.Fatal(err)
	}
	credentials := filepath.Join(credsDir, "operator.json")
	if err := os.WriteFile(credentials, []byte(`{"accessKey":"operator-test","secretKey":"operator-test-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}

	// Place public CA in a 0755 directory with 0644 mode (matching /etc/ssl/certs).
	caDir := filepath.Join(root, "certs")
	if err := os.Mkdir(caDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(caDir, 0755); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(caDir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.server.Certificate().Raw}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ca, 0644); err != nil {
		t.Fatal(err)
	}

	f.config = Config{
		Endpoint:        f.server.URL,
		Bucket:          "private-checkpoints",
		Region:          "us-east-1",
		Prefix:          "operator",
		CredentialsFile: credentials,
		CAFile:          ca,
		MaxArchiveBytes: 1024 * 1024,
	}

	store, err := Open(f.config)
	if err != nil {
		t.Fatalf("Open with TLS 1.2 + 0644 CAFile failed: %v", err)
	}
	r, err := store.Publish(context.Background(), "tls12-ok", privateArchive(t, []byte("tls12-archive")), forkSpec())
	if err != nil {
		t.Fatalf("Publish over TLS 1.2 failed: %v", err)
	}
	parent := privateDestination(t)
	bundle, err := store.Materialize(context.Background(), r, parent)
	if err != nil {
		t.Fatalf("Materialize over TLS 1.2 failed: %v", err)
	}
	_ = bundle.Close()

	// Symlink CAFile must still be rejected.
	caLink := filepath.Join(caDir, "ca-link.pem")
	if err := os.Symlink(ca, caLink); err != nil {
		t.Fatal(err)
	}
	cfgLink := f.config
	cfgLink.CAFile = caLink
	if _, err := Open(cfgLink); !errors.Is(err, ErrPrivatePath) {
		t.Fatalf("symlink CAFile accepted: %v", err)
	}

	// Hardlinked CAFile must still be rejected.
	caHard := filepath.Join(caDir, "ca-hard.pem")
	if err := os.Link(ca, caHard); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f.config); !errors.Is(err, ErrPrivatePath) {
		t.Fatalf("hardlinked CAFile accepted: %v", err)
	}
	if err := os.Remove(caHard); err != nil {
		t.Fatal(err)
	}

	// Group-writable CAFile (0664) must be rejected.
	if err := os.Chmod(ca, 0664); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f.config); !errors.Is(err, ErrPrivatePath) {
		t.Fatalf("group-writable CAFile accepted: %v", err)
	}
	if err := os.Chmod(ca, 0644); err != nil {
		t.Fatal(err)
	}

	// Group-writable non-sticky CA parent directory (0775) must be rejected.
	if err := os.Chmod(caDir, 0775); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f.config); !errors.Is(err, ErrPrivatePath) {
		t.Fatalf("group-writable CA parent dir accepted: %v", err)
	}
	if err := os.Chmod(caDir, 0755); err != nil {
		t.Fatal(err)
	}

	// CredentialsFile MUST remain strictly 0600 even though CAFile allows 0644.
	if err := os.Chmod(credentials, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f.config); !errors.Is(err, ErrPrivatePath) {
		t.Fatalf("0644 CredentialsFile accepted: %v", err)
	}
}

func TestAllowInsecureHTTPOptInAndStrictDefault(t *testing.T) {
	f := &s3Fixture{objects: map[string][]byte{}, puts: map[string]int{}}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)

	root := t.TempDir()
	credentials := filepath.Join(root, "operator.json")
	if err := os.WriteFile(credentials, []byte(`{"accessKey":"operator-test","secretKey":"operator-test-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(root, "ca.pem")
	if err := os.WriteFile(ca, []byte("unused"), 0644); err != nil {
		t.Fatal(err)
	}

	baseCfg := Config{
		Endpoint:        f.server.URL,
		Bucket:          "private-checkpoints",
		Region:          "us-east-1",
		Prefix:          "operator",
		CredentialsFile: credentials,
		MaxArchiveBytes: 1024 * 1024,
	}

	// 1. Default (AllowInsecureHTTP=false) rejects http:// strictly.
	if err := ValidateConfigFields(baseCfg); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ValidateConfigFields accepted http:// by default: %v", err)
	}
	if _, err := Open(baseCfg); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Open accepted http:// by default: %v", err)
	}

	// 2. AllowInsecureHTTP=true forbids CAFile with http://.
	withCA := baseCfg
	withCA.AllowInsecureHTTP = true
	withCA.CAFile = ca
	if err := ValidateConfigFields(withCA); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ValidateConfigFields accepted CAFile with http://: %v", err)
	}
	if _, err := Open(withCA); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Open accepted CAFile with http://: %v", err)
	}

	// 3. AllowInsecureHTTP=true still strictly rejects 0644 CredentialsFile.
	if err := os.Chmod(credentials, 0644); err != nil {
		t.Fatal(err)
	}
	insecureCfg := baseCfg
	insecureCfg.AllowInsecureHTTP = true
	if _, err := Open(insecureCfg); !errors.Is(err, ErrPrivatePath) {
		t.Fatalf("AllowInsecureHTTP accepted 0644 CredentialsFile: %v", err)
	}
	if err := os.Chmod(credentials, 0600); err != nil {
		t.Fatal(err)
	}

	// 4. AllowInsecureHTTP=true opens cleanly, emits slog.Warn, and completes Publish+Materialize over loopback HTTP.
	var logBuf bytes.Buffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	store, err := Open(insecureCfg)
	if err != nil {
		t.Fatalf("Open with AllowInsecureHTTP=true failed: %v", err)
	}
	if !strings.Contains(logBuf.String(), "WARN") || !strings.Contains(logBuf.String(), "insecure HTTP") {
		t.Fatalf("expected slog.Warn on insecure HTTP Open, got %q", logBuf.String())
	}

	r, err := store.Publish(context.Background(), "http-ok", privateArchive(t, []byte("http-archive")), forkSpec())
	if err != nil {
		t.Fatalf("Publish over explicit AllowInsecureHTTP failed: %v", err)
	}
	parent := privateDestination(t)
	bundle, err := store.Materialize(context.Background(), r, parent)
	if err != nil {
		t.Fatalf("Materialize over explicit AllowInsecureHTTP failed: %v", err)
	}
	_ = bundle.Close()

	// 5. Host redirection, userinfo, and scheme mismatch remain strictly blocked by endpointTransport.
	u, _ := url.Parse(f.server.URL)
	tr := endpointTransport{base: http.DefaultTransport, scheme: "http", host: u.Host}
	for _, raw := range []string{
		"http://evil.invalid/private-checkpoints/x",
		"https://" + u.Host + "/private-checkpoints/x",
		"http://user:pass@" + u.Host + "/private-checkpoints/x",
	} {
		req, _ := http.NewRequest(http.MethodGet, raw, nil)
		if _, err := tr.RoundTrip(req); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("endpointTransport accepted %q: err=%v", raw, err)
		}
	}
	// Live 307 redirect to a foreign host is also blocked before dialing.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirSrv.Close)
	redirCfg := insecureCfg
	redirCfg.Endpoint = redirSrv.URL
	redirStore, err := Open(redirCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := redirStore.Resolve(context.Background(), "redirect-probe", ""); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("redirect to foreign host was not blocked: %v", err)
	}
}

// TempDir does not promise the module's exact 0700 destination contract.
// Set it explicitly so failure tests reach the content guard they assert.
func privateDestination(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	return path
}
