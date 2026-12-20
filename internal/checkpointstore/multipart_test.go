package checkpointstore

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type multipartSession struct {
	key       string
	parts     map[int][]byte
	initiated time.Time
}

// This extends the existing signed TLS S3 wire fixture with atomic multipart
// completion and upload-ID-scoped aborts. Missing completion conditions emulate
// real unconditional overwrites, so checking the consumer's winning archive
// catches the former high-level SDK path rather than merely inspecting source.
type multipartFixture struct {
	base               *s3Fixture
	uploads            map[string]*multipartSession
	next               int
	completionAttempts int
	missingCondition   bool
	aborts             int
	failPart           bool
	cancelOnPart       context.CancelFunc
	dropCompleteACK    bool
	blockFirst         bool
	firstStarted       chan struct{}
	releaseFirst       chan struct{}
	releaseOnce        sync.Once
}

func newMultipartFixture(t *testing.T, blockFirst bool) *multipartFixture {
	t.Helper()
	base := newS3Fixture(t)
	m := &multipartFixture{base: base, uploads: map[string]*multipartSession{}, blockFirst: blockFirst, firstStarted: make(chan struct{}), releaseFirst: make(chan struct{})}
	base.config.MaxArchiveBytes = 64 * 1024 * 1024
	base.multipart = m
	t.Cleanup(m.release)
	return m
}
func (m *multipartFixture) release() { m.releaseOnce.Do(func() { close(m.releaseFirst) }) }

func (m *multipartFixture) serve(w http.ResponseWriter, r *http.Request, query url.Values) bool {
	id := query.Get("uploadId")
	if id == "" && !(r.Method == http.MethodPost && query.Has("uploads")) {
		return false
	}
	key := strings.TrimPrefix(r.URL.Path, "/private-checkpoints/")
	if r.Method == http.MethodPost && query.Has("uploads") {
		m.base.mu.Lock()
		m.next++
		id = fmt.Sprintf("upload-%d", m.next)
		m.uploads[id] = &multipartSession{key: key, parts: map[int][]byte{}, initiated: time.Now().UTC()}
		block := m.blockFirst && m.next == 1
		m.base.mu.Unlock()
		if block {
			close(m.firstStarted)
			select {
			case <-m.releaseFirst:
			case <-r.Context().Done():
				return true
			}
		}
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, "<InitiateMultipartUploadResult><Bucket>private-checkpoints</Bucket><Key>%s</Key><UploadId>%s</UploadId></InitiateMultipartUploadResult>", key, id)
		return true
	}
	m.base.mu.Lock()
	defer m.base.mu.Unlock()
	session, exists := m.uploads[id]
	if r.Method == http.MethodDelete {
		m.aborts++
		if exists && session.key == key {
			delete(m.uploads, id)
			w.WriteHeader(204)
		} else {
			s3Error(w, 404, "NoSuchUpload")
		}
		return true
	}
	if !exists || session.key != key {
		s3Error(w, 404, "NoSuchUpload")
		return true
	}
	switch r.Method {
	case http.MethodPut:
		if m.failPart {
			s3Error(w, 503, "ServiceUnavailable")
			return true
		}
		number, err := strconv.Atoi(query.Get("partNumber"))
		if err != nil || number < 1 {
			s3Error(w, 400, "InvalidPart")
			return true
		}
		if src := r.Header.Get("X-Amz-Copy-Source"); src != "" {
			if src != m.base.config.Bucket+"/"+key || r.Header.Get("X-Amz-Copy-Source-If-Match") != m.base.quotedETag(key) {
				s3Error(w, 412, "PreconditionFailed")
				return true
			}
			data := m.base.objects[key]
			var start, end int
			if _, err := fmt.Sscanf(r.Header.Get("X-Amz-Copy-Source-Range"), "bytes=%d-%d", &start, &end); err != nil || start < 0 || end < start || end >= len(data) {
				s3Error(w, 416, "InvalidRange")
				return true
			}
			session.parts[number] = data[start : end+1]
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, `<CopyPartResult><ETag>"opaque-part-%d"</ETag></CopyPartResult>`, number)
			return true
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, 32*1024*1024+1))
		if err != nil || int64(len(data)) != r.ContentLength || len(data) > 32*1024*1024 {
			s3Error(w, 400, "IncompleteBody")
			return true
		}
		if m.cancelOnPart != nil {
			m.cancelOnPart()
			s3Error(w, 503, "ServiceUnavailable")
			return true
		}
		session.parts[number] = data
		w.Header().Set("ETag", fmt.Sprintf(`"opaque-part-%d"`, number))
		w.WriteHeader(200)
	case http.MethodPost:
		m.completionAttempts++
		conditional := r.Header.Get("If-None-Match") == "*"
		if !conditional {
			m.missingCondition = true
		}
		if _, exists := m.base.objects[key]; conditional && exists {
			s3Error(w, 412, "PreconditionFailed")
			return true
		}
		var completion struct {
			Parts []struct {
				Number int    `xml:"PartNumber"`
				ETag   string `xml:"ETag"`
			} `xml:"Part"`
		}
		if xml.NewDecoder(io.LimitReader(r.Body, 1024*1024)).Decode(&completion) != nil || len(completion.Parts) == 0 {
			s3Error(w, 400, "InvalidPart")
			return true
		}
		var data bytes.Buffer
		for i, part := range completion.Parts {
			payload, exists := session.parts[part.Number]
			if !exists || part.Number != i+1 || strings.Trim(part.ETag, `"`) != fmt.Sprintf("opaque-part-%d", part.Number) {
				s3Error(w, 400, "InvalidPart")
				return true
			}
			data.Write(payload)
		}
		m.base.putObject(key, data.Bytes())
		delete(m.uploads, id)
		if m.dropCompleteACK {
			m.dropCompleteACK = false
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return true
		}
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, `<CompleteMultipartUploadResult><Location>private</Location><Bucket>private-checkpoints</Bucket><Key>%s</Key><ETag>%s</ETag></CompleteMultipartUploadResult>`, key, m.base.quotedETag(key))
	default:
		s3Error(w, 405, "MethodNotAllowed")
	}
	return true
}

func listMultipartUploads(w http.ResponseWriter, query url.Values, sessions map[string]*multipartSession, limit int) {
	type upload struct {
		Key       string
		UploadID  string `xml:"UploadId"`
		Initiated time.Time
	}
	prefix, keyMarker, idMarker := query.Get("prefix"), query.Get("key-marker"), query.Get("upload-id-marker")
	result := struct {
		XMLName            xml.Name `xml:"ListMultipartUploadsResult"`
		Bucket             string
		IsTruncated        bool
		NextKeyMarker      string   `xml:",omitempty"`
		NextUploadIDMarker string   `xml:"NextUploadIdMarker,omitempty"`
		Uploads            []upload `xml:"Upload"`
	}{Bucket: "private-checkpoints"}
	for id, session := range sessions {
		if strings.HasPrefix(session.key, prefix) && (session.key > keyMarker || (session.key == keyMarker && idMarker != "" && id > idMarker)) {
			result.Uploads = append(result.Uploads, upload{session.key, id, session.initiated.UTC()})
		}
	}
	sort.Slice(result.Uploads, func(i, j int) bool {
		a, b := result.Uploads[i], result.Uploads[j]
		if a.Key != b.Key {
			return a.Key < b.Key
		}
		return a.UploadID < b.UploadID
	})
	if len(result.Uploads) > limit {
		if limit > 0 {
			last := result.Uploads[limit-1]
			result.IsTruncated = true
			result.NextKeyMarker, result.NextUploadIDMarker = last.Key, last.UploadID
		}
		result.Uploads = result.Uploads[:limit]
	}
	writeS3XML(w, result)
}

func largeArchiveData() []byte { return bytes.Repeat([]byte("L"), int(archivePartBytes)+4096) }

func TestMultipartConcurrentWinnerSurvivesHeldInodeMutation(t *testing.T) {
	for _, mutate := range []bool{false, true} {
		t.Run(fmt.Sprintf("source-mutation-%t", mutate), func(t *testing.T) {
			fixture := newMultipartFixture(t, true)
			store := fixture.base.open(t)
			data := largeArchiveData()
			loserPath := privateArchive(t, data)
			winnerPath := privateArchive(t, data)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			type result struct {
				receipt Receipt
				err     error
			}
			loser := make(chan result, 1)
			go func() {
				r, err := store.Publish(ctx, "concurrent-later", loserPath, forkSpec())
				loser <- result{r, err}
			}()
			// The first publisher already hashed the held inode and initiated
			// its upload; hold its response while another publisher commits.
			select {
			case <-fixture.firstStarted:
			case result := <-loser:
				t.Fatalf("large upload did not enter multipart: %v", result.err)
			case <-ctx.Done():
				t.Fatal("multipart initiation did not arrive")
			}
			winner, err := store.Publish(ctx, "concurrent-winner", winnerPath, forkSpec())
			if err != nil {
				t.Fatal(err)
			}
			if mutate {
				file, err := os.OpenFile(loserPath, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, writeErr := file.WriteAt([]byte("mutated-in-place"), 0)
				syncErr := file.Sync()
				closeErr := file.Close()
				if writeErr != nil || syncErr != nil || closeErr != nil {
					t.Fatal("held source inode mutation failed")
				}
			}
			fixture.release()
			var later result
			select {
			case later = <-loser:
			case <-ctx.Done():
				t.Fatal("second publisher did not finish")
			}
			if mutate {
				if !errors.Is(later.err, ErrCorrupt) {
					t.Fatalf("mutated source accepted: %v", later.err)
				}
			} else if later.err != nil {
				t.Fatal(later.err)
			}
			bundle, err := store.Materialize(ctx, winner, privateDestination(t))
			if err != nil {
				t.Fatalf("committed winner was damaged: %v", err)
			}
			got, readErr := io.ReadAll(bundle.archive)
			closeErr := bundle.Close()
			if readErr != nil || closeErr != nil || !bytes.Equal(got, data) {
				t.Fatal("winning archive no longer materializes exactly")
			}
			if _, err := store.Resolve(ctx, winner.ID, winner.ManifestSHA256); err != nil {
				t.Fatalf("winning receipt no longer resolves: %v", err)
			}
			fixture.base.mu.Lock()
			missing, aborts, sessions, commits, attempts := fixture.missingCondition, fixture.aborts, len(fixture.uploads), fixture.base.puts[store.key("archives", digest(data))], fixture.completionAttempts
			fixture.base.mu.Unlock()
			if missing || aborts != 1 || sessions != 0 || commits != 1 {
				t.Fatalf("multipart isolation: missing-condition=%t aborts=%d pending=%d commits=%d", missing, aborts, sessions, commits)
			}
			if !mutate && attempts != 2 {
				t.Fatal("concurrent conditional completion was not exercised")
			}
		})
	}
}

func TestMultipartFailureAbortsOnlyOwnedUpload(t *testing.T) {
	fixture := newMultipartFixture(t, false)
	fixture.failPart = true
	store := fixture.base.open(t)
	if _, err := store.Publish(context.Background(), "failed-part", privateArchive(t, largeArchiveData()), forkSpec()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("failed part accepted: %v", err)
	}
	fixture.base.mu.Lock()
	defer fixture.base.mu.Unlock()
	if fixture.aborts != 1 || len(fixture.uploads) != 0 || len(fixture.base.objects) != 0 || fixture.completionAttempts != 0 {
		t.Fatal("failed multipart upload leaked or published content")
	}
}

func TestMultipartCompletionLostACKResolvesArchive(t *testing.T) {
	fixture := newMultipartFixture(t, false)
	fixture.dropCompleteACK = true
	store := fixture.base.open(t)
	r, err := store.Publish(context.Background(), "multipart-lost-ack", privateArchive(t, largeArchiveData()), forkSpec())
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Materialize(context.Background(), r, privateDestination(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := bundle.Close(); err != nil {
		t.Fatal(err)
	}
	fixture.base.mu.Lock()
	defer fixture.base.mu.Unlock()
	if fixture.missingCondition || fixture.aborts != 1 || len(fixture.uploads) != 0 || fixture.completionAttempts != 1 {
		t.Fatal("multipart lost ACK was not safely resolved")
	}
}

func TestMultipartCancellationStillAbortsKnownUpload(t *testing.T) {
	fixture := newMultipartFixture(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fixture.cancelOnPart = cancel
	store := fixture.base.open(t)
	if _, err := store.Publish(ctx, "cancel-part", privateArchive(t, largeArchiveData()), forkSpec()); !errors.Is(err, context.Canceled) {
		t.Fatalf("in-flight cancellation ignored: %v", err)
	}
	fixture.base.mu.Lock()
	defer fixture.base.mu.Unlock()
	if fixture.aborts != 1 || len(fixture.uploads) != 0 || len(fixture.base.objects) != 0 || fixture.completionAttempts != 0 {
		t.Fatal("canceled multipart upload leaked or published content")
	}
}
