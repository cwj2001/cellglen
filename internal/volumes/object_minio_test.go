package volumes

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
)

type objectRoundTripper func(*http.Request) (*http.Response, error)

func (f objectRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func minioTestAdapter(t *testing.T, srv *httptest.Server, transport http.RoundTripper) *MinIOObjectClient {
	t.Helper()
	c, err := minio.New(strings.TrimPrefix(srv.URL, "http://"), &minio.Options{
		Region: "us-east-1", BucketLookup: minio.BucketLookupPath, Transport: transport,
	})
	requireOK(t, err)
	adapter, err := NewMinIOObjectClient(c, "bucket")
	requireOK(t, err)
	return adapter
}

func TestMinIOGetObjectReadsBeforeBodyCompletes(t *testing.T) {
	tail := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/bucket/object" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Length", "6")
		w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
		w.Header().Set("ETag", `"same-version"`)
		_, _ = io.WriteString(w, "abc")
		w.(http.Flusher).Flush()
		select {
		case <-tail:
			_, _ = io.WriteString(w, "def")
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
			t.Error("GetObject did not let the caller read the first part before finishing the body")
		}
	}))
	defer srv.Close()
	contexts := make(chan context.Context, 1)
	adapter := minioTestAdapter(t, srv, objectRoundTripper(func(r *http.Request) (*http.Response, error) {
		contexts <- r.Context()
		return srv.Client().Transport.RoundTrip(r)
	}))
	body, info, err := adapter.GetObject(t.Context(), "object")
	requireOK(t, err)
	defer body.Close()
	requestCtx := <-contexts
	deadline, ok := requestCtx.Deadline()
	if !ok || time.Until(deadline) > time.Minute {
		t.Fatalf("GET without a caller deadline had no transfer budget: %v", deadline)
	}
	var prefix [3]byte
	_, err = io.ReadFull(body, prefix[:])
	requireOK(t, err)
	close(tail)
	remaining, err := io.ReadAll(body)
	requireOK(t, err)
	if string(prefix[:]) != "abc" || string(remaining) != "def" || info.ETag != "same-version" || info.Size != 6 {
		t.Fatalf("mismatched bytes and metadata: %q %q %+v", prefix, remaining, info)
	}
	requireOK(t, body.Close())
	if requestCtx.Err() != context.Canceled {
		t.Fatalf("Close did not cancel the GET transfer context: %v", requestCtx.Err())
	}
}

func TestMinIOGetObjectMidBodyStallHonorsCallerDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "6")
		w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
		w.Header().Set("ETag", `"stalls"`)
		_, _ = io.WriteString(w, "abc")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
			t.Error("request was not cancelled while its body was stalled")
		}
	}))
	defer srv.Close()
	adapter := minioTestAdapter(t, srv, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	body, _, err := adapter.GetObject(ctx, "stalled")
	requireOK(t, err)
	defer body.Close()
	var prefix [3]byte
	_, err = io.ReadFull(body, prefix[:])
	requireOK(t, err)
	if string(prefix[:]) != "abc" {
		t.Fatalf("got prefix %q", prefix)
	}
	_, err = body.Read(prefix[:])
	requireError(t, err, context.DeadlineExceeded)
}

func TestMinIOListObjectsPageResumesAfterDeletedKey(t *testing.T) {
	keys := []string{"work/a", "work/b", "work/c", "work/d", "work/e"}
	type entry struct {
		Key          string
		LastModified string
	}
	var resumed []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		maxKeys, err := strconv.Atoi(q.Get("max-keys"))
		if r.Method != http.MethodGet || strings.TrimSuffix(r.URL.Path, "/") != "/bucket" || q.Get("list-type") != "2" || q.Get("prefix") != "work/" || err != nil || maxKeys != 3 {
			t.Errorf("not a bounded prefix listing: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		after := q.Get("start-after")
		// Each request after the first represents a listing after the entire
		// previous page was removed, including the cursor key itself.
		mu.Lock()
		resumed = append(resumed, after)
		mu.Unlock()
		out := struct {
			XMLName     xml.Name `xml:"ListBucketResult"`
			IsTruncated bool
			Contents    []entry
		}{}
		for _, key := range keys {
			if key > after && len(out.Contents) < maxKeys {
				out.Contents = append(out.Contents, entry{Key: key, LastModified: "2006-01-02T15:04:05Z"})
			}
		}
		_ = xml.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()
	adapter := minioTestAdapter(t, srv, nil)
	var got []string
	for cursor := ""; ; {
		objects, next, err := adapter.ListObjectsPage(t.Context(), "work/", cursor, 2)
		requireOK(t, err)
		for _, obj := range objects {
			got = append(got, obj.Key)
		}
		if next == "" {
			break
		}
		if next <= cursor {
			t.Fatalf("pagination did not advance from %q to %q", cursor, next)
		}
		cursor = next
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(got, keys) || !slices.Equal(resumed, []string{"", "work/b", "work/d"}) {
		t.Fatalf("paged GET skipped/duplicated objects: keys %v, cursors %v", got, resumed)
	}
}
