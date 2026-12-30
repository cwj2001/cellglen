package volumes

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/minio/minio-go/v7"
)

func newDeleteTestClient(t *testing.T, roundTrip objectRoundTripper) *MinIOObjectClient {
	t.Helper()
	c, err := minio.New("localhost:9000", &minio.Options{
		Region: "us-east-1", BucketLookup: minio.BucketLookupPath, Transport: roundTrip,
	})
	requireOK(t, err)
	adapter, err := NewMinIOObjectClient(c, "bucket")
	requireOK(t, err)
	return adapter
}

type deleteTestBody struct {
	io.Reader
	onClose func()
}

func (r deleteTestBody) Close() error {
	r.onClose()
	return nil
}

func TestMinIOObjectDeleteReceipts(t *testing.T) {
	for _, tc := range []struct {
		name, response, missing, firstError string
		cancelOnClose                       bool
	}{
		{name: "already absent", response: `<Deleted><Key>a</Key></Deleted><Error><Key>b</Key><Code>NoSuchKey</Code></Error>`},
		{name: "missing receipt", response: `<Deleted><Key>a</Key></Deleted><Deleted><Key>unrelated</Key></Deleted>`, missing: "b"},
		{name: "drain after failure", response: `<Error><Key>a</Key><Code>AccessDenied</Code></Error>` +
			`<Error><Key>b</Key><Code>InternalError</Code></Error><Error><Key>extra</Key><Code>NoSuchKey</Code></Error>`, firstError: "AccessDenied"},
		{name: "cancellation after receipts", response: `<Deleted><Key>a</Key></Deleted><Deleted><Key>b</Key></Deleted>`, cancelOnClose: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var closed atomic.Bool
			adapter := newDeleteTestClient(t, func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodPost || !r.URL.Query().Has("delete") {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL)
					return &http.Response{StatusCode: http.StatusBadRequest, Body: http.NoBody}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Body: deleteTestBody{
					Reader: strings.NewReader("<DeleteResult>" + tc.response + "</DeleteResult>"),
					onClose: func() {
						if tc.cancelOnClose {
							cancel()
						}
						closed.Store(true)
					},
				}}, nil
			})
			err := adapter.DeleteObjects(ctx, []string{"a", "b"})
			if !closed.Load() {
				t.Fatal("DeleteObjects returned before the SDK finished processing the response")
			}
			switch {
			case tc.cancelOnClose:
				requireError(t, err, context.Canceled)
			case tc.missing != "":
				if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("missing receipt for %q", tc.missing)) {
					t.Fatalf("expected missing receipt for %s, got %v", tc.missing, err)
				}
			case tc.firstError != "":
				if code := minio.ToErrorResponse(err).Code; code != tc.firstError {
					t.Fatalf("got %v, expected first deletion error %s", err, tc.firstError)
				}
			default:
				requireOK(t, err)
			}
		})
	}
}

func TestObjectDeleteMinIOBatchPageBoundary(t *testing.T) {
	const prefix = "test/volumes/vol_test/"
	const head = prefix + "head.json"
	const neighbor = "test/volumes/vol_test-other/head.json"
	type entry struct {
		Key          string
		LastModified string
	}
	objects := map[string]bool{head: true, neighbor: true}
	keys := make([]string, 1001)
	for i := range keys {
		keys[i] = fmt.Sprintf("%schunks/%04d", prefix, i)
		objects[keys[i]] = true
	}
	var cursors []string
	var batches [][]string
	invalidRequest := func(r *http.Request, reason string) (*http.Response, error) {
		t.Errorf("%s: %s %s", reason, r.Method, r.URL)
		return &http.Response{StatusCode: http.StatusBadRequest, Body: http.NoBody}, nil
	}
	adapter := newDeleteTestClient(t, func(r *http.Request) (*http.Response, error) {
		switch r.Method {
		case http.MethodDelete:
			if r.URL.Path != "/bucket/"+head || len(cursors) != 0 {
				return invalidRequest(r, "expected head DELETE before listing or batching")
			}
			delete(objects, head)
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		case http.MethodGet:
			query := r.URL.Query()
			if objects[head] || query.Get("prefix") != prefix || query.Get("max-keys") != "1000" || query.Get("list-type") != "2" {
				return invalidRequest(r, "expected bounded list after deleting head")
			}
			after := query.Get("start-after")
			if after != "" && objects[after] {
				return invalidRequest(r, "resumed before deleting the cursor key")
			}
			result := struct {
				XMLName               xml.Name `xml:"ListBucketResult"`
				IsTruncated           bool
				NextContinuationToken string
				Contents              []entry
			}{}
			if token := query.Get("continuation-token"); token != "" {
				// The SDK may fetch ahead before the adapter cancels and drains.
				after = token
			} else {
				cursors = append(cursors, after)
			}
			for _, key := range keys {
				if key > after && objects[key] {
					if len(result.Contents) == 1000 {
						result.IsTruncated = true
						result.NextContinuationToken = result.Contents[999].Key
						break
					}
					result.Contents = append(result.Contents, entry{Key: key, LastModified: "2026-01-01T00:00:00Z"})
				}
			}
			data, err := xml.Marshal(result)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(data)))}, err
		case http.MethodPost:
			var request struct {
				XMLName xml.Name `xml:"Delete"`
				Quiet   bool
				Objects []struct{ Key string } `xml:"Object"`
			}
			if err := xml.NewDecoder(r.Body).Decode(&request); err != nil || !r.URL.Query().Has("delete") || request.Quiet || len(request.Objects) > 1000 {
				return invalidRequest(r, "expected one verbose multi-delete request per page")
			}
			var batch []string
			var body strings.Builder
			body.WriteString("<DeleteResult>")
			for _, object := range request.Objects {
				if !strings.HasPrefix(object.Key, prefix) || !objects[object.Key] {
					return invalidRequest(r, "deleted an unexpected key")
				}
				delete(objects, object.Key)
				batch = append(batch, object.Key)
				fmt.Fprintf(&body, "<Deleted><Key>%s</Key></Deleted>", object.Key)
			}
			batches = append(batches, batch)
			body.WriteString("</DeleteResult>")
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body.String()))}, nil
		default:
			return invalidRequest(r, "unexpected method")
		}
	})
	d := objectForTest(t, adapter)
	requireOK(t, d.Delete(t.Context(), testImage()))
	if len(batches) != 2 || !slices.Equal(batches[0], keys[:999]) || !slices.Equal(batches[1], keys[999:]) {
		t.Fatalf("delete did not remove one complete batch per page: %d batches", len(batches))
	}
	if !slices.Equal(cursors, []string{"", keys[998]}) || len(objects) != 1 || !objects[neighbor] {
		t.Fatalf("bad deletion coverage: cursors %v, remaining %v", cursors, objects)
	}
}
