// Package checkpointtest serves the signed S3 wire requests made by checkpointstore in tests.
package checkpointtest

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
)

type S3 struct {
	Config  checkpointstore.Config
	Mu      sync.Mutex
	Objects map[string][]byte
}

func New(t testing.TB) *S3 {
	t.Helper()
	s := &S3{Objects: make(map[string][]byte)}
	s.Config = Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.Mu.Lock()
		defer s.Mu.Unlock()
		ServeObjects(w, r, s.Objects)
	}))
	return s
}

// Start also lets the node fixture inject failures under its own inventory lock.
func Start(t testing.TB, handler http.Handler) checkpointstore.Config {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	root := t.TempDir()
	credentials := filepath.Join(root, "operator.json")
	if err := os.WriteFile(credentials, []byte(`{"accessKey":"operator-test","secretKey":"operator-test-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(root, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return checkpointstore.Config{Endpoint: server.URL, Bucket: "private-checkpoints", Region: "us-east-1", Prefix: "node-tests", CredentialsFile: credentials, CAFile: ca, MaxArchiveBytes: 1 << 20}
}

// ServeObjects handles one request while the caller holds the inventory lock.
func ServeObjects(w http.ResponseWriter, r *http.Request, objects map[string][]byte) {
	fail := func(status int, code string) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		fmt.Fprintf(w, "<Error><Code>%s</Code><Message>fixture fault</Message></Error>", code)
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		fail(403, "AccessDenied")
		return
	}
	if r.Method == http.MethodGet && strings.TrimSuffix(r.URL.Path, "/") == "/private-checkpoints" {
		q := r.URL.Query()
		w.Header().Set("Content-Type", "application/xml")
		switch {
		case q.Get("list-type") == "2":
			listObjects(w, objects, q.Get("prefix"))
		case q.Has("uploads"):
			io.WriteString(w, `<ListMultipartUploadsResult><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>`)
		default:
			fail(400, "InvalidRequest")
		}
		return
	}
	key, ok := strings.CutPrefix(r.URL.Path, "/private-checkpoints/")
	if !ok || key == "" {
		fail(404, "NoSuchBucket")
		return
	}
	body, exists := objects[key]
	w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
	switch r.Method {
	case http.MethodPut:
		if src := r.Header.Get("X-Amz-Copy-Source"); src != "" {
			source, err := url.PathUnescape(src)
			if err != nil || strings.TrimPrefix(source, "/") != "private-checkpoints/"+key {
				fail(400, "InvalidRequest")
			} else if !exists {
				fail(404, "NoSuchKey")
			} else if tag := etag(body); r.Header.Get("X-Amz-Copy-Source-If-Match") != tag {
				fail(412, "PreconditionFailed")
			} else {
				w.Header().Set("Content-Type", "application/xml")
				fmt.Fprintf(w, `<CopyObjectResult><ETag>%s</ETag><LastModified>2006-01-02T15:04:05Z</LastModified></CopyObjectResult>`, tag)
			}
			return
		}
		if match := r.Header.Get("If-Match"); match != "" {
			if !exists || match != "*" && match != etag(body) {
				fail(412, "PreconditionFailed")
				return
			}
		} else if r.Header.Get("If-None-Match") != "*" {
			fail(400, "InvalidRequest")
			return
		} else if exists {
			fail(412, "PreconditionFailed")
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		if err != nil {
			fail(400, "IncompleteBody")
			return
		}
		objects[key] = data
		w.Header().Set("ETag", etag(data))
		w.WriteHeader(http.StatusOK)
	case http.MethodGet, http.MethodHead:
		if !exists {
			fail(404, "NoSuchKey")
			return
		}
		w.Header().Set("ETag", etag(body))
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			w.Write(body)
		}
	case http.MethodDelete:
		delete(objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		fail(405, "MethodNotAllowed")
	}
}

func etag(data []byte) string { return fmt.Sprintf(`"test-%x"`, sha256.Sum256(data)) }

func listObjects(w io.Writer, objects map[string][]byte, prefix string) {
	type object struct {
		Key, ETag, LastModified string
		Size                    int
	}
	var result struct {
		XMLName     xml.Name `xml:"ListBucketResult"`
		IsTruncated bool
		Contents    []object
	}
	for key, data := range objects {
		if strings.HasPrefix(key, prefix) {
			result.Contents = append(result.Contents, object{key, etag(data), "2006-01-02T15:04:05Z", len(data)})
		}
	}
	sort.Slice(result.Contents, func(i, j int) bool { return result.Contents[i].Key < result.Contents[j].Key })
	_ = xml.NewEncoder(w).Encode(result)
}

// WriteArchive encodes one model state member using the native archive format.
func WriteArchive(ctx context.Context, path string, descriptor, data []byte, diff bool) error {
	member := path + ".state"
	if err := os.WriteFile(member, data, 0600); err != nil {
		return err
	}
	defer os.Remove(member)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if diff {
		err = checkpointstore.WriteDiffArchiveFromFiles(ctx, file, descriptor, []checkpointstore.DiffSourceMember{{Name: "state", TargetPath: member, Mode: checkpointstore.ArchiveMemberModeReplace}})
	} else {
		err = checkpointstore.WriteFullArchive(ctx, file, descriptor, []checkpointstore.ArchiveSourceMember{{Name: "state", Path: member}})
	}
	return errors.Join(err, file.Close())
}

func Publish(t testing.TB, store *checkpointstore.Store, id string, data []byte, parent *checkpointstore.ParentRef) checkpointstore.Receipt {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "archive")
	err := WriteArchive(ctx, path, []byte(`{"capture":"fixture"}`), data, parent != nil)
	if err != nil {
		t.Fatal(err)
	}
	spec := checkpointstore.ForkSpec{
		SourceID: "source", Origin: core.ExecutionOwner{NodeID: "node", Incarnation: "incarnation", Generation: 1},
		AccessToken: "private-token", StorageMode: "none", TemplateID: "template",
		Runtime: checkpointstore.RuntimeIdentity{Architecture: "amd64", Format: "firecracker.checkpoint/2", EngineSHA256: strings.Repeat("1", 64), FirmwareSHA256: strings.Repeat("2", 64), EnvdSHA256: strings.Repeat("3", 64), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 1024, RAMBytes: 128 << 20},
	}
	var receipt checkpointstore.Receipt
	if parent == nil {
		receipt, err = store.Publish(ctx, id, path, spec)
	} else {
		receipt, err = store.PublishIncremental(ctx, id, path, spec, *parent)
	}
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}
