// Package ocitest serves a local, digest-verified multi-platform image for
// integration tests of registry consumers. No container runtime is needed.
package ocitest

import (
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type Registry struct {
	Image, CAFile, IndexDigest, ManifestDigest string
	Requests                                   atomic.Int32
}

func New(t testing.TB, layer []byte) *Registry {
	t.Helper()
	const manifestType = "application/vnd.oci.image.manifest.v1+json"
	const indexType = "application/vnd.oci.image.index.v1+json"
	digest := func(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }
	config := []byte(`{"os":"linux","architecture":"amd64","config":{"Cmd":["/bin/run"]}}`)
	manifest := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","size":%d,"digest":%q},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","size":%d,"digest":%q}]}`, manifestType, len(config), digest(config), len(layer), digest(layer))
	index := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"manifests":[{"mediaType":%q,"platform":{"os":"linux","architecture":"arm64"},"size":1,"digest":%q},{"mediaType":%q,"platform":{"os":"linux","architecture":"amd64"},"size":%d,"digest":%q}]}`, indexType, manifestType, digest([]byte("other")), manifestType, len(manifest), digest(manifest))
	reg := &Registry{IndexDigest: digest(index), ManifestDigest: digest(manifest), CAFile: filepath.Join(t.TempDir(), "ca.pem")}
	mux := http.NewServeMux()
	serve := func(path, media string, data []byte) {
		mux.HandleFunc("GET /v2/team/app/"+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", media)
			_, _ = w.Write(data)
		})
	}
	serve("manifests/latest", indexType, index)
	serve("manifests/"+reg.IndexDigest, indexType, index)
	serve("manifests/"+reg.ManifestDigest, manifestType, manifest)
	serve("blobs/"+digest(config), "application/octet-stream", config)
	serve("blobs/"+digest(layer), "application/octet-stream", layer)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reg.Requests.Add(1)
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	reg.Image = strings.TrimPrefix(srv.URL, "https://") + "/team/app"
	if err := os.WriteFile(reg.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return reg
}
