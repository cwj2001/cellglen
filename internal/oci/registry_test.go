// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

const registryBase = "/v2/team/app/"

func testFile(t *testing.T, data []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test-file")
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func tlsRegistry(t *testing.T, handler http.HandlerFunc) (host string, opts Options) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	return strings.TrimPrefix(srv.URL, "https://"), Options{CAFile: testFile(t, ca, 0600), AllowPrivateNetworks: true}
}

func testClient(t *testing.T, opts Options) *Client {
	t.Helper()
	c, err := NewClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func registryJSON(t *testing.T, obj any) []byte {
	t.Helper()
	data, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func describe(media string, data []byte) descriptor {
	return descriptor{MediaType: media, Size: int64(len(data)), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(data))}
}

func registryLayer(t *testing.T, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "app/widget", Mode: 0755, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type registryFixture struct {
	index, child, config, layer descriptor
	data                        map[string][]byte
}

func registryImage(t *testing.T, docker bool, arch string) registryFixture {
	t.Helper()
	indexMedia, childMedia, configMedia, layerMedia := indexType, manifestType, configType, layerGzip
	if docker {
		indexMedia, childMedia, configMedia, layerMedia = dockerList, dockerManifest, dockerConfig, dockerLayerGzip
	}
	var f registryFixture
	cfg := []byte(`{"os":"linux","architecture":"` + arch + `","config":{"Env":["FOO=from-image","HTTP_PROXY=ignore"],"WorkingDir":"/app","User":"1000:1000","Entrypoint":["/app/widget"]}}`)
	layer := registryLayer(t, "verified")
	f.config, f.layer = describe(configMedia, cfg), describe(layerMedia, layer)
	child := registryJSON(t, manifest{SchemaVersion: 2, MediaType: childMedia, Config: f.config, Layers: []descriptor{f.layer}})
	f.child = describe(childMedia, child)
	f.child.Platform = &platform{OS: "linux", Architecture: "amd64"}
	wrong := describe(childMedia, []byte("wrong platform"))
	wrong.Platform = &platform{OS: "linux", Architecture: "arm64"}
	index := registryJSON(t, manifest{SchemaVersion: 2, MediaType: indexMedia, Manifests: []descriptor{wrong, f.child}})
	f.index = describe(indexMedia, index)
	f.data = map[string][]byte{"manifests/latest": index, "manifests/" + f.index.Digest: index, "manifests/" + f.child.Digest: child, "blobs/" + f.config.Digest: cfg, "blobs/" + f.layer.Digest: layer}
	return f
}

func (f registryFixture) serve(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, registryBase)
	data, ok := f.data[key]
	if !ok || r.Method != "GET" {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(key, "manifests/") {
		media := f.index.MediaType
		if key == "manifests/"+f.child.Digest {
			media = f.child.MediaType
		}
		if !strings.Contains(r.Header.Get("Accept"), media) {
			w.WriteHeader(406)
			return
		}
		w.Header().Set("Content-Type", media+"; charset=utf-8")
	}
	// Streaming, without Content-Length or a trusted digest header.
	w.WriteHeader(200)
	w.(http.Flusher).Flush()
	_, _ = w.Write(data)
}

func TestPullBearerIndexAndPinnedManifest(t *testing.T) {
	for _, docker := range []bool{false, true} {
		t.Run(fmt.Sprintf("docker=%t", docker), func(t *testing.T) {
			f := registryImage(t, docker, "amd64")
			var tokens, tags, manifests, configs, layers atomic.Int32
			host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					tokens.Add(1)
					q := r.URL.Query()
					if q.Get("scope") != "repository:team/app:pull" || q.Get("service") != "registry,service" || q.Get("tenant") != "test" || r.Header.Get("Authorization") != "" {
						t.Error("incorrect anonymous token request")
					}
					_, _ = w.Write([]byte(`{"access_token":"fixture-bearer"}`))
					return
				}
				if r.Header.Get("Authorization") != "Bearer fixture-bearer" {
					w.Header().Set("WWW-Authenticate", `Basic realm="also", BeArEr realm="https://`+r.Host+`/token?tenant=test",service="registry,service",scope="repository:team/app:pull,push"`)
					w.WriteHeader(401)
					return
				}
				if strings.HasSuffix(r.URL.Path, "/latest") {
					tags.Add(1)
				}
				if strings.HasSuffix(r.URL.Path, f.child.Digest) {
					manifests.Add(1)
				}
				if strings.HasSuffix(r.URL.Path, f.config.Digest) {
					configs.Add(1)
				}
				if strings.HasSuffix(r.URL.Path, f.layer.Digest) {
					layers.Add(1)
				}
				f.serve(w, r)
			})
			c := testClient(t, opts)
			resolved, err := c.Resolve(t.Context(), host+"/team/app")
			if err != nil || resolved.Reference.Digest != f.child.Digest || resolved.Reference.Tag != "" || layers.Load() != 0 {
				t.Fatalf("resolve: %+v, %v", resolved, err)
			}
			rootfs := t.TempDir()
			pulled, err := c.PullResolved(t.Context(), resolved, rootfs)
			if err != nil || resolved.Reference != pulled.Reference || !reflect.DeepEqual(resolved.Runtime, pulled.Runtime) {
				t.Fatalf("pull: %+v, %v", pulled, err)
			}
			data, err := os.ReadFile(filepath.Join(rootfs, "app/widget"))
			if err != nil || string(data) != "verified" || tokens.Load() != 1 || tags.Load() != 1 || manifests.Load() != 1 || configs.Load() != 1 || layers.Load() != 1 {
				t.Fatalf("unexpected layer or requests: %s, %v, tokens=%d tags=%d manifests=%d configs=%d layers=%d", data, err, tokens.Load(), tags.Load(), manifests.Load(), configs.Load(), layers.Load())
			}
			r, err := os.OpenRoot(rootfs)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			spec, err := ReadRuntimeSpec(r)
			if err != nil || !reflect.DeepEqual(spec, pulled.Runtime) || spec.Env["HTTP_PROXY"] != "" || spec.User != "1000:1000" {
				t.Fatalf("handoff: %+v, %v", spec, err)
			}
		})
	}
}

func TestRegistryRejectsBadDigestsAndPlatformsBeforePublication(t *testing.T) {
	for _, failure := range []string{"index", "child", "config", "layer", "header", "wrong-platform", "no-amd64", "wire-limit", "expanded-limit", "untrusted-ca"} {
		t.Run(failure, func(t *testing.T) {
			arch := "amd64"
			if failure == "wrong-platform" {
				arch = "arm64"
			}
			f := registryImage(t, false, arch)
			key := "@" + f.index.Digest
			switch failure {
			case "index":
				f.data["manifests/"+f.index.Digest][0] ^= 1
			case "child":
				f.data["manifests/"+f.child.Digest][0] ^= 1
			case "config":
				f.data["blobs/"+f.config.Digest][0] ^= 1
			case "layer":
				// Gzip MTIME is not part of the TAR. Tampering here leaves a
				// completely readable image: only the wire digest catches it.
				f.data["blobs/"+f.layer.Digest][4] ^= 1
			case "no-amd64":
				key = ":latest"
				f.data["manifests/latest"] = bytes.ReplaceAll(f.data["manifests/latest"], []byte("amd64"), []byte("arm64"))
			}
			host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
				if failure == "header" {
					w.Header().Set("Docker-Content-Digest", f.config.Digest)
				}
				f.serve(w, r)
			})
			switch failure {
			case "wire-limit":
				opts.Limits.MaxLayerBytes = f.layer.Size - 1
			case "expanded-limit":
				opts.Limits.MaxTotalBytes = 512
			case "untrusted-ca":
				opts.CAFile = ""
			}
			dir := t.TempDir()
			_, err := testClient(t, opts).Pull(t.Context(), host+"/team/app"+key, filepath.Join(dir, "root"))
			if err == nil {
				t.Fatal("invalid image accepted")
			}
			switch failure {
			case "index", "child", "config", "layer", "header":
				if !errors.Is(err, errDigest) {
					t.Fatalf("wanted digest rejection, got %v", err)
				}
			case "wrong-platform", "no-amd64":
				if !errors.Is(err, ErrUnsupportedPlatform) {
					t.Fatalf("wanted platform rejection, got %v", err)
				}
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Fatalf("published or leaked staging data: %v, %v", entries, err)
			}
		})
	}
}

func TestRegistryHTTPErrorClassification(t *testing.T) {
	f := registryImage(t, false, "amd64")
	for _, target := range []struct {
		name, path string
	}{
		{"manifest", "manifests/latest"},
		{"config-blob", "blobs/" + f.config.Digest},
		{"layer-blob", "blobs/" + f.layer.Digest},
		{"redirected-blob", "/signed-blob"},
	} {
		for _, status := range []struct {
			code int
			want error
		}{
			{http.StatusNotFound, ErrNotFound},
			{http.StatusUnauthorized, ErrUnauthorized},
			{http.StatusForbidden, ErrUnauthorized},
			{http.StatusServiceUnavailable, nil},
		} {
			t.Run(target.name+"/"+http.StatusText(status.code), func(t *testing.T) {
				host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
					if target.name == "redirected-blob" && r.URL.Path == registryBase+"blobs/"+f.layer.Digest {
						http.Redirect(w, r, "/signed-blob?secret="+testPassword, http.StatusTemporaryRedirect)
						return
					}
					if r.URL.Path == target.path || r.URL.Path == registryBase+target.path {
						w.Header().Set("WWW-Authenticate", `Basic realm="registry"`)
						http.Error(w, testPassword, status.code)
						return
					}
					f.serve(w, r)
				})
				opts.CredentialsFile = registryCredentials(t, host)
				_, err := testClient(t, opts).Pull(t.Context(), host+"/team/app", t.TempDir())
				if err == nil || (status.want != nil && !errors.Is(err, status.want)) ||
					(status.want == nil && (errors.Is(err, ErrNotFound) || errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrDestinationNotPermitted))) ||
					strings.Contains(err.Error(), testPassword) {
					t.Fatalf("status %d: got %v, want classification %v and no response data", status.code, err, status.want)
				}
			})
		}
	}
}

func TestPullRejectsOccupiedTargetAndCancellation(t *testing.T) {
	f := registryImage(t, false, "amd64")
	host, opts := tlsRegistry(t, f.serve)
	c := testClient(t, opts)
	dir := t.TempDir()
	name := filepath.Join(dir, "keep")
	if err := os.WriteFile(name, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Pull(t.Context(), host+"/team/app", dir); err == nil {
		t.Fatal("accepted nonempty root")
	}
	if got, err := os.ReadFile(name); err != nil || string(got) != "original" {
		t.Fatal("existing file mutated")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Pull(ctx, host+"/team/app", filepath.Join(dir, "absent")); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
}
