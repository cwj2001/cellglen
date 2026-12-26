// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"archive/tar"
	"errors"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolveImageIndexPreference(t *testing.T) {
	for _, tc := range []string{"direct", "platform-index", "unlabeled-index", "second-unlabeled-index", "artifacts-only"} {
		t.Run(tc, func(t *testing.T) {
			f := registryImage(t, false, "amd64")
			index := func(children ...descriptor) descriptor {
				data := registryJSON(t, manifest{SchemaVersion: 2, MediaType: indexType, Manifests: children})
				d := describe(indexType, data)
				f.data["manifests/"+d.Digest] = data
				return d
			}
			// These entries are never fetchable, even when the platform looks right.
			artifact := describe("application/vnd.oci.artifact.manifest.v1+json", []byte("artifact"))
			artifact.Platform = f.child.Platform
			attestation := describe(manifestType, []byte("attestation"))
			attestation.Platform = f.child.Platform
			attestation.Annotations = map[string]string{"vnd.docker.reference.type": "attestation-manifest"}
			signature := describe(manifestType, []byte("signature"))
			signature.Platform, signature.ArtifactType = f.child.Platform, "application/vnd.example.signature"
			arm := describe(dockerManifest, []byte("arm"))
			arm.Platform = &platform{OS: "linux", Architecture: "arm64"}
			children := []descriptor{artifact, attestation, signature, arm, describe(manifestType, []byte("no platform"))}
			badIndex := describe(dockerList, []byte("do not fetch lower priority index"))
			matching := index(f.child)
			matching.Platform = f.child.Platform
			switch tc {
			case "direct":
				children = append(children, badIndex, matching, f.child)
				delete(f.data, "manifests/"+matching.Digest)
			case "platform-index":
				children = append(children, badIndex, matching)
			case "unlabeled-index":
				children = append(children, index(matching))
			case "second-unlabeled-index":
				children = append(children, index(arm), index(f.child))
			}
			top := index(children...)
			host, opts := tlsRegistry(t, f.serve)
			got, err := testClient(t, opts).Resolve(t.Context(), host+"/team/app@"+top.Digest)
			if tc == "artifacts-only" {
				if !errors.Is(err, ErrUnsupportedPlatform) {
					t.Fatalf("expected no linux/amd64 image, got %v", err)
				}
			} else if err != nil || got.Reference.Digest != f.child.Digest {
				t.Fatalf("image selection = %s, %v", got.Reference, err)
			}
		})
	}
}

func TestManifestMediaTypeCaseAndMismatch(t *testing.T) {
	for _, tc := range []string{"mixed-case", "header-only", "mismatch"} {
		t.Run(tc, func(t *testing.T) {
			f := registryImage(t, true, "amd64")
			if tc == "header-only" {
				f.data["manifests/latest"] = registryJSON(t, manifest{SchemaVersion: 2, Manifests: []descriptor{f.child}})
			}
			host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
				key := strings.TrimPrefix(r.URL.Path, registryBase)
				if !strings.HasPrefix(key, "manifests/") {
					f.serve(w, r)
					return
				}
				media := dockerList
				if strings.HasSuffix(key, f.child.Digest) || tc == "mismatch" {
					media = dockerManifest
				}
				w.Header().Set("Content-Type", strings.ToUpper(media)+"; charset=utf-8")
				_, _ = w.Write(f.data[key])
			})
			got, err := testClient(t, opts).Resolve(t.Context(), host+"/team/app")
			if tc == "mismatch" {
				if err == nil || !strings.Contains(err.Error(), "inconsistent") {
					t.Fatalf("mismatched MIME type: %v", err)
				}
			} else if err != nil || got.Reference.Digest != f.child.Digest {
				t.Fatalf("mixed-case MIME type: %s, %v", got.Reference, err)
			}
		})
	}
}

func TestPullResolvedPerBuildLimitsAndIsolation(t *testing.T) {
	f := registryImage(t, false, "amd64")
	var layers atomic.Int32
	host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, f.layer.Digest) {
			layers.Add(1)
		}
		f.serve(w, r)
	})
	c := testClient(t, opts)
	resolved, err := c.Resolve(t.Context(), host+"/team/app")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []Limits{
		{MaxLayerBytes: -1}, {MaxFiles: -1}, {MaxTotalBytes: -1},
		{MaxLayerBytes: math.MaxInt64}, {MaxTotalBytes: math.MaxInt64},
		{MaxLayerBytes: f.layer.Size - 1}, {MaxTotalBytes: f.layer.Size - 1},
	} {
		if _, err := c.PullResolved(t.Context(), resolved, t.TempDir(), PullOptions{Limits: l}); err == nil || layers.Load() != 0 {
			t.Fatalf("invalid or undersized budget %+v fetched a layer: %v", l, err)
		}
	}
	modified := resolved
	modified.Reference.Repository = "other/target"
	if _, err := c.PullResolved(t.Context(), modified, t.TempDir()); err == nil {
		t.Fatal("accepted a retargeted resolution")
	}
	if _, err := testClient(t, opts).PullResolved(t.Context(), resolved, t.TempDir()); err == nil {
		t.Fatal("accepted another client's auth scope")
	}
	if _, err := c.PullResolved(t.Context(), Image{Reference: resolved.Reference}, t.TempDir()); err == nil {
		t.Fatal("accepted an unverified plan")
	}
	if layers.Load() != 0 {
		t.Fatal("invalid plans initiated downloads")
	}
	resolved.Runtime.Env["FOO"] = "caller-edited"
	resolved.Runtime.Entrypoint[0] = "/modified"
	for _, tc := range []struct {
		name   string
		limits Limits
		want   error
	}{
		{"file-count", Limits{MaxFiles: 1}, errLayerFiles},
		{"expanded-layer", Limits{MaxLayerBytes: 512}, errLayerBytes},
		{"expanded-total", Limits{MaxTotalBytes: 512}, errLayerBytes},
		{"defaults", Limits{}, nil},
		{"exact-files", Limits{MaxFiles: 2}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dest := filepath.Join(t.TempDir(), "rootfs")
			got, err := c.PullResolved(t.Context(), resolved, dest, PullOptions{Limits: tc.limits})
			if !errors.Is(err, tc.want) {
				t.Fatalf("limits %+v: %v; want %v", tc.limits, err, tc.want)
			}
			if tc.want != nil {
				if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("published a failed pull: %v", err)
				}
				return
			}
			if got.Runtime.Env["FOO"] != "from-image" || got.Runtime.Entrypoint[0] != "/app/widget" {
				t.Fatal("caller edits displaced verified image metadata")
			}
			got.Runtime.Env["FOO"] = "isolated"
		})
	}
}

func TestPullLimitsCannotExceedClientCeilings(t *testing.T) {
	f := registryImage(t, false, "amd64")
	host, opts := tlsRegistry(t, f.serve)
	ref := host + "/team/app@" + f.child.Digest
	for _, tc := range []struct {
		name              string
		client, requested Limits
		want              error
	}{
		{"layer bytes", Limits{MaxLayerBytes: 512}, Limits{MaxLayerBytes: 1 << 20}, errLayerBytes},
		{"total bytes", Limits{MaxTotalBytes: 512}, Limits{MaxTotalBytes: 1 << 20}, errLayerBytes},
		{"file count", Limits{MaxFiles: 1}, Limits{MaxFiles: 2}, errLayerFiles},
		{"unspecified file count", Limits{MaxFiles: 1}, Limits{MaxTotalBytes: 1 << 20}, errLayerFiles},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := opts
			opts.Limits = tc.client
			c := testClient(t, opts)
			request := PullOptions{Limits: tc.requested}
			if _, err := c.Pull(t.Context(), ref, t.TempDir(), request); !errors.Is(err, tc.want) {
				t.Fatalf("Pull accepted a raised limit: got %v, want %v", err, tc.want)
			}
			resolved, err := c.Resolve(t.Context(), ref)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.PullResolved(t.Context(), resolved, t.TempDir(), request); !errors.Is(err, tc.want) {
				t.Fatalf("PullResolved accepted a raised limit: got %v, want %v", err, tc.want)
			}
		})
	}
}

func registryWithLayers(t *testing.T, layers ...[]byte) registryFixture {
	t.Helper()
	f := registryImage(t, false, "amd64")
	m := manifest{SchemaVersion: 2, MediaType: manifestType, Config: f.config, Layers: make([]descriptor, 0, len(layers))}
	for _, layer := range layers {
		d := describe(layerTar, layer)
		m.Layers = append(m.Layers, d)
		f.data["blobs/"+d.Digest] = layer
	}
	data := registryJSON(t, m)
	f.index = describe(manifestType, data)
	f.data["manifests/latest"] = data
	return f
}

func TestPullReturnsPublishedOwnershipAndRootTime(t *testing.T) {
	mtime := time.Unix(1_690_000_000, 0)
	base := layerTestTar(t,
		layerTestEntry{typ: tar.TypeDir, name: "./", mode: 0755, mtime: mtime},
		layerTestEntry{typ: tar.TypeDir, name: "app", uid: 1000, gid: 1000, mode: 0750},
		layerTestEntry{name: "app/stale", uid: 1001, gid: 1001},
		layerTestEntry{name: "bin/busybox", mode: 06755, data: "executable"},
	)
	upper := layerTestTar(t,
		layerTestEntry{name: "app/.wh.stale"}, layerTestEntry{name: "app/widget", uid: 1000, gid: 1000, mode: 0751, data: "workload"},
		layerTestEntry{typ: tar.TypeSymlink, name: "bin/sh", target: "/bin/busybox", mode: 0777},
	)
	f := registryWithLayers(t, base, upper)
	host, opts := tlsRegistry(t, f.serve)
	dest := t.TempDir()
	image, err := testClient(t, opts).Pull(t.Context(), host+"/team/app", dest)
	if err != nil {
		t.Fatal(err)
	}
	want := []FileOwnership{
		{Path: ".", Mode: 0755}, {Path: RuntimeSpecFile, Mode: 0600}, {Path: "app", Mode: 0750, UID: 1000, GID: 1000},
		{Path: "app/widget", Mode: 0751, UID: 1000, GID: 1000}, {Path: "bin", Mode: 0755}, {Path: "bin/busybox", Mode: 0755}, {Path: "bin/sh", Mode: 0777},
	}
	if !slices.Equal(image.Ownership, want) {
		t.Fatalf("published guest ownership: %+v", image.Ownership)
	}
	if data, err := os.ReadFile(filepath.Join(dest, "bin/sh")); err != nil || string(data) != "executable" {
		t.Fatalf("host read of Alpine /bin/sh: %q, %v", data, err)
	}
	if info, err := os.Stat(dest); err != nil || !info.ModTime().Equal(mtime) {
		t.Fatalf("runtime handoff clobbered root mtime: %v, %v", info, err)
	}
}

func TestPullStagingReadablePreservesGuestMetadata(t *testing.T) {
	base := layerTestTar(t,
		layerTestEntry{typ: tar.TypeDir, name: ".", uid: 100000, gid: 200000, mode: 0o1000},
		layerTestEntry{typ: tar.TypeDir, name: "private", uid: 1, gid: 2, mode: 0o500},
		layerTestEntry{name: "private/locked", uid: 100001, gid: 200002, exactMode: true, data: "readable"},
	)
	upper := layerTestTar(t,
		layerTestEntry{typ: tar.TypeLink, name: "alias", target: "private/locked", uid: 1, gid: 1, mode: 0o777},
		layerTestEntry{typ: tar.TypeSymlink, name: "private/link", target: "../alias", uid: 3, gid: 4, mode: 0o200},
		layerTestEntry{name: "private/write-only", uid: 5, gid: 6, mode: 0o200, data: "writable"},
	)
	f := registryWithLayers(t, base, upper)
	host, opts := tlsRegistry(t, f.serve)
	dest := filepath.Join(t.TempDir(), "rootfs")
	image, err := testClient(t, opts).Pull(t.Context(), host+"/team/app", dest, PullOptions{StagingReadable: true})
	if err != nil {
		t.Fatal(err)
	}
	want := []FileOwnership{
		{Path: ".", UID: 100000, GID: 200000, Mode: os.ModeSticky},
		{Path: RuntimeSpecFile, Mode: 0o600},
		{Path: "alias", UID: 100001, GID: 200002, Mode: 0},
		{Path: "private", UID: 1, GID: 2, Mode: 0o500},
		{Path: "private/link", UID: 3, GID: 4, Mode: 0o200},
		{Path: "private/locked", UID: 100001, GID: 200002, Mode: 0},
		{Path: "private/write-only", UID: 5, GID: 6, Mode: 0o200},
	}
	if !slices.Equal(image.Ownership, want) {
		t.Fatalf("staged guest ownership: %+v, want %+v", image.Ownership, want)
	}
	hostModes := map[string]os.FileMode{
		".": os.ModeDir | os.ModeSticky | 0o700, RuntimeSpecFile: 0o600,
		"alias": 0o400, "private": os.ModeDir | 0o700, "private/link": os.ModeSymlink | 0o777,
		"private/locked": 0o400, "private/write-only": 0o600,
	}
	for name, mode := range hostModes {
		if info, err := os.Lstat(filepath.Join(dest, name)); err != nil || info.Mode() != mode {
			t.Fatalf("staged %q: got %v, %v; want %v", name, info, err, mode)
		}
	}
	locked, err := os.Lstat(filepath.Join(dest, "private/locked"))
	if err != nil {
		t.Fatal(err)
	}
	alias, err := os.Lstat(filepath.Join(dest, "alias"))
	if err != nil || !os.SameFile(locked, alias) {
		t.Fatalf("staging broke the hardlink: %v, %v", alias, err)
	}
	if data, err := os.ReadFile(filepath.Join(dest, "private/link")); err != nil || string(data) != "readable" {
		t.Fatalf("staged symlink content = %q, %v", data, err)
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := ReadRuntimeSpec(root)
	root.Close()
	if err != nil || spec.Env["FOO"] != "from-image" {
		t.Fatalf("staged runtime handoff = %+v, %v", spec, err)
	}
	if err := os.RemoveAll(dest); err != nil {
		t.Fatalf("cannot remove staging tree: %v", err)
	}
}

func TestReservedMetadataAbortsBeforeNextLayer(t *testing.T) {
	later := layerTestTar(t, layerTestEntry{name: "later"})
	laterDigest := describe(layerTar, later).Digest
	for _, name := range []string{RuntimeSpecFile, OwnershipFile, EnvdInitFile} {
		for _, tc := range []struct {
			name  string
			entry layerTestEntry
		}{
			{"entry", layerTestEntry{name: "./" + name, data: "untrusted"}},
			{"child", layerTestEntry{name: name + "/child"}},
			{"whiteout", layerTestEntry{name: ".wh." + name}},
			{"opaque whiteout", layerTestEntry{name: name + "/.wh..wh..opq"}},
			{"hardlink", layerTestEntry{typ: tar.TypeLink, name: "alias", target: "./" + name}},
			{"child hardlink", layerTestEntry{typ: tar.TypeLink, name: "alias", target: name + "/child"}},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				bad := layerTestTar(t, tc.entry)
				f := registryWithLayers(t, bad, later)
				var other atomic.Int32
				host, opts := tlsRegistry(t, func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.URL.Path, laterDigest) {
						other.Add(1)
					}
					f.serve(w, r)
				})
				_, err := testClient(t, opts).Pull(t.Context(), host+"/team/app", t.TempDir())
				if err == nil || !strings.Contains(err.Error(), "reserved rootfs path") || other.Load() != 0 {
					t.Fatalf("failed to reject early: %v, later GETs=%d", err, other.Load())
				}
			})
		}
	}
}
