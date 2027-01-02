package server

import (
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/oci"
	"github.com/cwj2001/cellglen/internal/ocitest"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func TestOCIIndexPullUsesChildAndCache(t *testing.T) {
	reg := ocitest.New(t, []byte("layers are only fetched by the producer"))
	client, err := oci.NewClient(oci.Options{CAFile: reg.CAFile, AllowPrivateNetworks: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	f.app.cfg.OCIImageResolver = templatebuild.NewClientOCIResolver(client)
	body := fmt.Sprintf(`{"image":%q}`, reg.Image+"@"+reg.IndexDigest)
	const pull = "/v3/templates/pull"
	first := f.request(f.public, "POST", pull, body, nil, 202)
	if first["manifestDigest"] != reg.ManifestDigest || reg.Requests.Load() != 3 {
		t.Fatalf("index resolution: %v, %d requests", first, reg.Requests.Load())
	}
	awaitOnlineTemplate(t, f, first, "ready")
	for _, digest := range []string{reg.IndexDigest, reg.ManifestDigest} {
		body := fmt.Sprintf(`{"image":%q}`, reg.Image+"@"+digest)
		hit := f.request(f.public, "POST", pull, body, nil, 200)
		if hit["buildID"] != first["buildID"] || hit["cacheHit"] != true || hit["manifestDigest"] != reg.ManifestDigest {
			t.Fatalf("pinned cache hit for %s: %v", digest, hit)
		}
		got := f.request(f.public, "POST", "/v2/sandboxes", body, nil, 201)
		if got["templateID"] != first["templateID"] {
			t.Fatalf("created with wrong digest: %v", got["templateID"])
		}
		f.request(f.public, "DELETE", "/sandboxes/"+got["sandboxID"].(string), "", nil, 204)
	}
	if reg.Requests.Load() != 3 {
		t.Fatal("digest or index hit contacted registry")
	}
	if got := f.request(f.public, "POST", pull, fmt.Sprintf(`{"image":%q}`, reg.Image), nil, 200); got["buildID"] != first["buildID"] || reg.Requests.Load() != 6 {
		t.Fatal("tag refresh did not converge on cached manifest")
	}
	miss := fmt.Sprintf(`{"image":%q,"autoImport":true}`, reg.Image+":missing")
	if got := f.request(f.public, "POST", "/v2/sandboxes", miss, nil, 404); got["error_code"] != "image_not_found" {
		t.Fatalf("registry miss returned local miss: %v", got)
	}
}

func TestServerOCIResolutionPolicyAndClose(t *testing.T) {
	idle := make(chan net.Conn, 16)
	closed := make(chan net.Conn, 16)
	registry := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch filepath.Base(r.URL.Path) {
		case "missing":
			w.WriteHeader(404)
		case "unauthorized":
			w.WriteHeader(401)
		case "denied":
			w.WriteHeader(403)
		case "unsupported":
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			_, _ = w.Write([]byte(`{"schemaVersion":2,"manifests":[]}`))
		default:
			http.Error(w, "private upstream details", http.StatusBadGateway)
		}
	}))
	registry.Config.ConnState = func(c net.Conn, state http.ConnState) {
		switch state {
		case http.StateIdle:
			idle <- c
		case http.StateClosed:
			closed <- c
		}
	}
	registry.StartTLS()
	t.Cleanup(registry.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: registry.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	configure := func(cfg *Config) {
		cfg.TemplateBuild = &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}, WorkDir: t.TempDir(), Store: templatebuild.StoreConfig{LocalDir: t.TempDir()}, OCI: &templatebuild.OCIRegistryConfig{CAFile: ca, AllowedCIDRs: []string{"127.0.0.1/32"}}}
	}
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, configure)
	if f.app.ownedOCIClient == nil {
		t.Fatal("enabled builds did not provision the controller registry client")
	}
	for _, tc := range []struct {
		tag    string
		status int
	}{{"unauthorized", 503}, {"denied", 503}, {"badgateway", 503}, {"unsupported", 400}, {"missing", 404}} {
		image := strings.TrimPrefix(registry.URL, "https://") + "/team/app:" + tc.tag
		got := f.request(f.public, "POST", "/v3/templates/pull", fmt.Sprintf(`{"image":%q}`, image), nil, tc.status)
		if tc.status == 404 && got["error_code"] != "image_not_found" || strings.Contains(fmt.Sprint(got), "private upstream details") {
			t.Fatalf("%s: %v", tc.tag, got)
		}
	}
	var lastIdle net.Conn
	for range 5 {
		select {
		case lastIdle = <-idle:
		case <-time.After(2 * time.Second):
			t.Fatal("expected registry responses to return connections to idle")
		}
	}
	if err := f.app.Close(); err != nil {
		t.Fatal(err)
	}
	for {
		select {
		case c := <-closed:
			if c == lastIdle {
				return
			}
		case <-time.After(2 * time.Second):
			t.Fatal("server did not close its registry client")
		}
	}
}

func TestServerPreservesInjectedResolver(t *testing.T) {
	resolver := new(countingImageResolver)
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(cfg *Config) {
		cfg.TemplateBuild = &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}, WorkDir: t.TempDir(), Store: templatebuild.StoreConfig{LocalDir: t.TempDir()}, OCI: &templatebuild.OCIRegistryConfig{CAFile: filepath.Join(t.TempDir(), "absent")}}
		cfg.OCIImageResolver = resolver
	})
	if f.app.ownedOCIClient != nil || f.app.cfg.OCIImageResolver != resolver {
		t.Fatal("replaced an injected resolver")
	}
}

func TestOCIRejectsForeignArchitectureAndApplicationBuilds(t *testing.T) {
	resolver := new(countingImageResolver)
	s := sandboxGateway{cfg: Config{OCIImageResolver: resolver}}
	for _, digest := range []string{"", "sha256:" + strings.Repeat("d", 64)} {
		_, err := s.pullImage(t.Context(), nil, ociLookup{image: "app", key: templatebuild.OCITemplateKey{ManifestDigest: digest, Arch: "arm64"}})
		if !errors.Is(err, templatebuild.ErrInvalidSpec) || resolver.calls.Load() != 0 {
			t.Fatalf("unsupported builder contacted registry or accepted image: %v", err)
		}
	}
	key := templatebuild.OCITemplateKey{ManifestDigest: "sha256:" + strings.Repeat("1", 64), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 1024}
	spec := templatebuild.BuildSpec{TemplateID: "app", Alias: "app", BaseImage: "app@" + key.ManifestDigest, CPUCount: 1, MemoryMB: 128, DiskSizeMB: 1024}
	if c := newCachedTemplate(templatebuild.BuildRecord{Spec: spec}); !c.matchesOCI("app", key) {
		t.Fatal("plain pinned image was not reusable")
	}
	for _, tc := range []struct {
		name   string
		change func(*templatebuild.BuildSpec)
	}{
		{"preset", func(s *templatebuild.BuildSpec) { s.Preset = "base" }},
		{"dockerfile", func(s *templatebuild.BuildSpec) { s.Dockerfile = "FROM scratch" }},
		{"build args", func(s *templatebuild.BuildSpec) { s.BuildArgs = map[string]string{"A": "value"} }},
		{"scrubbed build args", func(s *templatebuild.BuildSpec) { s.HasBuildArgs = true }},
		{"omitted dockerfile", func(s *templatebuild.BuildSpec) { s.HasDockerfile = true }},
		{"s3fs", func(s *templatebuild.BuildSpec) { s.WithS3FS = true }},
		{"start command", func(s *templatebuild.BuildSpec) { s.StartCmd = "start" }},
		{"ready command", func(s *templatebuild.BuildSpec) { s.ReadyCmd = "ready" }},
		{"invalid digest", func(s *templatebuild.BuildSpec) { s.BaseImage = "app@sha256:short" }},
		{"unpinned image", func(s *templatebuild.BuildSpec) { s.BaseImage = "app:latest" }},
		{"different alias", func(s *templatebuild.BuildSpec) { s.Alias = "other" }},
		{"different geometry", func(s *templatebuild.BuildSpec) { s.MemoryMB++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := spec
			tc.change(&changed)
			if newCachedTemplate(templatebuild.BuildRecord{Spec: changed}).matchesOCI("app", key) {
				t.Fatal("incompatible build was reusable")
			}
		})
	}
}
