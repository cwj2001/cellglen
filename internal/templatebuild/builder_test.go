package templatebuild

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/oci"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

type buildVMInventory struct {
	entries []firecracker.ListEntry
	listErr error
	kill    func(string, int) error
}

func (d buildVMInventory) ListEntries(context.Context) ([]firecracker.ListEntry, error) {
	return d.entries, d.listErr
}

func (d buildVMInventory) KillSlot(_ context.Context, id string, slot int) error {
	return d.kill(id, slot)
}

func TestFirecrackerBuilderReapsOnlyUnleasedBuildSlots(t *testing.T) {
	home := t.TempDir()
	lease, err := firecracker.ReserveBuildSlot(home, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	entries := []firecracker.ListEntry{
		{ID: "template-builder-below", Slot: 2, Alive: true},
		{ID: "template-builder-orphan", Slot: 3, Alive: true},
		{ID: "template-builder-live", Slot: 4, Alive: true},
		{ID: "template-builder-not-a-builder", Slot: 5, Alive: true},
		{ID: "sandbox", Slot: 6, Alive: true},
		{ID: "template-builder-stopped", Slot: 7},
		{ID: "template-builder-above", Slot: 8, Alive: true},
	}
	for _, entry := range entries {
		if err := os.MkdirAll(filepath.Join(home, "snapshots", entry.ID), 0700); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	// The stopped VM has no leaf (legacy placement or cleanup already ran).
	for _, id := range []string{"template-builder-orphan", "template-builder-live"} {
		if err := os.Mkdir(filepath.Join(root, id), 0700); err != nil {
			t.Fatal(err)
		}
	}
	var killed []firecracker.ListEntry
	driver := buildVMInventory{entries: entries, kill: func(id string, slot int) error {
		if _, err := os.Stat(filepath.Join(root, id)); slot == 3 && err != nil {
			t.Fatalf("leaf retired before kill: %v", err)
		}
		if acquired, err := firecracker.TryNetworkSlot(lease, slot); err != nil || acquired {
			t.Fatalf("slot %d not held during kill: acquired=%v err=%v", slot, acquired, err)
		}
		killed = append(killed, firecracker.ListEntry{ID: id, Slot: slot})
		return nil
	}}
	cfg := FirecrackerBuildConfig{SlotMin: 3, SlotMax: 7}
	b, err := newFirecrackerBuilderInJail(cfg, firecracker.JailConfig{Home: home, Slots: 8, CgroupRoot: root}, driver)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "template-builder-orphan")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan cgroup remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "template-builder-live")); err != nil {
		t.Fatalf("live builder lost its cgroup: %v", err)
	}
	want := []firecracker.ListEntry{{ID: "template-builder-orphan", Slot: 3}, {ID: "template-builder-stopped", Slot: 7}}
	if !slices.Equal(killed, want) {
		t.Fatalf("reaped %v, want %v", killed, want)
	}
	for _, entry := range entries {
		_, err := os.Stat(filepath.Join(home, "snapshots", entry.ID))
		if entry.Slot == 3 || entry.Slot == 7 {
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("orphan capture %s: %v", entry.ID, err)
			}
			reused, err := firecracker.ReserveBuildSlot(home, entry.Slot)
			if err != nil {
				t.Fatal(err)
			}
			reused.Close()
		} else if err != nil {
			t.Fatalf("unrelated capture %s: %v", entry.ID, err)
		}
	}
	if len(b.slots) != 5 {
		t.Fatalf("available build slots after cleanup: %d", len(b.slots))
	}
}

func TestFirecrackerBuilderRecoveryFailureReturnsNoSlots(t *testing.T) {
	for _, stage := range []string{"list", "lease", "kill", "status", "net-down", "cgroup", "snapshot"} {
		t.Run(stage, func(t *testing.T) {
			home := t.TempDir()
			entry := firecracker.ListEntry{ID: "template-builder-orphan", Slot: 3, Alive: true}
			capture := filepath.Join(home, "snapshots", entry.ID)
			root := t.TempDir()
			leaf := filepath.Join(root, entry.ID)
			if err := os.Mkdir(leaf, 0700); err != nil {
				t.Fatal(err)
			}
			if stage == "cgroup" {
				if err := os.Mkdir(filepath.Join(leaf, "busy"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if stage == "snapshot" {
				if err := os.Symlink("snapshots", filepath.Dir(capture)); err != nil {
					t.Fatal(err)
				}
			} else if err := os.MkdirAll(capture, 0700); err != nil {
				t.Fatal(err)
			}
			if stage == "lease" {
				if err := os.Mkdir(filepath.Join(home, "networks.lock"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv(firecracker.HelperDaemonSocketEnv, "off")
			t.Setenv("PATH", home)
			t.Setenv("FAIL", stage)
			if err := os.WriteFile(filepath.Join(home, "sudo"), []byte(`#!/bin/sh
case "$3" in
status) if [ "$FAIL" = status ]; then echo '{"slot":4}'; else echo '{"slot":3}'; fi ;;
net-down) [ "$FAIL" != net-down ] ;;
*) exit 1 ;;
esac
`), 0700); err != nil {
				t.Fatal(err)
			}
			failure := errors.New("driver failed")
			driver := buildVMInventory{entries: []firecracker.ListEntry{entry}, kill: func(string, int) error {
				switch stage {
				case "list", "lease":
					t.Fatal("kill without inventory and exclusive lease")
				case "kill":
					return failure
				}
				return nil
			}}
			if stage == "list" {
				driver.listErr = failure
			}
			cfg := FirecrackerBuildConfig{Helper: "/helper", SlotMin: 2, SlotMax: 3}
			b, err := newFirecrackerBuilderInJail(cfg, firecracker.JailConfig{Home: home, Slots: 3, CgroupRoot: root}, driver)
			if b != nil || err == nil {
				t.Fatalf("startup returned builder=%v, err=%v", b, err)
			}
			if (stage == "list" || stage == "kill") && !errors.Is(err, failure) {
				t.Fatalf("lost driver error: %v", err)
			}
			if _, err := os.Stat(leaf); stage != "snapshot" && err != nil {
				t.Fatalf("removed cgroup after %s failure: %v", stage, err)
			}
			if _, err := os.Stat(capture); stage != "snapshot" && err != nil {
				t.Fatalf("removed capture after %s failure: %v", stage, err)
			}
			if stage != "lease" {
				reused, err := firecracker.ReserveBuildSlot(home, entry.Slot)
				if err != nil {
					t.Fatal(err)
				}
				reused.Close()
			}
		})
	}
}

func TestFirecrackerBuilderPinsSharedBase(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	cfg := FirecrackerBuildConfig{
		SlotMin: 1, SlotMax: 1, BaseStoreDir: filepath.Join(dir, "bases"),
		BaseImageDiskPath: filepath.Join(dir, "source.ext4"),
	}
	content := strings.Repeat("base", 128)
	digest := fixtureBundleDigest([]byte(content))
	if err := os.WriteFile(cfg.BaseImageDiskPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	b, err := newFirecrackerBuilderInJail(cfg, firecracker.JailConfig{Home: dir, Slots: 1}, buildVMInventory{})
	if err != nil {
		t.Fatal(err)
	}
	gc := func(want ...string) {
		t.Helper()
		if removed, err := b.baseStore.GCUnreferencedBases(ctx); err != nil || !slices.Equal(removed, want) {
			t.Fatalf("GC removed %v, want %v: %v", removed, want, err)
		}
	}
	holder := buildBaseHolder("app", "build-1")
	build := func(manifestDigest string, buildErr error) error {
		_, err := b.withBaseImage(ctx, holder, func(path string) (BuildArtifact, error) {
			gc()
			if filepath.Dir(path) != cfg.BaseStoreDir {
				t.Fatalf("build received non-store path %q", path)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != content {
				t.Fatalf("unexpected shared base contents: %q, %v", data, err)
			}
			return BuildArtifact{Dir: dir, Manifest: fctemplate.Manifest{BaseImageSHA256: manifestDigest}}, buildErr
		})
		return err
	}
	if err := build("", context.Canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("lost build failure: %v", err)
	}
	gc(digest)
	if err := build(strings.Repeat("0", 64), nil); err == nil {
		t.Fatal("accepted a different base image digest")
	}
	gc(digest)
	if err := build(digest, nil); err != nil {
		t.Fatal(err)
	}
	gc()
	if err := b.baseStore.clearPins(map[string]struct{}{templateBuildPinPrefix + holder: {}}); err != nil {
		t.Fatal(err)
	}
	gc(digest)
}

func TestBrowserBuildRecipeFromOnlineSpec(t *testing.T) {
	spec, err := ValidateSpec(BuildSpec{
		TemplateID: "web", Preset: "browser", CPUCount: 3, MemoryMB: 2048, DiskSizeMB: 3072,
		ShmMiB: 512, ChromiumFlags: []string{"--headless=new", "--window-size=1280,720"},
		StartCmd: "/app", ReadyCmd: "/health",
	}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	o, err := buildOptions(BuildRequest{Spec: spec}, FirecrackerBuildConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := fctemplate.ValidateBuildOptions(o); err != nil {
		t.Fatal(err)
	}
	if o.Browser == nil || o.VCPUs != 3 || o.Memory != 2048 || o.DiskMiB != 3072 ||
		o.StartCmd != "/app" || o.ReadyCmd != "/health" {
		t.Fatalf("browser profile or application command lost: %+v", o)
	}
	recipe, err := fctemplate.BrowserPresetDockerfile(*o.Browser)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"FROM debian:bookworm-slim\n", "chromium chromium-sandbox", "CELLGLEN_SHM_MIB=512",
		`CELLGLEN_CHROMIUM_FLAGS="--headless=new --window-size=1280,720"`,
	} {
		if !strings.Contains(recipe, want) {
			t.Errorf("online browser recipe missing %q:\n%s", want, recipe)
		}
	}
}

func TestOnlineStockPresetBuildOptions(t *testing.T) {
	spec, err := ValidateSpec(BuildSpec{TemplateID: "notebook", Preset: "code-interpreter", WithS3FS: true}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	o, err := buildOptions(BuildRequest{Spec: spec}, FirecrackerBuildConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.Browser != nil || o.DockerfileContent != "" || o.BaseImage != "python:3.12-slim" ||
		!o.WithCodeInterpreter || !o.WithS3FS || o.VCPUs != 1 || o.Memory != 1024 || o.DiskMiB != 2048 {
		t.Fatalf("stock recipe options = %+v", o)
	}
}

func TestInterpreterOnlineReadinessAndOverrides(t *testing.T) {
	for _, tc := range []struct{ start, ready, wantProbe string }{
		{"", "", ""},
		{"exec /custom-app", "", ":"},
		{"exec /custom-app", "test -f /ready", "test -f /ready"},
	} {
		spec := BuildSpec{TemplateID: "notebook", Preset: "code-interpreter", DiskSizeMB: 1, StartCmd: tc.start, ReadyCmd: tc.ready}
		spec, err := ValidateSpec(spec, Config{})
		if err != nil {
			t.Fatal(err)
		}
		artifact, err := (FakeBuilder{}).Build(t.Context(), BuildRequest{Spec: spec, OutDir: t.TempDir()}, nil)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(artifact.Dir, "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		var app imagespec.Manifest
		if err := json.Unmarshal(data, &app); err != nil {
			t.Fatal(err)
		}
		p := app.Launch
		if p == nil || p.Mode != imagespec.ApplicationMode || p.User != "user" || p.Readiness == nil || p.Readiness.TimeoutSeconds != 30 {
			t.Fatalf("invalid launch plan: %+v", p)
		}
		start := "/usr/local/bin/cellglen-code-interpreter"
		if tc.start != "" {
			start = tc.start
			if r := p.Readiness; r.Kind != "command" || r.Port != 0 || r.Path != "" ||
				!slices.Equal(r.Command, []string{"/bin/sh", "-c", tc.wantProbe}) {
				t.Fatalf("custom launch readiness: %+v, want command %q", r, tc.wantProbe)
			}
		} else if r := p.Readiness; r.Kind != "http" || r.Port != 49999 || r.Path != "/health" || len(r.Command) != 0 {
			t.Fatalf("invalid HTTP readiness: %+v", r)
		}
		if !slices.Equal(p.Command, []string{"/bin/sh", "-c", start}) {
			t.Fatalf("startup command: %q, expected %q", p.Command, start)
		}
	}
	if _, err := ValidateSpec(BuildSpec{TemplateID: "notebook", Preset: "code-interpreter"}, Config{
		Firecracker: &FirecrackerBuildConfig{Vsock: true},
	}); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("vsock builder accepted the interpreter preset: %v", err)
	}
}

func TestFirecrackerOCIRecipeSelection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cfg    FirecrackerBuildConfig
		change func(*BuildSpec)
		native bool
		useOCI bool
	}{
		{name: "automatic pure image", native: true, useOCI: true},
		{name: "explicit pure image", cfg: FirecrackerBuildConfig{ContainerRuntime: "oci"}, native: true, useOCI: true},
		{name: "shared read-only image drive", cfg: FirecrackerBuildConfig{BaseImageDiskPath: "/base.ext4"}, native: true, useOCI: true},
		{name: "explicit docker", cfg: FirecrackerBuildConfig{ContainerRuntime: "docker"}},
		{name: "explicit podman", cfg: FirecrackerBuildConfig{ContainerRuntime: "podman"}},
		{name: "explicit buildah", cfg: FirecrackerBuildConfig{ContainerRuntime: "buildah"}},
		{name: "Dockerfile", native: true, change: func(s *BuildSpec) { s.Dockerfile = "FROM alpine\n" }},
		{name: "Dockerfile only", native: true, change: func(s *BuildSpec) { s.BaseImage, s.Dockerfile = "", "FROM alpine\n" }},
		{name: "build args", native: true, change: func(s *BuildSpec) { s.BuildArgs = map[string]string{"LANG": "C"} }},
		{name: "s3fs", native: true, change: func(s *BuildSpec) { s.WithS3FS = true }},
		{name: "start command", native: true, change: func(s *BuildSpec) { s.StartCmd = "/app" }},
		{name: "ready command", native: true, change: func(s *BuildSpec) { s.ReadyCmd = "/ready" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.SlotMin, cfg.SlotMax = 1, 1
			if cfg.OCINative() != tc.native {
				t.Fatalf("configured OCI capability = %t, want %t", cfg.OCINative(), tc.native)
			}
			if !tc.native {
				// Unused registry settings must not read any registry files.
				cfg.OCI = &OCIRegistryConfig{CredentialsFile: filepath.Join(t.TempDir(), "missing")}
			}
			builder, err := newFirecrackerBuilderInJail(cfg, firecracker.JailConfig{Slots: 1}, buildVMInventory{})
			if err != nil {
				t.Fatal(err)
			}
			defer builder.Close()
			spec := BuildSpec{BaseImage: "alpine:3.23"}
			if tc.change != nil {
				tc.change(&spec)
			}
			o, err := buildOptions(BuildRequest{Spec: spec}, builder.config, builder.ociClient)
			if err != nil || o.UseOCI != tc.useOCI || (o.OCIClient != nil) != tc.useOCI {
				t.Fatalf("native recipe and client = (%t, %t), err = %v; want %t", o.UseOCI, o.OCIClient != nil, err, tc.useOCI)
			}
		})
	}
}

func TestFirecrackerOCIDoesNotInheritPresetImages(t *testing.T) {
	cfg := FirecrackerBuildConfig{SlotMin: 1, SlotMax: 1}
	builder, err := newFirecrackerBuilderInJail(cfg, firecracker.JailConfig{Slots: 1}, buildVMInventory{})
	if err != nil {
		t.Fatal(err)
	}
	defer builder.Close()
	for preset, image := range map[string]string{"base": "alpine:3.23", "python": "python:3.12-alpine", "node": "node:22-alpine"} {
		t.Run(preset, func(t *testing.T) {
			req := BuildRequest{Spec: BuildSpec{TemplateID: preset, Preset: preset}}
			o, err := buildOptions(req, cfg, builder.ociClient)
			if err != nil || o.UseOCI || o.OCIClient != nil || o.BaseImage != image {
				t.Fatalf("preset %q no longer uses the legacy %q recipe: %+v, %v", preset, image, o, err)
			}
			explicit := cfg
			explicit.ContainerRuntime = "oci"
			_, err = ValidateSpec(req.Spec, Config{Firecracker: &explicit})
			if !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("explicit OCI accepted preset %q: %v", preset, err)
			}
		})
	}
}

func TestFirecrackerBuilderCloseClosesIdleRegistryConnection(t *testing.T) {
	cfg, image, idle, closed := builderOCIRegistry(t)
	builder, err := newFirecrackerBuilderInJail(FirecrackerBuildConfig{SlotMin: 1, SlotMax: 1, OCI: cfg}, firecracker.JailConfig{Slots: 1}, buildVMInventory{})
	if err != nil {
		t.Fatal(err)
	}
	defer builder.Close()
	makeBuilderRegistryConnectionIdle(t, builder, image, idle)
	if err := builder.Close(); err != nil {
		t.Fatal(err)
	}
	awaitBuilderSignal(t, closed, "registry connection close")
}

func builderOCIRegistry(t *testing.T) (cfg *OCIRegistryConfig, image string, idle, closed <-chan struct{}) {
	t.Helper()
	idleSignal, closedSignal := make(chan struct{}, 1), make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		var signal chan struct{}
		switch state {
		case http.StateIdle:
			signal = idleSignal
		case http.StateClosed:
			signal = closedSignal
		}
		select {
		case signal <- struct{}{}:
		default:
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	caFile := filepath.Join(t.TempDir(), "registry.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return &OCIRegistryConfig{CAFile: caFile, AllowPrivateNetworks: true}, strings.TrimPrefix(srv.URL, "https://") + "/alpine:latest", idleSignal, closedSignal
}

func makeBuilderRegistryConnectionIdle(t *testing.T, b *FirecrackerBuilder, image string, idle <-chan struct{}) {
	t.Helper()
	o, err := buildOptions(BuildRequest{Spec: BuildSpec{BaseImage: image}}, b.config, b.ociClient)
	if err != nil || !o.UseOCI || o.OCIClient == nil {
		t.Fatalf("test image cannot use native builder OCI: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := o.OCIClient.Resolve(ctx, image); !errors.Is(err, oci.ErrNotFound) {
		t.Fatalf("builder registry response = %v, want not found", err)
	}
	awaitBuilderSignal(t, idle, "registry connection idle")
}

func awaitBuilderSignal(t *testing.T, signal <-chan struct{}, name string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", name)
	}
}

func TestFakeBuilderDeterministicArtifactsAndLaunchManifest(t *testing.T) {
	builder := FakeBuilder{
		FirecrackerSHA256: strings.Repeat("a", 64),
		KernelSHA256:      strings.Repeat("b", 64),
		EnvdSHA256:        strings.Repeat("c", 64),
	}
	req := BuildRequest{Spec: BuildSpec{
		TemplateID: "app", BaseImage: "alpine", CPUCount: 2, MemoryMB: 256, DiskSizeMB: 3,
		StartCmd: "exec ./serve", ReadyCmd: "./ready",
	}}
	var identity string
	for _, id := range []string{"first", "second"} {
		req.BuildID, req.OutDir = id, filepath.Join(t.TempDir(), "out")
		artifact, err := builder.Build(t.Context(), req, nil)
		if err != nil {
			t.Fatal(err)
		}
		manifest, err := fctemplate.Read(artifact.Dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := manifest.ValidateArtifacts(artifact.Dir); err != nil {
			t.Fatal(err)
		}
		if manifest.VCPUs != 2 || manifest.MemMiB != 256 || manifest.RootfsBytes != 3<<20 ||
			manifest.FirecrackerSHA256 != builder.FirecrackerSHA256 || manifest.KernelSHA256 != builder.KernelSHA256 || manifest.EnvdSHA256 != builder.EnvdSHA256 {
			t.Fatalf("built manifest = %+v", manifest)
		}
		got, err := manifest.Identity()
		if err != nil {
			t.Fatal(err)
		}
		if identity != "" && got != identity {
			t.Fatalf("identical build geometry produced different identities: %s and %s", identity, got)
		}
		identity = got
		data, err := os.ReadFile(filepath.Join(artifact.Dir, "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		var app imagespec.Manifest
		if err := json.Unmarshal(data, &app); err != nil {
			t.Fatal(err)
		}
		if app.Version != 2 || app.Launch == nil || app.Launch.Mode != imagespec.ApplicationMode ||
			!slices.Equal(app.Launch.Command, []string{"/bin/sh", "-c", "exec ./serve"}) ||
			app.Launch.Readiness == nil || app.Launch.Readiness.Kind != "command" ||
			!slices.Equal(app.Launch.Readiness.Command, []string{"/bin/sh", "-c", "./ready"}) {
			t.Fatalf("invalid application manifest: %+v", app.Launch)
		}
	}
}
