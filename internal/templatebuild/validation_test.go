package templatebuild

import (
	"errors"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
)

func TestBuildSpecValidation(t *testing.T) {
	snapshotID, err := core.ExecutionIDForOperation("abcdefg", true, "test")
	if err != nil {
		t.Fatal(err)
	}
	base := BuildSpec{TemplateID: "py-3_12", BaseImage: "registry.example:5000/python:3.12-slim", BuildArgs: map[string]string{"FLAG": "a value; not a shell"}}
	got, err := ValidateSpec(base, Config{})
	if err != nil || got.CPUCount != 1 || got.MemoryMB != 512 || got.DiskSizeMB != 1024 || got.Alias != base.TemplateID {
		t.Fatalf("defaulted specification = %+v, %v", got, err)
	}
	digestID := "tpl-" + strings.Repeat("a", 64)
	if spec, err := ValidateSpec(BuildSpec{TemplateID: digestID, BaseImage: "alpine"}, Config{}); err != nil || spec.Alias != digestID || ValidBuildID(digestID) {
		t.Fatalf("digest key must be a template ID and alias, but not a build ID: %v", err)
	}
	for _, bad := range []string{"", "-flag", "a..b", "a.b", "a/b", "../escape", snapshotID, strings.Repeat("a", 65), "tpl-" + strings.Repeat("A", 64), digestID + "a"} {
		for _, spec := range []BuildSpec{{TemplateID: bad, BaseImage: "alpine"}, {TemplateID: "tpl", Alias: bad, BaseImage: "alpine"}} {
			if spec.TemplateID == "tpl" && bad == "" {
				continue
			}
			if _, err := ValidateSpec(spec, Config{}); !errors.Is(err, ErrInvalidSpec) {
				t.Errorf("accepted ID/alias %q: %v", bad, err)
			}
		}
	}
	for _, img := range []string{"", "--build-arg", "bad image", "a;true", "a..b", "bad\x00image"} {
		spec := base
		spec.BaseImage = img
		if _, err := ValidateSpec(spec, Config{}); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("accepted image %q: %v", img, err)
		}
	}
	for _, bad := range []BuildSpec{
		{CPUCount: -1}, {CPUCount: 9}, {MemoryMB: 127}, {MemoryMB: 16385}, {DiskSizeMB: -1}, {DiskSizeMB: 16385},
		{ReadyCmd: "check"}, {StartCmd: "bad\x00cmd"}, {StartCmd: strings.Repeat("x", 2049)}, {StartCmd: "app", ReadyCmd: "\x00"},
		{BuildArgs: map[string]string{"1bad": "val"}}, {BuildArgs: map[string]string{"ARG": "\r\n"}}, {BuildArgs: map[string]string{"OK": "\x00"}},
		{BuildArgs: map[string]string{"OK": strings.Repeat("a", 1025)}}, {Tags: []string{"../escape"}}, {Tags: []string{""}},
	} {
		bad.TemplateID, bad.BaseImage = base.TemplateID, base.BaseImage
		if _, err := ValidateSpec(bad, Config{}); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("accepted bad spec %+v: %v", bad, err)
		}
	}
	c := Config{DefaultCPUCount: 2, MaxCPUCount: 2, DefaultDiskSizeMB: 1, MaxDiskSizeMB: 1, DefaultMemoryMB: 128, MaxMemoryMB: 128}
	got, err = ValidateSpec(base, c)
	if err != nil || got.CPUCount != 2 || got.DiskSizeMB != 1 || got.MemoryMB != 128 {
		t.Fatalf("custom profile = %+v, %v", got, err)
	}
	base.CPUCount = 3
	if _, err := ValidateSpec(base, c); !errors.Is(err, ErrInvalidSpec) {
		t.Errorf("ignored controller CPU limit: %v", err)
	}
}

func TestValidateBrowserBuildSpec(t *testing.T) {
	base := BuildSpec{TemplateID: "browser-workload", Preset: "browser"}
	cfg := Config{DefaultCPUCount: 4, DefaultMemoryMB: 768, DefaultDiskSizeMB: 512}
	got, err := ValidateSpec(base, cfg)
	if err != nil || got.CPUCount != 2 || got.MemoryMB != 4096 || got.DiskSizeMB != 4096 ||
		got.ShmMiB != 1024 || got.Preset != "browser" || got.Alias != base.TemplateID ||
		got.BaseImage != "" || got.Dockerfile != "" {
		t.Fatalf("browser defaults = %+v, %v", got, err)
	}

	override := base
	override.CPUCount, override.MemoryMB, override.DiskSizeMB, override.ShmMiB = 3, 2048, 3072, 512
	override.ChromiumFlags = []string{"--headless=new", "--lang=en-GB"}
	got, err = ValidateSpec(override, cfg)
	if err != nil || got.CPUCount != 3 || got.MemoryMB != 2048 || got.DiskSizeMB != 3072 || got.ShmMiB != 512 {
		t.Fatalf("browser overrides = %+v, %v", got, err)
	}
	for _, tc := range []struct {
		name   string
		change func(*BuildSpec)
	}{
		{"unknown preset", func(s *BuildSpec) { s.Preset = "not-a-preset" }},
		{"image", func(s *BuildSpec) { s.BaseImage = "debian:bookworm-slim" }},
		{"Dockerfile", func(s *BuildSpec) { s.Dockerfile = "FROM debian:bookworm-slim" }},
		{"build args", func(s *BuildSpec) { s.BuildArgs = map[string]string{"BASE_IMAGE": "alpine"} }},
		{"s3fs", func(s *BuildSpec) { s.WithS3FS = true }},
		{"low CPU", func(s *BuildSpec) { s.CPUCount = 1 }},
		{"low RAM", func(s *BuildSpec) { s.MemoryMB = 2047 }},
		{"low disk", func(s *BuildSpec) { s.DiskSizeMB = 2047 }},
		{"low shm", func(s *BuildSpec) { s.ShmMiB = 255 }},
		{"high shm", func(s *BuildSpec) { s.MemoryMB, s.ShmMiB = 2048, 1025 }},
		{"unsafe flags", func(s *BuildSpec) { s.ChromiumFlags = []string{"--ignore-certificate-errors"} }},
		{"no preset", func(s *BuildSpec) { s.Preset, s.BaseImage, s.ShmMiB = "", "alpine", 512 }},
		{"non-browser flags", func(s *BuildSpec) { s.Preset, s.ChromiumFlags = "base", []string{"--headless"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := base
			tc.change(&spec)
			if _, err := ValidateSpec(spec, cfg); !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("accepted build spec %+v: %v", spec, err)
			}
		})
	}
	for _, limits := range []Config{{MaxCPUCount: 1}, {MaxMemoryMB: 4095}, {MaxDiskSizeMB: 4095}} {
		if _, err := ValidateSpec(base, limits); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("browser defaults exceeded configured limits %+v: %v", limits, err)
		}
	}
}

func TestOnlineDockerfileValidation(t *testing.T) {
	for _, recipe := range []string{
		"# FROM ignored\nfRoM alpine:3.20\nRUN echo test\n",
		"FROM --platform=linux/amd64 golang AS build\nFROM alpine\nCOPY --from=build /go/app /bin/app",
		"FROM alpine\nCOPY --chown=0:0 [\"file name\",\"/root/file\"]\nADD ./a ./b /app/",
		"FROM alpine\nRUN --mount=type=cache,target=/tmp apk update",
	} {
		if _, err := ValidateSpec(BuildSpec{TemplateID: "app", Dockerfile: recipe}, Config{}); err != nil {
			t.Errorf("rejected valid Dockerfile %q: %v", recipe, err)
		}
	}
	for _, recipe := range []string{
		"# FROM alpine", "RUN echo FROM alpine", "FROM", "FROM -flag", "FROM x;y", "FROM alpine other", "FROM alpine\x00", "FROM alpine\n" + strings.Repeat(" ", 65536),
		"FROM alpine\nCOPY ../host /app", "FROM alpine\nCOPY --chown=0:0 ok /etc/passwd /app/", "FROM alpine\nADD a/../b /app",
		`FROM alpine
COPY ["\u002e\u002e/host", "/app"]`, "FROM alpine\nCOPY \"/root/file\" /app", "FROM alpine\nCOPY --from= /host /app",
		"FROM alpine\nRUN --mount=type=bind,target=/src echo test", "FROM alpine\nRUN --mount=type=secret,id=x echo test", "FROM alpine\nRUN --mount=type=ssh git clone git://example",
		"FROM alpine\nRUN --mount=target=/app,type=bind true", "FROM alpine\nRUN --mount=target=/app true", "FROM alpine\nONBUILD ADD ../x /x",
		"FROM alpine\nCO\\\nPY ../x /x", "FROM alpine\nRUN --mou\\\nnt=type=ssh true", "FROM alpine\nCOPY foo \\\n  # hidden\n  ../x /app/",
	} {
		if _, err := ValidateSpec(BuildSpec{TemplateID: "app", Dockerfile: recipe}, Config{}); !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("accepted unsafe Dockerfile %.100q: %v", recipe, err)
		}
	}
	if _, err := ValidateSpec(BuildSpec{TemplateID: "app", Dockerfile: "FROM alpine"}, Config{MaxDockerfileBytes: 10}); !errors.Is(err, ErrInvalidSpec) {
		t.Error("ignored Dockerfile byte limit")
	}
}

func TestFirecrackerBaseImageConfig(t *testing.T) {
	fc := FirecrackerBuildConfig{Helper: "/helper", Envd: "/envd", Source: "/recipe"}
	cfg := Config{Enabled: true, Backend: "firecracker", Firecracker: &fc, WorkDir: "/work", Store: StoreConfig{LocalDir: "/bundles"}}
	for _, tc := range []struct {
		disk, store, rootfs string
		valid               bool
	}{
		{"", "", "", true},
		{"", "/bases", "", true},
		{"/image.ext4", "/bases", "", true},
		{"/image.ext4", "", "", false},
		{"image.ext4", "/bases", "", false},
		{"/tmp/../image.ext4", "/bases", "", false},
		{"/image.ext4", "bases", "", false},
		{"", "/tmp/../bases", "", false},
		{"/image.ext4", "/bases", "/rootfs", true},
		{"", "/bases", "/rootfs", false},
		{"/image.ext4", "/bases", "rootfs", false},
		{"/image.ext4", "/bases", "/", false},
		{"/image.ext4", "/bases", "/tmp/../rootfs", false},
		{"/image.ext4", "/bases", "/rootfs\x00", false},
	} {
		fc.BaseImageDiskPath, fc.BaseStoreDir, fc.BaseRootfsDir = tc.disk, tc.store, tc.rootfs
		got, err := NormalizeConfigFields(cfg)
		if (err == nil) != tc.valid {
			t.Errorf("disk %q, store %q, rootfs %q: %v", tc.disk, tc.store, tc.rootfs, err)
		} else if tc.valid && (got.Firecracker.BaseImageDiskPath != tc.disk || got.Firecracker.BaseStoreDir != tc.store || got.Firecracker.BaseRootfsDir != tc.rootfs) {
			t.Errorf("normalization changed base paths: %+v", got.Firecracker)
		}
	}
}

func TestBuildConfigurationBounds(t *testing.T) {
	base := Config{Enabled: true, Backend: "fake", WorkDir: "/work", Store: StoreConfig{LocalDir: "/bundles"}}
	cfg, err := NormalizeConfigFields(base)
	if err != nil || !*cfg.AutoSyncNodes || cfg.MaxConcurrentBuilds != 2 || cfg.BuildTimeoutSeconds != 900 || cfg.MaxDockerfileBytes != 65536 {
		t.Fatalf("build defaults = %+v, %v", cfg, err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Backend = "" }, func(c *Config) { c.Backend = "firecracker" }, func(c *Config) { c.Backend = "docker" }, func(c *Config) { c.WorkDir = "/" }, func(c *Config) { c.WorkDir = "/tmp/../work" }, func(c *Config) { c.Store.LocalDir = "relative" }, func(c *Config) { c.Store.Prefix = "../templates" },
		func(c *Config) { c.MaxConcurrentBuilds = 17 }, func(c *Config) { c.BuildTimeoutSeconds = 9 }, func(c *Config) { c.BuildTimeoutSeconds = 3601 }, func(c *Config) { c.MaxDockerfileBytes = 262145 }, func(c *Config) { c.MaxCPUCount = 33 }, func(c *Config) { c.DefaultCPUCount = 9 }, func(c *Config) { c.MaxMemoryMB = 1048577 }, func(c *Config) { c.MaxDiskSizeMB = 1048577 },
	} {
		bad := base
		change(&bad)
		if _, err := NormalizeConfigFields(bad); err == nil {
			t.Errorf("accepted invalid config %+v", bad)
		}
	}
	fc := FirecrackerBuildConfig{Helper: "/helper", Envd: "/envd", Source: "/recipe", ContainerRuntime: "buildah"}
	base.Backend, base.Firecracker = "firecracker", &fc
	cfg, err = NormalizeConfigFields(base)
	if err != nil || cfg.Firecracker.SlotMin <= 16 || cfg.Firecracker.SlotMax > 32767 || cfg.Firecracker.SlotMax-cfg.Firecracker.SlotMin+1 < cfg.MaxConcurrentBuilds || fc.SlotMax != 0 {
		t.Fatalf("firecracker defaults: %+v %v", cfg.Firecracker, err)
	}
	jail, err := builderSlots(*cfg.Firecracker, 64)
	if err != nil || jail.SlotMax != 64 || jail.SlotMin <= 60 {
		t.Fatalf("defaults did not fit jail: %+v, %v", jail, err)
	}
	fc.SlotMin, fc.SlotMax = 16, 18
	if _, err := NormalizeConfigFieldsForWorker(base, 16); err == nil {
		t.Fatal("overlap with sandbox slot 16 accepted")
	}
	if _, err := builderSlots(fc, 17); err == nil {
		t.Fatal("explicit slot range extended past the jail")
	}
	if _, err := NormalizeConfigFieldsForWorker(base, 15); err != nil {
		t.Fatal(err)
	}
	fc.SlotMin, fc.SlotMax = 9, 8
	if _, err := NormalizeConfigFields(base); err == nil {
		t.Error("accepted inverted slot range")
	}
}
