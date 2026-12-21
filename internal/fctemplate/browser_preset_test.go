package fctemplate

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBrowserPresetDefaults(t *testing.T) {
	p := DefaultBrowserPreset()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.Name != "browser" || p.DefaultID != "browser" || p.VCPUs != 2 || p.MemoryMiB != 4096 || p.DiskMiB != 4096 || p.ShmMiB != 1024 {
		t.Fatalf("unexpected browser defaults: %+v", p)
	}
	for _, flag := range []string{"--headless=new", "--disable-gpu", "--no-first-run"} {
		if !slices.Contains(p.ChromiumFlags, flag) {
			t.Errorf("missing default flag %s", flag)
		}
	}
	other := DefaultBrowserPreset()
	p.Packages[0] = "bad package"
	p.ChromiumFlags[0] = "--no-sandbox"
	if other.Packages[0] == p.Packages[0] || other.ChromiumFlags[0] == p.ChromiumFlags[0] {
		t.Fatal("default presets share mutable slices")
	}
}

func TestBrowserPresetDockerfile(t *testing.T) {
	minimal := DefaultBrowserPreset()
	minimal.BaseImage = "registry.example.org:5000/debian:12-slim"
	minimal.MemoryMiB, minimal.DiskMiB, minimal.ShmMiB = 2048, 2048, 256
	minimal.Packages = append(minimal.Packages, "g++", "libx11-6")
	minimal.ChromiumFlags = []string{"--window-size=1280,720", "--lang=en-US", "--headless=new"}

	large := DefaultBrowserPreset()
	large.ShmMiB = large.MemoryMiB / 2
	for len(large.Packages) < 512 {
		large.Packages = append(large.Packages, fmt.Sprintf("p%0127d", len(large.Packages)))
	}
	large.ChromiumFlags = slices.Repeat([]string{"--window-size=8192,8192"}, 32)

	for _, tc := range []struct {
		name string
		spec BrowserPresetSpec
	}{
		{"default", DefaultBrowserPreset()},
		{"minimum resources", minimal},
		{"maximum inputs", large},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.spec
			got, err := BrowserPresetDockerfile(p)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) >= 256<<10 || strings.IndexByte(got, 0) >= 0 {
				t.Fatal("invalid inline Dockerfile size or NUL byte")
			}
			if err := ValidateBuildOptions(BuildOptions{BaseImage: p.BaseImage, VCPUs: p.VCPUs, Memory: p.MemoryMiB, DiskMiB: p.DiskMiB, DockerfileContent: got}); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(got, "FROM "+p.BaseImage+"\n") || strings.Count(got, "\nRUN ") != 1 {
				t.Fatal("expected the selected base and one RUN instruction")
			}
			packages := slices.Clone(p.Packages)
			slices.Sort(packages)
			for _, want := range []string{
				"RUN apt-get update && ",
				"apt-get install -y --no-install-recommends " + strings.Join(packages, " ") + " && rm -rf /var/lib/apt/lists/*",
				`ENV CELLGLEN_CHROMIUM_FLAGS="` + strings.Join(p.ChromiumFlags, " ") + `"`,
				fmt.Sprintf("ENV CELLGLEN_SHM_MIB=%d\n", p.ShmMiB),
			} {
				if !strings.Contains(got, want) {
					t.Errorf("missing Dockerfile content: %.100q", want)
				}
			}

			slices.Reverse(p.Packages)
			if len(p.Packages) < 512 {
				p.Packages = append(p.Packages, p.Packages[0])
			}
			before := slices.Clone(p.Packages)
			again, err := BrowserPresetDockerfile(p)
			if err != nil || again != got {
				t.Fatalf("package order or duplicates changed the recipe: %v", err)
			}
			if !slices.Equal(p.Packages, before) {
				t.Error("rendering changed the caller's packages")
			}
		})
	}
}

func TestPrepareBrowserBuildContext(t *testing.T) {
	source := "../../scripts/fc-template"
	stockInit, err := os.ReadFile(filepath.Join(source, "init.sh"))
	if err != nil {
		t.Fatal(err)
	}
	before, after, ok := strings.Cut(string(stockInit), "\n"+browserShmMount+"\n")
	if !ok {
		t.Fatal("stock recipe no longer has the browser mount point")
	}
	p := DefaultBrowserPreset()
	p.VCPUs, p.MemoryMiB, p.DiskMiB, p.ShmMiB = 3, 3072, 2560, 512
	p.ChromiumFlags = []string{"--headless=new", "--window-size=1280,720"}
	work := t.TempDir()
	envd := filepath.Join(t.TempDir(), "envd")
	if err := os.WriteFile(envd, []byte("guest envd"), 0600); err != nil {
		t.Fatal(err)
	}
	o := BuildOptions{
		Source: source, Envd: envd, Browser: &p,
		VCPUs: 3, Memory: 3072, DiskMiB: 2560, StartCmd: "exec /usr/bin/chromium",
	}
	if err := ValidateBuildOptions(o); err != nil {
		t.Fatal(err)
	}
	if err := prepareBuildContext(o, work); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(work, "init.sh"))
	if err != nil {
		t.Fatal(err)
	}
	init := string(data)
	if !strings.HasPrefix(init, before+"\n") || !strings.HasSuffix(init, "\n"+after) ||
		strings.Contains(init, "\n"+browserShmMount+"\n") || strings.Count(init, " tmpfs /dev/shm") != 1 {
		t.Fatalf("browser init did not replace only the stock shm setup:\n%s", init)
	}
	for _, want := range []string{
		"export CELLGLEN_CHROMIUM_FLAGS='--headless=new --window-size=1280,720'",
		"export CELLGLEN_SHM_MIB=512",
		"mode=1777,nosuid,nodev,size=${CELLGLEN_SHM_MIB}m tmpfs /dev/shm",
		`"$CELLGLEN_CHROMIUM_FLAGS" > /etc/chromium.d/zz-cellglen`,
	} {
		if !strings.Contains(init, want) {
			t.Errorf("browser VM init missing %q", want)
		}
	}
	data, err = os.ReadFile(filepath.Join(work, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"FROM debian:bookworm-slim\n", "chromium chromium-sandbox",
		"COPY init.sh /init.sh", "chmod 755 /init.sh /usr/local/bin/envd",
		"COPY platform-application /usr/local/bin/platform-application",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("browser recipe missing %q", want)
		}
	}
}

func TestBrowserBuildOptionsRejectConflictingInputs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*BuildOptions)
	}{
		{"rootfs", func(o *BuildOptions) { o.Rootfs = "/rootfs.ext4" }},
		{"image", func(o *BuildOptions) { o.BaseImage = "debian:bookworm-slim" }},
		{"inline recipe", func(o *BuildOptions) { o.DockerfileContent = "FROM debian:bookworm-slim" }},
		{"build args", func(o *BuildOptions) { o.BuildArgs = map[string]string{"BASE_IMAGE": "alpine"} }},
		{"s3fs", func(o *BuildOptions) { o.WithS3FS = true }},
		{"code interpreter", func(o *BuildOptions) { o.WithCodeInterpreter = true }},
		{"geometry", func(o *BuildOptions) { o.Memory++ }},
		{"unsafe flags", func(o *BuildOptions) { o.Browser.ChromiumFlags = []string{"--no-sandbox"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultBrowserPreset()
			o := BuildOptions{Browser: &p, VCPUs: p.VCPUs, Memory: p.MemoryMiB, DiskMiB: p.DiskMiB}
			tc.mutate(&o)
			if err := ValidateBuildOptions(o); err == nil {
				t.Fatal("accepted conflicting browser build options")
			}
		})
	}
}

func TestPrepareBrowserBuildContextRejectsIncompatibleInit(t *testing.T) {
	source := t.TempDir()
	if err := os.WriteFile(filepath.Join(source, "init.sh"), []byte("#!/bin/bash\nexec envd\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p := DefaultBrowserPreset()
	o := BuildOptions{Browser: &p, Source: source}
	if err := prepareBuildContext(o, t.TempDir()); err == nil || !strings.Contains(err.Error(), "/dev/shm") {
		t.Fatalf("prepared an init without browser shm sizing: %v", err)
	}
}

func TestBrowserPresetReject(t *testing.T) {
	reject := func(t *testing.T, p BrowserPresetSpec) {
		t.Helper()
		if p.Validate() == nil {
			t.Error("Validate accepted invalid preset")
		}
		if got, err := BrowserPresetDockerfile(p); err == nil || got != "" {
			t.Error("invalid preset must return an error and no Dockerfile")
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*BrowserPresetSpec)
	}{
		{"name", func(p *BrowserPresetSpec) { p.Name = "../browser" }},
		{"default ID", func(p *BrowserPresetSpec) { p.DefaultID = "bad id" }},
		{"description", func(p *BrowserPresetSpec) { p.Description = " \t" }},
		{"empty image", func(p *BrowserPresetSpec) { p.BaseImage = "" }},
		{"image instruction", func(p *BrowserPresetSpec) { p.BaseImage = "debian\nRUN id" }},
		{"image traversal", func(p *BrowserPresetSpec) { p.BaseImage = "registry/../image" }},
		{"low CPU", func(p *BrowserPresetSpec) { p.VCPUs = 1 }},
		{"high CPU", func(p *BrowserPresetSpec) { p.VCPUs = 33 }},
		{"low RAM", func(p *BrowserPresetSpec) { p.MemoryMiB, p.ShmMiB = 2047, 256 }},
		{"low disk", func(p *BrowserPresetSpec) { p.DiskMiB = 2047 }},
		{"high disk", func(p *BrowserPresetSpec) { p.DiskMiB = 1<<20 + 1 }},
		{"low shm", func(p *BrowserPresetSpec) { p.ShmMiB = 255 }},
		{"high shm", func(p *BrowserPresetSpec) { p.ShmMiB = p.MemoryMiB/2 + 1 }},
		{"package count", func(p *BrowserPresetSpec) {
			p.Packages = append(p.Packages, slices.Repeat([]string{"curl"}, 513-len(p.Packages))...)
		}},
		{"flag count", func(p *BrowserPresetSpec) { p.ChromiumFlags = slices.Repeat([]string{"--headless=new"}, 33) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultBrowserPreset()
			tc.mutate(&p)
			reject(t, p)
		})
	}
	for _, pkg := range []string{
		"chromium", "chromium-sandbox", "ca-certificates", "fonts-liberation", "fonts-noto-cjk", "fonts-noto-color-emoji",
		"libnss3", "libatk-bridge2.0-0", "libgbm1", "libxkbcommon0", "libasound2",
	} {
		t.Run("missing/"+pkg, func(t *testing.T) {
			p := DefaultBrowserPreset()
			i := slices.Index(p.Packages, pkg)
			if i < 0 {
				t.Fatalf("default is missing %s", pkg)
			}
			p.Packages = slices.Delete(p.Packages, i, i+1)
			reject(t, p)
		})
	}
	for _, pkg := range []string{
		"", "-option", "chromium-", "Bad", "a_b", "x; rm -rf /", "$(id)", "`id`", "two words", "x\nRUN id", "x\x00", strings.Repeat("a", 129),
	} {
		t.Run("package/"+pkg, func(t *testing.T) {
			p := DefaultBrowserPreset()
			p.Packages = append(p.Packages, pkg)
			reject(t, p)
		})
	}
	for _, flag := range []string{
		"", "headless", "-f", "--", "---x", "--X", "--a_b", "--x=", "--x=a=b", "--x=two words",
		"--x=$(id)", "--x=`id`", "--x;id", "--x=\"y\"", "--x\nRUN id", "--x=\x00", "--x=" + strings.Repeat("a", 253),
	} {
		t.Run("flag/"+flag, func(t *testing.T) {
			p := DefaultBrowserPreset()
			p.ChromiumFlags = append(p.ChromiumFlags, flag)
			reject(t, p)
		})
	}
	for _, name := range []string{
		"--no-sandbox", "--disable-setuid-sandbox", "--remote-debugging-address", "--remote-debugging-port",
		"--remote-allow-origins", "--disable-web-security", "--allow-running-insecure-content", "--user-data-dir",
		"--load-extension", "--disable-extensions-except", "--gpu-launcher", "--renderer-cmd-prefix",
		"--utility-cmd-prefix", "--browser-subprocess-path", "--js-flags",
		"--ignore-certificate-errors", "--disable-seccomp-filter-sandbox", "--disable-features", "--no-zygote",
	} {
		for _, flag := range []string{name, name + "=value"} {
			t.Run("unsafe/"+flag, func(t *testing.T) {
				p := DefaultBrowserPreset()
				p.ChromiumFlags = append(p.ChromiumFlags, flag)
				reject(t, p)
			})
		}
	}
}
