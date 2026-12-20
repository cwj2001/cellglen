package fctemplate

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// BrowserPresetSpec describes a headless Chromium template and its runtime requirements.
type BrowserPresetSpec struct {
	Name          string
	DefaultID     string
	BaseImage     string
	Description   string
	VCPUs         int
	MemoryMiB     int
	DiskMiB       int
	ShmMiB        int // Required /dev/shm size at runtime.
	Packages      []string
	ChromiumFlags []string
}

var (
	browserPackageName      = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
	browserFlagPattern      = regexp.MustCompile(`^--[a-z0-9][a-z0-9-]*(=[A-Za-z0-9_.,:/-]+)?$`)
	browserRequiredPackages = []string{
		"ca-certificates", "chromium", "chromium-sandbox",
		"fonts-liberation", "fonts-noto-cjk", "fonts-noto-color-emoji",
		"libasound2", "libatk-bridge2.0-0", "libgbm1", "libnss3", "libxkbcommon0",
	}
)

// DefaultBrowserPreset returns an independent preset using Debian's /usr/bin/chromium.
func DefaultBrowserPreset() BrowserPresetSpec {
	return BrowserPresetSpec{
		Name: "browser", DefaultID: "browser", BaseImage: "debian:bookworm-slim",
		Description: "Headless Chromium for Playwright workloads",
		VCPUs:       2, MemoryMiB: 4096, DiskMiB: 4096, ShmMiB: 1024,
		Packages:      slices.Clone(browserRequiredPackages),
		ChromiumFlags: []string{"--headless=new", "--disable-gpu", "--no-first-run"},
	}
}

// Validate checks the build inputs, Chromium resource requirements and launch flags.
func (p BrowserPresetSpec) Validate() error {
	if !presetIdentifier.MatchString(p.Name) || !presetIdentifier.MatchString(p.DefaultID) || strings.TrimSpace(p.Description) == "" || p.BaseImage == "" {
		return errors.New("invalid browser preset metadata")
	}
	if err := ValidateBuildOptions(BuildOptions{BaseImage: p.BaseImage, VCPUs: p.VCPUs, Memory: p.MemoryMiB, DiskMiB: p.DiskMiB}); err != nil {
		return err
	}
	if p.VCPUs < 2 || p.MemoryMiB < 2048 || p.DiskMiB < 2048 {
		return errors.New("Chromium requires at least 2 vCPUs, 2048 MiB of memory and 2048 MiB of disk")
	}
	if p.ShmMiB < 256 || p.ShmMiB > p.MemoryMiB/2 {
		return errors.New("/dev/shm must be at least 256 MiB and at most half of memory")
	}

	// Bound the single RUN argument even with 128-byte names, well below the 256 KiB recipe limit.
	if len(p.Packages) > 512 {
		return errors.New("browser preset exceeds 512 packages")
	}
	for _, pkg := range p.Packages {
		if !browserPackageName.MatchString(pkg) {
			return errors.New("invalid Debian package name")
		}
	}
	for _, pkg := range browserRequiredPackages {
		if !slices.Contains(p.Packages, pkg) {
			return fmt.Errorf("missing required browser package %s", pkg)
		}
	}

	if len(p.ChromiumFlags) > 32 {
		return errors.New("browser preset exceeds 32 Chromium flags")
	}
	for _, flag := range p.ChromiumFlags {
		if len(flag) > 256 || !browserFlagPattern.MatchString(flag) {
			return errors.New("invalid Chromium flag")
		}
		name, _, _ := strings.Cut(flag, "=")
		switch name {
		case "--no-sandbox", "--disable-setuid-sandbox", "--remote-debugging-address",
			"--remote-debugging-port", "--remote-allow-origins", "--disable-web-security",
			"--allow-running-insecure-content", "--user-data-dir", "--load-extension",
			"--disable-extensions-except", "--gpu-launcher", "--renderer-cmd-prefix",
			"--utility-cmd-prefix", "--browser-subprocess-path", "--js-flags":
			return fmt.Errorf("unsafe Chromium flag %s", name)
		}
	}
	return nil
}

// BrowserPresetDockerfile renders a validated browser preset without changing its slices.
func BrowserPresetDockerfile(spec BrowserPresetSpec) (string, error) {
	if err := spec.Validate(); err != nil {
		return "", err
	}
	packages := slices.Clone(spec.Packages)
	slices.Sort(packages)
	return fmt.Sprintf(`FROM %s
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends %s && rm -rf /var/lib/apt/lists/*
ENV CELLGLEN_CHROMIUM_FLAGS="%s"
ENV CELLGLEN_SHM_MIB=%d
`, spec.BaseImage, strings.Join(slices.Compact(packages), " "), strings.Join(spec.ChromiumFlags, " "), spec.ShmMiB), nil
}
