package fctemplate

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	BrowserPresetName  = "browser"
	browserBaseImage   = "debian:bookworm-slim"
	browserDescription = "Headless Chromium for Playwright workloads"
	browserVCPUs       = 2
	browserMemoryMiB   = 4096
	browserDiskMiB     = 4096
	browserShmMount    = "mkdir -p /dev/shm && mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /dev/shm"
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
	browserLanguage         = regexp.MustCompile(`^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8}){0,3}$`)
	browserRequiredPackages = []string{
		"ca-certificates", "chromium", "chromium-sandbox",
		"fonts-liberation", "fonts-noto-cjk", "fonts-noto-color-emoji",
		"libasound2", "libatk-bridge2.0-0", "libgbm1", "libnss3", "libxkbcommon0",
	}
)

// DefaultBrowserPreset returns an independent preset using Debian's /usr/bin/chromium.
func DefaultBrowserPreset() BrowserPresetSpec {
	return BrowserPresetSpec{
		Name: BrowserPresetName, DefaultID: BrowserPresetName, BaseImage: browserBaseImage,
		Description: browserDescription,
		VCPUs:       browserVCPUs, MemoryMiB: browserMemoryMiB, DiskMiB: browserDiskMiB, ShmMiB: 1024,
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
	if p.DiskMiB > 1<<20 {
		return errors.New("browser disk must not exceed 1048576 MiB")
	}
	if p.ShmMiB < 256 || p.ShmMiB > p.MemoryMiB/2 {
		return errors.New("/dev/shm must be at least 256 MiB and at most half of memory")
	}

	// Bound the single RUN argument even with 128-byte names, well below the 256 KiB recipe limit.
	if len(p.Packages) > 512 {
		return errors.New("browser preset exceeds 512 packages")
	}
	for _, pkg := range p.Packages {
		// An apt-get install argument ending in "-" requests removal.
		if !browserPackageName.MatchString(pkg) || strings.HasSuffix(pkg, "-") {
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
		if !safeChromiumFlag(flag) {
			return errors.New("unknown, invalid or unsafe Chromium flag")
		}
	}
	return nil
}

// Keep this allowlist narrow: even shell-safe Chromium switches can weaken
// sandboxing, change networking or start arbitrary helper processes.
func safeChromiumFlag(flag string) bool {
	if len(flag) > 256 {
		return false
	}
	name, value, hasValue := strings.Cut(flag, "=")
	switch name {
	case "--headless":
		return !hasValue || value == "new"
	case "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--hide-scrollbars", "--mute-audio", "--disable-background-networking":
		return !hasValue
	case "--lang":
		return browserLanguage.MatchString(value)
	case "--window-size":
		w, h, _ := strings.Cut(value, ",")
		return validWindowDimension(w) && validWindowDimension(h)
	default:
		return false
	}
}

func validWindowDimension(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0 && n <= 8192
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

// Docker export drops image ENV. Keep init's mount order and the rest of the
// stock guest setup, but configure shm and Chromium before starting envd.
// The caller has already validated spec by rendering its Dockerfile.
func writeBrowserGuestInit(spec BrowserPresetSpec, source, target string) error {
	stock, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	init := string(stock)
	mount := "\n" + browserShmMount
	before, after, ok := strings.Cut(init, mount+"\n")
	if !ok || strings.Count(init, mount) != 1 {
		return errors.New("browser preset requires the stock /dev/shm mount in init.sh")
	}
	configured := fmt.Sprintf(
		"\nexport CELLGLEN_CHROMIUM_FLAGS='%s'\nexport CELLGLEN_SHM_MIB=%d\n"+
			"mkdir -p /dev/shm && mount -t tmpfs -o mode=1777,nosuid,nodev,size=${CELLGLEN_SHM_MIB}m tmpfs /dev/shm\n"+
			"printf 'CHROMIUM_FLAGS=\"${CHROMIUM_FLAGS:-} %%s\"\\n' \"$CELLGLEN_CHROMIUM_FLAGS\" > /etc/chromium.d/zz-cellglen\n",
		strings.Join(spec.ChromiumFlags, " "), spec.ShmMiB,
	)
	return os.WriteFile(target, []byte(before+configured+after), 0600)
}
