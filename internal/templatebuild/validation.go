package templatebuild

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cwj2001/cellglen/internal/checkpointstore"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/fctemplate"
)

var (
	buildIDPattern    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	templateIDPattern = regexp.MustCompile(`^(?:[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}|tpl-[0-9a-f]{64})$`)
	prefixPattern     = regexp.MustCompile(`^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$`)
	tagPattern        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
)

func ValidTemplateID(id string) bool {
	return templateIDPattern.MatchString(id) && !core.IsSnapshotID(id)
}
func ValidBuildID(id string) bool { return buildIDPattern.MatchString(id) }

func canonicalPath(path string) bool {
	return filepath.IsAbs(path) && path != "/" && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

func (c StoreConfig) Validate() error {
	if err := c.validateLayout(); err != nil {
		return err
	}
	if c.S3 != nil {
		return checkpointstore.ValidateConfigFields(*c.S3)
	}
	return nil
}

func (c StoreConfig) validateLayout() error {
	if (c.LocalDir == "") == (c.S3 == nil) {
		return errors.New("configure exactly one template store: localDir or s3")
	}
	if c.Prefix != "" && !prefixPattern.MatchString(c.Prefix) {
		return errors.New("invalid template store prefix")
	}
	if c.LocalDir != "" && !canonicalPath(c.LocalDir) {
		return errors.New("template store localDir must be an absolute canonical non-root path")
	}
	return nil
}

func defaultInt(value, fallback int) int {
	if value == 0 {
		return fallback
	}
	return value
}

func (c *Config) applyBuildLimits() error {
	c.MaxDockerfileBytes = defaultInt(c.MaxDockerfileBytes, 64<<10)
	c.DefaultCPUCount = defaultInt(c.DefaultCPUCount, 1)
	c.DefaultMemoryMB = defaultInt(c.DefaultMemoryMB, 512)
	c.DefaultDiskSizeMB = defaultInt(c.DefaultDiskSizeMB, 1024)
	c.MaxCPUCount = defaultInt(c.MaxCPUCount, 8)
	c.MaxMemoryMB = defaultInt(c.MaxMemoryMB, 16384)
	c.MaxDiskSizeMB = defaultInt(c.MaxDiskSizeMB, 16384)
	if c.MaxDockerfileBytes < 1 || c.MaxDockerfileBytes > 256<<10 ||
		c.DefaultCPUCount < 1 || c.DefaultCPUCount > c.MaxCPUCount || c.MaxCPUCount > 32 ||
		c.DefaultMemoryMB < 128 || c.DefaultMemoryMB > c.MaxMemoryMB || c.MaxMemoryMB > 1<<20 ||
		c.DefaultDiskSizeMB < 1 || c.DefaultDiskSizeMB > c.MaxDiskSizeMB || c.MaxDiskSizeMB > 1<<20 {
		return errors.New("invalid template build size or resource limits")
	}
	return nil
}

// NormalizeConfigFields is side-effect free: startup validates declared paths
// here, and opens the store and builder only when explicitly enabled.
func NormalizeConfigFields(c Config) (Config, error) {
	return NormalizeConfigFieldsForWorker(c, 0)
}

// NormalizeConfigFieldsForWorker reserves the low slots for a colocated
// sandbox worker. With no known worker, prefer the top of the jail range.
func NormalizeConfigFieldsForWorker(c Config, liveSlots int) (Config, error) {
	if c.Firecracker != nil && c.Firecracker.OCI != nil {
		if c.OCI != nil {
			return c, errors.New("configure OCI registry settings at either oci or firecracker.oci, not both")
		}
		if err := c.Firecracker.OCI.Validate(); err != nil {
			return c, err
		}
	} else if err := c.OCI.Validate(); err != nil {
		return c, err
	}
	if !c.Enabled {
		return c, nil
	}
	if c.Backend != "fake" && c.Backend != "firecracker" && c.Backend != "remote" && !(c.Backend == "" && c.Builder != nil) {
		return c, errors.New("template build backend must be firecracker, remote or fake")
	}
	if !(c.Backend == "remote" && c.WorkDir == "") && !canonicalPath(c.WorkDir) {
		return c, errors.New("template build workDir must be an absolute canonical non-root path")
	}
	if c.Backend == "remote" {
		if c.Remote == nil || c.Firecracker != nil || c.Builder != nil {
			return c, errors.New("remote template builds require a remote pool and no local builder configuration")
		}
		if err := c.Remote.validate(); err != nil {
			return c, err
		}
	} else if c.Remote != nil {
		return c, errors.New("remote template builder pool requires the remote backend")
	}
	if err := c.Store.Validate(); err != nil {
		return c, err
	}
	if c.Store.Prefix == "" {
		c.Store.Prefix = "templates"
	}
	c.AutoSyncNodes = new(c.AutoSyncNodes == nil || *c.AutoSyncNodes)
	c.MaxConcurrentBuilds = defaultInt(c.MaxConcurrentBuilds, 2)
	c.BuildTimeoutSeconds = defaultInt(c.BuildTimeoutSeconds, 900)
	if c.MaxConcurrentBuilds < 1 || c.MaxConcurrentBuilds > 16 || c.BuildTimeoutSeconds < 10 || c.BuildTimeoutSeconds > 3600 {
		return c, errors.New("invalid template build concurrency or timeout")
	}
	if err := c.applyBuildLimits(); err != nil {
		return c, err
	}
	if c.Backend == "firecracker" && c.Firecracker == nil && c.Builder == nil {
		return c, errors.New("missing Firecracker builder configuration")
	}
	if c.Firecracker != nil {
		fc := *c.Firecracker
		if c.OCI != nil {
			fc.OCI, c.OCI = c.OCI, nil
		}
		if fc.SlotMin == 0 && fc.SlotMax == 0 || fc.autoSlots && liveSlots > 0 {
			if liveSlots > 0 {
				if liveSlots >= 32767 {
					return c, errors.New("no Firecracker network slots left for template builds")
				}
				fc.SlotMin, fc.SlotMax, fc.autoSlots = liveSlots+1, min(32767, liveSlots+c.MaxConcurrentBuilds), false
			} else {
				fc.SlotMin, fc.SlotMax, fc.autoSlots = 32768-c.MaxConcurrentBuilds, 32767, true
			}
		}
		validSource := canonicalPath(fc.Source) || fc.Source == "" && fc.ContainerRuntime == "oci"
		if fc.SlotMin < 1 || fc.SlotMin <= liveSlots || fc.SlotMax < fc.SlotMin || fc.SlotMax > 32767 || !canonicalPath(fc.Helper) || !canonicalPath(fc.Envd) || !validSource ||
			fc.Group != "" && (!filepath.IsLocal(fc.Group) || filepath.Clean(fc.Group) != fc.Group || strings.ContainsRune(fc.Group, 0)) {
			return c, errors.New("invalid Firecracker builder paths, group or slot range")
		}
		if fc.BaseRootfsDir != "" {
			if fc.ContainerRuntime == "oci" {
				return c, errors.New("Firecracker containerRuntime oci does not support baseRootfsDir")
			}
			if fc.BaseImageDiskPath == "" {
				return c, errors.New("Firecracker baseRootfsDir requires baseImageDiskPath")
			}
		}
		if fc.BaseRootfsDir != "" && !canonicalPath(fc.BaseRootfsDir) {
			return c, errors.New("Firecracker baseRootfsDir must be an absolute canonical non-root path")
		}
		if fc.BaseImageDiskPath != "" && fc.BaseStoreDir == "" {
			return c, errors.New("Firecracker baseImageDiskPath requires baseStoreDir")
		}
		if fc.BaseImageDiskPath != "" && !canonicalPath(fc.BaseImageDiskPath) || fc.BaseStoreDir != "" && !canonicalPath(fc.BaseStoreDir) {
			return c, errors.New("Firecracker baseImageDiskPath and baseStoreDir must be absolute canonical non-root paths")
		}
		if err := fctemplate.ValidateBuildOptions(fctemplate.BuildOptions{
			ContainerRuntime: fc.ContainerRuntime, VCPUs: c.DefaultCPUCount, Memory: c.DefaultMemoryMB, DiskMiB: c.DefaultDiskSizeMB,
			VolumeSlots: fc.VolumeSlots, Balloon: fc.Balloon, Vsock: fc.Vsock,
		}); err != nil {
			return c, err
		}
		c.Firecracker = &fc
	}
	return c, nil
}

func ValidateSpec(spec BuildSpec, cfg Config) (BuildSpec, error) {
	if err := cfg.applyBuildLimits(); err != nil {
		return BuildSpec{}, err
	}
	if spec.Alias == "" {
		spec.Alias = spec.TemplateID
	}
	if !ValidTemplateID(spec.TemplateID) || !ValidTemplateID(spec.Alias) {
		return BuildSpec{}, fmt.Errorf("%w: invalid template ID or alias", ErrInvalidSpec)
	}
	if spec.Preset == "" {
		if spec.BaseImage == "" && spec.Dockerfile == "" {
			return BuildSpec{}, fmt.Errorf("%w: an image, Dockerfile or preset is required", ErrInvalidSpec)
		}
		spec.CPUCount = defaultInt(spec.CPUCount, cfg.DefaultCPUCount)
		spec.MemoryMB = defaultInt(spec.MemoryMB, cfg.DefaultMemoryMB)
		spec.DiskSizeMB = defaultInt(spec.DiskSizeMB, cfg.DefaultDiskSizeMB)
	}
	var fc FirecrackerBuildConfig
	if cfg.Firecracker != nil && cfg.Backend != "fake" {
		fc = *cfg.Firecracker
	}
	o, err := buildOptions(BuildRequest{Spec: spec}, fc, nil)
	if err != nil {
		return BuildSpec{}, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	if o.VCPUs > cfg.MaxCPUCount || o.Memory > cfg.MaxMemoryMB || o.DiskMiB > cfg.MaxDiskSizeMB || len(spec.Dockerfile) > cfg.MaxDockerfileBytes {
		return BuildSpec{}, fmt.Errorf("%w: build exceeds configured limits", ErrInvalidSpec)
	}
	if err := fctemplate.ValidateBuildOptions(o); err != nil {
		return BuildSpec{}, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	spec.CPUCount, spec.MemoryMB, spec.DiskSizeMB = o.VCPUs, o.Memory, o.DiskMiB
	if o.Browser != nil {
		spec.ShmMiB = o.Browser.ShmMiB
	}
	if spec.Dockerfile != "" && !validDockerfile(spec.Dockerfile) {
		return BuildSpec{}, fmt.Errorf("%w: unsafe or invalid Dockerfile", ErrInvalidSpec)
	}
	if len(spec.Tags) > 32 {
		return BuildSpec{}, fmt.Errorf("%w: too many tags", ErrInvalidSpec)
	}
	for _, tag := range spec.Tags {
		if !tagPattern.MatchString(tag) {
			return BuildSpec{}, fmt.Errorf("%w: invalid tag", ErrInvalidSpec)
		}
	}
	return spec, nil
}

// Validate logical lines, not physical lines. Do not let parser directives
// redefine the escape character or hand the context to a custom frontend.
func validDockerfile(text string) bool {
	var pending strings.Builder
	seenFrom := false
	for line := range strings.Lines(strings.TrimPrefix(text, "\ufeff")) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if key, value, ok := strings.Cut(line[1:], "="); ok {
				switch strings.ToLower(strings.TrimSpace(key)) {
				case "escape":
					if strings.TrimSpace(value) != `\` {
						return false
					}
				case "syntax":
					if !strings.HasPrefix(strings.TrimSpace(value), "docker/dockerfile:") {
						return false
					}
				}
			}
			continue
		}
		if strings.HasSuffix(line, `\`) {
			pending.WriteString(line[:len(line)-1])
			continue
		}
		if pending.Len() != 0 {
			pending.WriteString(line)
			line = pending.String()
			pending.Reset()
		}
		op, args := instruction(line)
		if op == "FROM" {
			if !validFrom(args) {
				return false
			}
			seenFrom = true
			continue
		}
		if !seenFrom && op != "ARG" {
			return false
		}
		if op == "ONBUILD" {
			op, args = instruction(args)
		}
		switch op {
		case "COPY", "ADD":
			if !validCopySources(args) {
				return false
			}
		case "RUN":
			for strings.HasPrefix(args, "--") {
				var flag string
				flag, args = instruction(args)
				if strings.HasPrefix(flag, "--MOUNT") && !safeMount(flag) || flag == "--SECURITY=INSECURE" || flag == "--NETWORK=HOST" {
					return false
				}
			}
		}
	}
	return seenFrom && pending.Len() == 0
}

func instruction(s string) (string, string) {
	if end := strings.IndexAny(s, " \t"); end >= 0 {
		return strings.ToUpper(s[:end]), strings.TrimSpace(s[end:])
	}
	return strings.ToUpper(s), ""
}

func validFrom(args string) bool {
	fields := strings.Fields(args)
	if len(fields) != 0 && strings.HasPrefix(fields[0], "--platform=") {
		fields = fields[1:]
	}
	if len(fields) == 3 && strings.EqualFold(fields[1], "as") && tagPattern.MatchString(fields[2]) {
		fields = fields[:1]
	}
	return len(fields) == 1 && fctemplate.ValidBaseImageRef(fields[0])
}

// A mount without an explicit type is a bind mount. Allow only build-local
// cache and tmpfs, regardless of the order of comma-separated options.
func safeMount(flag string) bool {
	opts, ok := strings.CutPrefix(flag, "--MOUNT=")
	if !ok || strings.ContainsAny(opts, `"'\$`) {
		return false
	}
	seen := false
	for opt := range strings.SplitSeq(opts, ",") {
		key, value, _ := strings.Cut(opt, "=")
		if key == "TYPE" {
			if seen || (value != "CACHE" && value != "TMPFS") {
				return false
			}
			seen = true
		}
	}
	return seen
}

func validCopySources(args string) bool {
	fromStage := false
	for strings.HasPrefix(args, "--") {
		var flag string
		flag, args = instruction(args)
		if stage, ok := strings.CutPrefix(flag, "--FROM="); ok {
			if fromStage || stage == "" || !fctemplate.ValidBaseImageRef(stage) {
				return false
			}
			fromStage = true
		}
	}
	var paths []string
	if strings.HasPrefix(args, "[") {
		if json.Unmarshal([]byte(args), &paths) != nil {
			return false
		}
	} else {
		paths = strings.Fields(args)
	}
	if len(paths) < 2 {
		return false
	}
	for _, src := range paths[:len(paths)-1] {
		// Reject dynamic sources that cannot be proved local before the build.
		src = strings.Trim(src, `"'`)
		if src == "" || strings.Contains(src, "..") || strings.ContainsAny(src, "\x00\\$\"'") || !fromStage && strings.HasPrefix(src, "/") {
			return false
		}
	}
	return true
}
