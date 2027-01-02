package worker

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

// MaxTemplates caps the number of validated templates a single node may hold,
// matching nodeagent.PlacementMaxCatalogEntries.
const MaxTemplates = 4096

// TemplateConfig declares one operator-built pristine Firecracker template on a
// node. ID is the logical template identifier; Dir is a canonical absolute path
// holding template.json, rootfs.ext4, snapshot.mem, snapshot.state and an
// optional manifest.json application launch contract. CPUCount/MemoryMB/
// DiskSizeMB must match template.json.
type TemplateConfig struct {
	ID         string `json:"id"`
	Dir        string `json:"dir"`
	CPUCount   int    `json:"cpuCount"`
	MemoryMB   int    `json:"memoryMB"`
	DiskSizeMB int    `json:"diskSizeMB"`
}

// Config is owned by the platform operator. No field is accepted from a sandbox
// creation request. Firecracker, Kernel, Helper, Home, TemplateDir and every
// Templates[].Dir are canonical absolute paths. Configure either TemplateDir
// (single-template mode) or Templates (multi-template catalog mode), not both.
// Each template directory holds an operator-built pristine template
// (template.json, rootfs.ext4, snapshot.mem, snapshot.state and an optional
// manifest.json application launch contract); template.json must match the
// declared CPUCount/MemoryMB/DiskSizeMB; disk MiB is raw device capacity, not
// filesystem usable space or a host storage quota.
type Config struct {
	Firecracker             string           `json:"firecracker"`
	Kernel                  string           `json:"kernel"`
	Helper                  string           `json:"helper"`
	TemplateDir             string           `json:"templateDir,omitempty"`
	BaseStoreDir            string           `json:"baseStoreDir,omitempty"`
	Templates               []TemplateConfig `json:"templates,omitempty"`
	Home                    string           `json:"home"`
	CPUCount                int              `json:"cpuCount"`
	MemoryMB                int              `json:"memoryMB"`
	DiskSizeMB              int              `json:"diskSizeMB"`
	OperationTimeoutSeconds int              `json:"operationTimeoutSeconds"`
	MemBackend              string           `json:"memBackend,omitempty"`
	UFFDHotset              *bool            `json:"uffdHotset,omitempty"`
	HelperSocket            string           `json:"helperSocket,omitempty"`
	Balloon                 *FCBalloonConfig `json:"balloon,omitempty"`
	SharedFS                *sharedfs.Config `json:"sharedFS,omitempty"`

	// WorkloadPidsMax limits processes and threads in a freshly initialized guest.
	// Zero leaves the default unchanged. RAM resume, fork, and rewind inherit
	// the captured guest cgroup limits, not the current configuration.
	WorkloadPidsMax int `json:"workloadPidsMax,omitempty"`
}

// ConfigureMemBackend binds the operator default to this engine before startup
// recovery. Never use Setenv: other engines and child processes must not inherit it.
func (f *Firecracker) ConfigureMemBackend() {
	configured := f.w.config.MemBackend
	if configured != "" {
		f.uffd.envLookup = func() string { return firecracker.MemBackendSetting(configured) }
	}
}

func (c Config) validateRuntimeConfig() error {
	switch c.MemBackend {
	case "", "file", "uffd", "auto", "hybrid":
	default:
		return errors.New("worker.memBackend must be file, uffd, auto or hybrid")
	}
	if c.WorkloadPidsMax != 0 && (c.WorkloadPidsMax < 32 || c.WorkloadPidsMax > 1048576) {
		return errors.New("worker.workloadPidsMax must be 0 or between 32 and 1048576")
	}
	return firecracker.ValidateHelperSocket(c.HelperSocket)
}

func (c Config) uffdHotsetEnabled() bool {
	if v := os.Getenv("CELLGLEN_UFFD_HOTSET"); v != "" {
		return !strings.EqualFold(strings.TrimSpace(v), "off")
	}
	return c.UFFDHotset == nil || *c.UFFDHotset
}

// HelperContext carries this engine's daemon setting to host helper calls.
func (c Config) HelperContext(ctx context.Context) context.Context {
	return firecracker.WithHelperSocket(ctx, c.HelperSocket)
}

func (c Config) normalized() Config {
	c.Templates = NormalizeTemplates(c.Templates)
	if c.UFFDHotset != nil {
		hotset := *c.UFFDHotset
		c.UFFDHotset = &hotset
	}
	if c.Balloon != nil {
		balloon := *c.Balloon
		c.Balloon = &balloon
	}
	if c.SharedFS != nil {
		cfg := *c.SharedFS
		cfg.Exports = slices.Clone(cfg.Exports)
		c.SharedFS = &cfg
	}
	return c
}

// NormalizeTemplates returns a cloned copy of templates sorted ascending by ID,
// or nil when empty.
func NormalizeTemplates(templates []TemplateConfig) []TemplateConfig {
	if len(templates) == 0 {
		return nil
	}
	out := slices.Clone(templates)
	slices.SortFunc(out, func(a, b TemplateConfig) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		default:
			return 0
		}
	})
	return out
}

// Equal compares two worker configurations, treating template slice order as
// non-significant.
func (c Config) Equal(other Config) bool {
	return c.Firecracker == other.Firecracker &&
		c.Kernel == other.Kernel &&
		c.Helper == other.Helper &&
		c.TemplateDir == other.TemplateDir &&
		c.BaseStoreDir == other.BaseStoreDir &&
		c.Home == other.Home &&
		c.CPUCount == other.CPUCount &&
		c.MemoryMB == other.MemoryMB &&
		c.DiskSizeMB == other.DiskSizeMB &&
		c.OperationTimeoutSeconds == other.OperationTimeoutSeconds &&
		c.MemBackend == other.MemBackend &&
		c.HelperSocket == other.HelperSocket &&
		c.WorkloadPidsMax == other.WorkloadPidsMax &&
		(c.UFFDHotset == other.UFFDHotset || c.UFFDHotset != nil && other.UFFDHotset != nil && *c.UFFDHotset == *other.UFFDHotset) &&
		(c.Balloon == other.Balloon || c.Balloon != nil && other.Balloon != nil && *c.Balloon == *other.Balloon) &&
		(c.SharedFS == other.SharedFS || c.SharedFS != nil && other.SharedFS != nil &&
			c.SharedFS.Enabled == other.SharedFS.Enabled && slices.Equal(c.SharedFS.Exports, other.SharedFS.Exports)) &&
		slices.Equal(NormalizeTemplates(c.Templates), NormalizeTemplates(other.Templates))
}

// TemplateMetadata describes one validated, published Firecracker template held
// by the execution engine.
type TemplateMetadata struct {
	ID             string
	ManifestSHA256 string
	Profile        imagespec.Profile
	Launch         *imagespec.RuntimePlan
	Manifest       fctemplate.Manifest
}

// TemplateCatalogEngine is implemented by execution engines that expose their
// validated template catalog.
type TemplateCatalogEngine interface {
	TemplateCatalog() []TemplateMetadata
}
