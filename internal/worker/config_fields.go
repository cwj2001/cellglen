package worker

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"

	"github.com/cwj2001/cellglen/internal/fctemplate"
)

const maxFirecrackerVCPUs = 32

// ValidateConfigFields checks a worker declaration without opening its files
// or resource authority.
func ValidateConfigFields(c Config) error {
	if err := c.validateMemBackend(); err != nil {
		return err
	}
	return validateFCConfig(c)
}

func (c Config) validateMemBackend() error {
	switch c.MemBackend {
	case "", "file", "uffd", "auto":
		return nil
	}
	return errors.New("worker.memBackend must be file, uffd or auto")
}

// ValidateTemplatesFields checks a worker's multi-template catalog declaration
// without opening files. When requirePaths is true, every entry must declare a
// canonical absolute non-root directory; when false, non-empty directories are
// still strictly validated and checked for uniqueness.
func ValidateTemplatesFields(c Config, requirePaths bool) error {
	// Both local and remote node profiles pass through this field-only check,
	// including single-template profiles without local runtime paths.
	if err := c.validateMemBackend(); err != nil {
		return err
	}
	if len(c.Templates) == 0 {
		return nil
	}
	if c.TemplateDir != "" {
		return errors.New("configure either worker.templateDir or worker.templates, not both")
	}
	if len(c.Templates) > MaxTemplates {
		return errors.New("worker.templates exceeds maximum catalog size")
	}
	seenIDs := make(map[string]bool, len(c.Templates))
	seenDirs := make(map[string]bool, len(c.Templates))
	for _, t := range c.Templates {
		if !identifier.MatchString(t.ID) {
			return errors.New("invalid Firecracker template identifier")
		}
		if seenIDs[t.ID] {
			return errors.New("duplicate Firecracker template identifier")
		}
		seenIDs[t.ID] = true
		if t.CPUCount < 1 || t.CPUCount > maxFirecrackerVCPUs || t.MemoryMB < 128 || t.MemoryMB > 1048576 || t.DiskSizeMB < 1 || int64(t.DiskSizeMB) > math.MaxInt64/fctemplate.MiB {
			return errors.New("invalid Firecracker template resources")
		}
		if requirePaths || t.Dir != "" {
			if !filepath.IsAbs(t.Dir) || filepath.Clean(t.Dir) != t.Dir || t.Dir == "/" {
				return errors.New("Firecracker template paths must be canonical absolute paths")
			}
			if seenDirs[t.Dir] {
				return errors.New("duplicate Firecracker template directory")
			}
			seenDirs[t.Dir] = true
		}
	}
	return nil
}

// NormalizeResourceConfigFields shares only declared resource policy. Zero pool
// size is not converted into a capacity promise without observed headroom.
func NormalizeResourceConfigFields(c NodeResourceConfig) (NodeResourceConfig, error) {
	c.RuntimeCPU = cloneRuntimeCPUConfig(c.RuntimeCPU)
	c.Disk = cloneDiskQuotaConfig(c.Disk)
	if err := validateRuntimeCPUConfig(c); err != nil {
		return c, err
	}
	if err := validateDiskQuotaConfig(c); err != nil {
		return c, err
	}
	err := normalizeResourceFields(&c)
	return c, err
}

func normalizeResourceFields(c *NodeResourceConfig) error {
	if err := validateRuntimeCPUConfig(*c); err != nil {
		return err
	}
	if err := validateDiskQuotaConfig(*c); err != nil {
		return err
	}
	if c.DiskIO != nil {
		limits := *c.DiskIO
		if err := limits.Validate(); err != nil {
			return fmt.Errorf("diskIO: %w", err)
		}
		if c.RuntimeCPU == nil {
			return errors.New("diskIO requires runtimeCPU cgroup enrollment")
		}
		c.DiskIO = &limits
	}
	if c.StartupOverflow != nil {
		p := *c.StartupOverflow
		c.StartupOverflow = &p
		if p.Mode == "" {
			p.Mode = "queue"
		}
		if p.MaxWaitSeconds == 0 {
			p.MaxWaitSeconds = 30
		}
		if p.Mode != "queue" && p.Mode != "reject" {
			return errors.New("startupOverflow.mode must be queue or reject")
		}
		if p.MaxQueued < 0 || p.MaxQueued > 10000 || p.Mode == "queue" && p.MaxQueued == 0 {
			return errors.New("startupOverflow.maxQueued must be between 0 and 10000, and positive in queue mode")
		}
		if p.MaxWaitSeconds < 1 || p.MaxWaitSeconds > 300 {
			return errors.New("startupOverflow.maxWaitSeconds must be between 1 and 300")
		}
		*c.StartupOverflow = p
	}
	if c.StartupCPUMilliPerVCPU == 0 {
		c.StartupCPUMilliPerVCPU = 1000
	}
	if c.StartupCPUMilliPerVCPU < 1 || c.StartupCPUMilliPerVCPU > 1000 {
		return errors.New("startupCPUMilliPerVCPU must be between 1 and 1000 (0 defaults to 1000)")
	}
	if c.MemoryPolicy == "" {
		c.MemoryPolicy = Guaranteed
	}
	if c.MemoryPolicy != Guaranteed && c.MemoryPolicy != MeasuredHeadroom {
		return errors.New("memoryPolicy must be guaranteed or measured-headroom")
	}
	if c.StartupMemoryPercent == 0 {
		c.StartupMemoryPercent = 100
	}
	if c.StartupMemoryPercent < 1 || c.StartupMemoryPercent > 100 {
		return errors.New("startupMemoryPercent must be between 1 and 100 (0 defaults to 100)")
	}
	if c.MemoryPolicy != MeasuredHeadroom && c.StartupMemoryPercent != 100 {
		return errors.New("startupMemoryPercent below 100 requires memoryPolicy=measured-headroom")
	}
	if c.MemoryPoolBytes < 0 {
		return errors.New("memoryPoolBytes must not be negative")
	}
	if !filepath.IsAbs(c.StateDir) || filepath.Clean(c.StateDir) != c.StateDir {
		return errors.New("node resources require a canonical persistent absolute stateDir, independent of the worker home and template")
	}
	return nil
}
