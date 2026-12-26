package worker

import (
	"context"
	"errors"
	"path/filepath"
	"slices"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
)

// DynamicTemplateEngine can install and remove templates on a running worker.
type DynamicTemplateEngine interface {
	RegisterTemplate(ctx context.Context, spec TemplateConfig) (TemplateMetadata, error)
	UnregisterTemplate(id string) error
}

func (f *Firecracker) RegisterTemplate(ctx context.Context, spec TemplateConfig) (TemplateMetadata, error) {
	if err := ValidateTemplatesFields(Config{Templates: []TemplateConfig{spec}}, true); err != nil {
		return TemplateMetadata{}, err
	}
	if f.staticTemplateID(spec.ID) {
		return TemplateMetadata{}, errors.New("cannot replace a static Firecracker template")
	}
	if err := ctx.Err(); err != nil {
		return TemplateMetadata{}, err
	}
	c := f.w.config
	manifest, err := fctemplate.Read(spec.Dir)
	if err != nil {
		return TemplateMetadata{}, err
	}
	if manifest.VCPUs != spec.CPUCount || manifest.MemMiB != spec.MemoryMB || manifest.DiskSizeMB != spec.DiskSizeMB {
		return TemplateMetadata{}, errors.New("Firecracker template CPU, memory or raw disk geometry does not match registration")
	}
	if err = pinnedFile(c.Firecracker, manifest.FirecrackerSHA256); err != nil {
		return TemplateMetadata{}, err
	}
	if err = pinnedFile(c.Kernel, manifest.KernelSHA256); err != nil {
		return TemplateMetadata{}, err
	}
	if _, err = f.sharedDrive(ctx, manifest.BaseImageSHA256); err != nil {
		return TemplateMetadata{}, err
	}
	if err = manifest.ValidateArtifactsContext(ctx, spec.Dir); err != nil {
		return TemplateMetadata{}, err
	}
	resources := f.w.resources
	if resources.DiskQuotaEnabled() {
		if _, err = validateFCRootfsWithQuota(spec.Dir, spec.DiskSizeMB, resources); err != nil {
			return TemplateMetadata{}, err
		}
	}
	identity, err := manifest.Identity()
	if err != nil {
		return TemplateMetadata{}, err
	}
	appManifest, err := loadFCAppManifest(spec.Dir)
	if err != nil {
		return TemplateMetadata{}, err
	}
	entry := fcValidatedTemplate{
		id:          spec.ID,
		cacheDir:    filepath.Join(c.Home, "snapshots", "template-"+identity),
		identity:    identity,
		manifest:    manifest,
		appManifest: appManifest,
	}

	// Serialize publishers and removals across cache admission. Readers need
	// only the short registry lock and never wait for artifact I/O.
	var retire *fcTemplateCache
	f.tplUpdateMu.Lock()
	defer func() {
		f.tplUpdateMu.Unlock()
		f.reclaimTemplate(retire)
	}()
	if err := ctx.Err(); err != nil {
		return TemplateMetadata{}, err
	}
	if err := f.checkTemplateCatalogSlot(spec.ID); err != nil {
		return TemplateMetadata{}, err
	}
	if err = publishFCTemplateDirWithQuota(c.Home, spec.Dir, &entry, resources); err != nil {
		return TemplateMetadata{}, err
	}
	f.tplMu.Lock()
	size, _ := fcTemplateCacheBytes(entry.manifest)
	entry.cache = f.templateCacheLocked(entry.identity, size)
	if err = ctx.Err(); err != nil {
		retire = entry.cache
		f.tplMu.Unlock()
		return TemplateMetadata{}, err
	}
	retire = f.registerTemplateLocked(entry)
	f.tplMu.Unlock()
	return fcTemplateMetadata(entry), nil
}

// checkTemplateCatalogSlot is called with tplUpdateMu held.
func (f *Firecracker) checkTemplateCatalogSlot(id string) error {
	f.tplMu.RLock()
	defer f.tplMu.RUnlock()
	_, replacing := f.dynamicTemplates[id]
	count := len(f.dynamicTemplates) + len(f.w.config.Templates)
	if len(f.w.config.Templates) == 0 && f.template != "" {
		count++
	}
	if !replacing && count >= MaxTemplates {
		return errors.New("Firecracker template catalog is full")
	}
	return nil
}

func (f *Firecracker) registerTemplateLocked(entry fcValidatedTemplate) *fcTemplateCache {
	if f.dynamicTemplates == nil {
		f.dynamicTemplates = make(map[string]fcValidatedTemplate)
	}
	old := f.dynamicTemplates[entry.id].cache
	f.dynamicTemplates[entry.id] = entry
	if entry.cache.aliases == nil {
		entry.cache.aliases = make(map[string]struct{})
	}
	entry.cache.aliases[entry.id] = struct{}{}
	f.touchTemplateLocked(entry.cache)
	if old == nil || old == entry.cache {
		return nil
	}
	delete(old.aliases, entry.id)
	if old.idle() {
		return old
	}
	return nil
}

func (f *Firecracker) UnregisterTemplate(id string) error {
	if f.staticTemplateID(id) {
		return errors.New("cannot remove a static Firecracker template")
	}
	f.tplUpdateMu.Lock()
	f.tplMu.Lock()
	entry, ok := f.dynamicTemplates[id]
	var retire *fcTemplateCache
	if ok {
		delete(f.dynamicTemplates, id)
		delete(entry.cache.aliases, id)
		if entry.cache.idle() {
			retire = entry.cache
		}
	}
	f.tplMu.Unlock()
	f.tplUpdateMu.Unlock()
	if !ok {
		return errors.New("unknown Firecracker template")
	}
	f.reclaimTemplate(retire)
	return nil
}

// RetireTemplateCache releases a durable registration that was never installed
// in this worker (for example, after restarting with template sync disabled).
// Use the normal last-reader path so static aliases, live pins and persistent
// VM/snapshot backings have exactly the same protection as on unregister.
func (f *Firecracker) RetireTemplateCache(identity string) {
	if !validSHA256(identity) {
		return
	}
	f.tplMu.Lock()
	cache := f.templateCacheLocked(identity, 0)
	f.tplMu.Unlock()
	f.reclaimTemplate(cache)
}

func (f *Firecracker) registeredTemplate(id string) (fcValidatedTemplate, bool) {
	f.tplMu.RLock()
	defer f.tplMu.RUnlock()
	if entry, ok := f.dynamicTemplates[id]; ok {
		return entry, true
	}
	entry, ok := f.templates[id]
	return entry, ok
}

func (f *Firecracker) staticTemplateID(id string) bool {
	if id == "" && len(f.w.config.Templates) == 0 && f.template != "" {
		return true
	}
	for _, spec := range f.w.config.Templates {
		if spec.ID == id {
			return true
		}
	}
	return false
}

func fcTemplateMetadata(entry fcValidatedTemplate) TemplateMetadata {
	m := entry.manifest
	var launch *imagespec.RuntimePlan
	if plan := entry.appManifest.Launch; plan != nil {
		copyPlan := *plan
		copyPlan.Command = slices.Clone(plan.Command)
		if plan.Readiness != nil {
			probe := *plan.Readiness
			probe.Command = slices.Clone(probe.Command)
			copyPlan.Readiness = &probe
		}
		launch = &copyPlan
	}
	return TemplateMetadata{
		ID:             entry.id,
		ManifestSHA256: entry.identity,
		Profile:        imagespec.Profile{CPUCount: m.VCPUs, MemoryMB: m.MemMiB, DiskSizeMB: m.DiskSizeMB},
		Launch:         launch,
		Manifest:       m,
	}
}
