package worker

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// Each dynamic ID and each active reader owns one reference under tplMu.
// A zero-ref entry stays indexed until all durable backing edges disappear.
// The immutable identity is also the persistent quota key: on restart the
// reused DiskCacheClaim deliberately cannot release the original claim.
type fcTemplateCache struct {
	identity string
	refs     int
}

func (f *Firecracker) referenceTemplateLocked(entry fcValidatedTemplate) *fcTemplateCache {
	// Static registrations live for the lifetime of the worker.
	if entry.cacheDir == f.template {
		return nil
	}
	for _, boot := range f.templates {
		if entry.identity == boot.identity {
			return nil
		}
	}
	if f.templateCaches == nil {
		f.templateCaches = make(map[string]*fcTemplateCache)
	}
	cache := f.templateCaches[entry.identity]
	if cache == nil {
		cache = &fcTemplateCache{identity: entry.identity}
		f.templateCaches[entry.identity] = cache
	}
	cache.refs++
	return cache
}

// A pin is taken in the same critical section as selection. A concurrent
// replacement cannot change this operation's geometry, launch plan or files.
func (f *Firecracker) pinTemplate(id string) (fcValidatedTemplate, bool) {
	f.tplMu.Lock()
	defer f.tplMu.Unlock()
	if entry, ok := f.dynamicTemplates[id]; ok {
		if entry.cache != nil {
			entry.cache.refs++
		}
		return entry, true
	}
	entry, ok := f.templates[id]
	if !ok && len(f.w.config.Templates) == 0 {
		entry = fcValidatedTemplate{cacheDir: f.template, identity: f.validatedIdentity, manifest: f.validatedTemplate, appManifest: f.w.templateManifest}
	}
	return entry, ok
}

// Compact snapshots and VM origins name the immutable base, not a registry
// entry. Such a reader can legitimately outlive the last logical ID.
func (f *Firecracker) pinTemplateBase(base string) *fcTemplateCache {
	identity, ok := strings.CutPrefix(base, fcTemplateBasePrefix)
	if !ok {
		return nil
	}
	f.tplMu.Lock()
	defer f.tplMu.Unlock()
	cache := f.templateCaches[identity]
	if cache != nil {
		cache.refs++
	}
	return cache
}

func (f *Firecracker) releaseTemplate(cache *fcTemplateCache) {
	if cache == nil {
		return
	}
	f.tplMu.Lock()
	cache.refs--
	unused := cache.refs == 0
	f.tplMu.Unlock()
	if unused {
		f.reclaimTemplate(cache)
	}
}

// Called after removing an on-disk origin or snapshot. There is no directory
// walk on the ordinary path while every template is still registered.
func (f *Firecracker) reapTemplateBackings() {
	f.tplMu.RLock()
	var pending []*fcTemplateCache
	for _, cache := range f.templateCaches {
		if cache.refs == 0 {
			pending = append(pending, cache)
		}
	}
	f.tplMu.RUnlock()
	for _, cache := range pending {
		f.reclaimTemplate(cache)
	}
}

func (f *Firecracker) reclaimTemplate(cache *fcTemplateCache) {
	// Serialize the last unlink and ledger release with every cache publisher.
	f.tplUpdateMu.Lock()
	defer f.tplUpdateMu.Unlock()
	name := fcTemplateBasePrefix + cache.identity
	if f.templateBackingInUse(name) {
		return
	}
	f.tplMu.Lock()
	if cache.refs != 0 || f.templateCaches[cache.identity] != cache {
		f.tplMu.Unlock()
		return
	}
	delete(f.templateCaches, cache.identity)
	f.tplMu.Unlock()
	home := f.w.config.Home
	parent := filepath.Join(home, "snapshots")
	err := os.RemoveAll(filepath.Join(parent, name))
	if err == nil {
		err = syncFCPath(parent)
	}
	if err == nil {
		err = f.w.resources.ConfirmCacheAbsent("template:"+cache.identity, home)
	}
	if err != nil {
		// Unregistration is already visible. Retain the charge and retry on
		// the next backing retirement instead of reporting a false rollback.
		f.tplMu.Lock()
		f.templateCaches[cache.identity] = cache
		f.tplMu.Unlock()
		slog.Warn("Firecracker template cache cleanup pending", "identity", cache.identity, "error", err)
	}
}

// Full captures are self-contained. Diff captures and VM origins carry the
// direct immutable base edge, including when retained as older backings.
// Unknown custody must never authorize unlinking a potentially live base.
func (f *Firecracker) templateBackingInUse(name string) bool {
	home := f.w.config.Home
	vms, err := os.ReadDir(filepath.Join(home, "vms"))
	if err != nil && !os.IsNotExist(err) {
		return true
	}
	for _, vm := range vms {
		if !vm.IsDir() {
			continue
		}
		origin, err := f.readVMOrigin(vm.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || origin.BaseSnapshotID == name || origin.ParentFullMemPath == filepath.Join(home, "snapshots", name, "snapshot.mem") {
			return true
		}
	}
	dir := filepath.Join(home, "snapshots")
	snapshots, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	for _, snapshot := range snapshots {
		if !snapshot.IsDir() || strings.HasPrefix(snapshot.Name(), fcTemplateBasePrefix) {
			continue
		}
		meta, err := readFCHibernation(filepath.Join(dir, snapshot.Name()))
		if err != nil || meta != nil && meta.BaseSnapshotID == name {
			return true
		}
	}
	return false
}
