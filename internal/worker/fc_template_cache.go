package worker

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Physical custody is shared by logical aliases, in-flight pins and durable
// VM/snapshot edges. All mutable cache fields are guarded by tplMu.
type fcTemplateCache struct {
	identity    string
	bytes       int64
	static      bool
	aliases     map[string]struct{}
	activePins  int
	lastUsedSeq uint64
	preparing   chan struct{}
}

func (c *fcTemplateCache) idle() bool {
	return !c.static && c.activePins == 0 && len(c.aliases) == 0
}

func (f *Firecracker) templateCacheLocked(identity string, bytes int64) *fcTemplateCache {
	if f.templateCaches == nil {
		f.templateCaches = make(map[string]*fcTemplateCache, len(f.templates)+1)
		for _, boot := range f.templates {
			f.templateCaches[boot.identity] = &fcTemplateCache{identity: boot.identity, static: true}
		}
		if id, ok := strings.CutPrefix(filepath.Base(f.template), fcTemplateBasePrefix); ok {
			f.templateCaches[id] = &fcTemplateCache{identity: id, static: true}
		}
	}
	cache := f.templateCaches[identity]
	if cache == nil {
		cache = &fcTemplateCache{identity: identity}
		f.templateCaches[identity] = cache
	}
	cache.bytes = max(cache.bytes, bytes)
	return cache
}

func (f *Firecracker) touchTemplateLocked(cache *fcTemplateCache) {
	f.templateTouchSeq++
	cache.lastUsedSeq = f.templateTouchSeq
}

func (f *Firecracker) pinTemplateCacheLocked(cache *fcTemplateCache) {
	if cache != nil {
		cache.activePins++
		f.touchTemplateLocked(cache)
	}
}

// A pin is taken in the same critical section as selection. A concurrent
// replacement cannot change this operation's geometry, launch plan or files.
func (f *Firecracker) pinTemplate(id string) (fcValidatedTemplate, bool) {
	f.tplMu.Lock()
	defer f.tplMu.Unlock()
	if entry, ok := f.dynamicTemplates[id]; ok {
		f.pinTemplateCacheLocked(entry.cache)
		return entry, true
	}
	entry, ok := f.templates[id]
	if !ok && len(f.w.config.Templates) == 0 {
		entry = fcValidatedTemplate{cacheDir: f.template, identity: f.validatedIdentity, manifest: f.validatedTemplate, appManifest: f.w.templateManifest}
	}
	return entry, ok
}

// AcquireTemplatePin holds a dynamic alias's physical cache until its caller
// has handed custody to an on-disk backing or abandoned the operation.
func (f *Firecracker) AcquireTemplatePin(id string) (TemplateMetadata, func(), bool) {
	f.tplMu.Lock()
	entry, ok := f.dynamicTemplates[id]
	if ok {
		f.pinTemplateCacheLocked(entry.cache)
	}
	f.tplMu.Unlock()
	if !ok {
		return TemplateMetadata{}, nil, false
	}
	return fcTemplateMetadata(entry), sync.OnceFunc(func() { f.releaseTemplate(entry.cache) }), true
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
	f.pinTemplateCacheLocked(cache)
	return cache
}

func (f *Firecracker) releaseTemplate(cache *fcTemplateCache) {
	if cache == nil {
		return
	}
	f.tplMu.Lock()
	cache.activePins--
	unused := cache.idle()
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
		if cache.idle() {
			pending = append(pending, cache)
		}
	}
	f.tplMu.RUnlock()
	for _, cache := range pending {
		f.reclaimTemplate(cache)
	}
}

func (f *Firecracker) reclaimTemplate(cache *fcTemplateCache) {
	if cache == nil {
		return
	}
	f.tplUpdateMu.Lock()
	defer f.tplUpdateMu.Unlock()
	f.tplMu.Lock()
	defer f.tplMu.Unlock()
	if !cache.idle() || f.templateCaches[cache.identity] != cache || f.templateBackingInUse(fcTemplateBasePrefix+cache.identity) {
		return
	}
	if err := f.removeTemplateCacheLocked(cache); err != nil {
		// Keep the charge and retry on the next backing retirement.
		slog.Warn("Firecracker template cache cleanup pending", "identity", cache.identity, "error", err)
	}
}

func (f *Firecracker) removeTemplateCacheLocked(cache *fcTemplateCache) error {
	home := f.w.config.Home
	parent := filepath.Join(home, "snapshots")
	dir, err := lockFCTemplateParent(parent, unix.LOCK_SH)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := os.RemoveAll(filepath.Join(parent, fcTemplateBasePrefix+cache.identity)); err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		return err
	}
	if err := f.w.resources.ConfirmCacheAbsent("template:"+cache.identity, home); err != nil {
		return err
	}
	delete(f.templateCaches, cache.identity)
	return nil
}

// EvictIdleTemplates makes room for a new physical identity, returning all
// withdrawn aliases even if cleanup or admission fails after earlier evictions.
// The predicate is called under the registry lock and must not acquire locks.
func (f *Firecracker) EvictIdleTemplates(neededBytes, maxDynamicBytes int64, canEvictAliases func(ids []string) bool) (evictedIDs []string, freedBytes int64, err error) {
	if neededBytes < 0 || maxDynamicBytes < 0 {
		return nil, 0, errors.New("invalid Firecracker template cache budget")
	}
	if maxDynamicBytes != 0 && neededBytes > maxDynamicBytes {
		return nil, 0, fmt.Errorf("%w: template exceeds dynamic cache budget", ErrResourceUnavailable)
	}
	f.tplUpdateMu.Lock()
	defer f.tplUpdateMu.Unlock()
	f.tplMu.Lock()
	defer f.tplMu.Unlock()

	resources := f.w.resources
	quota, quotaEnabled := resources.DiskQuota()
	if quotaEnabled && (neededBytes > quota.CacheBudgetBytes || neededBytes > 0 && DefaultTemplateCacheHostInodes > quota.CacheBudgetInodes) {
		return nil, 0, fmt.Errorf("%w: template exceeds host cache budget", ErrResourceUnavailable)
	}
	var dynamicBytes int64
	for _, cache := range f.templateCaches {
		if !cache.static {
			dynamicBytes = saturatingAdd(dynamicBytes, cache.bytes)
		}
	}
	fits := func() bool {
		return (maxDynamicBytes == 0 || dynamicBytes <= maxDynamicBytes-neededBytes) &&
			(!quotaEnabled || neededBytes == 0 || resources.templateCacheSpace(neededBytes))
	}
	if fits() {
		return nil, 0, nil
	}

	var candidates []*fcTemplateCache
	for _, cache := range f.templateCaches {
		if !cache.static && cache.activePins == 0 {
			candidates = append(candidates, cache)
		}
	}
	if len(candidates) > 0 {
		backings := make(map[string]struct{})
		if f.scanTemplateBackings(func(name string) bool {
			backings[name] = struct{}{}
			return true
		}) {
			slices.SortFunc(candidates, func(a, b *fcTemplateCache) int {
				if a.lastUsedSeq < b.lastUsedSeq {
					return -1
				}
				if a.lastUsedSeq > b.lastUsedSeq {
					return 1
				}
				return strings.Compare(a.identity, b.identity)
			})
			var aliases []string
			for _, cache := range candidates {
				if _, inUse := backings[fcTemplateBasePrefix+cache.identity]; inUse {
					continue
				}
				aliases = aliases[:0]
				for id := range cache.aliases {
					aliases = append(aliases, id)
				}
				slices.Sort(aliases)
				if len(aliases) > 0 && (canEvictAliases == nil || !canEvictAliases(aliases)) {
					continue
				}
				// Withdrawal precedes unlink: even a partial removal must not
				// leave a serving alias pointing at incomplete artifacts.
				for _, id := range aliases {
					delete(f.dynamicTemplates, id)
				}
				cache.aliases = nil
				evictedIDs = append(evictedIDs, aliases...)
				if err := f.removeTemplateCacheLocked(cache); err != nil {
					return evictedIDs, freedBytes, err
				}
				freedBytes = saturatingAdd(freedBytes, cache.bytes)
				dynamicBytes -= cache.bytes
				if fits() {
					return evictedIDs, freedBytes, nil
				}
			}
		}
	}
	return evictedIDs, freedBytes, fmt.Errorf("%w: insufficient idle Firecracker template cache", ErrResourceUnavailable)
}

func (n *NodeResources) templateCacheSpace(neededBytes int64) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	bytes, inodes := prospectiveCacheBudget(n.cfg.Disk, n.frame.disk, n.committedCacheBytes, n.committedCacheInodes, n.unconsumedDiskBytes, n.unconsumedDiskInodes)
	return neededBytes <= bytes && DefaultTemplateCacheHostInodes <= inodes
}

func (f *Firecracker) templateBackingInUse(name string) bool {
	return !f.scanTemplateBackings(func(backing string) bool { return backing != name })
}

// Full captures are self-contained. Diffs and origins carry direct immutable
// base edges, including when retained as older backings. Unknown custody must
// never authorize unlinking a potentially live base.
func (f *Firecracker) scanTemplateBackings(yield func(string) bool) bool {
	home := f.w.config.Home
	vms, err := os.ReadDir(filepath.Join(home, "vms"))
	if err != nil && !os.IsNotExist(err) {
		return false
	}
	dir := filepath.Join(home, "snapshots")
	for _, vm := range vms {
		if !vm.IsDir() {
			continue
		}
		origin, err := f.readVMOrigin(vm.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || strings.HasPrefix(origin.BaseSnapshotID, fcTemplateBasePrefix) && !yield(origin.BaseSnapshotID) {
			return false
		}
		if parent, ok := strings.CutPrefix(origin.ParentFullMemPath, dir+"/"); ok {
			if name, ok := strings.CutSuffix(parent, "/snapshot.mem"); ok && strings.HasPrefix(name, fcTemplateBasePrefix) && !yield(name) {
				return false
			}
		}
	}
	snapshots, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, snapshot := range snapshots {
		if !snapshot.IsDir() || strings.HasPrefix(snapshot.Name(), fcTemplateBasePrefix) {
			continue
		}
		meta, err := readFCHibernation(filepath.Join(dir, snapshot.Name()))
		if err != nil || meta != nil && strings.HasPrefix(meta.BaseSnapshotID, fcTemplateBasePrefix) && !yield(meta.BaseSnapshotID) {
			return false
		}
	}
	return true
}
