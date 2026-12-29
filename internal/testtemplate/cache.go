// Package testtemplate supplies the disk-backed bundle engine for node and controller tests.
package testtemplate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/worker"
)

func New(home string, resources *worker.NodeResources) *Cache {
	return &Cache{home: home, resources: resources, aliases: make(map[string]string), entries: make(map[string]*cacheEntry)}
}

// The worker package exercises Firecracker's allocator and backing ownership.
// This adapter connects a disk cache to the real agent, journal, template store
// and checkpoint service without requiring the host jail authority or a VM.
type Cache struct {
	home      string
	resources *worker.NodeResources
	mu        sync.Mutex
	seq       int
	aliases   map[string]string
	entries   map[string]*cacheEntry
	OnStage   func(string)
	OnRelease func(string)
}

type cacheEntry struct {
	bytes     int64
	pins      int
	seq       int
	plan      *imagespec.RuntimePlan
	manifest  fctemplate.Manifest
	preparing chan struct{}
}

func (e *Cache) Path(id string) string {
	return filepath.Join(e.home, "snapshots", "template-"+id)
}

func (e *Cache) TemplateBundleResident(id string) bool {
	_, err := os.Stat(e.Path(id))
	return err == nil
}

func (e *Cache) PrepareTemplateBundle(ctx context.Context, s worker.TemplateBundleSource, limit int64, unpack func(context.Context, string) error) (worker.PreparedTemplateBundle, error) {
	for {
		e.mu.Lock()
		entry := e.entries[s.ManifestSHA256]
		if entry != nil && entry.preparing != nil {
			done := entry.preparing
			e.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if entry == nil {
			size := worker.TemplateBundleCacheBytes(s.Files)
			if limit > 0 && size+e.cacheBytesLocked() > limit {
				e.mu.Unlock()
				return nil, errors.Join(worker.ErrTemplateBundleCacheAdmission, worker.ErrResourceUnavailable)
			}
			entry = &cacheEntry{bytes: size, preparing: make(chan struct{}), pins: 1}
			e.entries[s.ManifestSHA256] = entry
			e.mu.Unlock()
			err := e.materialize(ctx, s, entry, unpack)
			e.mu.Lock()
			close(entry.preparing)
			entry.preparing = nil
			if err != nil {
				delete(e.entries, s.ManifestSHA256)
				e.mu.Unlock()
				if errors.Is(err, worker.ErrResourceUnavailable) {
					err = errors.Join(worker.ErrTemplateBundleCacheAdmission, err)
				}
				return nil, err
			}
			entry.pins--
		}
		e.seq++
		entry.seq = e.seq
		entry.pins++
		m := entry.manifest
		meta := worker.TemplateMetadata{ID: s.ID, ManifestSHA256: s.ManifestSHA256, Profile: imagespec.Profile{CPUCount: m.VCPUs, MemoryMB: m.MemMiB, DiskSizeMB: m.DiskSizeMB}, Manifest: m, Launch: entry.plan}
		e.mu.Unlock()
		return &preparedBundle{cache: e, meta: meta}, nil
	}
}

func (e *Cache) materialize(ctx context.Context, s worker.TemplateBundleSource, entry *cacheEntry, unpack func(context.Context, string) error) error {
	path := e.Path(s.ManifestSHA256)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if unpack == nil && s.LegacyDir == "" {
			return worker.ErrTemplateBundleNotResident
		}
		if err := e.install(ctx, s, entry.bytes, unpack); err != nil {
			return err
		}
	}
	m, err := fctemplate.Read(path)
	if err != nil {
		return err
	}
	if id, err := m.Identity(); err != nil || id != s.ManifestSHA256 || m.ValidateArtifactsContext(ctx, path) != nil {
		return worker.ErrTemplateBundleCorrupt
	}
	entry.manifest = m
	if file := s.Files[0]; file.Name == "manifest.json" {
		raw, err := os.ReadFile(filepath.Join(path, file.Name))
		hash := sha256.Sum256(raw)
		if err != nil || hex.EncodeToString(hash[:]) != file.RawSHA256 {
			return worker.ErrTemplateBundleCorrupt
		}
		var manifest imagespec.Manifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return err
		}
		entry.plan = manifest.Launch
	}
	return nil
}

type preparedBundle struct {
	cache *Cache
	meta  worker.TemplateMetadata
}

func (p *preparedBundle) Metadata() worker.TemplateMetadata { return p.meta }

func (p *preparedBundle) StagePublication() (worker.TemplateAliasUpdate, error) {
	if p.cache.OnStage != nil {
		p.cache.OnStage(p.meta.ManifestSHA256)
	}
	return p.cache.stageAlias(p.meta.ID, p.meta.ManifestSHA256), nil
}

func (p *preparedBundle) Release() {
	if p.cache.OnRelease != nil {
		p.cache.OnRelease(p.meta.ManifestSHA256)
	}
	p.cache.unpin(p.meta.ManifestSHA256)
}

func (e *Cache) install(ctx context.Context, s worker.TemplateBundleSource, bytes int64, unpack func(context.Context, string) error) error {
	claim, err := e.resources.ReserveCache(ctx, "template:"+s.ManifestSHA256, worker.DiskCacheTemplate, e.home, bytes, worker.DefaultTemplateCacheHostInodes)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = claim.Release()
		}
	}()
	parent := filepath.Dir(e.Path(s.ManifestSHA256))
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(parent, ".stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if unpack != nil {
		err = unpack(ctx, dir)
	} else {
		err = os.CopyFS(dir, os.DirFS(s.LegacyDir))
	}
	if err == nil {
		err = os.Rename(dir, e.Path(s.ManifestSHA256))
	}
	if err == nil {
		err = claim.Commit(0, int64(len(s.Files)+1))
	}
	committed = err == nil
	return err
}

func (e *Cache) InstallTemplateBundle(ctx context.Context, s worker.TemplateBundleSource, unpack func(context.Context, string) error) (worker.TemplateMetadata, error) {
	prepared, err := e.PrepareTemplateBundle(ctx, s, 0, unpack)
	if err != nil {
		return worker.TemplateMetadata{}, err
	}
	defer prepared.Release()
	if cleanup := e.stageAlias(s.ID, s.ManifestSHA256)(true); cleanup != nil {
		cleanup()
	}
	return prepared.Metadata(), nil
}

func (e *Cache) RegisterTemplate(context.Context, worker.TemplateConfig) (worker.TemplateMetadata, error) {
	return worker.TemplateMetadata{}, errors.ErrUnsupported // The single-copy boundary must never use legacy registration.
}

func (e *Cache) UnregisterTemplate(id string) error {
	update, err := e.StageTemplateWithdrawal(id)
	if err != nil {
		return err
	}
	if cleanup := update(true); cleanup != nil {
		cleanup()
	}
	return nil
}

func (e *Cache) StageTemplateWithdrawal(id string) (worker.TemplateAliasUpdate, error) {
	return e.stageAlias(id, ""), nil
}

func (e *Cache) stageAlias(id, identity string) worker.TemplateAliasUpdate {
	return func(committed bool) func() {
		if !committed {
			return nil
		}
		e.mu.Lock()
		old := e.aliases[id]
		if identity == "" {
			delete(e.aliases, id)
		} else {
			e.aliases[id] = identity
		}
		e.mu.Unlock()
		if old == "" || old == identity {
			return nil
		}
		return func() {
			e.mu.Lock()
			defer e.mu.Unlock()
			_ = e.reclaimUnreferenced(old)
		}
	}
}

func (e *Cache) unpin(identity string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.entries[identity].pins--
	_ = e.reclaimUnreferenced(identity)
}

func (e *Cache) reclaimUnreferenced(identity string) error {
	if entry := e.entries[identity]; entry == nil || entry.pins != 0 {
		return nil
	}
	for _, other := range e.aliases {
		if other == identity {
			return nil
		}
	}
	if err := os.RemoveAll(e.Path(identity)); err != nil {
		return err
	}
	delete(e.entries, identity)
	return e.resources.ConfirmCacheAbsent("template:"+identity, e.home)
}

func (e *Cache) AcquireTemplatePin(id string) (worker.TemplateMetadata, func(), bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	identity, ok := e.aliases[id]
	if !ok {
		return worker.TemplateMetadata{}, nil, false
	}
	entry := e.entries[identity]
	m := entry.manifest
	e.seq++
	entry.seq = e.seq
	entry.pins++
	meta := worker.TemplateMetadata{ID: id, ManifestSHA256: identity, Profile: imagespec.Profile{CPUCount: m.VCPUs, MemoryMB: m.MemMiB, DiskSizeMB: m.DiskSizeMB}, Manifest: m, Launch: entry.plan}
	return meta, func() { e.unpin(identity) }, true
}

func (e *Cache) cacheBytesLocked() int64 {
	var bytes int64
	for _, x := range e.entries {
		bytes += x.bytes
	}
	return bytes
}

func (e *Cache) EvictIdleTemplatesForBundle(s worker.TemplateBundleSource, max int64, allowed func([]string) bool) (ids []string, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	bytes := e.cacheBytesLocked()
	needed := worker.TemplateBundleCacheBytes(s.Files)
	if entry := e.entries[s.ManifestSHA256]; entry != nil {
		needed -= entry.bytes
	}
	for max > 0 && needed+bytes > max {
		var oldest int
		var victim string
		var aliases []string
		for identity, x := range e.entries {
			if identity == s.ManifestSHA256 || x.pins != 0 || victim != "" && x.seq >= oldest {
				continue
			}
			var candidates []string
			for id, other := range e.aliases {
				if other == identity {
					candidates = append(candidates, id)
				}
			}
			if allowed(candidates) {
				victim, oldest, aliases = identity, x.seq, candidates
			}
		}
		if victim == "" {
			return ids, worker.ErrResourceUnavailable
		}
		size := e.entries[victim].bytes
		for _, id := range aliases {
			delete(e.aliases, id)
		}
		if err := e.reclaimUnreferenced(victim); err != nil {
			return ids, err
		}
		ids, bytes = append(ids, aliases...), bytes-size
	}
	return ids, nil
}
