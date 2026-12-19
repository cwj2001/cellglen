package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
	"golang.org/x/sys/unix"
)

type TemplateSyncRequest struct {
	TemplateID     string `json:"templateID"`
	BuildID        string `json:"buildID"`
	ManifestSHA256 string `json:"manifestSHA256"`
	BundleSHA256   string `json:"bundleSHA256"`
}

// TemplateSyncService distributes templates over the private execution service.
type TemplateSyncService interface {
	SyncTemplate(context.Context, TemplateSyncRequest) (TemplateInfo, error)
	RemoveTemplate(context.Context, string) error
}

func (a *Agent) syncTemplate(ctx context.Context, req TemplateSyncRequest) response {
	if !templatebuild.ValidTemplateID(req.TemplateID) || !templatebuild.ValidBuildID(req.BuildID) ||
		!validCheckpointDigest(req.ManifestSHA256) || !validCheckpointDigest(req.BundleSHA256) {
		return refused("invalid_request")
	}
	dyn, ok := a.engine.(worker.DynamicTemplateEngine)
	if a.templateStore == nil || !ok {
		return refused("template_sync_unsupported")
	}
	a.mu.Lock()
	refusal := a.templateSyncRefusalLocked(req.TemplateID)
	a.mu.Unlock()
	if refusal != "" {
		return refused(refusal)
	}

	rc, bundle, err := a.templateStore.OpenBundle(ctx, req.TemplateID, req.BuildID)
	if err != nil {
		if ctx.Err() != nil {
			return refused("request_cancelled")
		}
		if errors.Is(err, templatebuild.ErrNotFound) {
			return refused("not_found")
		}
		return refused("template_bundle_unavailable")
	}
	defer rc.Close()
	if bundle.TemplateID != req.TemplateID || bundle.BuildID != req.BuildID ||
		bundle.ManifestSHA256 != req.ManifestSHA256 || bundle.BundleSHA256 != req.BundleSHA256 {
		return refused("template_bundle_mismatch")
	}

	if bundle.Validate() != nil {
		return refused("template_bundle_invalid")
	}
	// The staging directory becomes the durable registration source by rename.
	// Its claim follows that directory; the worker separately owns the shared,
	// immutable restore cache (which does not contain the launch manifest).
	reg := templateRegistration{Bundle: bundle, Dir: a.templateDir(bundle), CacheKey: templateStageKeyPrefix + bundle.TemplateID + "-" + bundle.BuildID + "-" + randomID()}
	claim, err := a.reserveTemplateSource(ctx, reg)
	if err != nil {
		if ctx.Err() != nil {
			return refused("request_cancelled")
		}
		return refused("node_capacity")
	}
	staging, err := os.MkdirTemp(a.cfg.TemplateCacheDir, ".template-")
	if err != nil {
		_ = claim.Release()
		return refused("template_cache_unavailable")
	}
	cleanup := func() {
		if os.RemoveAll(staging) != nil {
			_ = claim.MarkUnknown("template-staging-cleanup-failed")
		} else {
			_ = claim.Release()
		}
	}
	if _, err = templatebuild.UnpackBundle(ctx, rc, bundle, staging); err != nil {
		cleanup()
		if ctx.Err() != nil {
			return refused("request_cancelled")
		}
		return refused("template_bundle_invalid")
	}

	// Do not hold either mutex across the network pull. Serialize cache path
	// publication/revalidation with removal before committing engine and catalog.
	a.templateMu.Lock()
	defer a.templateMu.Unlock()
	defer func() {
		if staging != "" {
			cleanup()
		}
	}()
	if ctx.Err() != nil {
		return refused("request_cancelled")
	}
	err = unix.Renameat2(unix.AT_FDCWD, staging, unix.AT_FDCWD, reg.Dir, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EEXIST) {
		if err = validateCachedTemplate(ctx, reg.Dir, bundle); err != nil {
			if ctx.Err() != nil {
				return refused("request_cancelled")
			}
			return refused("template_cache_invalid")
		}
		if old := a.dynamicTemplateDirs[req.TemplateID]; old.Dir == reg.Dir && a.templateReady(req.TemplateID) {
			// The existing directory and its original claim remain authoritative.
			info := a.templates[req.TemplateID]
			return response{Template: &info}
		}
		if os.RemoveAll(staging) != nil {
			return refused("template_cache_unavailable")
		}
	} else if err != nil {
		return refused("template_cache_unavailable")
	}
	staging = reg.Dir
	parent, err := os.Open(a.cfg.TemplateCacheDir)
	if err != nil || errors.Join(parent.Sync(), parent.Close()) != nil || claim.Commit(0, int64(len(bundle.Files)+1)) != nil {
		return refused("template_cache_unavailable")
	}
	out, old := a.registerTemplate(ctx, dyn, reg)
	if out.Template != nil {
		staging = ""
		if old.Dir == reg.Dir {
			// A missing source was repaired. The new claim covers this path.
			_ = a.resources.ConfirmCacheAbsent(old.CacheKey, a.cfg.Worker.Home)
		} else if old.Dir != "" {
			_ = a.cleanupTemplateSource(old)
		}
	}
	return out
}

func (a *Agent) templateSyncRefusalLocked(id string) string {
	if a.closed {
		return "closed"
	}
	if a.staticTemplates[id] {
		return "template_static_conflict"
	}
	if _, installed := a.templates[id]; !installed && len(a.templates) >= PlacementMaxCatalogEntries {
		return "template_catalog_full"
	}
	return ""
}

// The caller holds templateMu. A new ID cannot be admitted until its catalog
// snapshot is published, so unrelated admissions can continue while the worker
// verifies and materializes the VM files. Replacement also needs the admission
// lock, from the final live-binding check through the catalog swap.
func (a *Agent) registerTemplate(ctx context.Context, dyn worker.DynamicTemplateEngine, reg templateRegistration) (response, templateRegistration) {
	id := reg.Bundle.TemplateID
	a.mu.Lock()
	defer a.mu.Unlock()
	old := a.dynamicTemplateDirs[id]
	if refusal := a.templateSyncRefusalLocked(id); refusal != "" {
		return refused(refusal), old
	}
	if old.Dir != "" {
		if refusal := a.templateRemovalRefusalLocked(ctx, id); refusal != "" && (refusal != "template_in_use" || old.Bundle.BundleSHA256 != reg.Bundle.BundleSHA256) {
			return refused(refusal), old
		}
	} else {
		a.mu.Unlock()
	}
	meta, err := dyn.RegisterTemplate(ctx, reg.spec())
	if old.Dir == "" {
		a.mu.Lock()
	}
	if err != nil {
		if ctx.Err() != nil {
			return refused("request_cancelled"), old
		}
		return refused("template_registration_failed"), old
	}
	refusal := a.templateSyncRefusalLocked(id)
	reg.Launch = meta.Launch
	if ctx.Err() != nil {
		refusal = "request_cancelled"
	} else if refusal == "" && (!reg.matches(meta) || a.saveTemplate(ctx, reg) != nil) {
		refusal = "template_registration_failed"
	}
	if refusal != "" {
		if !a.templateReady(id) {
			_ = dyn.UnregisterTemplate(id)
		} else {
			_, _ = dyn.RegisterTemplate(context.Background(), old.spec())
		}
		return refused(refusal), old
	}
	info := reg.info()
	next := maps.Clone(a.templates)
	next[id] = info
	a.dynamicTemplateDirs[id] = reg
	a.updateTemplateCatalogLocked(next)
	return response{Template: &info}, old
}

func (a *Agent) removeTemplate(ctx context.Context, id string) response {
	if !templatebuild.ValidTemplateID(id) {
		return refused("invalid_request")
	}
	a.templateMu.Lock()
	defer a.templateMu.Unlock()
	a.mu.Lock()
	reg := a.dynamicTemplateDirs[id]
	out := a.unregisterTemplateLocked(ctx, id, reg)
	a.mu.Unlock()
	if out.Code == "" && a.cleanupTemplateSource(reg) != nil {
		// Unregistration committed, but cleanup did not complete.
		return response{Code: "template_cache_cleanup_failed", NativeStarted: true}
	}
	return out
}

func (a *Agent) unregisterTemplateLocked(ctx context.Context, id string, reg templateRegistration) response {
	if a.closed {
		return refused("closed")
	}
	if ctx.Err() != nil {
		return refused("request_cancelled")
	}
	if a.staticTemplates[id] {
		return refused("template_static_conflict")
	}
	if refusal := a.templateRemovalRefusalLocked(ctx, id); refusal != "" {
		return refused(refusal)
	}
	if reg.Dir == "" {
		return refused("not_found")
	}
	dyn, ok := a.engine.(worker.DynamicTemplateEngine)
	if !ok {
		return refused("template_sync_unsupported")
	}
	installed := a.templateReady(id)
	if installed {
		if err := dyn.UnregisterTemplate(id); err != nil {
			return refused("template_unregistration_failed")
		}
	}
	if _, err := a.journal.db.Exec("DELETE FROM authority WHERE key=?", templateKey+id); err != nil {
		if installed {
			_, _ = dyn.RegisterTemplate(context.Background(), reg.spec())
		}
		return response{Code: "template_unregistration_failed", NativeStarted: true}
	}
	next := maps.Clone(a.templates)
	delete(next, id)
	delete(a.dynamicTemplateDirs, id)
	a.updateTemplateCatalogLocked(next)
	return response{}
}

// Capture, hibernation and checkpoint import atomically bind a snapshot and
// its private fork. Even runtime-backing members keep that binding until
// retirement; their fork, not the possibly pruned parent, owns the template.
func (a *Agent) templateRemovalRefusalLocked(ctx context.Context, id string) string {
	var use int
	err := a.journal.db.QueryRowContext(ctx, `WITH dependencies AS (
		SELECT CASE b.kind
			WHEN 'instance' THEN json_extract(CAST(b.payload AS TEXT),'$.templateId')
			WHEN 'snapshot' THEN json_extract(CAST(f.payload AS TEXT),'$.source.templateId')
		END AS template FROM bindings b LEFT JOIN forks f ON f.id=b.id
		WHERE b.phase NOT IN ('removed','cancelled')
	) SELECT coalesce(max(CASE WHEN template=? THEN 2 WHEN template IS NULL OR template='' THEN 1 ELSE 0 END),0)
	FROM dependencies`, id).Scan(&use)
	if err != nil || use == 1 {
		return "template_use_unknown"
	}
	if use == 2 {
		return "template_in_use"
	}
	return ""
}

const (
	templateKey                = "dynamic-template:"
	templateStageKeyPrefix     = "tplstage-"
	legacyTemplateSourcePrefix = "template-source:"
)

// One atomic authority row is the commit point. Never infer registrations
// from directory contents: a crash can leave an unpublished or retired copy.
type templateRegistration struct {
	Bundle   templatebuild.BundleManifest `json:"bundle"`
	Dir      string                       `json:"dir"`
	CacheKey string                       `json:"cacheKey"`
	Launch   *imagespec.RuntimePlan       `json:"launch,omitempty"`
}

func (a *Agent) templateDir(b templatebuild.BundleManifest) string {
	return filepath.Join(a.cfg.TemplateCacheDir, b.TemplateID+"-"+b.ManifestSHA256[:16])
}

func (r templateRegistration) spec() worker.TemplateConfig {
	p := r.Bundle.Profile
	return worker.TemplateConfig{ID: r.Bundle.TemplateID, Dir: r.Dir, CPUCount: p.CPUCount, MemoryMB: p.MemoryMB, DiskSizeMB: p.DiskSizeMB}
}

func (r templateRegistration) info() TemplateInfo {
	return TemplateInfo{TemplateID: r.Bundle.TemplateID, ManifestSHA256: r.Bundle.ManifestSHA256, Profile: r.Bundle.Profile, Ready: true}
}

func (r templateRegistration) matches(meta worker.TemplateMetadata) bool {
	return meta.ID == r.Bundle.TemplateID && meta.ManifestSHA256 == r.Bundle.ManifestSHA256 && meta.Profile == r.Bundle.Profile && reflect.DeepEqual(meta.Launch, r.Launch)
}

func (a *Agent) saveTemplate(ctx context.Context, reg templateRegistration) error {
	raw, err := json.Marshal(reg)
	if err == nil {
		_, err = a.journal.db.ExecContext(ctx, "INSERT INTO authority(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", templateKey+reg.Bundle.TemplateID, raw)
	}
	return err
}

func (a *Agent) reserveTemplateSource(ctx context.Context, reg templateRegistration) (*worker.DiskCacheClaim, error) {
	if !a.resources.DiskQuotaEnabled() {
		return nil, nil
	}
	// Validate bounds the sum (including tar padding) to 5 TiB.
	bytes := int64(4096) // directory
	for _, file := range reg.Bundle.Files {
		bytes += (file.RawBytes + 4095) &^ 4095
	}
	return a.resources.ReserveCache(ctx, reg.CacheKey, worker.DiskCacheTemplate, a.cfg.Worker.Home, bytes, int64(len(reg.Bundle.Files)+1))
}

func (a *Agent) cleanupTemplateSource(reg templateRegistration) error {
	if err := os.RemoveAll(reg.Dir); err != nil {
		return errors.Join(err, a.resources.MarkCacheUnknown(reg.CacheKey, a.cfg.Worker.Home, "template-source-cleanup-failed"))
	}
	return a.resources.ConfirmCacheAbsent(reg.CacheKey, a.cfg.Worker.Home)
}

// Rebuild the catalog before loading any instance, fork or suspension proof.
func (a *Agent) restoreTemplates(ctx context.Context) error {
	if err := a.resources.VerifyStoragePath(a.cfg.TemplateCacheDir); err != nil {
		return err
	}
	dyn, ok := a.engine.(worker.DynamicTemplateEngine)
	if !ok {
		return nil
	}
	rows, err := a.journal.db.QueryContext(ctx, "SELECT key,value FROM authority WHERE key GLOB 'dynamic-template:*' ORDER BY key")
	if err != nil {
		return err
	}
	defer rows.Close()
	ownedDirs := make(map[string]bool)
	ownedKeys := make(map[string]bool)
	for rows.Next() {
		var key string
		var raw []byte
		if err := rows.Scan(&key, &raw); err != nil {
			return err
		}
		var reg templateRegistration
		if json.Unmarshal(raw, &reg) != nil || reg.Bundle.Validate() != nil || key != templateKey+reg.Bundle.TemplateID ||
			reg.Dir != a.templateDir(reg.Bundle) || !(strings.HasPrefix(reg.CacheKey, templateStageKeyPrefix) || strings.HasPrefix(reg.CacheKey, legacyTemplateSourcePrefix)) {
			continue
		}
		ownedDirs[reg.Dir], ownedKeys[reg.CacheKey] = true, true
		id := reg.Bundle.TemplateID
		if a.templateSyncRefusalLocked(id) != "" {
			continue
		}
		// Keep custody of unavailable entries for repair or explicit removal,
		// but never advertise them or accept new instances against them.
		a.dynamicTemplateDirs[id] = reg
		if _, err := os.Lstat(reg.Dir); errors.Is(err, os.ErrNotExist) {
			if err = a.resources.ConfirmCacheAbsent(reg.CacheKey, a.cfg.Worker.Home); err != nil {
				return err
			}
			continue
		}
		claim, err := a.reserveTemplateSource(ctx, reg)
		if err != nil {
			return err
		}
		if err = claim.Commit(0, int64(len(reg.Bundle.Files)+1)); err != nil {
			return err
		}
		if validateCachedTemplate(ctx, reg.Dir, reg.Bundle) != nil {
			continue
		}
		meta, err := dyn.RegisterTemplate(ctx, reg.spec())
		if err != nil {
			continue
		}
		if !reg.matches(meta) {
			_ = dyn.UnregisterTemplate(id)
			continue
		}
		a.templates[id] = reg.info()
	}
	if err := rows.Err(); err != nil {
		return err
	}
	a.templateList = sortedTemplates(a.templates)

	// Before RPCs start, the journal is the sole owner of this private
	// directory. Remove interrupted extractions and retired sources before
	// releasing any of their reservations, including pre-upgrade claims.
	entries, err := os.ReadDir(a.cfg.TemplateCacheDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		path := filepath.Join(a.cfg.TemplateCacheDir, entry.Name())
		if !ownedDirs[path] {
			if err := os.RemoveAll(path); err != nil {
				return err
			}
		}
	}
	keys, err := a.resources.ListCacheKeys(a.cfg.Worker.Home, templateStageKeyPrefix, legacyTemplateSourcePrefix)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if !ownedKeys[key] {
			if err := a.resources.ConfirmCacheAbsent(key, a.cfg.Worker.Home); err != nil {
				return err
			}
		}
	}
	return nil
}

func sortedTemplates(templates map[string]TemplateInfo) []TemplateInfo {
	return slices.SortedFunc(maps.Values(templates), func(x, y TemplateInfo) int {
		return strings.Compare(x.TemplateID, y.TemplateID)
	})
}

func (a *Agent) updateTemplateCatalogLocked(next map[string]TemplateInfo) {
	a.templates = next
	a.templateList = sortedTemplates(next)
	a.catalogRevision++
	a.publishTemplateCatalog()
	a.cacheInfoEnvelope()
}

// The Firecracker manifest identity covers the three VM artifacts, but not the
// optional application launch manifest. Reusing the cache verifies both.
func validateCachedTemplate(ctx context.Context, dir string, bundle templatebuild.BundleManifest) error {
	invalid := errors.New("existing template cache does not match bundle")
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return invalid
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(bundle.Files) {
		return invalid
	}
	for i, entry := range entries {
		file := bundle.Files[i] // The validated bundle manifest is sorted by name.
		if entry.Name() != file.Name {
			return invalid
		}
		if file.Name != "manifest.json" && file.Name != "template.json" {
			continue
		}
		f, err := os.OpenFile(filepath.Join(dir, file.Name), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() != file.RawBytes {
			_ = f.Close()
			return invalid
		}
		hash := sha256.New()
		n, err := io.Copy(hash, io.LimitReader(f, file.RawBytes))
		if closeErr := f.Close(); err != nil || closeErr != nil || n != file.RawBytes || hex.EncodeToString(hash.Sum(nil)) != file.RawSHA256 {
			return invalid
		}
	}
	manifest, err := fctemplate.Read(dir)
	if err != nil {
		return err
	}
	id, err := manifest.Identity()
	if err != nil || id != bundle.ManifestSHA256 {
		return invalid
	}
	return manifest.ValidateArtifactsContext(ctx, dir)
}
