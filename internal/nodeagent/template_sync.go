package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cwj2001/cellglen/internal/fctemplate"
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

	staging, err := os.MkdirTemp(a.cfg.TemplateCacheDir, ".template-")
	if err != nil {
		return refused("template_cache_unavailable")
	}
	defer os.RemoveAll(staging)
	if _, err = templatebuild.UnpackBundle(ctx, rc, bundle, staging); err != nil {
		if ctx.Err() != nil {
			return refused("request_cancelled")
		}
		return refused("template_bundle_invalid")
	}

	// Do not hold either mutex across the network pull. Serialize cache path
	// publication/revalidation with removal before committing engine and catalog.
	a.templateMu.Lock()
	defer a.templateMu.Unlock()
	if ctx.Err() != nil {
		return refused("request_cancelled")
	}
	finalDir := filepath.Join(a.cfg.TemplateCacheDir, req.TemplateID+"-"+req.ManifestSHA256[:16])
	err = unix.Renameat2(unix.AT_FDCWD, staging, unix.AT_FDCWD, finalDir, unix.RENAME_NOREPLACE)
	newDir := err == nil
	if errors.Is(err, unix.EEXIST) {
		if err = validateCachedTemplate(ctx, finalDir, bundle); err != nil {
			if ctx.Err() != nil {
				return refused("request_cancelled")
			}
			return refused("template_cache_invalid")
		}
	} else if err != nil {
		return refused("template_cache_unavailable")
	}
	keepDir := !newDir
	defer func() {
		if !keepDir {
			_ = os.RemoveAll(finalDir)
		}
	}()

	out, oldDir := a.registerTemplate(ctx, dyn, bundle, finalDir)
	if out.Template != nil {
		keepDir = true
		if oldDir != "" && oldDir != finalDir {
			_ = os.RemoveAll(oldDir)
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
func (a *Agent) registerTemplate(ctx context.Context, dyn worker.DynamicTemplateEngine, bundle templatebuild.BundleManifest, dir string) (response, string) {
	id := bundle.TemplateID
	a.mu.Lock()
	defer a.mu.Unlock()
	if refusal := a.templateSyncRefusalLocked(id); refusal != "" {
		return refused(refusal), ""
	}
	if ctx.Err() != nil {
		return refused("request_cancelled"), ""
	}
	oldDir := a.dynamicTemplateDirs[id]
	if oldDir == dir {
		// Replaying a verified bundle does not change the catalog revision.
		info := a.templates[id]
		return response{Template: &info}, ""
	}
	if oldDir != "" {
		if refusal := a.templateRemovalRefusalLocked(ctx, id); refusal != "" {
			return refused(refusal), ""
		}
	} else {
		a.mu.Unlock()
	}
	profile := bundle.Profile
	meta, err := dyn.RegisterTemplate(ctx, worker.TemplateConfig{
		ID: id, Dir: dir, CPUCount: profile.CPUCount, MemoryMB: profile.MemoryMB, DiskSizeMB: profile.DiskSizeMB,
	})
	if oldDir == "" {
		a.mu.Lock()
		if err == nil {
			if refusal := a.templateSyncRefusalLocked(id); refusal != "" {
				_ = dyn.UnregisterTemplate(id)
				return refused(refusal), ""
			}
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return refused("request_cancelled"), ""
		}
		return refused("template_registration_failed"), ""
	}
	info := TemplateInfo{TemplateID: id, ManifestSHA256: meta.ManifestSHA256, Profile: meta.Profile, Ready: true}
	next := maps.Clone(a.templates)
	next[id] = info
	a.dynamicTemplateDirs[id] = dir
	a.updateTemplateCatalogLocked(next)
	return response{Template: &info}, oldDir
}

func (a *Agent) removeTemplate(ctx context.Context, id string) response {
	if !templatebuild.ValidTemplateID(id) {
		return refused("invalid_request")
	}
	a.templateMu.Lock()
	defer a.templateMu.Unlock()
	a.mu.Lock()
	out, dir := a.unregisterTemplateLocked(ctx, id)
	a.mu.Unlock()
	if dir != "" && os.RemoveAll(dir) != nil {
		// Unregistration committed, but cleanup did not complete.
		return response{Code: "template_cache_cleanup_failed", NativeStarted: true}
	}
	return out
}

func (a *Agent) unregisterTemplateLocked(ctx context.Context, id string) (response, string) {
	if a.closed {
		return refused("closed"), ""
	}
	if ctx.Err() != nil {
		return refused("request_cancelled"), ""
	}
	if a.staticTemplates[id] {
		return refused("template_static_conflict"), ""
	}
	dir := a.dynamicTemplateDirs[id]
	if dir == "" {
		return refused("not_found"), ""
	}
	dyn, ok := a.engine.(worker.DynamicTemplateEngine)
	if !ok {
		return refused("template_sync_unsupported"), ""
	}
	if refusal := a.templateRemovalRefusalLocked(ctx, id); refusal != "" {
		return refused(refusal), ""
	}
	if err := dyn.UnregisterTemplate(id); err != nil {
		return refused("template_unregistration_failed"), ""
	}
	next := maps.Clone(a.templates)
	delete(next, id)
	delete(a.dynamicTemplateDirs, id)
	a.updateTemplateCatalogLocked(next)
	return response{}, dir
}

// Starting, suspended, and removing instances can still depend on their
// template. A failed journal read is not proof that the template is unused.
func (a *Agent) templateRemovalRefusalLocked(ctx context.Context, id string) string {
	var inUse bool
	err := a.journal.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM bindings
		WHERE kind='instance' AND phase NOT IN ('removed','cancelled')
		AND json_extract(CAST(payload AS TEXT),'$.templateId')=?)`, id).Scan(&inUse)
	if err != nil {
		return "template_use_unknown"
	}
	if inUse {
		return "template_in_use"
	}
	return ""
}

func (a *Agent) updateTemplateCatalogLocked(next map[string]TemplateInfo) {
	a.templates = next
	a.templateList = slices.SortedFunc(maps.Values(next), func(x, y TemplateInfo) int {
		return strings.Compare(x.TemplateID, y.TemplateID)
	})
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
