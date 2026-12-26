package nodeagent

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

// TemplateBuildRemovalService can remove and retire one build without touching
// a different build that now uses the same public template ID.
type TemplateBuildRemovalService interface {
	RemoveTemplateBuild(ctx context.Context, id, buildID string) error
}

const retiredTemplateBuildKey = "retired-template-build:"

func templateRetirementKey(id, buildID string) string {
	return retiredTemplateBuildKey + id + ":" + buildID
}

func (a *Agent) syncLegacyTemplate(ctx context.Context, dyn worker.DynamicTemplateEngine, req TemplateSyncRequest) response {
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
	if !req.matches(bundle) {
		return refused("template_bundle_mismatch")
	}

	if bundle.Validate() != nil {
		return refused("template_bundle_invalid")
	}
	// The staging directory becomes the durable registration source by rename.
	// Its claim follows that directory; the worker separately owns the shared,
	// immutable restore cache (which does not contain the launch manifest).
	root, err := a.openTemplateCache(a.cfg.TemplateCacheDir, a.templateCacheID)
	if err != nil {
		return refused("template_cache_unavailable")
	}
	defer root.Close()
	reg := templateRegistration{Bundle: bundle, Dir: a.templateDir(bundle), CacheKey: templateStageKeyPrefix + randomID()}
	source := a.templateSource(reg)
	// Record the exact staging name before reserving anything. A prefix in
	// the shared quota ledger alone cannot tell us which root owns a claim.
	if err := a.trackTemplateSource(ctx, reg.CacheKey, source); err != nil {
		return refused("template_cache_unavailable")
	}
	claim, err := a.reserveTemplateSource(ctx, reg)
	if err != nil {
		_ = a.forgetTemplateSource(reg.CacheKey)
		if ctx.Err() != nil {
			return refused("request_cancelled")
		}
		return refused("node_capacity")
	}
	staging := filepath.Join(a.cfg.TemplateCacheDir, reg.CacheKey)
	if err := unix.Mkdirat(int(root.Fd()), reg.CacheKey, 0700); err != nil {
		if claim.Release() == nil {
			_ = a.forgetTemplateSource(reg.CacheKey)
		}
		return refused("template_cache_unavailable")
	}
	if _, err = templatebuild.UnpackBundle(ctx, rc, bundle, staging); err != nil {
		_ = a.reclaimTemplateSource(reg.CacheKey, source, true)
		if ctx.Err() != nil {
			return refused("request_cancelled")
		}
		return refused("template_bundle_invalid")
	}

	// Do not hold either mutex across the network pull. Serialize cache path
	// publication/revalidation with removal before committing engine and catalog.
	a.templateMu.Lock()
	defer a.templateMu.Unlock()
	renamed, registered := false, false
	defer func() {
		if !registered {
			_ = a.reclaimTemplateSource(reg.CacheKey, source, !renamed)
		}
	}()
	if ctx.Err() != nil {
		return refused("request_cancelled")
	}
	if code := a.templateRetirementRefusal(ctx, req); code != "" {
		return refused(code)
	}
	// The inode follows the rename. Persist it before either name can be
	// the only surviving copy, without granting custody of a losing target.
	if err := a.bindTemplateSource(ctx, reg.CacheKey, &source, staging); err != nil {
		return refused("template_cache_unavailable")
	}
	err = unix.Renameat2(int(root.Fd()), reg.CacheKey, int(root.Fd()), filepath.Base(reg.Dir), unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EEXIST) {
		if err = validateCachedTemplate(ctx, reg.Dir, bundle); err != nil {
			if ctx.Err() != nil {
				return refused("request_cancelled")
			}
			return refused("template_cache_invalid")
		}
		if old := a.dynamicTemplateDirs[req.TemplateID]; req.matches(old.Bundle) && a.templateReady(req.TemplateID) {
			// The existing directory and its original claim remain authoritative.
			info := old.info()
			return response{Template: &info}
		}
		if _, err := removeTemplateEntry(root, reg.CacheKey, source.Inode); err != nil {
			return refused("template_cache_unavailable")
		}
		if err := a.bindTemplateSource(ctx, reg.CacheKey, &source, reg.Dir); err != nil {
			return refused("template_cache_unavailable")
		}
	} else if err != nil {
		return refused("template_cache_unavailable")
	} else {
		renamed = true
	}
	if root.Sync() != nil || claim.Commit(0, int64(len(bundle.Files)+1)) != nil {
		return refused("template_cache_unavailable")
	}
	out, old := a.registerTemplate(ctx, dyn, reg)
	if out.Template != nil {
		registered = true
		if old.Dir != "" {
			_ = a.cleanupTemplateSource(old, old.Dir == reg.Dir)
		}
	}
	return out
}

func (a *Agent) templateRetirementRefusal(ctx context.Context, req TemplateSyncRequest) string {
	var retired int
	err := a.journal.reader().QueryRowContext(ctx, "SELECT 1 FROM authority WHERE key=?", templateRetirementKey(req.TemplateID, req.BuildID)).Scan(&retired)
	switch {
	case err == nil:
		return "not_found"
	case ctx.Err() != nil:
		return "request_cancelled"
	case !errors.Is(err, sql.ErrNoRows):
		return "template_registration_failed"
	default:
		return ""
	}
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
	next := maps.Clone(a.templates)
	next[id] = reg.info()
	a.dynamicTemplateDirs[id] = reg
	a.updateTemplateCatalogLocked(next)
	info := reg.info()
	return response{Template: &info}, old
}

func (a *Agent) removeTemplate(ctx context.Context, id, buildID string) response {
	if !templatebuild.ValidTemplateID(id) || buildID != "" && !templatebuild.ValidBuildID(buildID) {
		return refused("invalid_request")
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return refused("closed")
	}
	a.wg.Add(1)
	a.mu.Unlock()
	defer a.wg.Done()
	var cleanup func()
	defer func() {
		if cleanup != nil {
			cleanup()
		}
	}()
	a.templateMu.Lock()
	defer a.templateMu.Unlock()
	a.mu.Lock()
	installed := a.templateReady(id)
	var reg templateRegistration
	out := a.unregisterTemplateLocked(ctx, id, buildID, &reg, &cleanup)
	a.mu.Unlock()
	if out.Code != "" || reg.Bundle.ManifestSHA256 == "" {
		return out
	}
	if !installed {
		a.retireTemplateCache(reg.Bundle.ManifestSHA256)
	}
	if reg.Dir != "" && a.cleanupTemplateSource(reg, false) != nil {
		_ = a.resources.MarkCacheUnknown(reg.CacheKey, a.cfg.Worker.Home, "template-source-cleanup-failed")
		// Unregistration committed, but cleanup did not complete.
		return response{Code: "template_cache_cleanup_failed", NativeStarted: true}
	}
	return out
}

// With no installed registration, the worker cannot see other offline
// journal aliases. Retire only the last one, while holding templateMu.
func (a *Agent) retireTemplateCache(identity string) {
	reaper, ok := a.engine.(interface{ RetireTemplateCache(string) })
	if !ok {
		return
	}
	for _, reg := range a.dynamicTemplateDirs {
		if !reg.Evicted && reg.Bundle.ManifestSHA256 == identity {
			return
		}
	}
	reaper.RetireTemplateCache(identity)
}

func (a *Agent) unregisterTemplateLocked(ctx context.Context, id, buildID string, reg *templateRegistration, cleanup *func()) response {
	if a.closed {
		return refused("closed")
	}
	if ctx.Err() != nil {
		return refused("request_cancelled")
	}
	if buildID == "" {
		if a.staticTemplates[id] {
			return refused("template_static_conflict")
		}
		if refusal := a.templateRemovalRefusalLocked(ctx, id); refusal != "" {
			return refused(refusal)
		}
	}
	// Neither a disabled store nor a failed restore proves journal absence.
	var raw []byte
	err := a.journal.reader().QueryRowContext(ctx, "SELECT value FROM authority WHERE key=?", templateKey+id).Scan(&raw)
	missing := errors.Is(err, sql.ErrNoRows) && (!a.templateReady(id) || a.staticTemplates[id])
	if !missing && (err != nil || !decodeTemplateRegistration(raw, id, reg)) {
		return refused("template_unregistration_failed")
	}
	if buildID != "" {
		if missing || reg.Bundle.BuildID != buildID {
			*reg = templateRegistration{}
			// Retire the exact generation even when absent, so a sync RPC
			// still staging its artifacts cannot subsequently resurrect it.
			if _, err := a.journal.db.ExecContext(ctx, `INSERT INTO authority(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING`, templateRetirementKey(id, buildID), ""); err != nil {
				return refused("template_unregistration_failed")
			}
			return response{}
		}
		if a.staticTemplates[id] {
			return refused("template_static_conflict")
		}
		if refusal := a.templateRemovalRefusalLocked(ctx, id); refusal != "" {
			return refused(refusal)
		}
	} else if missing {
		return refused("not_found")
	}
	dyn, ok := a.engine.(worker.DynamicTemplateEngine)
	installed := a.templateReady(id)
	if installed && !ok {
		return refused("template_sync_unsupported")
	}
	if bundle, ok := dyn.(templateBundleEngine); installed && reg.Dir == "" && ok {
		update, err := bundle.StageTemplateWithdrawal(id)
		if err != nil {
			return refused("template_unregistration_failed")
		}
		unfence := a.fenceTemplatePublicationLocked(id)
		a.mu.Unlock()
		err = a.deleteTemplateRegistration(ctx, id, buildID, raw)
		a.mu.Lock()
		*cleanup = update(err == nil)
		unfence(err == nil)
		if err != nil {
			return refused("template_unregistration_failed")
		}
	} else {
		if installed {
			if err := dyn.UnregisterTemplate(id); err != nil {
				return refused("template_unregistration_failed")
			}
		}
		if err := a.deleteTemplateRegistration(ctx, id, buildID, raw); err != nil {
			if installed {
				_, _ = adoptTemplateRegistration(context.Background(), dyn, *reg)
			}
			return response{Code: "template_unregistration_failed", NativeStarted: true}
		}
	}
	delete(a.dynamicTemplateDirs, id)
	if installed {
		next := maps.Clone(a.templates)
		delete(next, id)
		a.updateTemplateCatalogLocked(next)
	}
	return response{}
}

func (a *Agent) deleteTemplateRegistration(ctx context.Context, id, buildID string, expected []byte) error {
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The initial lookup uses the WAL reader. Require the writer to retire
	// exactly that row before withdrawing the alias or reclaiming its files.
	result, err := tx.ExecContext(ctx, "DELETE FROM authority WHERE key=? AND CAST(value AS BLOB)=?", templateKey+id, expected)
	if err != nil {
		return err
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return errTemplateCustody
	}
	if buildID != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO authority(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING`, templateRetirementKey(id, buildID), ""); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// A batched admission releases mu before its binding is visible to WAL readers.
// Its reservation pins the selected generation until the commit settles.
func (a *Agent) templateAdmissionPendingLocked(id string) bool {
	for _, admission := range a.journal.admittingKeys {
		if admission.templateID == id {
			return true
		}
	}
	return false
}

func (a *Agent) templateRemovalRefusalLocked(ctx context.Context, id string) string {
	if a.templateAdmissionPendingLocked(id) {
		return "template_in_use"
	}
	return a.templateBindingRemovalRefusal(ctx, id)
}

// Capture, hibernation and checkpoint import atomically bind a snapshot and
// its private fork. Even runtime-backing members keep that binding until
// retirement; their fork, not the possibly pruned parent, owns the template.
func (a *Agent) templateBindingRemovalRefusal(ctx context.Context, id string) string {
	var use int
	err := a.journal.reader().QueryRowContext(ctx, `WITH dependencies AS (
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
	templateSourceKey          = "template-cache:"
	templateCacheMarker        = ".cellglen-template-cache"
	templateStageKeyPrefix     = "tplstage-"
	legacyTemplateSourcePrefix = "template-source:"
)

// One atomic authority row is the commit point. Never infer registrations
// from directory contents: a crash can leave an unpublished or retired copy.
type templateRegistration struct {
	Bundle   templatebuild.BundleManifest `json:"bundle"`
	Dir      string                       `json:"dir,omitempty"`
	CacheKey string                       `json:"cacheKey,omitempty"`
	Launch   *imagespec.RuntimePlan       `json:"launch,omitempty"`
	Evicted  bool                         `json:"evicted,omitempty"`
}

func templateSourceName(b templatebuild.BundleManifest) string {
	return b.TemplateID + "-" + b.ManifestSHA256[:16]
}

func (a *Agent) templateDir(b templatebuild.BundleManifest) string {
	return filepath.Join(a.cfg.TemplateCacheDir, templateSourceName(b))
}

func decodeTemplateRegistration(raw []byte, id string, reg *templateRegistration) bool {
	if json.Unmarshal(raw, reg) != nil || reg.Bundle.Validate() != nil || reg.Bundle.TemplateID != id {
		return false
	}
	if reg.Dir == "" {
		return reg.CacheKey == ""
	}
	return !reg.Evicted && filepath.IsAbs(reg.Dir) && filepath.Clean(reg.Dir) == reg.Dir && filepath.Base(reg.Dir) == templateSourceName(reg.Bundle) &&
		(strings.HasPrefix(reg.CacheKey, templateStageKeyPrefix) || strings.HasPrefix(reg.CacheKey, legacyTemplateSourcePrefix))
}

func (r templateRegistration) spec() worker.TemplateConfig {
	p := r.Bundle.Profile
	return worker.TemplateConfig{ID: r.Bundle.TemplateID, Dir: r.Dir, CPUCount: p.CPUCount, MemoryMB: p.MemoryMB, DiskSizeMB: p.DiskSizeMB}
}

func (r templateRegistration) info() TemplateInfo {
	return TemplateInfo{TemplateID: r.Bundle.TemplateID, ManifestSHA256: r.Bundle.ManifestSHA256, Profile: r.Bundle.Profile, Ready: true, Managed: new(true)}
}

func (r templateRegistration) matches(meta worker.TemplateMetadata) bool {
	return meta.ID == r.Bundle.TemplateID && meta.ManifestSHA256 == r.Bundle.ManifestSHA256 && meta.Profile == r.Bundle.Profile && reflect.DeepEqual(meta.Launch, r.Launch)
}

func (a *Agent) saveTemplate(ctx context.Context, reg templateRegistration) error {
	raw, err := json.Marshal(reg)
	if err != nil {
		return err
	}
	return a.saveTemplateRegistration(ctx, reg.Bundle.TemplateID, raw)
}

func (a *Agent) saveTemplateRegistration(ctx context.Context, id string, raw []byte) error {
	_, err := a.journal.db.ExecContext(ctx, "INSERT INTO authority(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", templateKey+id, raw)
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

// Source custody outlives the catalog row: it starts before ReserveCache and
// ends only after both the files and the charge are gone. The journal never
// grants permission to sweep the other contents of a configured directory.
type templateSource struct {
	Dir      string `json:"dir"`
	RootID   string `json:"rootID"`
	Identity string `json:"identity"`
	Inode    uint64 `json:"inode,omitempty"` // zero until publication is attempted
}

func (a *Agent) templateSource(reg templateRegistration) templateSource {
	return templateSource{Dir: reg.Dir, RootID: a.templateCacheID, Identity: reg.Bundle.ManifestSHA256}
}

func (s templateSource) valid(key string) bool {
	if !filepath.IsAbs(s.Dir) || filepath.Clean(s.Dir) != s.Dir || !validCheckpointDigest(s.RootID) || !validCheckpointDigest(s.Identity) {
		return false
	}
	id, ok := strings.CutSuffix(filepath.Base(s.Dir), "-"+s.Identity[:16])
	if !ok || !templatebuild.ValidTemplateID(id) {
		return false
	}
	if suffix, stage := strings.CutPrefix(key, templateStageKeyPrefix); stage && placementHex(suffix, 48) {
		return true
	}
	// Legacy registrations can be adopted after validation, but they have
	// no recoverable staging name.
	return s.Inode != 0 && (strings.HasPrefix(key, templateStageKeyPrefix) || strings.HasPrefix(key, legacyTemplateSourcePrefix))
}

var errTemplateCustody = errors.New("template cache custody unavailable")

// The marker binds this particular directory, not just its configured name,
// to the journal incarnation. Only startup may initialize a new root.
func (a *Agent) openTemplateCache(dir, expected string) (*os.File, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, err
	}
	root := os.NewFile(uintptr(fd), dir)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&0777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		root.Close()
		return nil, errTemplateCustody
	}
	owner := digestPayload([]byte(fmt.Sprintf("%s\x00%s\x00%d\x00%d", a.Incarnation(), dir, st.Dev, st.Ino)))
	if expected == "" && errors.Is(unix.Fstatat(fd, templateCacheMarker, &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT) {
		// A newly created root must not inherit old claims even if the
		// filesystem recycled the previous directory's inode.
		if err := writePrivateAtomic(dir, templateCacheMarker, []byte(owner+randomID()), func() error { return syncDirectory(dir) }); err != nil {
			root.Close()
			return nil, err
		}
	}
	marker, err := privateFile(fmt.Sprintf("/proc/self/fd/%d/%s", fd, templateCacheMarker))
	if err != nil {
		root.Close()
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(marker, int64(len(owner)+48+1)))
	marker.Close()
	nonce, ok := strings.CutPrefix(string(data), owner)
	if err != nil || !ok || !placementHex(nonce, 48) {
		root.Close()
		return nil, errTemplateCustody
	}
	id := digestPayload(data)
	if expected == "" {
		a.templateCacheID = id
	} else if id != expected {
		root.Close()
		return nil, errTemplateCustody
	}
	return root, nil
}

func (a *Agent) trackTemplateSource(ctx context.Context, key string, source templateSource) error {
	raw, err := json.Marshal(source)
	if err != nil {
		return err
	}
	_, err = a.journal.db.ExecContext(ctx, `INSERT INTO authority(key,value) VALUES(?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, templateSourceKey+key, raw)
	return err
}

func (a *Agent) bindTemplateSource(ctx context.Context, key string, source *templateSource, path string) error {
	var st unix.Stat_t
	if unix.Lstat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
		return errTemplateCustody
	}
	source.Inode = st.Ino
	return a.trackTemplateSource(ctx, key, *source)
}

func (a *Agent) forgetTemplateSource(key string) error {
	_, err := a.journal.db.Exec("DELETE FROM authority WHERE key=?", templateSourceKey+key)
	return err
}

// Bundles are flat. Never recurse, follow a link or cross a mount even when
// removing an entry that was positively identified in the journal.
func removeTemplateEntry(root *os.File, name string, inode uint64) (bool, error) {
	fd, err := unix.Openat2(int(root.Fd()), name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 || inode != 0 && st.Ino != inode {
		return false, errTemplateCustody
	}
	for _, file := range []string{"manifest.json", "rootfs.ext4", "snapshot.mem", "snapshot.state", "template.json"} {
		if err := unix.Unlinkat(fd, file, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return false, err
		}
	}
	return true, unix.Unlinkat(int(root.Fd()), name, unix.AT_REMOVEDIR)
}

func (a *Agent) cleanupTemplateSource(reg templateRegistration, keepDir bool) error {
	var raw []byte
	var source templateSource
	err := a.journal.db.QueryRow("SELECT value FROM authority WHERE key=?", templateSourceKey+reg.CacheKey).Scan(&raw)
	if err != nil || json.Unmarshal(raw, &source) != nil || source.Dir != reg.Dir || source.Identity != reg.Bundle.ManifestSHA256 {
		return errTemplateCustody
	}
	return a.reclaimTemplateSource(reg.CacheKey, source, keepDir)
}

func (a *Agent) reclaimTemplateSource(key string, source templateSource, keepDir bool) error {
	dir := filepath.Dir(source.Dir)
	if !source.valid(key) {
		return errTemplateCustody
	}
	if dir != a.cfg.TemplateCacheDir || a.templateStore == nil {
		// An explicit removal can retire a disabled store's last registration,
		// but must re-prove its original root without creating it.
		if err := validateTemplateCacheDir(a.cfg, dir, true); err != nil {
			return err
		}
	}
	root, err := a.openTemplateCache(dir, source.RootID)
	if err != nil {
		return err
	}
	defer root.Close()
	var staged bool
	if suffix, ok := strings.CutPrefix(key, templateStageKeyPrefix); ok && placementHex(suffix, 48) {
		staged, err = removeTemplateEntry(root, key, source.Inode)
	}
	if err == nil && !staged && !keepDir && source.Inode != 0 {
		_, err = removeTemplateEntry(root, filepath.Base(source.Dir), source.Inode)
	}
	if err == nil {
		err = root.Sync()
	}
	if err != nil {
		return err
	}
	if err := a.resources.ConfirmCacheAbsent(key, a.cfg.Worker.Home); err != nil {
		return err
	}
	return a.forgetTemplateSource(key)
}

// Rebuild the catalog before loading any instance, fork or suspension proof.
// Even with the store disabled, retain the non-serving profile for bindings.
func (a *Agent) restoreTemplates(ctx context.Context) error {
	rows, err := a.journal.db.QueryContext(ctx, `SELECT key,value FROM authority
		WHERE key GLOB 'dynamic-template:*' OR key GLOB 'template-cache:*' ORDER BY key`)
	if err != nil {
		return err
	}
	defer rows.Close()
	sources := make(map[string]templateSource)
	ownedDirs := make(map[string]bool)
	ownedKeys := make(map[string]bool)
	var ids []string
	var unknownRegistration bool
	for rows.Next() {
		var key string
		var raw []byte
		if err := rows.Scan(&key, &raw); err != nil {
			return err
		}
		if cacheKey, ok := strings.CutPrefix(key, templateSourceKey); ok {
			var source templateSource
			if json.Unmarshal(raw, &source) != nil || !source.valid(cacheKey) {
				return errTemplateCustody
			}
			sources[cacheKey] = source
			continue
		}
		id := strings.TrimPrefix(key, templateKey)
		var reg templateRegistration
		if !decodeTemplateRegistration(raw, id, &reg) {
			// A corrupt registration cannot prove any source is retired.
			unknownRegistration = true
			continue
		}
		if reg.Dir != "" {
			ownedDirs[reg.Dir], ownedKeys[reg.CacheKey] = true, true
		}
		a.dynamicTemplateDirs[id] = reg
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if a.templateStore == nil {
		return nil
	}
	bundleEngine, singleCopy := a.engine.(worker.DynamicBundleTemplateEngine)
	_, cacheErr := os.Lstat(a.cfg.TemplateCacheDir)
	if !singleCopy || !errors.Is(cacheErr, os.ErrNotExist) {
		if err := a.resources.VerifyStoragePath(a.cfg.TemplateCacheDir); err != nil {
			return err
		}
		root, err := a.openTemplateCache(a.cfg.TemplateCacheDir, "")
		if err != nil {
			return err
		}
		root.Close()
	}

	if singleCopy && !unknownRegistration {
		keys, err := a.resources.ListCacheKeys(a.cfg.Worker.Home, "template:")
		if err != nil {
			return err
		}
		owned := make(map[string]struct{}, len(ids))
		for _, reg := range a.dynamicTemplateDirs {
			if !reg.Evicted {
				owned[reg.Bundle.ManifestSHA256] = struct{}{}
			}
		}
		// Canonical worker claims belong to this home. The worker reaper
		// still checks static references and durable backings before unlink.
		if reaper, ok := bundleEngine.(interface{ RetireTemplateCache(string) }); ok {
			for _, key := range keys {
				identity := strings.TrimPrefix(key, "template:")
				if _, active := owned[identity]; !active {
					reaper.RetireTemplateCache(identity)
				}
			}
		}
	}

	// Never infer absence from a ledger prefix. Entries in a different root
	// (or from an upgrade without a path witness) retain their full charge.
	for key, source := range sources {
		if unknownRegistration || ownedKeys[key] || source.RootID != a.templateCacheID || filepath.Dir(source.Dir) != a.cfg.TemplateCacheDir {
			continue
		}
		// The worker can have finished publication before the agent saved
		// the registration, or before an offline removal finished cleanup.
		if source.Inode != 0 {
			a.retireTemplateCache(source.Identity)
		}
		if err := a.reclaimTemplateSource(key, source, ownedDirs[source.Dir]); err != nil {
			return errors.Join(err, a.resources.MarkCacheUnknown(key, a.cfg.Worker.Home, "template-source-cleanup-failed"))
		}
	}

	dyn, ok := a.engine.(worker.DynamicTemplateEngine)
	if !ok {
		return nil
	}
	for _, id := range ids {
		reg := a.dynamicTemplateDirs[id]
		if reg.Evicted || a.templateSyncRefusalLocked(id) != "" {
			continue
		}
		if reg.Dir == "" {
			if singleCopy {
				if err := a.restoreBundleTemplate(ctx, bundleEngine, reg); err != nil {
					return err
				}
			}
			continue
		}
		if reg.Dir != a.templateDir(reg.Bundle) || a.templateCacheID == "" {
			continue
		}
		source, tracked := sources[reg.CacheKey]
		if tracked && (source.Dir != reg.Dir || source.RootID != a.templateCacheID || source.Identity != reg.Bundle.ManifestSHA256) {
			continue
		}
		var st unix.Stat_t
		if err := unix.Lstat(reg.Dir, &st); err != nil {
			if tracked && errors.Is(err, unix.ENOENT) {
				if err := a.resources.ConfirmCacheAbsent(reg.CacheKey, a.cfg.Worker.Home); err != nil {
					return err
				}
			}
			continue
		}
		if tracked && source.Inode != st.Ino {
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
		if !tracked {
			// Adopt a pre-upgrade registration only after complete validation.
			source = a.templateSource(reg)
			if err := a.bindTemplateSource(ctx, reg.CacheKey, &source, reg.Dir); err != nil {
				return err
			}
		}
		if singleCopy {
			if err := a.migrateTemplateSource(ctx, bundleEngine, reg, source); err != nil {
				return err
			}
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
	a.templateList = sortedTemplates(a.templates)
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
	if a.templateNotify != nil {
		close(a.templateNotify)
		a.templateNotify = make(chan struct{})
	}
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
