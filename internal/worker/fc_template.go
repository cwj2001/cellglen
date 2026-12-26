package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// The boot adapter retains only the cache directory in single-template mode.
// Key both catalogs (including online registrations) by the published inode,
// never by template ID, path, or the operator's original file.
var fcRootfsCache firecracker.RootfsCache

const parallelTemplates = 4 // each template hashes three large artifacts

type fcValidatedTemplate struct {
	id          string
	loadFailed  bool
	cache       *fcTemplateCache
	cacheDir    string
	identity    string
	manifest    fctemplate.Manifest
	appManifest imagespec.Manifest
}

// loadFCTemplate validates operator inputs before creating runtime directories.
// The returned value is the identity of the validated published cache, retained
// in memory rather than re-read from a mutable operator template later.
func loadFCTemplate(c Config) (fctemplate.Manifest, string, error) {
	return loadFCTemplateWithQuota(c, nil)
}

func loadFCTemplateWithQuota(c Config, resources *NodeResources) (fctemplate.Manifest, string, error) {
	loaded, err := loadFCTemplatesWithQuota(c, resources)
	if err != nil {
		return fctemplate.Manifest{}, "", err
	}
	return loaded[0].manifest, loaded[0].cacheDir, nil
}

// loadFCTemplates validates every configured operator template (manifest,
// geometry, pinned VMM/kernel, restore artifacts and optional application launch
// contract) before creating any runtime directories or publishing cache entries.
func loadFCTemplates(c Config) ([]fcValidatedTemplate, error) {
	return loadFCTemplatesWithQuota(c, nil)
}

func loadFCTemplatesWithQuota(c Config, resources *NodeResources) ([]fcValidatedTemplate, error) {
	return loadFCStartupTemplates(c, resources, false)
}

func loadFCStartupTemplates(c Config, resources *NodeResources, isolateInvalid bool) ([]fcValidatedTemplate, error) {
	isolateInvalid = isolateInvalid && len(c.Templates) > 0
	specs := NormalizeTemplates(c.Templates)
	if len(specs) == 0 {
		specs = []TemplateConfig{{Dir: c.TemplateDir, CPUCount: c.CPUCount, MemoryMB: c.MemoryMB, DiskSizeMB: c.DiskSizeMB}}
	}
	// Share a pin only within this load and only for the exact path and digest.
	var pinsMu sync.Mutex
	pins := make(map[[2]string]func() error)
	verify := func(path, digest string) error {
		key := [2]string{path, digest}
		pinsMu.Lock()
		check := pins[key]
		if check == nil {
			check = sync.OnceValue(func() error { return pinnedFile(path, digest) })
			pins[key] = check
		}
		pinsMu.Unlock()
		return check()
	}

	validated := make([]fcValidatedTemplate, len(specs))
	validate := func(idx int) error {
		spec := specs[idx]
		m, err := fctemplate.Read(spec.Dir)
		if err != nil {
			return err
		}
		if m.VCPUs != spec.CPUCount || m.MemMiB != spec.MemoryMB || m.DiskSizeMB != spec.DiskSizeMB {
			return errors.New("Firecracker template CPU, memory or raw disk geometry does not match worker")
		}
		if err := verify(c.Firecracker, m.FirecrackerSHA256); err != nil {
			return err
		}
		if err := verify(c.Kernel, m.KernelSHA256); err != nil {
			return err
		}
		if err = m.ValidateArtifacts(spec.Dir); err != nil {
			return err
		}
		if resources.DiskQuotaEnabled() {
			if _, err = validateFCRootfsWithQuota(spec.Dir, spec.DiskSizeMB, resources); err != nil {
				return err
			}
		}
		identity, err := m.Identity()
		if err != nil {
			return err
		}
		appManifest, err := loadFCAppManifest(spec.Dir)
		if err != nil {
			return err
		}
		validated[idx] = fcValidatedTemplate{
			id:          spec.ID,
			cacheDir:    filepath.Join(c.Home, "snapshots", "template-"+identity),
			identity:    identity,
			manifest:    m,
			appManifest: appManifest,
		}
		return nil
	}
	if err := startup.Check(len(specs), parallelTemplates, func(idx int) error {
		err := validate(idx)
		if err == nil || !isolateInvalid {
			return err
		}
		validated[idx] = fcValidatedTemplate{id: specs[idx].ID, loadFailed: true}
		slog.Warn("static template failed validation", "template", specs[idx].ID, "error", err)
		return nil
	}); err != nil {
		return nil, err
	}
	// worker-private holds suspension witnesses (Worker.suspensionPath).
	for _, dir := range []string{c.Home, filepath.Join(c.Home, "vms"), filepath.Join(c.Home, "networks"), filepath.Join(c.Home, "snapshots"), filepath.Join(c.Home, "worker-private")} {
		if err := privateDir(dir); err != nil {
			return nil, err
		}
	}
	if resources != nil {
		if err := resources.VerifyStoragePath(c.Home); err != nil {
			return nil, err
		}
	}
	// NewFirecracker runs before the agent can replay its dynamic catalog.
	// Repair interrupted publications before even the first static reserve.
	if err := reconcileFCTemplateCache(c.Home, specs, validated, resources); err != nil {
		return nil, err
	}
	// Every source was checked above, but aliases share one immutable cache
	// identity. A second reserve cannot reuse a still-pending first claim.
	jobs := make([]fcTemplatePublication, 0, len(validated))
	seen := make(map[string]bool, len(validated))
	for idx := range validated {
		entry := &validated[idx]
		if !entry.loadFailed && !seen[entry.identity] {
			seen[entry.identity] = true
			jobs = append(jobs, fcTemplatePublication{sourceDir: specs[idx].Dir, entry: entry})
		}
	}
	if err := publishFCTemplatesWithQuota(c.Home, jobs, resources, validateFCCache); err != nil {
		return nil, err
	}
	return validated, nil
}

func loadFCAppManifest(dir string) (imagespec.Manifest, error) {
	var manifest imagespec.Manifest
	f, err := os.OpenFile(filepath.Join(dir, "manifest.json"), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return manifest, nil
	}
	if err != nil {
		return manifest, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return manifest, err
	}
	if !info.Mode().IsRegular() || info.Size() > 1<<16 {
		return manifest, errors.New("invalid Firecracker application manifest")
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<16+1))
	if err != nil || len(b) > 1<<16 || json.Unmarshal(b, &manifest) != nil || (manifest.Launch != nil && !validRuntimePlan(manifest.Launch)) {
		return imagespec.Manifest{}, errors.New("invalid Firecracker application manifest")
	}
	return manifest, nil
}

func validateFCCache(dir string, expected fctemplate.Manifest) error {
	actual, err := fctemplate.Read(dir)
	if err != nil {
		return err
	}
	if actual != expected {
		return errors.New("Firecracker cached template identity mismatch")
	}
	return validateTemplateArtifacts(context.Background(), dir, expected)
}

type fcTemplateArtifact struct {
	name   string
	bytes  int64
	digest string
}

func templateRestoreArtifacts(m fctemplate.Manifest) [3]fcTemplateArtifact {
	return [3]fcTemplateArtifact{
		{"rootfs.ext4", m.RootfsBytes, m.RootfsSHA256},
		{"snapshot.mem", m.SnapshotMemBytes, m.SnapshotMemSHA256},
		{"snapshot.state", m.SnapshotStateBytes, m.SnapshotStateSHA256},
	}
}

func templateFileStamp(path string) (fcFileStamp, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return fcFileStamp{}, &os.PathError{Op: "lstat", Path: path, Err: err}
	}
	stamp, ok := fcStampFromStat(&st)
	if !ok {
		return fcFileStamp{}, fmt.Errorf("invalid Firecracker template artifact %q", filepath.Base(path))
	}
	return stamp, nil
}

type fcTemplateArtifactStamps [3]fcFileStamp

func templateArtifactStamps(dir string, m fctemplate.Manifest) (fcTemplateArtifactStamps, error) {
	var stamps fcTemplateArtifactStamps
	for i, a := range templateRestoreArtifacts(m) {
		stamp, err := templateFileStamp(filepath.Join(dir, a.name))
		if err != nil {
			return stamps, err
		}
		if stamp.size != a.bytes || stamp.uid != uint32(os.Geteuid()) || stamp.mode&0022 != 0 {
			return stamps, fmt.Errorf("invalid Firecracker template artifact %q", a.name)
		}
		stamps[i] = stamp
	}
	return stamps, nil
}

func validateTemplateArtifacts(ctx context.Context, dir string, m fctemplate.Manifest) error {
	stamps, err := templateArtifactStamps(dir, m)
	if err != nil {
		return err
	}
	chunked := m.Schema == fctemplate.SchemaV3
	for i, a := range templateRestoreArtifacts(m) {
		if digest, ok := fcVerifiedDigestCache.load(stamps[i], chunked); !ok || digest != a.digest {
			if err := m.ValidateArtifactsContext(ctx, dir); err != nil {
				return err
			}
			return rememberTemplateStamps(dir, m, stamps)
		}
	}
	return nil
}

// Start the cache witness at the post-chmod inode. Waiting out the kernel's
// timestamp resolution here lets the very first alias skip an artifact reread.
func settleTemplateStamps(ctx context.Context, stamps fcTemplateArtifactStamps) error {
	now := time.Now()
	var wait time.Duration
	for _, s := range stamps {
		for _, stamp := range [...]time.Time{time.Unix(s.mtimSec, s.mtimNs), time.Unix(s.ctimSec, s.ctimNs)} {
			if !stamp.After(now) {
				wait = max(wait, fcDigestCacheMinAge-now.Sub(stamp))
			}
		}
	}
	if wait <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

func rememberTemplateStamps(dir string, m fctemplate.Manifest, before fcTemplateArtifactStamps) error {
	after, err := templateArtifactStamps(dir, m)
	if err != nil {
		return err
	}
	if before != after {
		return errors.New("Firecracker template artifacts changed during validation")
	}
	chunked, now := m.Schema == fctemplate.SchemaV3, time.Now()
	for i, a := range templateRestoreArtifacts(m) {
		if fcStampSettled(after[i], now) {
			fcVerifiedDigestCache.store(after[i], chunked, a.digest)
		}
	}
	return nil
}

func fcTemplateCacheBytes(m fctemplate.Manifest) (int64, error) {
	total, ok := addInt64Checked(m.RootfsBytes, m.SnapshotMemBytes)
	if !ok {
		return 0, errors.New("Firecracker template cache size overflows int64")
	}
	total, ok = addInt64Checked(total, m.SnapshotStateBytes)
	if !ok {
		return 0, errors.New("Firecracker template cache size overflows int64")
	}
	// Include bounded metadata overhead for template.json and directory entries.
	total, ok = addInt64Checked(total, m.ManifestLimit())
	if !ok {
		return 0, errors.New("Firecracker template cache size overflows int64")
	}
	return total, nil
}

const (
	fcTemplateStagePrefix     = ".template-"
	fcTemplateStageMarker     = ".cellglen-template-stage"
	fcTemplateAllocatedInodes = 5 // directory, manifest and three restore artifacts
)

// Publishers may run concurrently, but a startup scan must never mistake a
// live publisher's staging directory or reservation for a crash remnant.
func lockFCTemplateParent(parent string, mode int) (*os.File, error) {
	dir, err := os.OpenFile(parent, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(dir.Fd()), mode); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func removeFCTemplateStage(dir string, removePayload func(string) error) error {
	marker := filepath.Join(dir, fcTemplateStageMarker)
	info, err := os.Lstat(marker)
	if os.IsNotExist(err) || err == nil && !info.Mode().IsRegular() {
		return nil
	}
	if err != nil {
		return err
	}
	if err := existingPrivateDir(dir); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != fcTemplateStageMarker {
			if err := removePayload(filepath.Join(dir, entry.Name())); err != nil {
				return err
			}
		}
	}
	// Keep proof of ownership durable until all payload removals are durable.
	if err := syncFCPath(dir); err != nil {
		return err
	}
	if err := os.Remove(marker); err != nil {
		return err
	}
	return os.Remove(dir)
}

func reconcileFCTemplateCache(home string, specs []TemplateConfig, static []fcValidatedTemplate, resources *NodeResources) error {
	parent := filepath.Join(home, "snapshots")
	dir, err := lockFCTemplateParent(parent, unix.LOCK_EX)
	if err != nil {
		return err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	protected := func(path string) bool {
		for i, spec := range specs {
			if static[i].cacheDir == path || spec.Dir == path || strings.HasPrefix(spec.Dir, path+"/") {
				return true
			}
		}
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), fcTemplateStagePrefix) {
			continue
		}
		path := filepath.Join(parent, entry.Name())
		if protected(path) {
			continue
		}
		if err := removeFCTemplateStage(path, os.RemoveAll); err != nil {
			return err
		}
	}
	// Persist staging cleanup before settling interrupted cache claims.
	if err := dir.Sync(); err != nil {
		return err
	}
	claims, err := resources.pendingTemplateClaims(home)
	if err != nil {
		return err
	}
	// Only the immutable on-disk edges are available before worker construction.
	backings := Firecracker{w: &Worker{config: Config{Home: home}}}
	for i := range claims {
		claim := &claims[i]
		identity := strings.TrimPrefix(claim.key, "template:")
		name := fcTemplateBasePrefix + identity
		path := filepath.Join(parent, name)
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			if err := claim.Release(); err != nil {
				return err
			}
			continue
		} else if err != nil {
			return err
		}
		if err := existingPrivateDir(path); err != nil {
			return err
		}
		manifest, err := fctemplate.Read(path)
		if err == nil {
			var actual string
			actual, err = manifest.Identity()
			if err == nil && actual != identity {
				err = errors.New("Firecracker cached template identity mismatch")
			}
			if err == nil {
				err = validateFCCache(path, manifest)
			}
		}
		if err == nil {
			bytes, inodes, err := fcPublishedTemplateFootprint(path, manifest)
			if err != nil || claim.bytes < bytes || claim.inodes != DefaultTemplateCacheHostInodes {
				return errors.New("interrupted Firecracker cache reservation does not match template")
			}
			if err := clearFCPublishedStageMarker(path); err != nil {
				return err
			}
			if err := claim.Commit(0, inodes); err != nil {
				return err
			}
			continue
		}
		// Unreadable is not the same as corrupt. Nor may a broken cache
		// invalidate a configured template, VM origin or retained diff.
		var pathErr *os.PathError
		if errors.As(err, &pathErr) && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ELOOP) {
			return err
		}
		if protected(path) || backings.templateBackingInUse(name) {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			return err
		}
		if err := dir.Sync(); err != nil {
			return err
		}
		if err := claim.Release(); err != nil {
			return err
		}
	}
	return nil
}

func fcPublishedTemplateFootprint(dir string, m fctemplate.Manifest) (bytes, inodes int64, err error) {
	inodes = fcTemplateAllocatedInodes
	for _, a := range templateRestoreArtifacts(m) {
		var ok bool
		bytes, ok = addInt64Checked(bytes, a.bytes)
		if !ok {
			return 0, 0, errors.New("Firecracker template footprint overflows int64")
		}
	}
	for _, name := range [...]string{"template.json", "manifest.json"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if name == "manifest.json" && os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return 0, 0, err
		}
		if !info.Mode().IsRegular() {
			return 0, 0, errors.New("invalid Firecracker cache metadata")
		}
		var ok bool
		bytes, ok = addInt64Checked(bytes, info.Size())
		if !ok {
			return 0, 0, errors.New("Firecracker template footprint overflows int64")
		}
		if name == "manifest.json" {
			inodes++
		}
	}
	return bytes, inodes, nil
}

func clearFCPublishedStageMarker(dir string) error {
	path := filepath.Join(dir, fcTemplateStageMarker)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != 0 {
		return errors.New("invalid Firecracker template stage marker")
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncFCPath(dir)
}

type fcTemplatePublication struct {
	sourceDir string
	entry     *fcValidatedTemplate
	claim     *DiskCacheClaim
}

func publishFCTemplateDirWithQuota(home, sourceDir string, t *fcValidatedTemplate, resources *NodeResources) error {
	return publishFCTemplatesWithQuota(home, []fcTemplatePublication{{sourceDir: sourceDir, entry: t}}, resources, validateFCCache)
}

func publishFCTemplatesWithQuota(home string, jobs []fcTemplatePublication, resources *NodeResources, validate func(string, fctemplate.Manifest) error) error {
	// Exclude reconciliation from the first reservation through the last
	// publisher's cleanup. Concurrent publishers can share this directory FD.
	dir, err := lockFCTemplateParent(filepath.Join(home, "snapshots"), unix.LOCK_SH)
	if err != nil {
		return err
	}
	defer dir.Close()

	// Admit in catalog order. Even on refusal, publish the admitted prefix:
	// each job settles its own claim and any earlier error takes precedence.
	var reserveErr error
	if resources.DiskQuotaEnabled() {
		for i := range jobs {
			t := jobs[i].entry
			var size int64
			size, reserveErr = fcTemplateCacheBytes(t.manifest)
			if reserveErr == nil {
				jobs[i].claim, reserveErr = resources.reservePhysicalTemplateCache(context.Background(), home, t.identity, size)
			}
			if reserveErr != nil {
				jobs = jobs[:i]
				break
			}
		}
	}
	if err := startup.Check(len(jobs), parallelTemplates, func(i int) error {
		return jobs[i].publish(dir, resources, validate)
	}); err != nil {
		return err
	}
	return reserveErr
}

func (job *fcTemplatePublication) publish(dir *os.File, resources *NodeResources, validate func(string, fctemplate.Manifest) error) error {
	m, dest := job.entry.manifest, job.entry.cacheDir
	parent, sourceDir, cacheClaim := dir.Name(), job.sourceDir, job.claim
	published, created := false, false
	staging := ""
	defer func() {
		var stagingRmErr error
		if staging != "" {
			stagingRmErr = removeFCTemplateStage(staging, os.RemoveAll)
		}
		if created && !published {
			// Only the winner owns this rename. Never unlink a pre-existing
			// cache on a failed validation or a losing concurrent publish.
			if os.RemoveAll(dest) == nil {
				_ = dir.Sync()
			}
		}
		if cacheClaim != nil && !published {
			stagingGone := staging == ""
			if !stagingGone {
				_, statErr := os.Lstat(staging)
				stagingGone = stagingRmErr == nil && os.IsNotExist(statErr)
			}
			_, destErr := os.Lstat(dest)
			if stagingGone && os.IsNotExist(destErr) && dir.Sync() == nil {
				_ = cacheClaim.Release()
			} else {
				_ = cacheClaim.MarkUnknown("template-cache-publish-incomplete")
			}
		}
	}()
	_, err := os.Lstat(dest)
	if err == nil {
		if err = validate(dest, m); err != nil {
			return fmt.Errorf("refusing invalid Firecracker template cache: %w", err)
		}
		if resources.DiskQuotaEnabled() {
			if _, err = validateFCRootfsWithQuota(dest, m.DiskSizeMB, resources); err != nil {
				return err
			}
		}
		if err = dir.Sync(); err != nil {
			return err
		}
		if cacheClaim != nil {
			if err = cacheClaim.Commit(0, fcTemplateAllocatedInodes); err != nil {
				return err
			}
		}
		published = true
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	staging, err = newFCTemplateStage(parent)
	if err != nil {
		return err
	}
	for _, name := range []string{"rootfs.ext4", "snapshot.mem", "snapshot.state"} {
		path := filepath.Join(staging, name)
		var verified firecracker.VerifiedRootfs
		if name == "rootfs.ext4" && resources.DiskQuotaEnabled() {
			// Reuse the admission inspection only if the operator input still
			// matches. Clone records the final (post-chmod) staging inode.
			verified, err = verifyFCRootfs(sourceDir, m.DiskSizeMB, resources)
			if err != nil {
				return err
			}
		}
		if err = fcRootfsCache.Clone(context.Background(), filepath.Join(sourceDir, name), path, firecracker.RestoreInputMode, verified); err != nil {
			return fmt.Errorf("Firecracker rootfs reflink failed: %w", err)
		}
		if err = syncFCPath(path); err != nil {
			return err
		}
	}
	encoded, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(staging, "template.json"), append(encoded, '\n'), 0400); err != nil {
		return err
	}
	if err = syncFCPath(filepath.Join(staging, "template.json")); err != nil {
		return err
	}
	// Validate the actual copies too: source files may have changed since their
	// first validation, and no incomplete copy may become a published entry.
	if err = validate(staging, m); err != nil {
		return err
	}
	if err = syncFCPath(staging); err != nil {
		return err
	}
	// NOREPLACE also refuses an empty/incomplete destination. Concurrent producers
	// may use the winner only after checking its entire artifact set themselves.
	err = unix.Renameat2(unix.AT_FDCWD, staging, unix.AT_FDCWD, dest, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EEXIST) {
		if err = validate(dest, m); err != nil {
			return fmt.Errorf("refusing invalid concurrent Firecracker template cache: %w", err)
		}
		if resources.DiskQuotaEnabled() {
			if _, err = validateFCRootfsWithQuota(dest, m.DiskSizeMB, resources); err != nil {
				return err
			}
		}
	} else if err != nil {
		return err
	} else {
		created = true
		staging = ""
		// Keep the marker until the staging name is gone.
		if err = clearFCPublishedStageMarker(dest); err != nil {
			return err
		}
	}
	if err = dir.Sync(); err != nil {
		return err
	}
	if cacheClaim != nil {
		if err = cacheClaim.Commit(0, fcTemplateAllocatedInodes); err != nil {
			return err
		}
	}
	published = true
	return nil
}

func syncFCPath(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}

func validateFCRootfs(dir string, diskMiB int) error {
	if diskMiB < 1 || int64(diskMiB) > (1<<63-1)/fctemplate.MiB {
		return errors.New("invalid Firecracker raw disk geometry")
	}
	info, err := os.Lstat(filepath.Join(dir, "rootfs.ext4"))
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != int64(diskMiB)*fctemplate.MiB {
		return errors.New("Firecracker rootfs raw device length does not match diskSizeMB")
	}
	return nil
}

func validateFCRootfsWithQuota(dir string, diskMiB int, resources *NodeResources) (firecracker.RootfsGeometry, error) {
	verified, err := verifyFCRootfs(dir, diskMiB, resources)
	return verified.Geometry(), err
}

func verifyFCRootfs(dir string, diskMiB int, resources *NodeResources) (firecracker.VerifiedRootfs, error) {
	diskCfg, ok := resources.DiskQuota()
	if !ok {
		return firecracker.VerifiedRootfs{}, validateFCRootfs(dir, diskMiB)
	}
	size := SandboxDiskDemand(diskMiB)
	if size < 0 {
		return firecracker.VerifiedRootfs{}, errors.New("invalid Firecracker raw disk geometry")
	}
	return fcRootfsCache.Verify(filepath.Join(dir, "rootfs.ext4"), size, firecracker.RootfsLimits{
		MaxDiskBytes: diskCfg.MaxSandboxDiskBytes, MaxInodes: diskCfg.MaxSandboxInodes,
	})
}
