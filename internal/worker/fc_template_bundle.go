package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

// TemplateBundleSource describes a verified artifact-store manifest. For v3
// restore files RawSHA256 is the tree root from BundleManifest, not a flat hash.
// Reader is the optional stream consumed by the caller's unpack callback. A
// callback can also open it lazily so cache hits never open the artifact store.
type TemplateBundleSource struct {
	ID             string
	ManifestSHA256 string
	Profile        imagespec.Profile
	Files          []TemplateBundleFile
	Reader         io.Reader
	// LegacyDir is an authority-verified pre-single-copy bundle directory.
	// If provided, it supplies any missing launch manifest or the full bundle
	// when the old worker cache no longer exists.
	LegacyDir string
}

type TemplateBundleFile struct {
	Name      string
	RawBytes  int64
	RawSHA256 string
}

type DynamicBundleTemplateEngine interface {
	DynamicTemplateEngine
	InstallTemplateBundle(context.Context, TemplateBundleSource, func(context.Context, string) error) (TemplateMetadata, error)
}

var _ DynamicBundleTemplateEngine = (*Firecracker)(nil)

var (
	ErrTemplateBundleNotResident    = errors.New("Firecracker template bundle is not resident")
	ErrTemplateBundleCorrupt        = errors.New("invalid resident Firecracker template bundle")
	ErrTemplateBundleCacheAdmission = errors.New("insufficient Firecracker template cache")
)

// PreparedTemplateBundle owns a verified cache pin. StagePublication reserves
// the alias change without exposing it. Keep the pin until the change has
// settled. Release can reclaim files and must run outside publication locks.
type PreparedTemplateBundle interface {
	Metadata() TemplateMetadata
	StagePublication() (TemplateAliasUpdate, error)
	Release()
}

// TemplateAliasUpdate settles a staged alias change exactly once. The caller
// passes true only after authority has committed. Staging and settling modify
// worker memory only; any returned cleanup must run outside publication locks.
type TemplateAliasUpdate func(committed bool) (cleanup func())

// TemplateBundleCacheBytes is the physical reservation for one identity, not
// one registration. Actual bytes include both metadata files; inode bounds
// separately cover directory and staging overhead. Returns -1 if invalid.
func TemplateBundleCacheBytes(files []TemplateBundleFile) int64 {
	return templateBundleLayout(files).cacheBytes()
}

var fcBundleNames = [...]string{"manifest.json", "rootfs.ext4", "snapshot.mem", "snapshot.state", "template.json"}

type fcBundleLayout []TemplateBundleFile

func templateBundleLayout(files []TemplateBundleFile) fcBundleLayout {
	start := len(fcBundleNames) - len(files)
	if start < 0 || start > 1 {
		return nil
	}
	for i, file := range files {
		if file.Name != fcBundleNames[start+i] || file.RawBytes <= 0 || !validSHA256(file.RawSHA256) {
			return nil
		}
	}
	if files[len(files)-1].RawBytes > fctemplate.MaxManifestBytes || start == 0 && files[0].RawBytes > 1<<16 {
		return nil
	}
	return files
}

func (l fcBundleLayout) appFile() TemplateBundleFile {
	if len(l) == len(fcBundleNames) {
		return l[0]
	}
	return TemplateBundleFile{}
}

func (l fcBundleLayout) cacheBytes() int64 {
	if l == nil {
		return -1
	}
	var bytes int64
	for _, file := range l {
		var ok bool
		bytes, ok = addInt64Checked(bytes, file.RawBytes)
		if !ok {
			return -1
		}
	}
	return bytes
}

// TemplateBundleResident reports directory presence, not integrity or quota
// custody. Preparation independently verifies the artifact set.
func (f *Firecracker) TemplateBundleResident(identity string) bool {
	if !validSHA256(identity) {
		return false
	}
	info, err := os.Lstat(f.templateBundleDir(identity))
	return err == nil && info.IsDir()
}

func (f *Firecracker) templateBundleDir(identity string) string {
	return filepath.Join(f.w.config.Home, "snapshots", fcTemplateBasePrefix+identity)
}

// PrepareTemplateBundle materializes or verifies a physical cache without
// publishing its logical ID. Hold the returned pin through the catalog and
// authority commit. unpack must authenticate the written bundle bytes and sync
// its files before returning; it runs only on misses, outside registry locks.
func (f *Firecracker) PrepareTemplateBundle(ctx context.Context, src TemplateBundleSource, maxDynamicBytes int64, unpack func(context.Context, string) error) (PreparedTemplateBundle, error) {
	entry, err := f.prepareTemplateBundle(ctx, src, maxDynamicBytes, unpack)
	if err != nil {
		return nil, err
	}
	return &fcPreparedTemplateBundle{worker: f, entry: entry}, nil
}

type fcPreparedTemplateBundle struct {
	worker *Firecracker
	entry  fcValidatedTemplate
	once   sync.Once
}

func (p *fcPreparedTemplateBundle) Metadata() TemplateMetadata {
	return fcTemplateMetadata(p.entry)
}

func (p *fcPreparedTemplateBundle) StagePublication() (TemplateAliasUpdate, error) {
	return p.worker.stageTemplateAlias(p.entry.id, &p.entry)
}

func (p *fcPreparedTemplateBundle) Release() {
	p.once.Do(func() { p.worker.releaseTemplate(p.entry.cache) })
}

// InstallTemplateBundle adopts an existing cache when unpack is nil. Callers
// can instead supply an authenticated unpacker to install and register in one
// operation. An existing identity is never overwritten, even on corruption.
func (f *Firecracker) InstallTemplateBundle(ctx context.Context, src TemplateBundleSource, unpack func(context.Context, string) error) (TemplateMetadata, error) {
	prepared, err := f.PrepareTemplateBundle(ctx, src, 0, unpack)
	if err != nil {
		return TemplateMetadata{}, err
	}
	defer prepared.Release()
	update, err := prepared.StagePublication()
	if err != nil {
		return TemplateMetadata{}, err
	}
	err = ctx.Err()
	if cleanup := update(err == nil); cleanup != nil {
		cleanup()
	}
	if err != nil {
		return TemplateMetadata{}, err
	}
	return prepared.Metadata(), nil
}

func (f *Firecracker) prepareTemplateBundle(ctx context.Context, src TemplateBundleSource, maxDynamicBytes int64, unpack func(context.Context, string) error) (fcValidatedTemplate, error) {
	if !validTemplateID(src.ID) || !validSHA256(src.ManifestSHA256) ||
		src.LegacyDir != "" && (!filepath.IsAbs(src.LegacyDir) || filepath.Clean(src.LegacyDir) != src.LegacyDir || src.LegacyDir == "/") {
		return fcValidatedTemplate{}, errors.New("invalid Firecracker template bundle source")
	}
	if f.staticTemplateID(src.ID) {
		return fcValidatedTemplate{}, errors.New("cannot replace a static Firecracker template")
	}
	layout := templateBundleLayout(src.Files)
	if layout.cacheBytes() < 0 || maxDynamicBytes < 0 {
		return fcValidatedTemplate{}, errors.New("invalid Firecracker template bundle cache bounds")
	}
	entry := fcValidatedTemplate{id: src.ID, identity: src.ManifestSHA256, cacheDir: f.templateBundleDir(src.ManifestSHA256)}
	for {
		if err := ctx.Err(); err != nil {
			return fcValidatedTemplate{}, err
		}
		f.tplUpdateMu.Lock()
		f.tplMu.Lock()
		if cache := f.templateCaches[entry.identity]; cache != nil {
			if done := cache.busy(); done != nil {
				f.tplMu.Unlock()
				f.tplUpdateMu.Unlock()
				select {
				case <-ctx.Done():
					return fcValidatedTemplate{}, ctx.Err()
				case <-done:
					continue
				}
			}
		}
		cache := f.templateCacheLocked(entry.identity, 0)
		cache.preparing = make(chan struct{})
		f.pinTemplateCacheLocked(cache)
		entry.cache = cache
		f.tplMu.Unlock()
		f.tplUpdateMu.Unlock()

		err := f.materializeTemplateBundle(ctx, &entry, src, layout, maxDynamicBytes, unpack)
		absent := err != nil && templatePathAbsent(entry.cacheDir)
		f.tplMu.Lock()
		if err != nil {
			cache.activePins--
			if cache.idle() && cache.bytes == 0 && absent {
				delete(f.templateCaches, entry.identity)
			}
		}
		close(cache.preparing)
		cache.preparing = nil
		f.tplMu.Unlock()
		if err != nil {
			return fcValidatedTemplate{}, err
		}
		return entry, nil
	}
}

func (f *Firecracker) materializeTemplateBundle(ctx context.Context, entry *fcValidatedTemplate, src TemplateBundleSource, layout fcBundleLayout, maxDynamicBytes int64, unpack func(context.Context, string) error) error {
	resources := f.w.resources
	parent, err := lockFCTemplateParent(filepath.Dir(entry.cacheDir), unix.LOCK_SH)
	if err != nil {
		return err
	}
	defer parent.Close()

	_, err = os.Lstat(entry.cacheDir)
	if err == nil {
		return f.adoptTemplateBundle(ctx, entry, src, layout, maxDynamicBytes, parent)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if unpack == nil && src.LegacyDir == "" {
		return ErrTemplateBundleNotResident
	}
	claim, err := f.reserveBundleCache(ctx, entry.cache, layout.cacheBytes(), maxDynamicBytes)
	if err != nil {
		return err
	}
	stage := ""
	created, committed := false, false
	defer func() {
		if committed {
			return
		}
		if stage != "" {
			_ = removeFCTemplateStage(stage, os.RemoveAll)
		}
		if created {
			_ = os.RemoveAll(entry.cacheDir)
		}
		if templatePathAbsent(stage) && templatePathAbsent(entry.cacheDir) && parent.Sync() == nil && claim.Release() == nil {
			if !claim.reused {
				f.tplMu.Lock()
				entry.cache.bytes = 0
				f.tplMu.Unlock()
			}
		} else {
			_ = claim.MarkUnknown("template-cache-publish-incomplete")
		}
	}()
	stage, err = newFCTemplateStage(parent.Name())
	if err != nil {
		return err
	}
	if unpack != nil {
		err = unpack(ctx, stage)
	} else {
		err = cloneLegacyTemplateBundle(ctx, src.LegacyDir, stage, layout)
	}
	if err != nil {
		return err
	}
	if err = checkTemplateBundleEntries(stage, layout, true, true, false); err != nil {
		return err
	}
	if err = f.readTemplateBundle(ctx, entry, stage, src.Profile, layout); err != nil {
		return err
	}
	if _, err = readTemplateBundleAppBytes(entry, stage, layout.appFile()); err != nil {
		return err
	}
	stamps, err := templateArtifactStamps(stage, entry.manifest)
	if err != nil {
		return err
	}
	if unpack == nil {
		// Reflink or copy is not authentication. Check the cloned inodes
		// rather than trusting the mutable legacy source paths.
		if err = entry.manifest.ValidateArtifactsContext(ctx, stage); err != nil {
			return err
		}
	}
	if _, err = verifyFCRootfs(stage, entry.manifest.DiskSizeMB, resources); err != nil {
		return err
	}
	if err = settleTemplateStamps(ctx, stamps); err != nil {
		return err
	}
	if err = syncFCPath(stage); err != nil {
		return err
	}
	if err = unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, entry.cacheDir, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	created = true
	stage = ""
	if err = clearFCPublishedStageMarker(entry.cacheDir); err != nil {
		return err
	}
	if err = parent.Sync(); err != nil {
		return err
	}
	if err = rememberTemplateStamps(entry.cacheDir, entry.manifest, stamps); err != nil {
		return err
	}
	if err = claim.Commit(0, int64(len(layout)+1)); err != nil {
		return err
	}
	committed = true
	return nil
}

func (f *Firecracker) adoptTemplateBundle(ctx context.Context, entry *fcValidatedTemplate, src TemplateBundleSource, layout fcBundleLayout, maxDynamicBytes int64, parent *os.File) error {
	dir := entry.cacheDir
	app := layout.appFile()
	appDir := dir
	if app.Name != "" && templatePathAbsent(filepath.Join(dir, app.Name)) {
		if src.LegacyDir != "" {
			if err := existingPrivateDir(src.LegacyDir); err != nil {
				return err
			}
			appDir = src.LegacyDir
		} else if staticSource := f.staticBundleAppSource(entry.identity, app); staticSource != "" {
			appDir = staticSource
		}
	}
	addApp := appDir != dir
	if err := existingPrivateDir(dir); err != nil {
		return errors.Join(ErrTemplateBundleCorrupt, err)
	}
	marker := !templatePathAbsent(filepath.Join(dir, fcTemplateStageMarker))
	if err := checkTemplateBundleEntries(dir, layout, false, marker, addApp); err != nil {
		return errors.Join(ErrTemplateBundleCorrupt, err)
	}
	if err := f.readTemplateBundle(ctx, entry, dir, src.Profile, layout); err != nil {
		return errors.Join(ErrTemplateBundleCorrupt, err)
	}
	data, err := readTemplateBundleAppBytes(entry, appDir, app)
	if err != nil {
		return errors.Join(ErrTemplateBundleCorrupt, err)
	}
	if err := validateTemplateArtifacts(ctx, dir, entry.manifest); err != nil {
		return errors.Join(ErrTemplateBundleCorrupt, err)
	}
	if _, err := verifyFCRootfs(dir, entry.manifest.DiskSizeMB, f.w.resources); err != nil {
		return errors.Join(ErrTemplateBundleCorrupt, err)
	}
	physicalBytes, _, err := fcPublishedTemplateFootprint(dir, entry.manifest)
	if err != nil {
		return err
	}
	if addApp {
		var ok bool
		physicalBytes, ok = addInt64Checked(physicalBytes, app.RawBytes)
		if !ok {
			return errors.New("Firecracker template footprint overflows int64")
		}
	}
	claim, err := f.reserveBundleCache(ctx, entry.cache, physicalBytes, maxDynamicBytes)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = claim.MarkUnknown("template-cache-adoption-incomplete")
		}
	}()
	if addApp {
		if err := addLegacyTemplateApp(parent, dir, app.Name, data); err != nil {
			return err
		}
	}
	if marker {
		if err := clearFCPublishedStageMarker(dir); err != nil {
			return err
		}
	}
	if !claim.reused {
		if err := parent.Sync(); err != nil {
			return err
		}
	}
	if err := claim.Commit(0, int64(len(layout)+1)); err != nil {
		return err
	}
	committed = true
	return nil
}

// Legacy worker publication did not retain manifest.json. If the identity is
// also a static boot cache, its operator source can supply an exact launch
// manifest without downloading or cloning the shared restore artifacts.
func (f *Firecracker) staticBundleAppSource(identity string, app TemplateBundleFile) string {
	matches := func(dir string) bool {
		data, err := readTemplateBundleMetadata(filepath.Join(dir, app.Name), app.RawBytes)
		return err == nil && bundleMetadataMatches(app, data)
	}
	c := f.w.config
	if f.validatedIdentity == identity && c.TemplateDir != "" && matches(c.TemplateDir) {
		return c.TemplateDir
	}
	for _, spec := range c.Templates {
		if entry, ok := f.templates[spec.ID]; ok && entry.identity == identity && matches(spec.Dir) {
			return spec.Dir
		}
	}
	return ""
}

func templatePathAbsent(path string) bool {
	if path == "" {
		return true
	}
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

func newFCTemplateStage(parent string) (string, error) {
	stage, err := os.MkdirTemp(parent, fcTemplateStagePrefix)
	if err != nil {
		return "", err
	}
	if err = os.WriteFile(filepath.Join(stage, fcTemplateStageMarker), nil, 0600); err != nil {
		_ = os.Remove(stage)
		return "", err
	}
	return stage, syncFCPath(stage)
}

func cloneLegacyTemplateBundle(ctx context.Context, src, dst string, layout fcBundleLayout) error {
	if err := existingPrivateDir(src); err != nil {
		return err
	}
	if err := checkTemplateBundleEntries(src, layout, false, false, false); err != nil {
		return err
	}
	for _, file := range layout {
		path := filepath.Join(dst, file.Name)
		if err := fcRootfsCache.Clone(ctx, filepath.Join(src, file.Name), path, templateBundleMode(file.Name), firecracker.VerifiedRootfs{}); err != nil {
			return err
		}
		if err := syncFCPath(path); err != nil {
			return err
		}
	}
	return nil
}

func addLegacyTemplateApp(parent *os.File, dest, name string, data []byte) error {
	stage, err := newFCTemplateStage(parent.Name())
	if stage != "" {
		defer removeFCTemplateStage(stage, os.RemoveAll)
	}
	if err != nil {
		return err
	}
	src := filepath.Join(stage, name)
	if err := os.WriteFile(src, data, 0400); err != nil {
		return err
	}
	if err := syncFCPath(src); err != nil {
		return err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, src, unix.AT_FDCWD, filepath.Join(dest, name), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return syncFCPath(dest)
}

func templateBundleMode(name string) os.FileMode {
	switch name {
	case "snapshot.mem", "snapshot.state":
		// The jailed VMM runs under another UID and must read these two
		// read-only bind mounts. The 0700 cache directory protects the inode
		// on the host, exactly as for operator-published restore inputs.
		return 0444
	default:
		return 0400
	}
}

func checkTemplateBundleEntries(dir string, layout fcBundleLayout, staged, expectMarker, missingApp bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	want := layout
	if missingApp {
		want = want[1:]
	}
	if expectMarker {
		if len(entries) == 0 || entries[0].Name() != fcTemplateStageMarker || !entries[0].Type().IsRegular() {
			return errors.New("missing template stage marker")
		}
		entries = entries[1:]
	}
	if len(entries) != len(want) {
		return errors.New("unexpected Firecracker template bundle directory entries")
	}
	for i, entry := range entries {
		file := want[i]
		if entry.Name() != file.Name || !entry.Type().IsRegular() {
			return errors.New("unexpected Firecracker template bundle directory entry")
		}
		if staged {
			mode := templateBundleMode(file.Name)
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if info.Mode().Perm() != mode {
				path := filepath.Join(dir, entry.Name())
				if err := os.Chmod(path, mode); err != nil {
					return err
				}
				if err := syncFCPath(path); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func readTemplateBundleMetadata(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return nil, errors.New("invalid Firecracker bundle metadata")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != info.Size() {
		return nil, errors.New("Firecracker bundle metadata changed while reading")
	}
	return data, nil
}

func bundleMetadataMatches(file TemplateBundleFile, data []byte) bool {
	if int64(len(data)) != file.RawBytes {
		return false
	}
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:]) == file.RawSHA256
}

func (f *Firecracker) readTemplateBundle(ctx context.Context, entry *fcValidatedTemplate, dir string, profile imagespec.Profile, layout fcBundleLayout) error {
	file := layout[len(layout)-1]
	data, err := readTemplateBundleMetadata(filepath.Join(dir, file.Name), fctemplate.MaxManifestBytes)
	if err != nil {
		return err
	}
	var m fctemplate.Manifest
	if err = json.Unmarshal(data, &m); err != nil {
		return err
	}
	identity, err := m.Identity()
	if err != nil || entry.identity != identity || int64(len(data)) > m.ManifestLimit() ||
		profile != (imagespec.Profile{CPUCount: m.VCPUs, MemoryMB: m.MemMiB, DiskSizeMB: m.DiskSizeMB}) {
		return errors.New("Firecracker template bundle identity or geometry mismatch")
	}
	if !bundleMetadataMatches(file, data) {
		// Old worker publishers rewrote template.json in canonical encoding.
		// Only that exact encoding is an equivalent resident representation;
		// a cold bundle must still match the artifact-store byte digest.
		if dir != entry.cacheDir || len(data) < 2 || data[len(data)-1] != '\n' {
			return errors.New("Firecracker template bundle metadata digest mismatch")
		}
		hash := sha256.Sum256(data[:len(data)-1])
		if hex.EncodeToString(hash[:]) != identity {
			return errors.New("Firecracker template bundle metadata digest mismatch")
		}
	}
	for i, a := range templateRestoreArtifacts(m) {
		declared := layout[len(layout)-4+i]
		if declared.RawBytes != a.bytes || declared.RawSHA256 != a.digest {
			return errors.New("Firecracker template bundle restore file metadata mismatch")
		}
	}
	c := f.w.config
	if err = verifyTemplateHostAsset(c.Firecracker, m.FirecrackerSHA256); err != nil {
		return err
	}
	if err = verifyTemplateHostAsset(c.Kernel, m.KernelSHA256); err != nil {
		return err
	}
	if _, err = f.sharedDrive(ctx, m.BaseImageSHA256); err != nil {
		return err
	}
	entry.manifest = m
	return nil
}

func readTemplateBundleAppBytes(entry *fcValidatedTemplate, dir string, file TemplateBundleFile) ([]byte, error) {
	if file.Name == "" {
		return nil, nil
	}
	data, err := readTemplateBundleMetadata(filepath.Join(dir, file.Name), file.RawBytes)
	if err != nil {
		return nil, err
	}
	if !bundleMetadataMatches(file, data) || json.Unmarshal(data, &entry.appManifest) != nil ||
		entry.appManifest.Launch != nil && !validRuntimePlan(entry.appManifest.Launch) {
		return nil, errors.New("invalid Firecracker bundle application manifest")
	}
	return data, nil
}

func verifyTemplateHostAsset(path, digest string) error {
	before, statErr := templateFileStamp(path)
	if statErr == nil && before.mode&0022 == 0 {
		if found, hit := fcVerifiedDigestCache.load(before, false); hit && found == digest {
			return nil
		}
	}
	if err := pinnedFile(path, digest); err != nil {
		return err
	}
	if after, err := templateFileStamp(path); statErr == nil && err == nil && after == before && fcStampSettled(after, time.Now()) {
		fcVerifiedDigestCache.store(after, false, digest)
	}
	return nil
}
