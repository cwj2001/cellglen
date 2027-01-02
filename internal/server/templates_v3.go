package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/startup"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func (s *sandboxGateway) registerTemplateV3Routes(mux *http.ServeMux) {
	register := func(pattern string, handler http.HandlerFunc) {
		if s.templateBuilds == nil {
			handler = s.notImplemented
		}
		mux.HandleFunc(pattern, s.writeAPI(handler))
	}
	mux.HandleFunc("GET /v3/templates", s.api(s.e2bTemplates))
	mux.HandleFunc("GET /v3/templates/{templateID}", s.api(s.templateDetailV3))
	mux.HandleFunc("GET /v3/templates/{templateID}/builds/{buildID}", s.api(s.templateDetailV3))
	mux.HandleFunc("GET /v3/templates/{templateID}/builds/{buildID}/status", s.api(s.templateBuildStatusV3))
	register("POST /v3/templates", s.createTemplateV3)
	register("POST /v3/templates/pull", s.templatePull)
	register("POST /v3/templates/{templateID}/builds/{buildID}", s.triggerTemplateBuildV3)
	register("DELETE /v3/templates/{templateID}", s.deleteTemplateV3)
}

// Reject duplicate keys, case variants, nulls and unknown fields before
// collapsing the SDK's synonymous names to the builder's single input shape.
func decodeTemplateBuild(raw json.RawMessage) (templatebuild.BuildSpec, error) {
	var spec templatebuild.BuildSpec
	var name, from, image string
	fields, err := createIntentObject(raw, "templateID", "alias", "name", "baseImage", "fromImage", "image", "dockerfile", "buildArgs",
		"preset", "shmMiB", "chromiumFlags", "cpuCount", "memoryMB", "diskSizeMB", "startCmd", "readyCmd", "withS3FS", "tags")
	if err != nil {
		return spec, templatebuild.ErrInvalidSpec
	}
	for key, dst := range map[string]any{
		"templateID": &spec.TemplateID, "alias": &spec.Alias, "name": &name,
		"baseImage": &spec.BaseImage, "fromImage": &from, "image": &image, "dockerfile": &spec.Dockerfile,
		"preset": &spec.Preset, "shmMiB": &spec.ShmMiB, "chromiumFlags": &spec.ChromiumFlags,
		"cpuCount": &spec.CPUCount, "memoryMB": &spec.MemoryMB, "diskSizeMB": &spec.DiskSizeMB,
		"startCmd": &spec.StartCmd, "readyCmd": &spec.ReadyCmd, "withS3FS": &spec.WithS3FS, "tags": &spec.Tags,
	} {
		if _, exists := fields[key]; !exists {
			continue
		}
		if !createIntentRequired(fields, key, dst) {
			return spec, templatebuild.ErrInvalidSpec
		}
		if size, ok := dst.(*int); ok && *size < 1 {
			return spec, templatebuild.ErrInvalidSpec
		}
	}
	if args, ok := fields["buildArgs"]; ok {
		spec.BuildArgs, err = createIntentStringMap(args)
		if err != nil || spec.BuildArgs == nil {
			return spec, templatebuild.ErrInvalidSpec
		}
	}
	for _, ref := range []string{from, image} {
		if ref == "" {
			continue
		}
		if spec.BaseImage != "" && spec.BaseImage != ref {
			return spec, templatebuild.ErrInvalidSpec
		}
		spec.BaseImage = ref
	}
	if name != "" && !templatebuild.ValidTemplateID(name) {
		return spec, templatebuild.ErrInvalidSpec
	}
	if spec.Alias == "" {
		spec.Alias = name
	}
	if spec.TemplateID == "" {
		spec.TemplateID = spec.Alias
	}
	if spec.TemplateID == "" {
		spec.TemplateID, err = newSecret("tpl-", 8)
	}
	return spec, err
}

func (s *sandboxGateway) createTemplateV3(w http.ResponseWriter, r *http.Request) {
	limit := max(256<<10, s.cfg.TemplateBuild.MaxDockerfileBytes+(32<<10))
	var raw json.RawMessage
	if managementjson.Decode(w, r, &raw, int64(limit)) != nil {
		reject(w, http.StatusBadRequest, "invalid template build request")
		return
	}
	spec, err := decodeTemplateBuild(raw)
	if err != nil {
		templateBuildError(w, err)
		return
	}
	if s.router.hasTemplateName(spec.TemplateID, spec.Alias) {
		templateBuildError(w, templatebuild.ErrConflict)
		return
	}
	rec, err := s.templateBuilds.StartBuild(r.Context(), spec)
	if err != nil {
		templateBuildError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, templateBuildInfo(rec))
}

// Static IDs remain reserved even when a node is not currently accepting.
func (d *executionRouter) hasTemplateName(id, alias string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	matches := func(name string) bool { return name != "" && (name == id || name == alias) }
	for _, n := range d.byID {
		if matches(n.config.TemplateID) {
			return true
		}
		for _, t := range n.info.TemplateCatalog {
			if matches(t.TemplateID) {
				return true
			}
		}
	}
	return false
}

func templateBuildInfo(rec templatebuild.BuildRecord) map[string]any {
	spec := templatebuild.SanitizeRecord(rec).Spec
	out := map[string]any{
		"templateID": spec.TemplateID, "buildID": rec.BuildID, "status": rec.Status,
		"alias": spec.Alias, "aliases": []string{spec.Alias}, "names": []string{spec.Alias},
		"cpuCount": spec.CPUCount, "memoryMB": spec.MemoryMB, "diskSizeMB": spec.DiskSizeMB, "createdAt": rec.CreatedAt,
	}
	if len(spec.Tags) > 0 {
		out["tags"] = spec.Tags
	}
	return out
}

type templateAliasReader interface {
	ListTemplateAliases(context.Context) (map[string]string, error)
}

func addTemplateSummary(out map[string]any, spec templatebuild.BuildSpec) {
	out["baseImage"], out["preset"] = spec.BaseImage, spec.Preset
	out["hasDockerfile"], out["dockerfileSHA256"] = spec.HasDockerfile, spec.DockerfileSHA256
	out["hasBuildArgs"] = spec.HasBuildArgs
}

func (s *sandboxGateway) lookupTemplateDetail(ctx context.Context, name string) (templatebuild.BuildRecord, []string, error) {
	if s.templateMetadata == nil {
		return templatebuild.BuildRecord{}, nil, templatebuild.ErrNotFound
	}
	timeout := ociRefLookupTimeout
	if s.staticTemplate(name) {
		timeout = templateReadTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if reader, ok := s.templateMetadata.(interface {
		LookupTemplateWithAliases(context.Context, string) (templatebuild.BuildRecord, []string, error)
	}); ok {
		return reader.LookupTemplateWithAliases(ctx, name)
	}
	// Readers without a mutable alias namespace carry the original alias in
	// the recipe. Never append names from a second, later namespace snapshot.
	rec, err := s.templateMetadata.LookupTemplate(ctx, name)
	return rec, nil, err
}

// Read the recipe from its owner, never from the placement cache. An observed
// installation of a previous generation must not count towards this build.
func (s *sandboxGateway) templateDetailV3(w http.ResponseWriter, r *http.Request) {
	name, buildID := r.PathValue("templateID"), r.PathValue("buildID")
	rec, aliases, err := s.lookupTemplateDetail(r.Context(), name)
	if err != nil {
		s.staticTemplateDetail(w, r, name, buildID, err)
		return
	}
	if buildID != "" && rec.BuildID != buildID {
		templateBuildError(w, templatebuild.ErrNotFound)
		return
	}
	rec = templatebuild.SanitizeRecord(rec)
	spec := rec.Spec
	out := templateBuildInfo(rec)
	if len(aliases) > 0 {
		out["aliases"], out["names"] = aliases, aliases
	}
	ready := 0
	if rec.Status == templatebuild.StatusReady && rec.ManifestSHA256 != "" {
		for _, entry := range s.router.templateCatalog(s.cfg.TemplateID).Templates {
			if entry.matchesBuild(&rec) {
				ready += entry.ReadyNodes
			}
		}
	}
	addTemplateSummary(out, spec)
	out["managed"] = true
	out["readyNodes"], out["manifestSHA256"] = ready, rec.ManifestSHA256
	out["bundleSHA256"], out["bundleBytes"] = rec.BundleSHA256, rec.BundleBytes
	out["updatedAt"] = rec.UpdatedAt
	if !rec.FinishedAt.IsZero() {
		out["finishedAt"] = rec.FinishedAt
	}
	out["dockerfile"], out["withS3FS"] = spec.Dockerfile, spec.WithS3FS
	out["startCmd"], out["readyCmd"] = spec.StartCmd, spec.ReadyCmd
	out["shmMiB"] = spec.ShmMiB
	if len(spec.ChromiumFlags) != 0 {
		out["chromiumFlags"] = spec.ChromiumFlags
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *sandboxGateway) staticTemplateDetail(w http.ResponseWriter, r *http.Request, name, buildID string, lookupErr error) {
	catalog, builds, err := s.visibleTemplates(r.Context(), true)
	var best *templateCatalogEntry
	for i := range catalog.Templates {
		entry := &catalog.Templates[i]
		if entry.TemplateID != name || entry.managed || builds[name] != nil {
			continue
		}
		if buildID != "" && entry.staticBuildID() != buildID {
			continue
		}
		if best == nil || entry.ReadyNodes > best.ReadyNodes || best.degradedOnly && !entry.degradedOnly {
			best = entry
		}
	}
	if best == nil {
		if err == nil {
			err = lookupErr
		}
		templateBuildError(w, err)
		return
	}
	status := templatebuild.StatusReady
	if best.degradedOnly {
		status = templatebuild.StatusError
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"templateID": name, "managed": false, "buildID": best.staticBuildID(), "status": status,
		"aliases": []string{name}, "readyNodes": best.ReadyNodes, "manifestSHA256": best.ManifestSHA256,
		"cpuCount": best.CPUCount, "memoryMB": best.MemoryMB, "diskSizeMB": best.DiskSizeMB,
	})
}

func (e templateCatalogEntry) staticBuildID() string {
	if e.ManifestSHA256 != "" {
		return e.ManifestSHA256
	}
	return e.TemplateID
}

// The initial POST already queued the build. The SDK trigger acknowledges that
// exact build without re-running it or changing its immutable specification.
func (s *sandboxGateway) triggerTemplateBuildV3(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 {
		var body map[string]json.RawMessage
		if managementjson.Decode(w, r, &body, 256<<10) != nil {
			reject(w, 400, "invalid build trigger")
			return
		}
	}
	rec, err := s.templateBuilds.GetTemplate(r.Context(), r.PathValue("templateID"))
	if err != nil {
		templateBuildError(w, err)
		return
	}
	if rec.BuildID != r.PathValue("buildID") {
		templateBuildError(w, templatebuild.ErrNotFound)
		return
	}
	writeJSON(w, http.StatusAccepted, templateBuildInfo(rec))
}

type templateBuildLog struct {
	Timestamp time.Time `json:"timestamp"`
	Level     string    `json:"level"`
	Message   string    `json:"message"`
}

func (s *sandboxGateway) templateBuildStatusV3(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	var offset uint64
	if values, ok := query["logsOffset"]; ok && err == nil && len(values) == 1 {
		offset, err = strconv.ParseUint(values[0], 10, strconv.IntSize-1)
	}
	if err != nil || len(query) != 0 && (len(query) != 1 || len(query["logsOffset"]) != 1) {
		reject(w, http.StatusBadRequest, "logsOffset must be a non-negative integer")
		return
	}
	templateID, buildID := r.PathValue("templateID"), r.PathValue("buildID")
	var rec templatebuild.BuildRecord
	switch {
	case s.templateBuilds != nil:
		rec, err = s.templateBuilds.GetBuild(r.Context(), templateID, buildID, int(offset))
	case s.templateMetadata != nil:
		readCtx, cancel := context.WithTimeout(r.Context(), ociRefLookupTimeout)
		rec, err = s.templateMetadata.LookupTemplate(readCtx, templateID)
		cancel()
		if err == nil && (rec.Spec.TemplateID != templateID || rec.BuildID != buildID) {
			err = templatebuild.ErrNotFound
		}
	default:
		err = templatebuild.ErrNotFound
	}
	if err != nil {
		templateBuildError(w, err)
		return
	}
	rec = templatebuild.SanitizeRecord(rec)
	out := templateBuildInfo(rec)
	if rec.Logs == nil {
		rec.Logs = []string{}
	}
	if rec.SyncedNodes == nil {
		rec.SyncedNodes = []string{}
	}
	if rec.SyncErrors == nil {
		rec.SyncErrors = map[string]string{}
	}
	entries := make([]templateBuildLog, len(rec.Logs))
	for i, msg := range rec.Logs {
		entries[i] = templateBuildLog{Timestamp: rec.LogTimes[i], Level: "info", Message: msg}
	}
	out["logs"], out["logEntries"], out["logsOffset"] = rec.Logs, entries, rec.LogOffset
	out["manifestSHA256"], out["bundleSHA256"], out["bundleBytes"] = rec.ManifestSHA256, rec.BundleSHA256, rec.BundleBytes
	out["syncedNodes"], out["syncErrors"] = rec.SyncedNodes, rec.SyncErrors
	out["updatedAt"], out["finishedAt"] = rec.UpdatedAt, nil
	if !rec.FinishedAt.IsZero() {
		out["finishedAt"] = rec.FinishedAt
	}
	if rec.Error != "" {
		out["error"], out["reason"] = rec.Error, map[string]string{"message": rec.Error}
	}
	writeJSON(w, http.StatusOK, out)
}

func templateBuildError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, templatebuild.ErrInvalidSpec):
		reject(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, templatebuild.ErrImageNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error_code": "image_not_found", "message": templatebuild.ErrImageNotFound.Error()})
	case errors.Is(err, templatebuild.ErrNotFound):
		reject(w, http.StatusNotFound, templatebuild.ErrNotFound.Error())
	case errors.Is(err, templatebuild.ErrConflict), errors.Is(err, templatebuild.ErrBuildInProgress), errors.Is(err, templatebuild.ErrTemplateInUse),
		errors.Is(err, templatebuild.ErrNotReady), errors.Is(err, templatebuild.ErrDeleting):
		reject(w, http.StatusConflict, err.Error())
	case errors.Is(err, templatebuild.ErrDisabled):
		reject(w, http.StatusNotImplemented, templatebuild.ErrDisabled.Error())
	default:
		reject(w, http.StatusServiceUnavailable, "template operation unavailable")
	}
}

// Metadata can mask a static name, but an outage must not gate unrelated
// static templates. Only a current ready publication authorizes a managed one.
const templateReadTimeout = 100 * time.Millisecond

func (s *sandboxGateway) staticTemplate(name string) bool {
	s.router.mu.RLock()
	defer s.router.mu.RUnlock()
	for _, n := range s.router.byID {
		if t, ok := n.templateFor(name); ok && t.IsStatic() {
			return true
		}
	}
	return false
}

// Check the selected observation too: it can change during placement.
func matchesPublication(t nodeagent.TemplateInfo, manifest string) bool {
	if manifest == "" {
		return t.IsStatic()
	}
	return t.ManifestSHA256 == manifest
}

type cachedTemplate struct {
	templateID     string
	alias          string
	buildID        string
	status         string
	manifestSHA256 string
	bundleSHA256   string
	cpuCount       int
	memoryMB       int
	diskSizeMB     int
	baseDigest     string
	createdAt      time.Time
	updatedAt      time.Time
}

func newCachedTemplate(rec templatebuild.BuildRecord) *cachedTemplate {
	spec := rec.Spec
	var baseDigest string
	if spec.IsPureOCI() {
		if i := strings.LastIndexByte(spec.BaseImage, '@'); i >= 0 && templatebuild.ValidOCIDigest(spec.BaseImage[i+1:]) {
			baseDigest = strings.Clone(spec.BaseImage[i+1:])
		}
	}
	return &cachedTemplate{
		templateID: spec.TemplateID, alias: spec.Alias, buildID: rec.BuildID, status: rec.Status,
		manifestSHA256: rec.ManifestSHA256, bundleSHA256: rec.BundleSHA256,
		cpuCount: spec.CPUCount, memoryMB: spec.MemoryMB, diskSizeMB: spec.DiskSizeMB,
		baseDigest: baseDigest, createdAt: rec.CreatedAt, updatedAt: rec.UpdatedAt,
	}
}

func (c cachedTemplate) publicationError() error {
	return (templatebuild.BuildRecord{Status: c.status}).PublicationError()
}

func (c cachedTemplate) matchesOCI(id string, k templatebuild.OCITemplateKey) bool {
	return c.templateID == id && c.alias == id && c.cpuCount == k.CPUCount && c.memoryMB == k.MemoryMB && c.diskSizeMB == k.DiskSizeMB &&
		c.baseDigest != "" && c.baseDigest == k.ManifestDigest
}

// Placement and installation need publication identity and geometry, not a recipe.
func (c cachedTemplate) record() templatebuild.BuildRecord {
	return templatebuild.BuildRecord{
		Spec: templatebuild.BuildSpec{
			TemplateID: c.templateID, Alias: c.alias, CPUCount: c.cpuCount, MemoryMB: c.memoryMB, DiskSizeMB: c.diskSizeMB,
		},
		BuildID: c.buildID, Status: c.status, ManifestSHA256: c.manifestSHA256, BundleSHA256: c.bundleSHA256,
		CreatedAt: c.createdAt, UpdatedAt: c.updatedAt,
	}
}

// Only a gateway with a complete initial snapshot and mutation notifications
// may authorize from memory. A failed refresh leaves its last good view intact.
func (s *Server) initTemplateCache(ctx context.Context) error {
	s.templateMetadata = s.policy.db
	if _, err := s.listManagedTemplates(ctx); err != nil {
		return err
	}
	s.policy.db.OnTemplateChange = func(rec templatebuild.BuildRecord) {
		c := newCachedTemplate(rec)
		s.managedNamesMu.Lock()
		keys := s.rememberTemplateLocked(c)
		s.managedNamesMu.Unlock()
		s.forgetOCIRefLookups(keys, "")
	}
	s.cacheTemplates = true
	return nil
}

func (s *sandboxGateway) refreshManagedTemplates(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			_, _ = s.listManagedTemplates(readCtx)
			cancel()
		}
	}
}

// Track mutations only while a metadata read could observe them. Comparing
// cache pointers alone cannot distinguish a cold miss from insert-then-delete.
type managedNameFlight struct {
	count int
	gen   uint64
}

func (s *sandboxGateway) beginManagedNameRead(name string) uint64 {
	s.managedNamesMu.Lock()
	defer s.managedNamesMu.Unlock()
	if s.managedNameFlights == nil {
		s.managedNameFlights = make(map[string]*managedNameFlight)
	}
	f := s.managedNameFlights[name]
	if f == nil {
		f = new(managedNameFlight)
		s.managedNameFlights[name] = f
	}
	f.count++
	return f.gen
}

func (s *sandboxGateway) endManagedNameReadLocked(name string, startNameGen uint64) bool {
	f := s.managedNameFlights[name]
	f.count--
	if f.count == 0 {
		delete(s.managedNameFlights, name)
	}
	return f.gen != startNameGen
}

func (s *sandboxGateway) markManagedNameLocked(name string) {
	if f := s.managedNameFlights[name]; f != nil {
		f.gen++
	}
}

func (s *sandboxGateway) rememberTemplateLocked(rec *cachedTemplate) []string {
	s.managedNamesSeq++
	if rec.status == "" {
		if current := s.managedNames[rec.templateID]; current != nil && sameManagedBuild(current, rec) {
			return s.forgetTemplateLocked(current)
		}
		// A deletion notification can also race the first lookup of a name.
		s.markManagedNameLocked(rec.templateID)
		s.markManagedNameLocked(rec.alias)
		return nil
	}
	if s.managedNames == nil {
		s.managedNames = make(map[string]*cachedTemplate)
	}
	var keys []string
	for i, name := range [...]string{rec.templateID, rec.alias} {
		if name == "" || i == 1 && name == rec.templateID {
			continue
		}
		if current := s.managedNames[name]; current != nil && !sameManagedBuild(current, rec) {
			keys = append(keys, s.forgetTemplateLocked(current)...)
		}
		s.markManagedNameLocked(name)
		s.managedNames[name] = rec
	}
	return keys
}

func sameManagedBuild(a, b *cachedTemplate) bool {
	return a.templateID == b.templateID && a.buildID == b.buildID
}

func sameCachedTemplate(a, b *cachedTemplate) bool {
	return sameManagedBuild(a, b) && a.alias == b.alias && a.status == b.status &&
		a.manifestSHA256 == b.manifestSHA256 && a.bundleSHA256 == b.bundleSHA256 &&
		a.cpuCount == b.cpuCount && a.memoryMB == b.memoryMB && a.diskSizeMB == b.diskSizeMB &&
		a.baseDigest == b.baseDigest && a.createdAt.Equal(b.createdAt) && a.updatedAt.Equal(b.updatedAt)
}

func (s *sandboxGateway) forgetTemplateLocked(rec *cachedTemplate) []string {
	for _, name := range [...]string{rec.templateID, rec.alias} {
		if s.managedNames[name] == rec {
			s.markManagedNameLocked(name)
			delete(s.managedNames, name)
		}
	}
	var keys []string
	for ref, entry := range s.ociRefsCache {
		if entry.templateID == rec.templateID && entry.buildID == rec.buildID && s.deleteOCIRefLocked(ref) {
			keys = append(keys, ociLookupGroupKey(ref))
		}
	}
	if len(keys) != 0 {
		s.ociRefsGen++
	}
	return keys
}

// Drop only the ready publication the create request resolved. Its ID and
// alias must both be looked up again; a stale observation cannot evict a replacement.
func (s *sandboxGateway) invalidateManagedTemplate(templateID, manifest, buildID string) {
	if manifest == "" {
		return
	}
	s.managedNamesMu.Lock()
	var keys []string
	rec := s.managedNames[templateID]
	if rec != nil && rec.templateID == templateID && rec.status == templatebuild.StatusReady && rec.manifestSHA256 == manifest &&
		(buildID == "" || rec.buildID == buildID) {
		keys = s.forgetTemplateLocked(rec)
		s.managedNamesSeq++
	}
	s.managedNamesMu.Unlock()
	s.forgetOCIRefLookups(keys, "")
}

func newerManagedTemplateRead(read, current *cachedTemplate) bool {
	if !sameManagedBuild(read, current) {
		return false
	}
	// A build never returns to building. The transition is authoritative even
	// when both snapshots have the same timestamp.
	if readBuilding, currentBuilding := read.status == templatebuild.StatusBuilding, current.status == templatebuild.StatusBuilding; readBuilding != currentBuilding {
		return currentBuilding
	}
	return read.updatedAt.After(current.updatedAt)
}

func (s *sandboxGateway) listManagedTemplates(ctx context.Context) ([]templatebuild.BuildRecord, error) {
	return s.listManagedNamespace(ctx, nil)
}

func (s *sandboxGateway) listManagedNamespace(ctx context.Context, names *map[string]string) ([]templatebuild.BuildRecord, error) {
	s.managedNamesMu.RLock()
	start := s.managedNamesSeq
	s.managedNamesMu.RUnlock()
	records, err := s.templateMetadata.ListManagedTemplates(ctx)
	if err != nil {
		return nil, err
	}
	// Reconcile using the replica's metadata store and lease clock, even
	// when this replica does not run a builder. The periodic refresh takes
	// this same path without waiting for a placement or build status request.
	if refresher, ok := s.templateMetadata.(interface {
		RefreshStaleTemplateBuilds(context.Context, []templatebuild.BuildRecord) (bool, error)
	}); ok {
		reread, err := refresher.RefreshStaleTemplateBuilds(ctx, records)
		if err != nil {
			return nil, err
		}
		if reread {
			// A successful local CAS may itself have notified this cache.
			s.managedNamesMu.RLock()
			start = s.managedNamesSeq
			s.managedNamesMu.RUnlock()
			records, err = s.templateMetadata.ListManagedTemplates(ctx)
			if err != nil {
				return nil, err
			}
		}
	}
	var aliases map[string]string
	if provider, ok := s.templateMetadata.(templateAliasReader); ok {
		aliases, err = provider.ListTemplateAliases(ctx)
		if err != nil {
			return nil, err
		}
	}
	if names != nil {
		*names = aliases
	}
	s.managedNamesMu.Lock()
	now := s.ociNow()
	accepted := s.managedNamesSeq == start
	var keys []string
	// A late snapshot must not resurrect a deletion or mask a newer publish.
	if accepted {
		for _, f := range s.managedNameFlights {
			f.gen++
		}
		clear(s.managedNames)
		s.managedNamesSeq++
		for i := range records {
			keys = append(keys, s.rememberTemplateLocked(newCachedTemplate(records[i]))...)
		}
		// Only immutable original names can use the publication cache. OCI
		// aliases are mutable and resolve through managed_template_names.
		if aliases != nil {
			for name, rec := range s.managedNames {
				if name != rec.templateID && aliases[name] != rec.templateID {
					delete(s.managedNames, name)
				}
			}
		}
	}
	prior := len(keys)
	for ref, entry := range s.ociRefsCache {
		expired := !now.Before(entry.observed.Add(ociRefTTL))
		if (expired || accepted && !s.managedNames[entry.templateID].holdsOCIRef(entry.templateID, entry.buildID)) && s.deleteOCIRefLocked(ref) {
			keys = append(keys, ociLookupGroupKey(ref))
		}
	}
	if len(keys) != prior {
		s.ociRefsGen++
	}
	s.managedNamesMu.Unlock()
	s.forgetOCIRefLookups(keys, "")
	return records, nil
}

func (s *sandboxGateway) cacheTemplateReadLocked(read, current *cachedTemplate) []string {
	if read != nil {
		if current != nil && sameCachedTemplate(read, current) {
			return nil
		}
		return s.rememberTemplateLocked(read)
	}
	if current != nil {
		s.managedNamesSeq++
		return s.forgetTemplateLocked(current)
	}
	return nil
}

func (s *sandboxGateway) lookupCachedTemplate(ctx context.Context, name, omitForgetKey string) (cachedTemplate, error) {
	if s.templateMetadata == nil {
		return cachedTemplate{}, templatebuild.ErrNotFound
	}
	if s.cacheTemplates {
		s.managedNamesMu.RLock()
		known := s.managedNames[name]
		s.managedNamesMu.RUnlock()
		if known != nil && known.status == templatebuild.StatusReady {
			return *known, nil
		}
		if known == nil && s.staticTemplate(name) {
			return cachedTemplate{}, templatebuild.ErrNotFound
		}
	}
	// Misses and unfinished builds may have changed on a different controller.
	ctx, cancel := context.WithTimeout(ctx, templateReadTimeout)
	defer cancel()
	startNameGen := s.beginManagedNameRead(name)
	rec, err := s.templateMetadata.LookupTemplate(ctx, name)
	missing := errors.Is(err, templatebuild.ErrNotFound)
	failed := err != nil && !missing && !s.staticTemplate(name)
	var read *cachedTemplate
	if err == nil {
		read = newCachedTemplate(rec)
	}
	s.managedNamesMu.Lock()
	nameChanged := s.endManagedNameReadLocked(name, startNameGen)
	if failed {
		s.managedNamesMu.Unlock()
		return cachedTemplate{}, err
	}
	current := s.managedNames[name]
	if nameChanged {
		if current == nil {
			s.managedNamesMu.Unlock()
			return cachedTemplate{}, templatebuild.ErrNotFound
		}
		if read == nil || !newerManagedTemplateRead(read, current) {
			s.managedNamesMu.Unlock()
			return *current, nil
		}
	} else if read != nil && current != nil && newerManagedTemplateRead(current, read) {
		// Even an uncontended read must not roll back same-build progress.
		s.managedNamesMu.Unlock()
		return *current, nil
	}
	var keys []string
	if read != nil || missing {
		keys = s.cacheTemplateReadLocked(read, current)
	} else if current == nil {
		err = templatebuild.ErrNotFound
	}
	s.managedNamesMu.Unlock()
	s.forgetOCIRefLookups(keys, omitForgetKey)
	if read != nil {
		return *read, nil
	}
	return cachedTemplate{}, err
}

// Authoritative OCI checks must not reuse a cached ready publication.
func (s *sandboxGateway) lookupCachedTemplateFresh(ctx context.Context, name string) (cachedTemplate, error) {
	if s.templateMetadata == nil {
		return cachedTemplate{}, templatebuild.ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, ociRefLookupTimeout)
	defer cancel()
	for range 2 {
		startNameGen := s.beginManagedNameRead(name)
		rec, err := s.templateMetadata.LookupTemplate(ctx, name)
		var read *cachedTemplate
		if err == nil {
			read = newCachedTemplate(rec)
		}
		s.managedNamesMu.Lock()
		nameChanged := s.endManagedNameReadLocked(name, startNameGen)
		if err != nil && !errors.Is(err, templatebuild.ErrNotFound) {
			s.managedNamesMu.Unlock()
			return cachedTemplate{}, err
		}
		current := s.managedNames[name]
		if nameChanged {
			if read == nil || current == nil || !sameManagedBuild(read, current) {
				// Recheck once rather than returning an unverified generation.
				s.managedNamesMu.Unlock()
				continue
			}
			if !newerManagedTemplateRead(read, current) {
				s.managedNamesMu.Unlock()
				return *current, nil
			}
		}
		keys := s.cacheTemplateReadLocked(read, current)
		s.managedNamesMu.Unlock()
		s.forgetOCIRefLookups(keys, "")
		if read != nil {
			return *read, nil
		}
		return cachedTemplate{}, err
	}
	return cachedTemplate{}, templatebuild.ErrConflict
}

func (s *sandboxGateway) resolveTemplate(ctx context.Context, name string) (id, manifest, buildID string, err error) {
	rec, err := s.lookupCachedTemplate(ctx, name, "")
	if errors.Is(err, templatebuild.ErrNotFound) {
		return name, "", "", nil
	}
	if err == nil {
		err = rec.publicationError()
	}
	if err != nil {
		return "", "", "", err
	}
	return rec.templateID, rec.manifestSHA256, rec.buildID, nil
}

// Read the namespace once, including reservations that must mask an installed
// node entry. The SDK also lists published templates without a ready host.
func (s *sandboxGateway) visibleTemplates(ctx context.Context, includeUninstalled bool) (templateCatalogResponse, map[string]*templatebuild.BuildRecord, error) {
	catalog := s.router.templateCatalog(s.cfg.TemplateID)
	var managed []templatebuild.BuildRecord
	var aliases map[string]string
	var err error
	if s.templateMetadata != nil {
		readCtx, cancel := context.WithTimeout(ctx, templateReadTimeout)
		managed, err = s.listManagedNamespace(readCtx, &aliases)
		cancel()
		if err != nil {
			catalog.Complete = false
		}
	}
	var builds map[string]*templatebuild.BuildRecord
	if len(managed) != 0 {
		builds = make(map[string]*templatebuild.BuildRecord, len(managed))
		for i := range managed {
			rec := &managed[i]
			builds[rec.Spec.TemplateID] = rec
			if aliases == nil {
				builds[rec.Spec.Alias] = rec
			}
		}
		for alias, id := range aliases {
			if rec := builds[id]; rec != nil {
				builds[alias] = rec
			}
		}
	}
	s.managedNamesMu.RLock()
	catalog.Templates = slices.DeleteFunc(catalog.Templates, func(entry templateCatalogEntry) bool {
		if entry.degradedOnly && !includeUninstalled {
			return true
		}
		rec := builds[entry.TemplateID]
		if rec != nil {
			return rec.Status != templatebuild.StatusReady || rec.Spec.TemplateID != entry.TemplateID || rec.ManifestSHA256 != entry.ManifestSHA256
		}
		return entry.managed || s.managedNames[entry.TemplateID] != nil
	})
	s.managedNamesMu.RUnlock()
	if catalog.DefaultTemplateID != "" && !slices.ContainsFunc(catalog.Templates, func(entry templateCatalogEntry) bool { return entry.Default }) {
		catalog.DefaultTemplateID = ""
	}
	if !includeUninstalled || len(managed) == 0 {
		return catalog, builds, err
	}
	observed := catalog.Templates
	for i := range managed {
		rec := &managed[i]
		if rec.Status != templatebuild.StatusReady {
			continue
		}
		spec := rec.Spec
		_, found := slices.BinarySearchFunc(observed, spec.TemplateID, func(entry templateCatalogEntry, id string) int {
			return strings.Compare(entry.TemplateID, id)
		})
		if !found {
			catalog.Templates = append(catalog.Templates, templateCatalogEntry{TemplateID: spec.TemplateID, ManifestSHA256: rec.ManifestSHA256, CPUCount: spec.CPUCount, MemoryMB: spec.MemoryMB, DiskSizeMB: spec.DiskSizeMB})
		}
	}
	if len(catalog.Templates) > len(observed) {
		slices.SortStableFunc(catalog.Templates, func(a, b templateCatalogEntry) int {
			return strings.Compare(a.TemplateID, b.TemplateID)
		})
	}
	return catalog, builds, nil
}

// A post-mutation read must not join a single-flight Info request started
// before the mutation. Reuse the router's generation, custody and policy checks.
func (s *sandboxGateway) refreshNodeCatalog(ctx context.Context, n *executionNode, installed *nodeagent.TemplateInfo) error {
	ctx, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	// Concurrent build completions must not supersede one another's Info
	// generations. Hold only this node's gate, never the router lock, over RPC.
	select {
	case n.catalogRefresh <- struct{}{}:
		defer func() { <-n.catalogRefresh }()
	case <-ctx.Done():
		return ctx.Err()
	}
	for range 2 {
		if err := ctx.Err(); err != nil {
			return err
		}
		start, ok := s.router.beginObservation(n)
		if !ok {
			return nodeagent.ErrConflict
		}
		info, err := n.service.Info(ctx)
		if err != nil {
			s.router.observationFailed(n, start)
			return err
		}
		if s.router.recordObservation(n, info, s.cfg.ClusterID, start) {
			return nil
		}
		// Never use an unvalidated reply or an older cached installation as
		// evidence. A competing observer may have fetched a pre-install view;
		// in that case make one fresh attempt within the original deadline.
		s.router.mu.RLock()
		superseded := s.router.byID[n.config.ID] == n && n.observationGeneration > start.generation
		matched := false
		if installed != nil && superseded && n.catalogGeneration > start.generation {
			observed, ok := n.templateFor(installed.TemplateID)
			matched = ok && observed.Equal(*installed)
		}
		s.router.mu.RUnlock()
		if matched {
			return nil
		}
		if !superseded {
			break
		}
	}
	return nodeagent.ErrConflict
}

func (s *sandboxGateway) syncTemplateOnNode(ctx context.Context, n *executionNode, service nodeagent.TemplateSyncService, rec templatebuild.BuildRecord) string {
	if metadata, ok := s.templateMetadata.(templateNodeWorkStore); ok {
		if err := metadata.RecordTemplateInstall(ctx, rec, n.config.ID); err != nil {
			return "template_publication_unavailable"
		}
	}
	req := nodeagent.TemplateSyncRequest{TemplateID: rec.Spec.TemplateID, BuildID: rec.BuildID, ManifestSHA256: rec.ManifestSHA256, BundleSHA256: rec.BundleSHA256}
	installed, err := service.SyncTemplate(ctx, req)
	if err != nil {
		var refusal *nodeagent.Error
		if errors.As(err, &refusal) {
			return refusal.Code
		}
		return "template_sync_failed"
	}
	if installed.TemplateID != req.TemplateID || installed.ManifestSHA256 != req.ManifestSHA256 {
		return "template_catalog_mismatch"
	}
	if err := s.refreshNodeCatalog(ctx, n, &installed); err != nil {
		return "template_catalog_unavailable"
	}
	observed, ok := s.router.nodeTemplate(n, req.TemplateID)
	if !ok || !installed.Equal(observed) {
		return "template_catalog_mismatch"
	}
	return ""
}

func (s *sandboxGateway) syncTemplateToCluster(ctx context.Context, rec templatebuild.BuildRecord) ([]string, map[string]string, error) {
	nodes := s.router.nodes()
	s.router.mu.RLock()
	nodes = slices.DeleteFunc(nodes, func(n *executionNode) bool { return s.skipTemplateNode(n) })
	s.router.mu.RUnlock()
	failures := make([]string, len(nodes))
	startup.For(len(nodes), 4, func(i int) {
		n := nodes[i]
		service, ok := n.service.(nodeagent.TemplateSyncService)
		if !ok {
			failures[i] = "template_sync_unsupported"
			return
		}
		ctx, unlock, err := s.router.lockTemplateNode(ctx, n, false)
		if err != nil {
			failures[i] = "template_node_unavailable"
			return
		}
		defer unlock()
		s.router.mu.RLock()
		job, replay := templateCatchupJob{n, n.templateCatchup.generation}, n.templateCatchup.replay
		s.router.mu.RUnlock()
		if replay {
			metadata := s.templateMetadata.(templateNodeWorkStore)
			if err := s.replayManagedTemplateRemovals(ctx, metadata, job); err != nil {
				failures[i] = "template_removal_replay_pending"
				return
			}
		}
		failures[i] = s.syncTemplateOnNode(ctx, n, service, rec)
	})
	synced := make([]string, 0, len(nodes))
	syncErrors := make(map[string]string)
	for i, n := range nodes {
		if failures[i] != "" {
			syncErrors[n.config.ID] = failures[i]
		} else {
			synced = append(synced, n.config.ID)
		}
	}
	err := ctx.Err()
	if err == nil && len(nodes) > 0 && len(synced) == 0 {
		err = errors.New("no execution node synced template")
	}
	return synced, syncErrors, err
}

// The legacy endpoint also calls this after handling snapshot IDs. It still
// distinguishes static templates from missing IDs when v3 is disabled.
func (s *sandboxGateway) deleteTemplateV3(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("templateID")
	if s.templateBuilds != nil {
		err := s.templateBuilds.DeleteTemplate(r.Context(), id)
		if err == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if errors.Is(err, templatebuild.ErrConflict) {
			templateBuildError(w, templatebuild.ErrDeleting)
			return
		}
		if !errors.Is(err, templatebuild.ErrNotFound) {
			templateBuildError(w, err)
			return
		}
	} else {
		_, err := s.lookupCachedTemplate(r.Context(), id, "")
		if err == nil {
			err = templatebuild.ErrDisabled
		}
		if !errors.Is(err, templatebuild.ErrNotFound) {
			templateBuildError(w, err)
			return
		}
	}
	if s.router.hasTemplateName(id, "") {
		reject(w, http.StatusNotImplemented, "static node templates cannot be deleted via API")
		return
	}
	reject(w, http.StatusNotFound, "template or snapshot not found")
}

// Caller holds router.mu. An expired lease or cordon alone says nothing
// about custody of existing instances or the node's template journal.
func (s *sandboxGateway) skipTemplateNode(n *executionNode) bool {
	return s.router.byID[n.config.ID] != n || s.isNodeFencedLocked(n)
}

func (s *sandboxGateway) removeTemplateFromCluster(ctx context.Context, rec templatebuild.BuildRecord) error {
	id := rec.Spec.TemplateID
	nodes := s.router.nodes()
	type preflight struct {
		err     error
		service nodeagent.TemplateSyncService
		skipped bool
	}
	checks := make([]preflight, len(nodes))
	// Require a complete page chain from every unfenced owner before the
	// first removal. Pin each preflight and mutation to the same transport.
	startup.For(len(nodes), 4, func(i int) {
		n := nodes[i]
		s.router.mu.RLock()
		skip := s.skipTemplateNode(n)
		s.router.mu.RUnlock()
		if skip {
			checks[i].skipped = true
			return
		}
		checks[i].service, checks[i].err = s.preflightTemplateRemoval(ctx, n, rec)
	})
	reachable := make(map[string]bool, len(nodes))
	var skipped []string
	s.router.mu.RLock()
	for i, n := range nodes {
		if checks[i].skipped || s.skipTemplateNode(n) {
			skipped = append(skipped, n.config.ID)
			checks[i].service = nil
		} else if checks[i].err != nil {
			s.router.mu.RUnlock()
			return templatebuild.MarkDeleteNoEffect(checks[i].err)
		} else {
			reachable[n.config.ID] = true
		}
	}
	s.router.mu.RUnlock()

	var mutated atomic.Bool
	if metadata, ok := s.templateMetadata.(templateNodeWorkStore); ok {
		pending, err := metadata.RecordTemplateRemovals(ctx, rec, reachable, skipped)
		if err != nil {
			return err // A canceled commit can be ambiguous; do not republish.
		}
		if len(pending) > 0 {
			mutated.Store(true)
			s.router.mu.Lock()
			for _, node := range pending {
				if n := s.router.byID[node]; n != nil {
					s.router.queueManagedTemplates(n)
					s.router.updateEligible(n)
				}
			}
			s.router.mu.Unlock()
		}
	} else if len(skipped) > 0 {
		return templatebuild.MarkDeleteNoEffect(errors.New("cannot record fenced template removals"))
	}

	err := startup.Check(len(nodes), 4, func(i int) error {
		service := checks[i].service
		if service == nil {
			return nil
		}
		n := nodes[i]
		ctx, unlock, err := s.router.lockTemplateNode(ctx, n, false)
		if err != nil {
			return err
		}
		defer unlock()
		// The node checks its journal again under the admission lock, closing
		// the race with a new sandbox after the controller preflight.
		if exact, ok := service.(nodeagent.TemplateBuildRemovalService); ok {
			err = exact.RemoveTemplateBuild(ctx, id, rec.BuildID)
			var refusal *nodeagent.Error
			if errors.As(err, &refusal) && refusal.Code == "invalid_request" {
				// The deleting reservation still owns the ID. Unlike replay,
				// an older node can safely remove by name during this phase.
				err = service.RemoveTemplate(ctx, id)
			}
		} else {
			err = service.RemoveTemplate(ctx, id)
		}
		if errors.Is(err, nodeagent.ErrNotFound) {
			return nil
		}
		if !nodeagent.NotAccepted(err) {
			mutated.Store(true)
		}
		if err != nil {
			var refusal *nodeagent.Error
			if errors.Is(err, nodeagent.ErrConflict) || errors.As(err, &refusal) && refusal.Code == "template_in_use" {
				return templatebuild.ErrTemplateInUse
			}
			return err
		}
		return s.refreshNodeCatalog(ctx, n, nil)
	})
	if err != nil && !mutated.Load() {
		return templatebuild.MarkDeleteNoEffect(err)
	}
	return err
}

func (s *sandboxGateway) preflightTemplateRemoval(ctx context.Context, n *executionNode, rec templatebuild.BuildRecord) (nodeagent.TemplateSyncService, error) {
	id := rec.Spec.TemplateID
	instances, err := n.instanceCatalog(ctx, nodeagent.CatalogRequest{Limit: 1000})
	if err != nil {
		return nil, err
	}
	for _, instance := range instances {
		if instance.TemplateID == id {
			return nil, templatebuild.ErrTemplateInUse
		}
	}
	if err := s.refreshNodeCatalog(ctx, n, nil); err != nil {
		return nil, err
	}
	// A missing cache can hide a registration and its retained forks
	// from Info. Only the node's journal can prove absence.
	if service, ok := n.service.(nodeagent.TemplateSyncService); ok {
		return service, nil
	}
	s.router.mu.RLock()
	present := slices.ContainsFunc(n.info.TemplateCatalog, func(t nodeagent.TemplateInfo) bool {
		return t.TemplateID == id
	})
	s.router.mu.RUnlock()
	if present || slices.Contains(rec.SyncedNodes, n.config.ID) {
		return nil, errors.New("node does not support template removal")
	}
	return nil, nil
}
