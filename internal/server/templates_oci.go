package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/cwj2001/cellglen/internal/managementjson"
	"github.com/cwj2001/cellglen/internal/oci"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

type TemplatePullRequest struct {
	Image      string `json:"image"`
	Alias      string `json:"alias,omitempty"`
	CPUCount   int    `json:"cpuCount,omitempty"`
	MemoryMB   int    `json:"memoryMB,omitempty"`
	DiskSizeMB int    `json:"diskSizeMB,omitempty"`
}

type TemplatePullResponse struct {
	TemplateID     string    `json:"templateID"`
	Alias          string    `json:"alias,omitempty"`
	Image          string    `json:"image"`
	ManifestDigest string    `json:"manifestDigest"`
	BuildID        string    `json:"buildID"`
	Status         string    `json:"status"`
	CacheHit       bool      `json:"cacheHit"`
	ManifestSHA256 string    `json:"manifestSHA256,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
}

type ociMetadata interface {
	LookupOCIRef(context.Context, string, string, string) (string, string, error)
	UpsertOCIRef(context.Context, string, string, string, string, string) error
	UpsertTemplateAlias(context.Context, string, string) error
	WithOCIImportLock(context.Context, string, func() error) error
}

type ociLookup struct {
	image string
	key   templatebuild.OCITemplateKey
}

const (
	ociRefTTL            = 5 * time.Second
	ociResolutionTimeout = 5 * time.Second
)

type ociRefEntry struct {
	digest   string
	observed time.Time
}

func (s *sandboxGateway) ociNow() time.Time {
	if cfg := s.cfg.TemplateBuild; cfg != nil && cfg.Clock != nil {
		return cfg.Clock()
	}
	return time.Now()
}

func (s *Server) initOCIResolver(cfg templatebuild.Config) error {
	registry := cfg.OCI
	if cfg.Firecracker != nil && cfg.Firecracker.OCI != nil {
		registry = cfg.Firecracker.OCI
	}
	opts, err := registry.ToOCIOptions()
	if err != nil {
		return err
	}
	client, err := oci.NewClient(opts)
	if err != nil {
		return fmt.Errorf("configure OCI resolver: %w", err)
	}
	s.ownedOCIClient = client
	s.cfg.OCIImageResolver = templatebuild.NewClientOCIResolver(client)
	return nil
}

func (s *sandboxGateway) imageLookup(ctx context.Context, req TemplatePullRequest) (ociLookup, error) {
	image, err := templatebuild.NormalizeOCIImage(req.Image)
	if err != nil {
		return ociLookup{}, err
	}
	var cfg templatebuild.Config
	if s.cfg.TemplateBuild != nil {
		cfg = *s.cfg.TemplateBuild
	}
	// Apply the same defaults, operator ceilings and build validation on hits
	// as on misses. No registry or metadata access is needed for this step.
	spec, err := templatebuild.ValidateSpec(templatebuild.BuildSpec{TemplateID: "image", BaseImage: image, CPUCount: req.CPUCount, MemoryMB: req.MemoryMB, DiskSizeMB: req.DiskSizeMB}, cfg)
	if err != nil {
		return ociLookup{}, err
	}
	profile := templatebuild.BuilderProfile{Arch: runtime.GOARCH}
	if s.templateBuilds != nil {
		profile, err = s.templateBuilds.BuilderProfile(ctx)
		if err != nil {
			return ociLookup{}, err
		}
	} else if fc := cfg.Firecracker; fc != nil {
		profile.VolumeSlots, profile.Balloon, profile.Vsock = fc.VolumeSlots, fc.Balloon != nil, fc.Vsock
		profile.OCINative = fc.OCINative()
	}
	_, digest, _ := strings.Cut(image, "@")
	return ociLookup{image, profile.ImageKey(spec, digest)}, nil
}

// A tag is never resolved on the create hot path. The durable mapping is a
// hint only: its computed key and current managed publication must both match.
func (s *sandboxGateway) cachedImage(ctx context.Context, ref ociLookup) (templatebuild.BuildRecord, error) {
	key := ref.key
	if key.ManifestDigest != "" {
		// A platform manifest is already its own cache key. An index pin
		// instead needs the same verified child mapping as a tag.
		rec, err := s.cachedImageBuild(ctx, key, "")
		if !errors.Is(err, templatebuild.ErrNotFound) {
			return rec, err
		}
	}
	observed := s.ociNow()
	s.managedNamesMu.RLock()
	cached := s.ociRefsCache[ref]
	s.managedNamesMu.RUnlock()
	if cached.digest != "" && observed.Before(cached.observed.Add(ociRefTTL)) {
		key.ManifestDigest = cached.digest
		return s.cachedImageBuild(ctx, key, "")
	}
	metadata, ok := s.templateMetadata.(ociMetadata)
	if !ok {
		return templatebuild.BuildRecord{}, templatebuild.ErrNotFound
	}
	digest, mapped, err := metadata.LookupOCIRef(ctx, ref.image, key.Arch, key.GeometryKey())
	if err != nil {
		return templatebuild.BuildRecord{}, err
	}
	key.ManifestDigest = digest
	rec, err := s.cachedImageBuild(ctx, key, mapped)
	if err == nil {
		s.cacheImageRef(ref, digest, observed)
	}
	return rec, err
}

func (s *sandboxGateway) cachedImageBuild(ctx context.Context, key templatebuild.OCITemplateKey, mapped string) (templatebuild.BuildRecord, error) {
	id, err := templatebuild.ComputeOCITemplateID(key)
	if err != nil || mapped != "" && mapped != id {
		return templatebuild.BuildRecord{}, templatebuild.ErrConflict
	}
	rec, err := s.lookupManagedTemplate(ctx, id)
	if err != nil {
		return templatebuild.BuildRecord{}, err
	}
	if !matchesImageBuild(rec, id, key) {
		return templatebuild.BuildRecord{}, templatebuild.ErrConflict
	}
	return rec, nil
}

func matchesImageBuild(rec templatebuild.BuildRecord, id string, k templatebuild.OCITemplateKey) bool {
	p := rec.Spec
	return p.TemplateID == id && p.Alias == id && p.CPUCount == k.CPUCount && p.MemoryMB == k.MemoryMB && p.DiskSizeMB == k.DiskSizeMB &&
		strings.HasSuffix(p.BaseImage, "@"+k.ManifestDigest) && p.Preset == "" && p.Dockerfile == "" && len(p.BuildArgs) == 0 && !p.WithS3FS &&
		p.StartCmd == "" && p.ReadyCmd == ""
}

func (s *sandboxGateway) cacheImageRef(ref ociLookup, digest string, observed time.Time) {
	if !s.cacheTemplates || ref.key.ManifestDigest == digest {
		return
	}
	s.managedNamesMu.Lock()
	defer s.managedNamesMu.Unlock()
	if s.ociRefsCache == nil {
		s.ociRefsCache = make(map[ociLookup]ociRefEntry)
	}
	// A slow read must not overwrite or extend the lifetime of a newer pull.
	if !observed.Before(s.ociRefsCache[ref].observed) {
		s.ociRefsCache[ref] = ociRefEntry{digest: digest, observed: observed}
	}
}

// Explicit pulls refresh mutable tags. Automatic imports recheck after both
// the process-local and database gates, so concurrent replicas resolve once.
func (s *sandboxGateway) importImage(ctx context.Context, ref ociLookup, refresh bool) (templatebuild.BuildRecord, error) {
	metadata, ok := s.templateMetadata.(ociMetadata)
	if !ok || s.templateBuilds == nil {
		return templatebuild.BuildRecord{}, templatebuild.ErrDisabled
	}
	groupKey := ref.image + "|" + ref.key.Arch + "|" + ref.key.GeometryKey()
	flight := groupKey
	if refresh {
		flight = "pull|" + groupKey
	}
	result := s.ociImportGroup.DoChan(flight, func() (any, error) {
		// A cancelled waiter cannot cancel a different caller's reservation.
		parent := s.wakeBaseCtx
		if parent == nil {
			parent = context.WithoutCancel(ctx)
		}
		work, cancel := context.WithTimeout(parent, 30*time.Second)
		defer cancel()
		var rec templatebuild.BuildRecord
		resolve := func() error {
			var err error
			if !refresh || ref.key.ManifestDigest != "" {
				rec, err = s.cachedImage(work, ref)
				if err == nil && refresh && rec.Status != templatebuild.StatusBuilding {
					return rec.PublicationError()
				}
				if !errors.Is(err, templatebuild.ErrNotFound) {
					return err
				}
			}
			rec, err = s.pullImage(work, metadata, ref)
			return err
		}
		var err error
		if ref.key.ManifestDigest == "" {
			err = metadata.WithOCIImportLock(work, groupKey, resolve)
		} else {
			err = resolve()
		}
		return rec, err
	})
	select {
	case <-ctx.Done():
		return templatebuild.BuildRecord{}, ctx.Err()
	case r := <-result:
		if r.Err != nil {
			return templatebuild.BuildRecord{}, r.Err
		}
		return r.Val.(templatebuild.BuildRecord), nil
	}
}

func (s *sandboxGateway) pullImage(ctx context.Context, metadata ociMetadata, ref ociLookup) (templatebuild.BuildRecord, error) {
	key, pinned := ref.key, ref.image
	var err error
	resolver := s.cfg.OCIImageResolver
	registry := true
	switch r := resolver.(type) {
	case nil:
		resolver = templatebuild.DigestImageResolver{}
		registry = false
	case templatebuild.DigestImageResolver:
		registry = false
	case *templatebuild.DigestImageResolver:
		if r == nil {
			resolver = templatebuild.DigestImageResolver{}
		}
		registry = false
	}
	if (registry || key.Recipe != "") && key.Arch != "amd64" {
		return templatebuild.BuildRecord{}, fmt.Errorf("%w: OCI registry resolution currently supports linux/amd64 only", templatebuild.ErrInvalidSpec)
	}
	if key.ManifestDigest == "" || registry {
		// Bound registry I/O separately from waiting for the advisory lock
		// and committing the shared reservation.
		resolveCtx, cancel := context.WithTimeout(ctx, ociResolutionTimeout)
		pinned, key.ManifestDigest, err = resolver.ResolveManifestDigest(resolveCtx, ref.image, key.Arch)
		if err == nil {
			err = resolveCtx.Err()
		}
		cancel()
		if err != nil {
			return templatebuild.BuildRecord{}, err
		}
		pinned, err = templatebuild.NormalizeOCIImage(pinned)
		if err != nil || !strings.HasSuffix(pinned, "@"+key.ManifestDigest) {
			return templatebuild.BuildRecord{}, templatebuild.ErrInvalidSpec
		}
	}
	id, err := templatebuild.ComputeOCITemplateID(key)
	if err != nil {
		return templatebuild.BuildRecord{}, err
	}
	rec, err := s.templateMetadata.LookupTemplate(ctx, id)
	if errors.Is(err, templatebuild.ErrNotFound) {
		if s.staticTemplateName(id) {
			return templatebuild.BuildRecord{}, templatebuild.ErrConflict
		}
		rec, err = s.templateBuilds.StartBuild(ctx, templatebuild.BuildSpec{TemplateID: id, Alias: id, BaseImage: pinned, CPUCount: key.CPUCount, MemoryMB: key.MemoryMB, DiskSizeMB: key.DiskSizeMB})
		if errors.Is(err, templatebuild.ErrConflict) {
			// Different tags, or two digest pulls, converged on one primary key.
			rec, err = s.templateMetadata.LookupTemplate(ctx, id)
		}
	}
	if err != nil {
		return templatebuild.BuildRecord{}, err
	}
	if !matchesImageBuild(rec, id, key) {
		return templatebuild.BuildRecord{}, templatebuild.ErrConflict
	}
	if rec.Status != templatebuild.StatusBuilding && rec.Status != templatebuild.StatusReady {
		return templatebuild.BuildRecord{}, rec.PublicationError()
	}
	if err := metadata.UpsertOCIRef(ctx, ref.image, key.Arch, key.GeometryKey(), key.ManifestDigest, id); err != nil {
		return templatebuild.BuildRecord{}, err
	}
	s.cacheImageRef(ref, key.ManifestDigest, s.ociNow())
	return rec, nil
}

func (s *sandboxGateway) templatePull(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	var req TemplatePullRequest
	if managementjson.Decode(w, r, &raw, 64<<10) != nil {
		templateBuildError(w, templatebuild.ErrInvalidSpec)
		return
	}
	fields, err := createIntentObject(raw, "image", "alias", "cpuCount", "memoryMB", "diskSizeMB")
	if err != nil || !createIntentRequired(fields, "image", &req.Image) ||
		fields["alias"] != nil && (!createIntentRequired(fields, "alias", &req.Alias) || !templatebuild.ValidTemplateID(req.Alias)) ||
		fields["cpuCount"] != nil && (!createIntentRequired(fields, "cpuCount", &req.CPUCount) || req.CPUCount < 0) ||
		fields["memoryMB"] != nil && (!createIntentRequired(fields, "memoryMB", &req.MemoryMB) || req.MemoryMB < 0) ||
		fields["diskSizeMB"] != nil && (!createIntentRequired(fields, "diskSizeMB", &req.DiskSizeMB) || req.DiskSizeMB < 0) {
		templateBuildError(w, templatebuild.ErrInvalidSpec)
		return
	}
	ref, err := s.imageLookup(r.Context(), req)
	if err != nil {
		templateBuildError(w, err)
		return
	}
	if req.Alias != "" && s.staticTemplateName(req.Alias) {
		templateBuildError(w, templatebuild.ErrConflict)
		return
	}
	rec, err := s.importImage(r.Context(), ref, true)
	if err != nil {
		templateBuildError(w, err)
		return
	}
	if req.Alias != "" && req.Alias != rec.Spec.TemplateID {
		if err := s.templateMetadata.(ociMetadata).UpsertTemplateAlias(r.Context(), req.Alias, rec.Spec.TemplateID); err != nil {
			templateBuildError(w, err)
			return
		}
		s.managedNamesMu.Lock()
		s.managedNamesSeq++
		delete(s.managedNames, req.Alias)
		s.managedNamesMu.Unlock()
	}
	_, digest, _ := strings.Cut(rec.Spec.BaseImage, "@")
	ready := rec.Status == templatebuild.StatusReady
	code := http.StatusAccepted
	if ready {
		code = http.StatusOK
	}
	writeJSON(w, code, TemplatePullResponse{TemplateID: rec.Spec.TemplateID, Alias: req.Alias, Image: ref.image, ManifestDigest: digest, BuildID: rec.BuildID, Status: rec.Status, CacheHit: ready, ManifestSHA256: rec.ManifestSHA256, CreatedAt: rec.CreatedAt})
}

func (s *sandboxGateway) staticTemplateName(name string) bool {
	s.router.mu.RLock()
	defer s.router.mu.RUnlock()
	for _, n := range s.router.byID {
		if n.config.TemplateID == name {
			return true
		}
		for _, entry := range n.info.TemplateCatalog {
			if entry.TemplateID == name && (entry.Managed == nil || entry.IsStatic()) {
				return true
			}
		}
	}
	return false
}

func (r *createRequest) imageConflict() string {
	if r.TemplateID != "" && r.Image != "" {
		return "templateID and image are mutually exclusive"
	}
	if r.Image == "" && (r.AutoImport || r.CPUCount != 0 || r.MemoryMB != 0 || r.DiskSizeMB != 0) {
		return "autoImport and geometry overrides require image"
	}
	return ""
}

func (s *sandboxGateway) resolveCreateImage(w http.ResponseWriter, ctx context.Context, request *createRequest) (templatebuild.BuildRecord, bool) {
	ref, err := s.imageLookup(ctx, TemplatePullRequest{Image: request.Image, CPUCount: request.CPUCount, MemoryMB: request.MemoryMB, DiskSizeMB: request.DiskSizeMB})
	if err != nil {
		templateBuildError(w, err)
		return templatebuild.BuildRecord{}, false
	}
	rec, err := s.cachedImage(ctx, ref)
	// A cache hit can create a running parent synchronously. Never start or
	// join an asynchronous import when the response must include a grant.
	if request.SpawnCapability != nil && request.AutoImport && (errors.Is(err, templatebuild.ErrNotFound) || err == nil && rec.Status == templatebuild.StatusBuilding) {
		reject(w, http.StatusBadRequest, "spawnCapability requires a ready image")
		return templatebuild.BuildRecord{}, false
	}
	if errors.Is(err, templatebuild.ErrNotFound) && request.AutoImport {
		rec, err = s.importImage(ctx, ref, false)
	}
	switch {
	case errors.Is(err, templatebuild.ErrNotFound), err == nil && rec.Status == templatebuild.StatusError:
		writeJSON(w, http.StatusNotFound, map[string]any{"error_code": "image_not_cached", "message": "image is not cached", "hint": "run 'cellglen template pull " + ref.image + "' or set autoImport: true"})
	case err != nil:
		templateBuildError(w, err)
	case rec.Status == templatebuild.StatusBuilding && !request.AutoImport:
		writeJSON(w, http.StatusConflict, map[string]any{"error_code": "image_import_in_progress", "message": "image import in progress", "templateID": rec.Spec.TemplateID, "buildID": rec.BuildID, "hint": "retry after build completes or pass autoImport: true"})
	case rec.Status == templatebuild.StatusReady || rec.Status == templatebuild.StatusBuilding:
		return rec, true
	default:
		templateBuildError(w, rec.PublicationError())
	}
	return templatebuild.BuildRecord{}, false
}
