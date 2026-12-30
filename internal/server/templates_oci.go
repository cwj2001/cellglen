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
	LookupOCIRef(context.Context, string, string, string) (digest, templateID, buildID string, err error)
	UpsertOCIRef(ctx context.Context, image, arch, geometry, digest, templateID, buildID string) error
	UpsertTemplateAlias(context.Context, string, string) error
	WithOCIImportLock(context.Context, string, func() error) error
}

type ociLookup struct {
	image string
	key   templatebuild.OCITemplateKey
}

const ociResolutionTimeout = 5 * time.Second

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

// Explicit pulls refresh mutable tags. Automatic imports recheck after both
// the process-local and database gates, so concurrent replicas resolve once.
func (s *sandboxGateway) importImage(ctx context.Context, ref ociLookup, refresh bool) (cachedTemplate, error) {
	metadata, ok := s.templateMetadata.(ociMetadata)
	if !ok || s.templateBuilds == nil {
		return cachedTemplate{}, templatebuild.ErrDisabled
	}
	groupKey := ociLookupGroupKey(ref)
	flight := groupKey
	if refresh {
		flight = "pull|" + groupKey
	}
	result := s.ociImportGroup.DoChan(flight, func() (any, error) {
		work, cancel := s.ociWorkContext(ctx, 30*time.Second)
		defer cancel()
		var rec cachedTemplate
		resolve := func() error {
			var err error
			if !refresh || ref.key.ManifestDigest != "" {
				rec, err = s.cachedImageFresh(work, ref)
				if err == nil && refresh && rec.status != templatebuild.StatusBuilding {
					return rec.publicationError()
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
		return cachedTemplate{}, ctx.Err()
	case r := <-result:
		if r.Err != nil {
			return cachedTemplate{}, r.Err
		}
		return r.Val.(cachedTemplate), nil
	}
}

func (s *sandboxGateway) pullImage(ctx context.Context, metadata ociMetadata, ref ociLookup) (cachedTemplate, error) {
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
		return cachedTemplate{}, fmt.Errorf("%w: OCI registry resolution currently supports linux/amd64 only", templatebuild.ErrInvalidSpec)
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
			return cachedTemplate{}, err
		}
		pinned, err = templatebuild.NormalizeOCIImage(pinned)
		if err != nil || !strings.HasSuffix(pinned, "@"+key.ManifestDigest) {
			return cachedTemplate{}, templatebuild.ErrInvalidSpec
		}
	}
	id, err := templatebuild.ComputeOCITemplateID(key)
	if err != nil {
		return cachedTemplate{}, err
	}
	c, err := s.lookupCachedTemplateFresh(ctx, id)
	if errors.Is(err, templatebuild.ErrNotFound) {
		if s.staticTemplateName(id) {
			return cachedTemplate{}, templatebuild.ErrConflict
		}
		var rec templatebuild.BuildRecord
		rec, err = s.templateBuilds.StartBuild(ctx, templatebuild.BuildSpec{TemplateID: id, Alias: id, BaseImage: pinned, CPUCount: key.CPUCount, MemoryMB: key.MemoryMB, DiskSizeMB: key.DiskSizeMB})
		if err == nil {
			c = *newCachedTemplate(rec)
		} else if errors.Is(err, templatebuild.ErrConflict) {
			// Different tags, or two digest pulls, converged on one primary key.
			c, err = s.lookupCachedTemplateFresh(ctx, id)
		}
	}
	if err != nil {
		return cachedTemplate{}, err
	}
	if !c.matchesOCI(id, key) {
		return cachedTemplate{}, templatebuild.ErrConflict
	}
	if c.status != templatebuild.StatusBuilding && c.status != templatebuild.StatusReady {
		return cachedTemplate{}, c.publicationError()
	}

	// Fence both sides of the SQL write. Overlapping writers cannot infer
	// commit order from the order in which their calls returned.
	s.managedNamesMu.Lock()
	if s.ociPullActive == nil {
		s.ociPullActive = make(map[ociLookup]int)
	}
	s.ociPullActive[ref]++
	s.ociRefsGen++
	entryGen := s.ociRefsGen
	s.managedNamesMu.Unlock()

	err = metadata.UpsertOCIRef(ctx, ref.image, key.Arch, key.GeometryKey(), key.ManifestDigest, id, c.buildID)

	s.managedNamesMu.Lock()
	s.ociPullActive[ref]--
	if s.ociPullActive[ref] == 0 {
		delete(s.ociPullActive, ref)
	}
	s.ociRefsGen++
	if err != nil || s.ociPullActive[ref] != 0 || s.ociRefsGen != entryGen+1 {
		s.deleteOCIRefLocked(ref)
	} else if s.cacheTemplates && ref.key.ManifestDigest != key.ManifestDigest {
		s.ociRefSeq++
		s.putOCIRefLocked(ref, ociRefEntry{
			digest: key.ManifestDigest, templateID: id, buildID: c.buildID, observed: s.ociNow(), seq: s.ociRefSeq,
		})
	}
	s.managedNamesMu.Unlock()
	s.ociRefLookupGroup.Forget(ociLookupGroupKey(ref))
	if err != nil {
		return cachedTemplate{}, err
	}
	return c, nil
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
	if req.Alias != "" && req.Alias != rec.templateID {
		if err := s.templateMetadata.(ociMetadata).UpsertTemplateAlias(r.Context(), req.Alias, rec.templateID); err != nil {
			templateBuildError(w, err)
			return
		}
		s.managedNamesMu.Lock()
		s.managedNamesSeq++
		s.markManagedNameLocked(req.Alias)
		delete(s.managedNames, req.Alias)
		s.managedNamesMu.Unlock()
	}
	ready := rec.status == templatebuild.StatusReady
	code := http.StatusAccepted
	if ready {
		code = http.StatusOK
	}
	writeJSON(w, code, TemplatePullResponse{
		TemplateID: rec.templateID, Alias: req.Alias, Image: ref.image, ManifestDigest: rec.baseDigest,
		BuildID: rec.buildID, Status: rec.status, CacheHit: ready, ManifestSHA256: rec.manifestSHA256, CreatedAt: rec.createdAt,
	})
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
	if request.SpawnCapability != nil && request.AutoImport && (errors.Is(err, templatebuild.ErrNotFound) || err == nil && rec.status == templatebuild.StatusBuilding) {
		reject(w, http.StatusBadRequest, "spawnCapability requires a ready image")
		return templatebuild.BuildRecord{}, false
	}
	if errors.Is(err, templatebuild.ErrNotFound) && request.AutoImport {
		rec, err = s.importImage(ctx, ref, false)
	}
	switch {
	case errors.Is(err, templatebuild.ErrNotFound), err == nil && rec.status == templatebuild.StatusError:
		writeJSON(w, http.StatusNotFound, map[string]any{"error_code": "image_not_cached", "message": "image is not cached", "hint": "run 'cellglen template pull " + ref.image + "' or set autoImport: true"})
	case err != nil:
		templateBuildError(w, err)
	case rec.status == templatebuild.StatusBuilding && !request.AutoImport:
		writeJSON(w, http.StatusConflict, map[string]any{"error_code": "image_import_in_progress", "message": "image import in progress", "templateID": rec.templateID, "buildID": rec.buildID, "hint": "retry after build completes or pass autoImport: true"})
	case rec.status == templatebuild.StatusReady || rec.status == templatebuild.StatusBuilding:
		return rec.record(), true
	default:
		templateBuildError(w, rec.publicationError())
	}
	return templatebuild.BuildRecord{}, false
}
