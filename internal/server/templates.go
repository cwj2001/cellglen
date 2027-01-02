package server

import (
	"net/http"
	"sort"
	"time"

	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

type templateCatalogEntry struct {
	TemplateID       string `json:"templateID"`
	Default          bool   `json:"default,omitempty"`
	CPUCount         int    `json:"cpuCount"`
	MemoryMB         int    `json:"memoryMB"`
	DiskSizeMB       int    `json:"diskSizeMB"`
	ManifestSHA256   string `json:"manifestSHA256,omitempty"`
	ReadyNodes       int    `json:"readyNodes"`
	LoadError        string `json:"loadError,omitempty"`
	UnavailableNodes int    `json:"unavailableNodes,omitempty"`
	BaseImage        string `json:"baseImage,omitempty"`
	Preset           string `json:"preset,omitempty"`
	HasDockerfile    bool   `json:"hasDockerfile"`
	DockerfileSHA256 string `json:"dockerfileSHA256,omitempty"`
	HasBuildArgs     bool   `json:"hasBuildArgs"`
	managed          bool
	degradedOnly     bool
}

func (e templateCatalogEntry) matchesBuild(rec *templatebuild.BuildRecord) bool {
	return rec != nil && rec.Spec.TemplateID == e.TemplateID && rec.ManifestSHA256 != "" && rec.ManifestSHA256 == e.ManifestSHA256
}

type templateCatalogResponse struct {
	DefaultTemplateID string                 `json:"defaultTemplateID,omitempty"`
	Complete          bool                   `json:"complete"`
	Templates         []templateCatalogEntry `json:"templates"`
}

func (d *executionRouter) templateCatalog(defaultTemplateID string) templateCatalogResponse {
	type key struct {
		templateID     string
		manifestSHA256 string
		profile        imagespec.Profile
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	complete := true
	now := time.Now()
	entries := make(map[key]*templateCatalogEntry)
	type loadFailures struct {
		count    int
		reported bool
	}
	var degraded map[key]loadFailures
	for _, n := range d.byID {
		if !n.capabilityObserved {
			complete = false
		}
		eligible := n.capabilityObserved && d.schedulingReady(n) && !n.seen.IsZero() && now.Sub(n.seen) < d.lease && n.heartbeat.Accepting
		for _, t := range n.info.TemplateCatalog {
			if t.LoadError != "" {
				if degraded == nil {
					degraded = make(map[key]loadFailures)
				}
				k := key{templateID: t.TemplateID, profile: t.Profile}
				count := degraded[k]
				count.count++
				degraded[k] = count
			}
		}
		for _, t := range n.templates() {
			k := key{templateID: t.TemplateID, manifestSHA256: t.ManifestSHA256, profile: t.Profile}
			entry := entries[k]
			if entry == nil {
				entry = &templateCatalogEntry{
					TemplateID:     t.TemplateID,
					Default:        defaultTemplateID != "" && t.TemplateID == defaultTemplateID,
					CPUCount:       t.Profile.CPUCount,
					MemoryMB:       t.Profile.MemoryMB,
					DiskSizeMB:     t.Profile.DiskSizeMB,
					ManifestSHA256: t.ManifestSHA256,
				}
				entries[k] = entry
			}
			entry.managed = entry.managed || !t.IsStatic()
			if eligible {
				entry.ReadyNodes++
			}
		}
	}
	out := make([]templateCatalogEntry, 0, len(entries))
	for k, entry := range entries {
		k.manifestSHA256 = ""
		if failures, ok := degraded[k]; ok && !entry.managed {
			entry.LoadError, entry.UnavailableNodes = nodeagent.TemplateArtifactsInvalid, failures.count
			failures.reported = true
			degraded[k] = failures
		}
		out = append(out, *entry)
	}
	for k, failures := range degraded {
		if !failures.reported {
			out = append(out, templateCatalogEntry{
				TemplateID: k.templateID, CPUCount: k.profile.CPUCount, MemoryMB: k.profile.MemoryMB, DiskSizeMB: k.profile.DiskSizeMB,
				LoadError: nodeagent.TemplateArtifactsInvalid, UnavailableNodes: failures.count, degradedOnly: true,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TemplateID != out[j].TemplateID {
			return out[i].TemplateID < out[j].TemplateID
		}
		if out[i].ManifestSHA256 != out[j].ManifestSHA256 {
			return out[i].ManifestSHA256 < out[j].ManifestSHA256
		}
		if out[i].CPUCount != out[j].CPUCount {
			return out[i].CPUCount < out[j].CPUCount
		}
		if out[i].MemoryMB != out[j].MemoryMB {
			return out[i].MemoryMB < out[j].MemoryMB
		}
		return out[i].DiskSizeMB < out[j].DiskSizeMB
	})
	return templateCatalogResponse{
		DefaultTemplateID: defaultTemplateID,
		Complete:          complete,
		Templates:         out,
	}
}

func (s *sandboxGateway) templates(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		reject(w, 400, "template catalog takes no query parameters")
		return
	}
	catalog, builds, err := s.visibleTemplates(r.Context(), false)
	if err != nil && len(catalog.Templates) == 0 {
		templateBuildError(w, err)
		return
	}
	for i := range catalog.Templates {
		entry := &catalog.Templates[i]
		if rec := builds[entry.TemplateID]; entry.matchesBuild(rec) {
			spec := rec.Spec
			entry.BaseImage, entry.Preset = spec.BaseImage, spec.Preset
			entry.HasDockerfile, entry.DockerfileSHA256 = spec.HasDockerfile, spec.DockerfileSHA256
			entry.HasBuildArgs = spec.HasBuildArgs
		}
	}
	writeJSON(w, http.StatusOK, catalog)
}
