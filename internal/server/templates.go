package server

import (
	"net/http"
	"sort"
	"time"

	"github.com/cwj2001/cellglen/internal/imagespec"
)

type templateCatalogEntry struct {
	TemplateID     string `json:"templateID"`
	Default        bool   `json:"default,omitempty"`
	CPUCount       int    `json:"cpuCount"`
	MemoryMB       int    `json:"memoryMB"`
	DiskSizeMB     int    `json:"diskSizeMB"`
	ManifestSHA256 string `json:"manifestSHA256,omitempty"`
	ReadyNodes     int    `json:"readyNodes"`
	managed        bool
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
	for _, n := range d.byID {
		if !n.capabilityObserved {
			complete = false
		}
		eligible := n.capabilityObserved && !n.draining && !n.policyUnknown && n.policyCustodyMatches(&n.info) && !n.seen.IsZero() && now.Sub(n.seen) < d.lease && n.info.PolicyVersion == n.policyVersion && n.heartbeat.Accepting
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
	for _, entry := range entries {
		out = append(out, *entry)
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
	catalog, _, err := s.visibleTemplates(r.Context(), false)
	if err != nil && len(catalog.Templates) == 0 {
		templateBuildError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, catalog)
}
