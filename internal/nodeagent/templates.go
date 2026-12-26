package nodeagent

import (
	"errors"
	"maps"
	"slices"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/worker"
)

const headerTemplateLoadStatus = "X-CellGlen-Template-Load-Status"

// Older controllers reject unknown fields and non-default templates with no
// manifest. Give them the validated subset rather than falsely identifying a
// corrupt template as a usable artifact. Modern callers see the full report.
func legacyTemplateLoadStatus(out response) response {
	if out.Info == nil {
		return out
	}
	info := *out.Info
	conditions := heartbeatWireConditions(info.Conditions)
	catalog := info.TemplateCatalog
	for i, entry := range catalog {
		if entry.LoadError != "" {
			usable := make([]TemplateInfo, 0, len(catalog)-1)
			usable = append(usable, catalog[:i]...)
			for _, next := range catalog[i+1:] {
				if next.LoadError == "" {
					usable = append(usable, next)
				}
			}
			info.TemplateCatalog = usable
			info.Conditions = conditions
			out.Info = &info
			return out
		}
	}
	if len(conditions) != len(info.Conditions) {
		info.Conditions = conditions
		out.Info = &info
	}
	return out
}

// OpenEngine opens the node's configured Firecracker template(s).
func OpenEngine(c Config, resources *worker.NodeResources) (worker.Engine, error) {
	return worker.NewFirecracker(c.Worker, resources)
}

func buildAgentTemplateCatalog(c Config, e worker.Engine) (map[string]TemplateInfo, []TemplateInfo, bool, error) {
	catEngine, hasEngineCatalog := e.(worker.TemplateCatalogEngine)
	if len(c.Worker.Templates) > 0 {
		if !hasEngineCatalog {
			return nil, nil, false, errors.New("engine does not provide validated template catalog")
		}
		meta := catEngine.TemplateCatalog()
		var failed []string
		if loader, ok := e.(interface{ FailedStaticTemplates() []string }); ok {
			failed = loader.FailedStaticTemplates()
		}
		if len(meta)+len(failed) != len(c.Worker.Templates) {
			return nil, nil, false, errors.New("engine template catalog does not match node configuration")
		}
		byID := make(map[string]worker.TemplateMetadata, len(meta))
		for _, entry := range meta {
			if !core.ValidStaticTemplateID(entry.ID) || !validCheckpointDigest(entry.ManifestSHA256) {
				return nil, nil, false, errors.New("engine reported invalid template catalog entry")
			}
			if _, dup := byID[entry.ID]; dup {
				return nil, nil, false, errors.New("engine reported duplicate template catalog entry")
			}
			byID[entry.ID] = entry
		}
		templates := make(map[string]TemplateInfo, len(c.Worker.Templates))
		list := make([]TemplateInfo, 0, len(c.Worker.Templates))
		for _, spec := range c.Worker.Templates {
			entry, ok := byID[spec.ID]
			expected := imagespec.Profile{CPUCount: spec.CPUCount, MemoryMB: spec.MemoryMB, DiskSizeMB: spec.DiskSizeMB}
			info := TemplateInfo{TemplateID: spec.ID, Profile: expected, Managed: new(false)}
			if ok && entry.Profile == expected && !slices.Contains(failed, spec.ID) {
				info.ManifestSHA256, info.Ready = entry.ManifestSHA256, true
			} else if !ok && slices.Contains(failed, spec.ID) {
				info.LoadError = TemplateArtifactsInvalid
			} else {
				return nil, nil, false, errors.New("engine template catalog does not match configured template profile")
			}
			templates[spec.ID] = info
			list = append(list, info)
		}
		return templates, list, true, nil
	}
	expected := imagespec.Profile{CPUCount: c.Worker.CPUCount, MemoryMB: c.Worker.MemoryMB, DiskSizeMB: c.Worker.DiskSizeMB}
	info := TemplateInfo{TemplateID: c.TemplateID, Profile: expected, Ready: true, Managed: new(false)}
	hasCatalog := false
	if hasEngineCatalog {
		meta := catEngine.TemplateCatalog()
		if len(meta) > 1 {
			return nil, nil, false, errors.New("engine template catalog does not match single-template configuration")
		}
		if len(meta) == 1 {
			entry := meta[0]
			if (entry.ID != "" && entry.ID != c.TemplateID) || !validCheckpointDigest(entry.ManifestSHA256) || entry.Profile != expected {
				return nil, nil, false, errors.New("engine template identity does not match node configuration")
			}
			info.ManifestSHA256 = entry.ManifestSHA256
			hasCatalog = true
		}
	}
	return map[string]TemplateInfo{c.TemplateID: info}, []TemplateInfo{info}, hasCatalog, nil
}

// Published maps and slices are immutable. Writers replace them under a.mu.
type agentTemplateCatalog struct {
	byID       map[string]TemplateInfo
	list       []TemplateInfo
	hasCatalog bool
}

func (a *Agent) publishTemplateCatalog() {
	a.catalogSnap.Store(&agentTemplateCatalog{
		byID: a.templates, list: a.templateList, hasCatalog: a.hasCatalog,
	})
}

func (a *Agent) templateInfo(id string) (TemplateInfo, bool) {
	if id == "" {
		return TemplateInfo{}, false
	}
	if snap := a.catalogSnap.Load(); snap != nil {
		info, ok := snap.byID[id]
		return info, ok
	}
	// Partial agents can have just the immutable single-template config.
	// Never fall back to the writer's map: startup planning runs without mu.
	if id == a.cfg.TemplateID {
		p := a.cfg.Worker
		return TemplateInfo{TemplateID: id, Profile: imagespec.Profile{CPUCount: p.CPUCount, MemoryMB: p.MemoryMB, DiskSizeMB: p.DiskSizeMB}, Ready: true, Managed: new(false)}, true
	}
	return TemplateInfo{}, false
}

func (a *Agent) templateReady(id string) bool {
	info, ok := a.templateInfo(id)
	return ok && info.Ready
}

func (a *Agent) effectiveEnvironment(_ string, overrides map[string]string) map[string]string {
	return maps.Clone(overrides)
}
func (a *Agent) entityHome(_ string) string         { return a.cfg.Worker.Home }
func (a *Agent) entityHomeIdentity(_ string) string { return a.nativeHomeIdentity }
func (a *Agent) templateHome(id string) string {
	if !a.templateReady(id) {
		return ""
	}
	return a.cfg.Worker.Home
}
func (a *Agent) templateCatalog() []TemplateInfo {
	return cloneTemplateCatalog(a.templateCatalogList())
}

// Local replies must not expose mutable pointers into the catalog snapshot.
func cloneTemplateCatalog(catalog []TemplateInfo) []TemplateInfo {
	out := slices.Clone(catalog)
	for i, t := range out {
		if t.Managed != nil {
			out[i].Managed = new(*t.Managed)
		}
	}
	return out
}

// Internal borrowed view; callers exposing the list must clone it.
func (a *Agent) templateCatalogList() []TemplateInfo {
	if snap := a.catalogSnap.Load(); snap != nil {
		return snap.list
	}
	if a.cfg.TemplateID == "" {
		return nil
	}
	p := a.cfg.Worker
	return []TemplateInfo{{TemplateID: a.cfg.TemplateID, Ready: true, Managed: new(false), Profile: imagespec.Profile{CPUCount: p.CPUCount, MemoryMB: p.MemoryMB, DiskSizeMB: p.DiskSizeMB}}}
}

func (a *Agent) readyTemplates() []string {
	catalog := a.templateCatalogList()
	if len(catalog) == 0 {
		return nil
	}
	out := make([]string, 0, len(catalog))
	for _, entry := range catalog {
		if entry.Ready {
			out = append(out, entry.TemplateID)
		}
	}
	return out
}

func (a *Agent) anyReadyTemplateFits(fits func(vcpus, memoryMB, diskSizeMB int) bool, baselineCPU, baselineMem, baselineDisk int) bool {
	if snap := a.catalogSnap.Load(); snap != nil {
		return readyTemplateFits(snap.list, fits)
	}
	return fits(baselineCPU, baselineMem, baselineDisk)
}

func readyTemplateFits(list []TemplateInfo, fits func(vcpus, memoryMB, diskSizeMB int) bool) bool {
	for _, tpl := range list {
		if tpl.Ready && fits(tpl.Profile.CPUCount, tpl.Profile.MemoryMB, tpl.Profile.DiskSizeMB) {
			return true
		}
	}
	return false
}
