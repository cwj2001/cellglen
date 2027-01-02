package templatebuild

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"
)

// memoryMetadata is for isolated manager tests without a controller store.
// The ID and alias point to the same record, including during deletion.
type memoryMetadata struct {
	mu             sync.Mutex
	names          map[string]*BuildRecord
	deletingActive map[string]bool
}

func (m *memoryMetadata) ReserveTemplate(_ context.Context, rec BuildRecord) error {
	rec = SanitizeRecord(rec)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.names[rec.Spec.TemplateID] != nil || m.names[rec.Spec.Alias] != nil {
		return ErrConflict
	}
	m.names[rec.Spec.TemplateID], m.names[rec.Spec.Alias] = &rec, &rec
	return nil
}

func (m *memoryMetadata) HeartbeatTemplate(ctx context.Context, templateID, buildID, status string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	rec := m.names[templateID]
	if rec == nil || rec.Spec.TemplateID != templateID || rec.BuildID != buildID || rec.Status != status ||
		(status == StatusDeleting && !m.deletingActive[templateID]) {
		return ErrConflict
	}
	if now.After(rec.UpdatedAt) {
		rec.UpdatedAt = now
	}
	return nil
}

func (*memoryMetadata) FailStaleTemplateBuild(context.Context, string, string, time.Time, time.Time) (bool, error) {
	// All builds in this private namespace have the same owner.
	return false, nil
}

func (m *memoryMetadata) UpdateTemplateBuild(_ context.Context, rec BuildRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.names[rec.Spec.TemplateID]
	if current == nil || current.BuildID != rec.BuildID || current.Status != StatusBuilding {
		return ErrConflict
	}
	if current.UpdatedAt.After(rec.UpdatedAt) {
		rec.UpdatedAt = current.UpdatedAt
	}
	// Scrub update diagnostics while the incoming arguments are still
	// available. The update cannot replace the reserved recipe.
	rec = SanitizeRecord(rec)
	rec.Spec = current.Spec
	*current = rec
	return nil
}

func (m *memoryMetadata) LookupTemplate(_ context.Context, name string) (BuildRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec := m.names[name]; rec != nil {
		return cloneRecord(*rec), nil
	}
	return BuildRecord{}, ErrNotFound
}

func (m *memoryMetadata) ListManagedTemplates(context.Context) ([]BuildRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var list []BuildRecord
	for name, rec := range m.names {
		if name == rec.Spec.TemplateID {
			summary := cloneRecord(*rec)
			summary.Spec.Dockerfile = ""
			list = append(list, summary)
		}
	}
	slices.SortFunc(list, func(a, b BuildRecord) int { return strings.Compare(a.Spec.TemplateID, b.Spec.TemplateID) })
	return list, nil
}

func (m *memoryMetadata) BeginTemplateDelete(_ context.Context, id string) (BuildRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.names[id]
	if rec == nil || rec.Spec.TemplateID != id {
		return BuildRecord{}, ErrNotFound
	}
	switch rec.Status {
	case StatusBuilding:
		return BuildRecord{}, ErrBuildInProgress
	case StatusDeleting:
		if m.deletingActive[id] {
			return BuildRecord{}, ErrConflict
		}
	}
	previous := cloneRecord(*rec)
	m.deletingActive[id] = true
	rec.Status, rec.UpdatedAt = StatusDeleting, time.Now().UTC()
	return previous, nil
}

func (m *memoryMetadata) AbortTemplateDelete(_ context.Context, rec BuildRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.names[rec.Spec.TemplateID]
	if current == nil || current.BuildID != rec.BuildID || current.Status != StatusDeleting || !m.deletingActive[rec.Spec.TemplateID] {
		return ErrConflict
	}
	delete(m.deletingActive, rec.Spec.TemplateID)
	current.Status, current.UpdatedAt = rec.Status, time.Now().UTC()
	return nil
}

func (m *memoryMetadata) CompleteTemplateDelete(_ context.Context, rec BuildRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.names[rec.Spec.TemplateID]
	if current == nil || current.BuildID != rec.BuildID || current.Status != StatusDeleting || !m.deletingActive[rec.Spec.TemplateID] {
		return ErrConflict
	}
	delete(m.deletingActive, rec.Spec.TemplateID)
	delete(m.names, rec.Spec.TemplateID)
	delete(m.names, rec.Spec.Alias)
	return nil
}
