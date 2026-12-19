package templatebuild

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxBuildLogLines = 2000
	maxBuildLogBytes = 4096
	statusBuilding   = "building"
	statusReady      = "ready"
	statusError      = "error"
)

// OnReadyFunc receives a snapshot of a published build to sync to execution
// nodes. Per-node failures are recorded; a non-nil error fails the build.
type OnReadyFunc func(context.Context, BuildRecord) (syncedNodes []string, syncErrors map[string]string, err error)

// Manager owns build lifetimes, namespace reservations, and status snapshots.
type Manager struct {
	cfg     Config
	builder Builder
	store   ArtifactStore
	onReady OnReadyFunc
	slots   chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	jobs    sync.WaitGroup

	mu     sync.Mutex
	builds map[string]*managedBuild // by template ID
	names  map[string]string        // both IDs and aliases map to their owning template ID
}

type managedBuild struct {
	record   BuildRecord
	deleting bool
	logs     []buildLog
	logFirst int
}

type buildLog struct {
	line string
	at   time.Time
}

func NewManager(cfg Config, onReady OnReadyFunc) (*Manager, error) {
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	cfg, err := NormalizeConfigFields(cfg)
	if err != nil {
		return nil, err
	}
	if !*cfg.AutoSyncNodes {
		onReady = nil
	}
	builder := cfg.Builder
	if builder == nil {
		switch cfg.Backend {
		case "firecracker":
			builder = newFirecrackerBuilder(*cfg.Firecracker)
		case "fake":
			builder = FakeBuilder{}
		}
	}
	store, err := OpenStore(cfg.Store)
	if err != nil {
		return nil, fmt.Errorf("open template artifact store: %w", err)
	}
	if err := os.MkdirAll(cfg.WorkDir, 0700); err != nil {
		return nil, fmt.Errorf("create template build work directory: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		cfg: cfg, builder: builder, store: store, onReady: onReady,
		slots: make(chan struct{}, cfg.MaxConcurrentBuilds), ctx: ctx, cancel: cancel,
		builds: make(map[string]*managedBuild), names: make(map[string]string),
	}, nil
}

// StartBuild reserves the template ID and alias before starting a build. The
// request context controls acceptance only; accepted jobs belong to Manager.
func (m *Manager) StartBuild(ctx context.Context, spec BuildSpec) (BuildRecord, error) {
	if err := ctx.Err(); err != nil {
		return BuildRecord{}, err
	}
	spec, err := ValidateSpec(spec, m.cfg)
	if err != nil {
		return BuildRecord{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil {
		return BuildRecord{}, ErrDisabled
	}
	if err := ctx.Err(); err != nil {
		return BuildRecord{}, err
	}
	for _, name := range [...]string{spec.TemplateID, spec.Alias} {
		if _, exists := m.names[name]; exists {
			return BuildRecord{}, fmt.Errorf("%w: %q", ErrConflict, name)
		}
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return BuildRecord{}, fmt.Errorf("allocate template build ID: %w", err)
	}
	now := time.Now().UTC()
	b := &managedBuild{record: BuildRecord{
		Spec: cloneBuildSpec(spec), BuildID: "build-" + hex.EncodeToString(id[:]), Status: statusBuilding, CreatedAt: now, UpdatedAt: now,
	}}
	m.builds[spec.TemplateID] = b
	m.names[spec.TemplateID], m.names[spec.Alias] = spec.TemplateID, spec.TemplateID
	m.jobs.Add(1)
	go m.runBuild(b)
	return b.metadata(), nil
}

func (m *Manager) runBuild(b *managedBuild) {
	defer m.jobs.Done()
	select {
	case m.slots <- struct{}{}:
		defer func() { <-m.slots }()
	case <-m.ctx.Done():
		m.finishBuild(b, buildResult{}, m.ctx.Err())
		return
	}

	ctx, cancel := context.WithTimeout(m.ctx, time.Duration(m.cfg.BuildTimeoutSeconds)*time.Second)
	defer cancel()
	result, err := m.build(ctx, b)
	if err == nil {
		err = ctx.Err()
	}
	m.finishBuild(b, result, err)
}

type buildResult struct {
	manifestSHA256 string
	bundleSHA256   string
	bundleBytes    int64
	syncedNodes    []string
	syncErrors     map[string]string
}

func (m *Manager) build(ctx context.Context, b *managedBuild) (result buildResult, err error) {
	if err := ctx.Err(); err != nil {
		return result, err
	}
	id, spec := b.record.BuildID, b.record.Spec
	workspace, err := os.MkdirTemp(m.cfg.WorkDir, id+"-")
	if err != nil {
		return result, fmt.Errorf("create build workspace: %w", err)
	}
	defer func() {
		if cleanupErr := os.RemoveAll(workspace); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("remove build workspace: %w", cleanupErr))
		}
	}()

	artifact, err := m.builder.Build(ctx, BuildRequest{
		Spec: cloneBuildSpec(spec), BuildID: id, OutDir: filepath.Join(workspace, "template"),
	}, func(msg string) { m.logBuild(b, msg) })
	if err != nil {
		return result, fmt.Errorf("build template: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	actual := artifact.Manifest
	if actual.VCPUs != spec.CPUCount || actual.MemMiB != spec.MemoryMB || actual.DiskSizeMB != spec.DiskSizeMB {
		return result, errors.New("built artifact geometry does not match the build specification")
	}

	bundlePath := filepath.Join(workspace, "bundle.tar.zst")
	bundle, err := os.OpenFile(bundlePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return result, fmt.Errorf("create template bundle: %w", err)
	}
	manifest, packErr := PackBundle(ctx, spec.TemplateID, id, artifact.Dir, bundle)
	if err := errors.Join(packErr, bundle.Close()); err != nil {
		return result, fmt.Errorf("pack template bundle: %w", err)
	}
	if manifest.TemplateManifest != actual {
		return result, errors.New("packed template manifest does not match the built artifact")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := m.store.Publish(ctx, spec.TemplateID, id, manifest, bundlePath); err != nil {
		return result, fmt.Errorf("publish template bundle: %w", err)
	}
	result.manifestSHA256, result.bundleSHA256, result.bundleBytes = manifest.ManifestSHA256, manifest.BundleSHA256, manifest.BundleBytes

	// Keep a published artifact even if sync fails: some nodes may have already
	// registered it. Explicit deletion can remove those registrations first.
	if m.onReady != nil && ctx.Err() == nil {
		m.mu.Lock()
		ready := b.snapshot(0)
		m.mu.Unlock()
		ready.Status = statusReady
		ready.ManifestSHA256, ready.BundleSHA256, ready.BundleBytes = result.manifestSHA256, result.bundleSHA256, result.bundleBytes
		result.syncedNodes, result.syncErrors, err = m.onReady(ctx, ready)
		if err != nil {
			return result, fmt.Errorf("sync template bundle: %w", err)
		}
	}
	return result, ctx.Err()
}

func (m *Manager) finishBuild(b *managedBuild, result buildResult, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if err != nil {
		b.record.Status, b.record.Error = statusError, err.Error()
		b.appendLogs(b.record.Error, now)
	} else {
		b.record.Status = statusReady
	}
	b.record.ManifestSHA256, b.record.BundleSHA256, b.record.BundleBytes = result.manifestSHA256, result.bundleSHA256, result.bundleBytes
	b.record.SyncedNodes, b.record.SyncErrors = slices.Clone(result.syncedNodes), maps.Clone(result.syncErrors)
	b.record.FinishedAt, b.record.UpdatedAt = now, now
}

func (m *Manager) logBuild(b *managedBuild, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b.record.Status == statusBuilding {
		now := time.Now().UTC()
		b.appendLogs(msg, now)
		b.record.UpdatedAt = now
	}
}

func (b *managedBuild) appendLogs(msg string, at time.Time) {
	for {
		line, rest, _ := strings.Cut(msg, "\n")
		line = strings.TrimSuffix(line, "\r")
		// Clone the prefix so a long input is not kept alive by the ring.
		entry := buildLog{line: strings.Clone(line[:min(len(line), maxBuildLogBytes)]), at: at}
		if len(b.logs) < maxBuildLogLines {
			b.logs = append(b.logs, entry)
		} else {
			b.logs[b.logFirst%maxBuildLogLines] = entry
			b.logFirst++
		}
		if rest == "" {
			return
		}
		msg = rest
	}
}

func cloneBuildSpec(spec BuildSpec) BuildSpec {
	spec.BuildArgs = maps.Clone(spec.BuildArgs)
	spec.Tags = slices.Clone(spec.Tags)
	return spec
}

func (b *managedBuild) metadata() BuildRecord {
	rec := b.record
	rec.Spec = cloneBuildSpec(rec.Spec)
	rec.SyncedNodes, rec.SyncErrors = slices.Clone(rec.SyncedNodes), maps.Clone(rec.SyncErrors)
	return rec
}

func (b *managedBuild) snapshot(from int) BuildRecord {
	rec := b.metadata()
	end := b.logFirst + len(b.logs)
	rec.LogOffset = min(max(from, b.logFirst), end)
	if n := end - rec.LogOffset; n > 0 {
		rec.Logs = make([]string, n)
		rec.LogTimes = make([]time.Time, n)
		for i := range n {
			entry := b.logs[(rec.LogOffset+i)%maxBuildLogLines]
			rec.Logs[i], rec.LogTimes[i] = entry.line, entry.at
		}
	}
	return rec
}

// GetBuild returns a detached snapshot with logs starting at the absolute
// offset, or at the oldest retained log if that offset has been evicted.
func (m *Manager) GetBuild(templateID, buildID string, logsOffset int) (BuildRecord, error) {
	if logsOffset < 0 {
		return BuildRecord{}, fmt.Errorf("%w: log offset must be non-negative", ErrInvalidSpec)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.builds[templateID]
	if b == nil || b.record.BuildID != buildID {
		return BuildRecord{}, ErrNotFound
	}
	return b.snapshot(logsOffset), nil
}

func (m *Manager) GetLatestBuild(templateID string) (BuildRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.builds[templateID]
	if b == nil {
		return BuildRecord{}, ErrNotFound
	}
	return b.snapshot(0), nil
}

// GetTemplate returns the owned template's build metadata, without logs.
func (m *Manager) GetTemplate(templateID string) (BuildRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.builds[templateID]
	if b == nil {
		return BuildRecord{}, ErrNotFound
	}
	return b.metadata(), nil
}

func (m *Manager) ResolveAlias(alias string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := m.names[alias]
	b := m.builds[id]
	if b == nil || b.deleting || b.record.Status != statusReady {
		return "", false
	}
	return id, true
}

// ListTemplates returns ready templates in template ID order, without logs.
func (m *Manager) ListTemplates() []BuildRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []BuildRecord
	for _, b := range m.builds {
		if !b.deleting && b.record.Status == statusReady {
			out = append(out, b.metadata())
		}
	}
	slices.SortFunc(out, func(a, b BuildRecord) int { return strings.Compare(a.Spec.TemplateID, b.Spec.TemplateID) })
	return out
}

func (m *Manager) DeleteTemplate(ctx context.Context, templateID string) error {
	m.mu.Lock()
	if m.ctx.Err() != nil {
		m.mu.Unlock()
		return ErrDisabled
	}
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return err
	}
	b := m.builds[templateID]
	switch {
	case b == nil:
		m.mu.Unlock()
		return ErrNotFound
	case b.record.Status == statusBuilding:
		m.mu.Unlock()
		return ErrBuildInProgress
	case b.deleting:
		m.mu.Unlock()
		return ErrConflict
	}
	b.deleting = true
	m.jobs.Add(1)
	m.mu.Unlock()
	defer m.jobs.Done()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	err := m.store.Delete(ctx, templateID)

	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		b.deleting = false
		return fmt.Errorf("delete template bundle: %w", err)
	}
	delete(m.builds, templateID)
	delete(m.names, templateID)
	delete(m.names, b.record.Spec.Alias)
	return nil
}

// Close cancels running and queued builds and waits for all owned work. The
// mutex keeps new work from entering the wait group once shutdown begins.
func (m *Manager) Close() error {
	m.mu.Lock()
	m.cancel()
	m.mu.Unlock()
	m.jobs.Wait()
	return nil
}
