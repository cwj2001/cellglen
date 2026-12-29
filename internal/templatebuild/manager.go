package templatebuild

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxBuildLogLines = 2000
	maxBuildLogBytes = 4096
	metadataTimeout  = 10 * time.Second
)

// OnReadyFunc receives a snapshot of a published build to sync to execution
// nodes. Per-node failures are recorded; a non-nil error fails the build.
type OnReadyFunc func(context.Context, BuildRecord) (syncedNodes []string, syncErrors map[string]string, err error)

// Manager owns running jobs and their bounded logs. Only MetadataStore can
// authorize a build, resolve a template or grant deletion authority.
type Manager struct {
	cfg          Config
	builder      Builder
	ownedBuilder *FirecrackerBuilder
	remote       *RemotePoolBuilder
	baseStore    *BaseStore
	store        ArtifactStore
	metadata     MetadataStore
	onReady      OnReadyFunc
	onDelete     func(context.Context, BuildRecord) error
	slots        chan struct{}
	ctx          context.Context
	cancel       context.CancelFunc
	jobs         sync.WaitGroup

	mu      sync.Mutex
	logs    map[string]*buildLogs // local diagnostics only; fenced by build ID
	deletes map[string]struct{}   // at most one in-flight attempt per controller
}

type buildLogs struct {
	buildID  string
	logs     []buildLog
	logFirst int
}

type buildLog struct {
	line string
	at   time.Time
}

func NewManager(cfg Config, metadata MetadataStore, onReady OnReadyFunc, onDelete func(context.Context, BuildRecord) error) (_ *Manager, err error) {
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	cfg, err = NormalizeConfigFields(cfg)
	if err != nil {
		return nil, err
	}
	if !*cfg.AutoSyncNodes {
		onReady = nil
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = DefaultTemplateLeaseHeartbeat
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	builder := cfg.Builder
	var ownedBuilder *FirecrackerBuilder
	var remote *RemotePoolBuilder
	if builder == nil {
		switch cfg.Backend {
		case "firecracker":
			ownedBuilder, err = newFirecrackerBuilder(*cfg.Firecracker)
			if err != nil {
				return nil, err
			}
			defer func() {
				if err != nil {
					err = errors.Join(err, ownedBuilder.Close())
				}
			}()
			builder = ownedBuilder
		case "remote":
			remote, err = NewRemotePoolBuilder(*cfg.Remote)
			if err != nil {
				return nil, err
			}
		}
	}
	var baseStore *BaseStore
	if fc, ok := builder.(*FirecrackerBuilder); ok {
		baseStore = fc.baseStore
	}
	if baseStore == nil && cfg.Firecracker != nil && cfg.Firecracker.BaseStoreDir != "" {
		baseStore, err = OpenBaseStore(cfg.Firecracker.BaseStoreDir)
		if err != nil {
			return nil, fmt.Errorf("open Firecracker base store: %w", err)
		}
	}
	store, err := OpenStore(cfg.Store)
	if err != nil {
		return nil, fmt.Errorf("open template artifact store: %w", err)
	}
	if metadata == nil {
		metadata = &memoryMetadata{names: make(map[string]*BuildRecord), deletingActive: make(map[string]bool)}
	}
	m := &Manager{
		cfg: cfg, builder: builder, ownedBuilder: ownedBuilder, remote: remote, baseStore: baseStore, store: store,
		metadata: metadata, onReady: onReady, onDelete: onDelete,
		slots: make(chan struct{}, cfg.MaxConcurrentBuilds), logs: make(map[string]*buildLogs), deletes: make(map[string]struct{}),
	}
	if cfg.WorkDir != "" {
		ctx, cancel := context.WithTimeout(context.Background(), metadataTimeout)
		defer cancel()
		if err := m.recoverWorkspaces(ctx); err != nil {
			return nil, fmt.Errorf("recover template build workspaces: %w", err)
		}
	}
	m.ctx, m.cancel = context.WithCancel(context.Background())
	return m, nil
}

// BuilderProfile reports the builder capabilities relevant to pure image builds.
func (m *Manager) BuilderProfile(ctx context.Context) (BuilderProfile, error) {
	if m.remote != nil {
		return m.remote.BuilderProfile(ctx)
	}
	if fc, ok := m.builder.(*FirecrackerBuilder); ok {
		p := fc.config.builderProfile()
		p.OCINative = p.OCINative && fc.ociClient != nil
		return p, nil
	}
	return BuilderProfile{Arch: runtime.GOARCH}, nil
}

// The holder includes the build ID so recovery cannot clear a replacement
// build's pin, even if the name is reused while this controller is starting.
func (m *Manager) recoverBasePins(ctx context.Context, templateID string) error {
	if m.baseStore == nil {
		return nil
	}
	pins, err := m.baseStore.buildPins(templateID)
	if err != nil {
		return err
	}
	for key := range pins {
		id, buildID, _ := strings.Cut(strings.TrimPrefix(key, templateBuildPinPrefix), ":")
		rec, err := m.metadata.LookupTemplate(ctx, id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		// An error without a publication marker could not have reached node
		// sync. The metadata store recovers interrupted builds before startup.
		if rec.Spec.TemplateID == id && rec.BuildID == buildID &&
			(rec.Status != StatusError || rec.ManifestSHA256 != "") {
			delete(pins, key)
		}
	}
	return m.baseStore.clearPins(pins)
}

func (m *Manager) beginJob() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() != nil {
		return ErrDisabled
	}
	m.jobs.Add(1)
	return nil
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
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return BuildRecord{}, fmt.Errorf("allocate template build ID: %w", err)
	}
	now := m.cfg.Clock().UTC()
	rec := BuildRecord{
		Spec: cloneBuildSpec(spec), BuildID: "build-" + hex.EncodeToString(id[:]), Status: StatusBuilding, CreatedAt: now, UpdatedAt: now,
	}
	if err := m.beginJob(); err != nil {
		return BuildRecord{}, err
	}
	if err := m.metadata.ReserveTemplate(ctx, rec); err != nil {
		m.jobs.Done()
		return BuildRecord{}, err
	}
	logs := &buildLogs{buildID: rec.BuildID}
	m.mu.Lock()
	m.logs[spec.TemplateID] = logs
	m.mu.Unlock()
	go m.runBuild(rec, logs)
	return cloneRecord(rec), nil
}

func (m *Manager) runBuild(rec BuildRecord, logs *buildLogs) {
	defer m.jobs.Done()
	lease, cancelLease := context.WithCancelCause(m.ctx)
	defer cancelLease(nil)
	// A queued reservation needs to stay alive too, but the build timeout
	// starts only after a slot is acquired.
	stopHeartbeat := m.startLeaseHeartbeat(lease, cancelLease, rec.Spec.TemplateID, rec.BuildID, StatusBuilding)
	var err error
	select {
	case m.slots <- struct{}{}:
		defer func() { <-m.slots }()
		ctx, cancel := context.WithTimeout(lease, time.Duration(m.cfg.BuildTimeoutSeconds)*time.Second)
		err = m.build(ctx, &rec, logs)
		if err == nil {
			err = ctx.Err()
		}
		cancel()
	case <-lease.Done():
		err = context.Cause(lease)
	}
	stopHeartbeat()
	if cause := context.Cause(lease); templateLeaseLost(cause) {
		m.logBuild(logs, cause.Error())
		return
	}
	m.finishBuild(rec, logs, err)
}

func templateLeaseLost(err error) bool {
	return errors.Is(err, ErrConflict) || errors.Is(err, ErrNotFound)
}

// Stopping the heartbeat joins the last metadata call without canceling the
// operation. Only a definitive loss of its lease cancels the operation here.
func (m *Manager) startLeaseHeartbeat(ctx context.Context, cancelWork context.CancelCauseFunc, templateID, buildID, status string) func() {
	ctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(m.cfg.HeartbeatInterval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				hb, cancel := context.WithTimeout(ctx, metadataTimeout)
				err := m.metadata.HeartbeatTemplate(hb, templateID, buildID, status, m.cfg.Clock().UTC())
				cancel()
				if templateLeaseLost(err) {
					cancelWork(fmt.Errorf("template %s lease lost: %w", status, err))
					return
				}
				if err != nil && ctx.Err() == nil {
					slog.Warn("cannot renew template lease", "buildID", buildID, "status", status, "error", err)
				}
			}
		}
	}()
	return func() {
		stop()
		<-done
	}
}

func (m *Manager) build(ctx context.Context, rec *BuildRecord, logs *buildLogs) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	id, spec := rec.BuildID, rec.Spec
	req := BuildRequest{Spec: cloneBuildSpec(spec), BuildID: id}
	logf := func(msg string) { m.logBuild(logs, msg) }
	var manifest BundleManifest
	if m.remote != nil {
		manifest, err = m.remote.BuildAndPublish(ctx, req, logf)
		if err != nil {
			return fmt.Errorf("build and publish remote template: %w", err)
		}
	} else {
		spaces, workspaceErr := m.openWorkspaces()
		if workspaceErr != nil {
			return workspaceErr
		}
		defer spaces.Close()
		lock, workspaceErr := openWorkspaceLock(spaces, false)
		if workspaceErr != nil {
			return fmt.Errorf("open manager workspace lease: %w", workspaceErr)
		}
		defer lock.Close()
		if err := lockWorkspaceShared(ctx, lock); err != nil {
			return fmt.Errorf("take manager workspace lease: %w", err)
		}
		staged, workspaceErr := os.MkdirTemp(bundleFDPath(spaces.Fd()), id+"-")
		if workspaceErr != nil {
			return fmt.Errorf("create build workspace: %w", workspaceErr)
		}
		defer func() {
			if cleanupErr := os.RemoveAll(staged); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("remove build workspace: %w", cleanupErr))
			}
		}()

		workspace := filepath.Join(m.cfg.WorkDir, managerWorkspacesDir, filepath.Base(staged))
		req.OutDir = filepath.Join(workspace, "template")
		artifact, buildErr := m.builder.Build(ctx, req, logf)
		if buildErr != nil {
			return fmt.Errorf("build template: %w", buildErr)
		}
		if baseID := artifact.Manifest.BaseImageSHA256; baseID != "" {
			if m.baseStore == nil {
				return errors.New("built template needs a shared base but no base store is configured")
			}
			holder := buildBaseHolder(spec.TemplateID, id)
			defer func() {
				if rec.ManifestSHA256 == "" {
					if releaseErr := m.baseStore.setPin(baseID, templateBuildPinKind, holder, false); releaseErr != nil {
						err = errors.Join(err, fmt.Errorf("release unpublished template base: %w", releaseErr))
					}
				}
			}()
			if err := m.baseStore.requireBuildPin(baseID, holder); err != nil {
				return fmt.Errorf("check template base pin: %w", err)
			}
		}
		manifest, err = packAndPublishBuild(ctx, m.store, spec, id, workspace, artifact)
		if err != nil {
			return err
		}
	}
	stored, err := m.store.GetManifest(ctx, spec.TemplateID, id)
	if err != nil {
		return fmt.Errorf("verify published template manifest: %w", err)
	}
	if !stored.Equal(manifest) {
		return errors.New("published template manifest does not match the builder result")
	}
	if !matchesBuildGeometry(spec, stored) {
		return errors.New("published template geometry does not match the build specification")
	}

	rec.ManifestSHA256, rec.BundleSHA256, rec.BundleBytes = stored.ManifestSHA256, stored.BundleSHA256, stored.BundleBytes
	rec.UpdatedAt = m.cfg.Clock().UTC()
	// Record the committed artifact before any node can register it. Publication
	// does not authorize placement until the sync result is durable too.
	if err := m.metadata.UpdateTemplateBuild(ctx, *rec); err != nil {
		return fmt.Errorf("record published template: %w", err)
	}
	if m.onReady != nil && ctx.Err() == nil {
		candidate := cloneRecord(*rec)
		candidate.Status = StatusReady
		nodes, failures, err := m.onReady(ctx, candidate)
		rec.SyncedNodes, rec.SyncErrors = slices.Clone(nodes), maps.Clone(failures)
		if err != nil {
			return fmt.Errorf("sync template bundle: %w", err)
		}
	}
	return ctx.Err()
}

func (m *Manager) finishBuild(rec BuildRecord, logs *buildLogs, err error) {
	rec.Status = StatusReady
	if err != nil {
		rec.Status, rec.Error = StatusError, err.Error()
		m.logBuild(logs, rec.Error)
	}
	rec.FinishedAt = m.cfg.Clock().UTC()
	rec.UpdatedAt = rec.FinishedAt
	// A canceled or timed-out builder still owes a terminal transition.
	ctx, cancel := context.WithTimeout(context.Background(), metadataTimeout)
	defer cancel()
	if err := m.metadata.UpdateTemplateBuild(ctx, rec); err != nil {
		slog.Error("cannot persist template build result", "buildID", rec.BuildID, "error", err)
		return
	}
	if rec.Status == StatusError && rec.ManifestSHA256 == "" {
		m.publishBuildFailure(ctx, rec.Spec.TemplateID, rec.BuildID)
	}
}

func (m *Manager) publishBuildFailure(ctx context.Context, templateID, buildID string) {
	store, ok := m.store.(artifactFailureStore)
	if !ok {
		return
	}
	// The fenced terminal transition already won. Do not write this marker
	// on lease loss or replace a committed archive's immutable manifest.
	if err := store.markBuildFailed(ctx, templateID, buildID); err != nil {
		if !errors.Is(err, ErrConflict) {
			slog.Warn("cannot publish template build failure", "buildID", buildID, "error", err)
		}
		return
	}
	// Another replica may have removed this exact build after the fenced
	// transition but before the marker landed. Do not leave a late marker
	// behind or touch whichever new build might now own the template name.
	current, err := m.metadata.LookupTemplate(ctx, templateID)
	if errors.Is(err, ErrNotFound) || err == nil && (current.BuildID != buildID || current.Status == StatusDeleting) {
		if err := m.store.Delete(ctx, templateID, buildID); err != nil {
			slog.Warn("cannot reclaim removed template build marker", "buildID", buildID, "error", err)
		}
	}
}

func (m *Manager) logBuild(b *buildLogs, msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	at := time.Now().UTC()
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
	spec.ChromiumFlags = slices.Clone(spec.ChromiumFlags)
	spec.Tags = slices.Clone(spec.Tags)
	return spec
}

func cloneRecord(rec BuildRecord) BuildRecord {
	rec.Spec = cloneBuildSpec(rec.Spec)
	rec.SyncedNodes, rec.SyncErrors = slices.Clone(rec.SyncedNodes), maps.Clone(rec.SyncErrors)
	return rec
}

func (m *Manager) withLogs(rec BuildRecord, from int) BuildRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.logs[rec.Spec.TemplateID]
	if b == nil || b.buildID != rec.BuildID {
		return rec
	}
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
func (m *Manager) GetBuild(ctx context.Context, templateID, buildID string, logsOffset int) (BuildRecord, error) {
	if logsOffset < 0 {
		return BuildRecord{}, fmt.Errorf("%w: log offset must be non-negative", ErrInvalidSpec)
	}
	rec, err := m.GetTemplate(ctx, templateID)
	if err != nil {
		return BuildRecord{}, err
	}
	if rec.BuildID != buildID {
		return BuildRecord{}, ErrNotFound
	}
	return m.withLogs(rec, logsOffset), nil
}

func (m *Manager) GetLatestBuild(ctx context.Context, templateID string) (BuildRecord, error) {
	rec, err := m.GetTemplate(ctx, templateID)
	if err != nil {
		return BuildRecord{}, err
	}
	return m.withLogs(rec, 0), nil
}

// GetTemplate addresses canonical IDs only, including unfinished builds.
func (m *Manager) GetTemplate(ctx context.Context, templateID string) (BuildRecord, error) {
	rec, err := m.metadata.LookupTemplate(ctx, templateID)
	if err == nil && rec.Spec.TemplateID != templateID {
		return BuildRecord{}, ErrNotFound
	}
	return rec, err
}

// ResolveAlias accepts either name. Only ErrNotFound permits a static fallback.
func (m *Manager) ResolveAlias(ctx context.Context, name string) (BuildRecord, error) {
	rec, err := m.metadata.LookupTemplate(ctx, name)
	if err == nil {
		err = rec.PublicationError()
	}
	if err != nil {
		return BuildRecord{}, err
	}
	return rec, nil
}

// PublicationError applies the same admission rule on builders and read-only replicas.
func (rec BuildRecord) PublicationError() error {
	switch rec.Status {
	case StatusReady:
		return nil
	case StatusDeleting:
		return ErrDeleting
	default:
		return ErrNotReady
	}
}

// ListTemplates includes non-ready reservations so callers can suppress node
// catalog entries that do not yet have publication authority.
func (m *Manager) ListTemplates(ctx context.Context) ([]BuildRecord, error) {
	return m.metadata.ListManagedTemplates(ctx)
}

type deleteNoEffect struct{ error }

func (e deleteNoEffect) Unwrap() error { return e.error }

// MarkDeleteNoEffect certifies that no node could have started removal.
func MarkDeleteNoEffect(err error) error {
	if err == nil {
		return nil
	}
	return deleteNoEffect{err}
}

func (m *Manager) DeleteTemplate(ctx context.Context, templateID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.beginJob(); err != nil {
		return err
	}
	defer m.jobs.Done()
	// The metadata owner identifies this controller, not an individual
	// attempt. Do not reacquire a name while a prior local attempt can run.
	m.mu.Lock()
	if _, active := m.deletes[templateID]; active {
		m.mu.Unlock()
		return ErrConflict
	}
	m.deletes[templateID] = struct{}{}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.deletes, templateID)
		m.mu.Unlock()
	}()

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(m.ctx, func() { cancel(context.Cause(m.ctx)) })
	defer stop()

	rec, err := m.metadata.BeginTemplateDelete(ctx, templateID)
	if err != nil {
		if m.baseStore != nil && ValidTemplateID(templateID) && errors.Is(err, ErrNotFound) {
			if recoverErr := m.recoverBasePins(ctx, templateID); recoverErr != nil {
				return errors.Join(err, recoverErr)
			}
		}
		return err
	}
	stopHeartbeat := m.startLeaseHeartbeat(ctx, cancel, templateID, rec.BuildID, StatusDeleting)
	restorePrevious := false
	holder := buildBaseHolder(templateID, rec.BuildID)
	if m.baseStore != nil {
		err = m.baseStore.adoptLegacyTemplatePin(templateID, holder)
		restorePrevious = err != nil
	}
	if err == nil && rec.ManifestSHA256 != "" && m.onDelete != nil {
		err = m.onDelete(ctx, rec)
		var noEffect deleteNoEffect
		restorePrevious = errors.As(err, &noEffect)
	}
	if err == nil {
		err = m.store.Delete(ctx, templateID, rec.BuildID)
		if errors.Is(err, ErrNotFound) {
			err = nil
		} else if err != nil {
			err = fmt.Errorf("delete template bundle: %w", err)
		}
	}
	stopHeartbeat()
	if cause := context.Cause(ctx); templateLeaseLost(cause) {
		return cause
	}
	// Do not strand the reservation if the client disconnected during removal.
	finish, cancelFinish := context.WithTimeout(context.WithoutCancel(ctx), metadataTimeout)
	defer cancelFinish()
	if err == nil {
		err = m.metadata.CompleteTemplateDelete(finish, rec)
	}
	if err != nil {
		// Once removal may have started, do not republish a partial build.
		// An abandoned builder is never republishable; the store needs its
		// original status to fail it rather than leaving it in progress.
		if !restorePrevious && rec.Status != StatusBuilding {
			rec.Status = StatusDeleting
		}
		return errors.Join(err, m.metadata.AbortTemplateDelete(finish, rec))
	}
	m.mu.Lock()
	if logs := m.logs[templateID]; logs != nil && logs.buildID == rec.BuildID {
		delete(m.logs, templateID)
	}
	m.mu.Unlock()
	if m.baseStore != nil {
		// CompleteTemplateDelete releases the name, so only this build's
		// holder is safe to clear. Startup or a retry can recover an orphan
		// if we crash or the base store fails after metadata commits.
		if err := m.baseStore.clearPins(map[string]struct{}{templateBuildPinPrefix + holder: {}}); err != nil {
			return fmt.Errorf("release deleted template base: %w", err)
		}
	}
	return nil
}

// Close cancels running and queued builds and waits for all owned work. The
// mutex keeps new work from entering the wait group once shutdown begins.
func (m *Manager) Close() error {
	m.mu.Lock()
	m.cancel()
	m.mu.Unlock()
	m.jobs.Wait()
	if m.remote != nil {
		m.remote.client.CloseIdleConnections()
	}
	if m.ownedBuilder != nil {
		return m.ownedBuilder.Close()
	}
	return nil
}
