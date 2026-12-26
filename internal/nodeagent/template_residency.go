package nodeagent

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"

	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/worker"
)

type templatePinner interface {
	AcquireTemplatePin(string) (worker.TemplateMetadata, func(), bool)
}

type templateBundleEngine interface {
	worker.DynamicBundleTemplateEngine
	templatePinner
	PrepareTemplateBundle(context.Context, worker.TemplateBundleSource, int64, func(context.Context, string) error) (worker.PreparedTemplateBundle, error)
	EvictIdleTemplatesForBundle(worker.TemplateBundleSource, int64, func([]string) bool) ([]string, error)
	StageTemplateWithdrawal(string) (worker.TemplateAliasUpdate, error)
}

func (q TemplateSyncRequest) valid() bool {
	return templatebuild.ValidTemplateID(q.TemplateID) && templatebuild.ValidBuildID(q.BuildID) &&
		validCheckpointDigest(q.ManifestSHA256) && validCheckpointDigest(q.BundleSHA256)
}

func (q TemplateSyncRequest) matches(b templatebuild.BundleManifest) bool {
	return q.TemplateID == b.TemplateID && q.BuildID == b.BuildID && q.ManifestSHA256 == b.ManifestSHA256 && q.BundleSHA256 == b.BundleSHA256
}

func (r templateRegistration) syncRequest() TemplateSyncRequest {
	b := r.Bundle
	return TemplateSyncRequest{TemplateID: b.TemplateID, BuildID: b.BuildID, ManifestSHA256: b.ManifestSHA256, BundleSHA256: b.BundleSHA256}
}

func templateBundleSource(b templatebuild.BundleManifest) worker.TemplateBundleSource {
	src := worker.TemplateBundleSource{ID: b.TemplateID, ManifestSHA256: b.ManifestSHA256, Profile: b.Profile, Files: make([]worker.TemplateBundleFile, len(b.Files))}
	for i, f := range b.Files {
		src.Files[i] = worker.TemplateBundleFile{Name: f.Name, RawBytes: f.RawBytes, RawSHA256: cmp.Or(f.RawSHA256, f.RootSHA256)}
	}
	return src
}

type templatePull struct {
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	drained chan struct{}
	cleaned chan struct{}
	waiters int
	out     response // Published by closing done.
}

func (a *Agent) syncTemplate(ctx context.Context, req TemplateSyncRequest) response {
	out, _ := a.pullTemplate(ctx, req, false)
	if out.Template != nil {
		info := *out.Template
		info.Managed = new(true)
		out.Template = &info
	}
	return out
}

func (a *Agent) pullTemplate(ctx context.Context, req TemplateSyncRequest, pin bool) (out response, release func()) {
	if !req.valid() {
		return refused("invalid_request"), nil
	}
	dyn, ok := a.engine.(worker.DynamicTemplateEngine)
	if a.templateStore == nil || !ok {
		return refused("template_sync_unsupported"), nil
	}
	a.mu.Lock()
	if code := a.templateSyncRefusalLocked(req.TemplateID); code != "" {
		a.mu.Unlock()
		return refused(code), nil
	}
	if ctx.Err() != nil || a.templateCtx.Err() != nil {
		a.mu.Unlock()
		return refused("request_cancelled"), nil
	}
	// An admission may be waiting for the journal writer. Reject a conflicting
	// replacement without needing that writer; the final check also reads WAL.
	if old := a.dynamicTemplateDirs[req.TemplateID]; old.Bundle.BuildID != "" && old.Bundle.BundleSHA256 != req.BundleSHA256 && a.templateAdmissionPendingLocked(req.TemplateID) {
		a.mu.Unlock()
		return refused("template_in_use"), nil
	}
	a.templatePullMu.Lock()
	flight := a.templatePulls[req]
	if flight == nil {
		run, cancel := context.WithCancel(a.templateCtx)
		flight = &templatePull{ctx: run, cancel: cancel, done: make(chan struct{}), drained: make(chan struct{}), cleaned: make(chan struct{})}
		if a.templatePulls == nil {
			a.templatePulls = make(map[TemplateSyncRequest]*templatePull)
		}
		a.templatePulls[req] = flight
		a.wg.Go(func() { a.runTemplatePull(dyn, req, flight) })
	}
	flight.waiters++
	a.templatePullMu.Unlock()
	a.mu.Unlock()
	defer func() {
		if a.leaveTemplatePull(req, flight) && out.Template != nil && !pin {
			// Once a successful final waiter returns its temporary pin
			// has normally been released. A departing request is still
			// free to leave while cleanup is blocked.
			select {
			case <-flight.cleaned:
			case <-ctx.Done():
			case <-a.templateCtx.Done():
			}
			if ctx.Err() != nil || a.templateCtx.Err() != nil {
				out = refused("request_cancelled")
			}
		}
	}()

	select {
	case <-flight.done:
	case <-ctx.Done():
		return refused("request_cancelled"), nil
	case <-flight.ctx.Done():
		return refused("request_cancelled"), nil
	}
	if ctx.Err() != nil || flight.ctx.Err() != nil {
		return refused("request_cancelled"), nil
	}
	if !pin || flight.out.Template == nil {
		return flight.out, nil
	}
	a.mu.Lock()
	if ctx.Err() != nil || flight.ctx.Err() != nil {
		a.mu.Unlock()
		return refused("request_cancelled"), nil
	}
	out, release = a.pinResidentTemplateLocked(req.TemplateID, &req)
	a.mu.Unlock()
	if out.Template == nil && release != nil {
		release()
		release = nil
	}
	return out, release
}

func (a *Agent) runTemplatePull(dyn worker.DynamicTemplateEngine, req TemplateSyncRequest, flight *templatePull) {
	var release func()
	if bundle, ok := dyn.(templateBundleEngine); ok {
		flight.out, release = a.syncBundleTemplate(flight.ctx, bundle, req)
	} else if _, bundleOnly := dyn.(worker.DynamicBundleTemplateEngine); bundleOnly {
		flight.out = refused("template_sync_unsupported")
	} else {
		flight.out = a.syncLegacyTemplate(flight.ctx, dyn, req)
	}
	a.templatePullMu.Lock()
	if a.templatePulls[req] == flight {
		delete(a.templatePulls, req)
	}
	close(flight.done)
	a.templatePullMu.Unlock()
	// The flight owns the temporary pin and its cleanup. Departing waiters
	// never need to wait for a worker lock, reclaim disk, or run journal I/O.
	<-flight.drained
	if release != nil {
		release()
	}
	close(flight.cleaned)
}

func (a *Agent) leaveTemplatePull(req TemplateSyncRequest, flight *templatePull) bool {
	a.templatePullMu.Lock()
	defer a.templatePullMu.Unlock()
	flight.waiters--
	if flight.waiters == 0 {
		if a.templatePulls[req] == flight {
			delete(a.templatePulls, req)
		}
		flight.cancel()
		close(flight.drained)
		return true
	}
	return false
}

// Call without a.mu. A worker pin is acquired while the admitted catalog
// generation is stable and released only after the caller hands off to native
// or journal backing custody.
func (a *Agent) ensureTemplateResidentAndPin(ctx context.Context, templateID string, syncHint *TemplateSyncRequest) (TemplateInfo, func(), error) {
	if ctx.Err() != nil {
		return TemplateInfo{}, nil, remoteError(refused("request_cancelled"))
	}
	if syncHint != nil && (!syncHint.valid() || syncHint.TemplateID != templateID) {
		return TemplateInfo{}, nil, remoteError(refused("invalid_request"))
	}
	a.mu.Lock()
	out, release := a.pinResidentTemplateLocked(templateID, syncHint)
	reg, known := a.dynamicTemplateDirs[templateID]
	a.mu.Unlock()
	if out.Code == "template_unavailable" {
		switch {
		case syncHint != nil:
			out, release = a.pullTemplate(ctx, *syncHint, true)
		case known:
			out, release = a.pullTemplate(ctx, reg.syncRequest(), true)
		}
	}
	if out.Template == nil {
		if release != nil {
			release()
		}
		return TemplateInfo{}, nil, remoteError(out)
	}
	return *out.Template, release, nil
}

func (a *Agent) pinResidentTemplateLocked(id string, hint *TemplateSyncRequest) (response, func()) {
	if a.closed {
		return refused("closed"), nil
	}
	info, ready := a.templateInfo(id)
	if !ready || !info.Ready {
		return refused("template_unavailable"), nil
	}
	if hint != nil {
		if hint.ManifestSHA256 != info.ManifestSHA256 {
			return refused("template_manifest_mismatch"), nil
		}
		if !hint.matches(a.dynamicTemplateDirs[id].Bundle) {
			return refused("template_bundle_mismatch"), nil
		}
	}
	if pinner, ok := a.engine.(templatePinner); ok && !a.staticTemplates[id] {
		meta, release, pinned := pinner.AcquireTemplatePin(id)
		if !pinned {
			return refused("template_unavailable"), nil
		}
		if meta.ManifestSHA256 != info.ManifestSHA256 || meta.Profile != info.Profile {
			return refused("template_manifest_mismatch"), release
		}
		return response{Template: &info}, release
	}
	return response{Template: &info}, func() {}
}

func (a *Agent) prepareBundleTemplate(ctx context.Context, dyn templateBundleEngine, req TemplateSyncRequest, src worker.TemplateBundleSource, unpack func(context.Context, string) error) (worker.PreparedTemplateBundle, string) {
	if code := a.templateRetirementRefusal(ctx, req); code != "" {
		return nil, code
	}
	a.mu.Lock()
	old := a.dynamicTemplateDirs[req.TemplateID]
	a.mu.Unlock()
	// Avoid downloading a known in-use replacement. Publication repeats
	// the removal proof with admissions frozen; this read needs no mutex.
	if old.Bundle.BuildID != "" && old.Bundle.BundleSHA256 != req.BundleSHA256 {
		if code := a.templateBindingRemovalRefusal(ctx, req.TemplateID); code != "" {
			return nil, code
		}
	}
	limit := a.cfg.TemplateCacheMaxBytes
	prepared, err := dyn.PrepareTemplateBundle(ctx, src, limit, unpack)
	if ctx.Err() == nil && errors.Is(err, worker.ErrTemplateBundleCacheAdmission) {
		// Only admission failures can trigger reclamation and retry. This
		// happens before creating staging files or opening the bundle stream.
		if code := a.evictForBundle(ctx, dyn, req, src); code != "" {
			return nil, code
		}
		prepared, err = dyn.PrepareTemplateBundle(ctx, src, limit, unpack)
	}
	if err != nil {
		return nil, templateInstallCode(ctx, err)
	}
	return prepared, ""
}

func (a *Agent) syncBundleTemplate(ctx context.Context, dyn templateBundleEngine, req TemplateSyncRequest) (response, func()) {
	b, err := a.templateStore.GetManifest(ctx, req.TemplateID, req.BuildID)
	if err != nil {
		return refused(templateStoreCode(ctx, err)), nil
	}
	if !req.matches(b) {
		return refused("template_bundle_mismatch"), nil
	}
	if b.Validate() != nil {
		return refused("template_bundle_invalid"), nil
	}
	src := templateBundleSource(b)
	var unpackCode string
	prepared, code := a.prepareBundleTemplate(ctx, dyn, req, src, func(ctx context.Context, dir string) error {
		stream, opened, err := a.templateStore.OpenBundle(ctx, req.TemplateID, req.BuildID)
		if err != nil {
			unpackCode = templateStoreCode(ctx, err)
			return err
		}
		defer stream.Close()
		if !b.Equal(opened) {
			unpackCode = "template_bundle_mismatch"
			return errors.New("template bundle changed during fetch")
		}
		if _, err = templatebuild.UnpackBundle(ctx, stream, b, dir); err != nil {
			unpackCode = "template_bundle_invalid"
		}
		return err
	})
	if code != "" {
		if code != "request_cancelled" && unpackCode != "" {
			code = unpackCode
		}
		return refused(code), nil
	}
	meta := prepared.Metadata()
	reg := templateRegistration{Bundle: b, Launch: meta.Launch}
	if !reg.matches(meta) {
		prepared.Release()
		return refused("template_registration_failed"), nil
	}
	raw, err := json.Marshal(reg)
	if err != nil {
		prepared.Release()
		return refused("template_registration_failed"), nil
	}
	out, old, cleanup := a.publishBundleTemplate(ctx, req, reg, raw, prepared)
	if cleanup != nil {
		cleanup()
	}
	if old.Dir != "" {
		_ = a.cleanupTemplateSource(old, false)
	}
	if out.Template == nil {
		prepared.Release()
		return out, nil
	}
	return out, prepared.Release
}

func (a *Agent) publishBundleTemplate(ctx context.Context, req TemplateSyncRequest, reg templateRegistration, raw []byte, prepared worker.PreparedTemplateBundle) (response, templateRegistration, func()) {
	a.templateMu.Lock()
	defer a.templateMu.Unlock()
	if code := a.templateRetirementRefusal(ctx, req); code != "" {
		return refused(code), templateRegistration{}, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if code := a.bundlePublicationRefusalLocked(ctx, req); code != "" {
		return refused(code), templateRegistration{}, nil
	}
	old := a.dynamicTemplateDirs[req.TemplateID]
	if req.matches(old.Bundle) && a.templateReady(req.TemplateID) {
		info := old.info()
		return response{Template: &info}, templateRegistration{}, nil
	}

	replacing := old.Bundle.BuildID != "" && old.Bundle.BundleSHA256 != req.BundleSHA256
	if replacing && a.templateAdmissionPendingLocked(req.TemplateID) {
		return refused("template_in_use"), templateRegistration{}, nil
	}
	update, err := prepared.StagePublication()
	if err != nil {
		return refused(templateInstallCode(ctx, err)), templateRegistration{}, nil
	}
	unfence := a.fenceTemplatePublicationLocked(req.TemplateID)
	a.mu.Unlock()
	var code string
	if replacing {
		code = a.templateBindingRemovalRefusal(ctx, req.TemplateID)
	}
	if code == "" {
		err = a.saveTemplateRegistration(ctx, req.TemplateID, raw)
		if err != nil {
			code = templateInstallCode(ctx, err)
		}
	}
	a.mu.Lock()
	cleanup := update(code == "")
	unfence(code == "")
	if code != "" {
		return refused(code), templateRegistration{}, nil
	}
	a.dynamicTemplateDirs[req.TemplateID] = reg
	info := reg.info()
	next := maps.Clone(a.templates)
	next[req.TemplateID] = info
	a.updateTemplateCatalogLocked(next)
	return response{Template: &info}, old, cleanup
}

// Serialize under templateMu, and hold mu only while installing/removing the
// fence. Catalog lookups and final admission checks must not select the old
// generation while this ID's authority write is outstanding. The advertised
// catalog/list and revision stay unchanged until the commit actually succeeds.
func (a *Agent) fenceTemplatePublicationLocked(id string) func(committed bool) {
	before := a.catalogSnap.Load()
	a.templatePublication = id
	if _, serving := before.byID[id]; serving {
		fenced := *before
		fenced.byID = maps.Clone(before.byID)
		delete(fenced.byID, id)
		a.catalogSnap.Store(&fenced)
	}
	return func(committed bool) {
		if !committed {
			a.catalogSnap.Store(before)
		}
		a.templatePublication = ""
	}
}

func (a *Agent) bundlePublicationRefusalLocked(ctx context.Context, req TemplateSyncRequest) string {
	if code := a.templateSyncRefusalLocked(req.TemplateID); code != "" {
		return code
	}
	if ctx.Err() != nil {
		return "request_cancelled"
	}
	return ""
}

func templateInstallCode(ctx context.Context, err error) string {
	switch {
	case ctx.Err() != nil:
		return "request_cancelled"
	case errors.Is(err, worker.ErrResourceUnavailable), errors.Is(err, worker.ErrTemplateBundleCacheAdmission):
		return "node_capacity"
	case errors.Is(err, worker.ErrTemplateBundleCorrupt):
		return "template_cache_invalid"
	default:
		return "template_registration_failed"
	}
}

func templateStoreCode(ctx context.Context, err error) string {
	switch {
	case ctx.Err() != nil:
		return "request_cancelled"
	case errors.Is(err, templatebuild.ErrNotFound):
		return "not_found"
	default:
		return "template_bundle_unavailable"
	}
}

func (a *Agent) evictForBundle(ctx context.Context, dyn templateBundleEngine, req TemplateSyncRequest, src worker.TemplateBundleSource) string {
	a.templateMu.Lock()
	defer a.templateMu.Unlock()
	if code := a.templateRetirementRefusal(ctx, req); code != "" {
		return code
	}
	a.mu.Lock()
	if code := a.bundlePublicationRefusalLocked(ctx, req); code != "" {
		a.mu.Unlock()
		return code
	}
	if old := a.dynamicTemplateDirs[req.TemplateID]; old.Bundle.BuildID != "" && old.Bundle.BundleSHA256 != req.BundleSHA256 {
		if code := a.templateRemovalRefusalLocked(ctx, req.TemplateID); code != "" {
			a.mu.Unlock()
			return code
		}
	}
	// Snapshot custody with admissions frozen before taking either worker
	// lock. The predicate never waits for SQLite or takes an agent lock.
	deps, known := a.templateEvictionDependenciesLocked(ctx)
	if !known {
		a.mu.Unlock()
		return templateInstallCode(ctx, worker.ErrResourceUnavailable)
	}
	ids, err := dyn.EvictIdleTemplatesForBundle(src, a.cfg.TemplateCacheMaxBytes, func(ids []string) bool {
		return a.canEvictTemplateAliasesLocked(ids, deps)
	})
	if len(ids) == 0 {
		a.mu.Unlock()
	} else {
		next := maps.Clone(a.templates)
		for _, id := range ids {
			reg := a.dynamicTemplateDirs[id]
			reg.Evicted = true
			a.dynamicTemplateDirs[id] = reg
			delete(next, id)
		}
		// Even partial eviction removes native aliases. Publish every
		// withdrawal before reopening admissions, and journal it under
		// templateMu so no template operation can race the authority update.
		a.updateTemplateCatalogLocked(next)
		a.mu.Unlock()
		if persistErr := a.persistTemplateEvictions(context.WithoutCancel(ctx), ids); persistErr != nil {
			err = persistErr
		}
	}
	if err != nil {
		return templateInstallCode(ctx, err)
	}
	return ""
}

func (a *Agent) templateEvictionDependenciesLocked(ctx context.Context) (map[string]struct{}, bool) {
	rows, err := a.journal.reader().QueryContext(ctx, `SELECT DISTINCT CASE b.kind
		WHEN 'instance' THEN json_extract(CAST(b.payload AS TEXT),'$.templateId')
		WHEN 'snapshot' THEN json_extract(CAST(f.payload AS TEXT),'$.source.templateId') END
		FROM bindings b LEFT JOIN forks f ON f.id=b.id
		WHERE b.phase NOT IN ('removed','cancelled') AND NOT (b.kind='instance' AND b.phase='remote-hibernated')`)
	if err != nil {
		logTemplateDependencyError(ctx, err)
		return nil, false
	}
	defer rows.Close()
	deps := make(map[string]struct{})
	for rows.Next() {
		var id sql.NullString
		if err := rows.Scan(&id); err != nil {
			logTemplateDependencyError(ctx, err)
			return nil, false
		}
		if !id.Valid || id.String == "" {
			slog.Warn("template eviction blocked by a binding without a template dependency")
			return nil, false
		}
		deps[id.String] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		logTemplateDependencyError(ctx, err)
		return nil, false
	}
	for _, admission := range a.journal.admittingKeys {
		deps[admission.templateID] = struct{}{}
	}
	return deps, true
}

func logTemplateDependencyError(ctx context.Context, err error) {
	if ctx.Err() == nil {
		slog.Warn("template eviction custody query failed", "error", err)
	}
}

func (a *Agent) canEvictTemplateAliasesLocked(ids []string, dependencies map[string]struct{}) bool {
	for _, id := range ids {
		_, used := dependencies[id]
		if reg, known := a.dynamicTemplateDirs[id]; used || !known || reg.Dir != "" {
			return false
		}
	}
	return true
}

func (a *Agent) persistTemplateEvictions(ctx context.Context, ids []string) error {
	tx, err := a.journal.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		raw, err := json.Marshal(a.dynamicTemplateDirs[id])
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE authority SET value=? WHERE key=?", raw, templateKey+id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func adoptTemplateRegistration(ctx context.Context, dyn worker.DynamicTemplateEngine, reg templateRegistration) (worker.TemplateMetadata, error) {
	if reg.Dir == "" {
		if bundle, ok := dyn.(worker.DynamicBundleTemplateEngine); ok {
			return bundle.InstallTemplateBundle(ctx, templateBundleSource(reg.Bundle), nil)
		}
		return worker.TemplateMetadata{}, errors.ErrUnsupported
	}
	return dyn.RegisterTemplate(ctx, reg.spec())
}

func (a *Agent) restoreBundleTemplate(ctx context.Context, dyn worker.DynamicTemplateEngine, reg templateRegistration) error {
	id := reg.Bundle.TemplateID
	meta, err := adoptTemplateRegistration(ctx, dyn, reg)
	if errors.Is(err, worker.ErrTemplateBundleNotResident) {
		// Recover the crash window between native unlink and authority update.
		reg.Evicted = true
		if err := a.saveTemplate(ctx, reg); err != nil {
			return err
		}
		a.dynamicTemplateDirs[id] = reg
		return nil
	}
	if err != nil {
		return nil
	}
	if !reg.matches(meta) {
		_ = dyn.UnregisterTemplate(id)
		return nil
	}
	a.templates[id] = reg.info()
	return nil
}

func (a *Agent) migrateTemplateSource(ctx context.Context, dyn worker.DynamicBundleTemplateEngine, old templateRegistration, source templateSource) error {
	src := templateBundleSource(old.Bundle)
	src.LegacyDir = old.Dir
	meta, err := dyn.InstallTemplateBundle(ctx, src, nil)
	if err != nil {
		return nil
	}
	id := old.Bundle.TemplateID
	if !old.matches(meta) {
		_ = dyn.UnregisterTemplate(id)
		return nil
	}
	reg := old
	reg.Dir, reg.CacheKey = "", ""
	if err := a.saveTemplate(ctx, reg); err != nil {
		_ = dyn.UnregisterTemplate(id)
		return err
	}
	a.dynamicTemplateDirs[id], a.templates[id] = reg, reg.info()
	if err := a.reclaimTemplateSource(old.CacheKey, source, false); err != nil {
		return errors.Join(err, a.resources.MarkCacheUnknown(old.CacheKey, a.cfg.Worker.Home, "template-source-cleanup-failed"))
	}
	return nil
}
