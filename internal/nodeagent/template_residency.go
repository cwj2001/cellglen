package nodeagent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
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
	PrepareTemplateBundle(context.Context, worker.TemplateBundleSource, func(context.Context, string) error) (func(), error)
	TemplateBundleResident(string) bool
	EvictIdleTemplates(int64, int64, func([]string) bool) ([]string, int64, error)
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
	done    chan struct{}
	waiters int
	out     response
	release func() // Protects the published identity until every waiter can take its own pin.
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

func (a *Agent) pullTemplate(ctx context.Context, req TemplateSyncRequest, pin bool) (response, func()) {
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
	// An admission may be waiting for the journal writer. Reject a conflicting
	// replacement without needing that writer; the final check also reads WAL.
	if old := a.dynamicTemplateDirs[req.TemplateID]; old.Bundle.BuildID != "" && old.Bundle.BundleSHA256 != req.BundleSHA256 && a.templateAdmissionPendingLocked(req.TemplateID) {
		a.mu.Unlock()
		return refused("template_in_use"), nil
	}
	a.wg.Add(1)
	defer a.wg.Done()
	flight := a.templatePulls[req]
	if flight == nil {
		flight = &templatePull{done: make(chan struct{}), waiters: 1}
		if a.templatePulls == nil {
			a.templatePulls = make(map[TemplateSyncRequest]*templatePull)
		}
		a.templatePulls[req] = flight
		a.mu.Unlock()
		var out response
		var release func()
		if bundle, ok := dyn.(templateBundleEngine); ok {
			out, release = a.syncBundleTemplate(ctx, bundle, req)
		} else if _, bundleOnly := dyn.(worker.DynamicBundleTemplateEngine); bundleOnly {
			out = refused("template_sync_unsupported")
		} else {
			out = a.syncLegacyTemplate(ctx, dyn, req)
		}
		a.mu.Lock()
		flight.out, flight.release = out, release
		close(flight.done)
		delete(a.templatePulls, req)
	} else {
		flight.waiters++
		a.mu.Unlock()
		select {
		case <-flight.done:
		case <-ctx.Done():
		}
		a.mu.Lock()
	}
	out := flight.out
	var release func()
	if ctx.Err() != nil && (pin || out.Template == nil) {
		out = refused("request_cancelled")
	} else if pin && out.Template != nil {
		out, release = a.pinResidentTemplateLocked(req.TemplateID, &req)
	}
	flight.waiters--
	if flight.waiters == 0 && flight.release != nil {
		flight.release()
	}
	a.mu.Unlock()
	return out, release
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
			release()
			return refused("template_manifest_mismatch"), nil
		}
		return response{Template: &info}, release
	}
	return response{Template: &info}, func() {}
}

type templatePreparation struct {
	bytes int64 // Not yet counted by the worker's LRU.
	users int
}

func (a *Agent) prepareBundleTemplate(ctx context.Context, dyn templateBundleEngine, req TemplateSyncRequest, src worker.TemplateBundleSource, unpack func(context.Context, string) error) (func(), string) {
	a.templateMu.Lock()
	a.mu.Lock()
	code := a.bundlePublicationRefusalLocked(ctx, req)
	p, preparing := a.templatePreparing[src.ManifestSHA256]
	if code == "" && !preparing && !dyn.TemplateBundleResident(src.ManifestSHA256) {
		bytes := worker.TemplateBundleCacheBytes(src.Files)
		needed := bytes
		for _, pending := range a.templatePreparing {
			needed += pending.bytes
		}
		if err := a.evictLRUTemplatesLocked(ctx, dyn, needed); err != nil {
			code = templateInstallCode(ctx, err)
		} else {
			p.bytes = bytes
		}
	}
	a.mu.Unlock()
	if code != "" {
		a.templateMu.Unlock()
		return nil, code
	}
	if a.templatePreparing == nil {
		a.templatePreparing = make(map[string]templatePreparation)
	}
	p.users++
	a.templatePreparing[src.ManifestSHA256] = p
	a.templateMu.Unlock()

	// Before unpack starts, the worker has admitted the bytes under its own
	// locks. Remove the interim agent reservation before any network I/O.
	release, err := dyn.PrepareTemplateBundle(ctx, src, func(ctx context.Context, dir string) error {
		a.templateMu.Lock()
		p := a.templatePreparing[src.ManifestSHA256]
		p.bytes = 0
		a.templatePreparing[src.ManifestSHA256] = p
		a.templateMu.Unlock()
		return unpack(ctx, dir)
	})
	a.templateMu.Lock()
	p = a.templatePreparing[src.ManifestSHA256]
	p.users--
	if p.users == 0 {
		delete(a.templatePreparing, src.ManifestSHA256)
	} else {
		a.templatePreparing[src.ManifestSHA256] = p
	}
	a.templateMu.Unlock()
	if err != nil {
		return nil, templateInstallCode(ctx, err)
	}
	return release, ""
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
	keepPrepared := false
	defer func() {
		if !keepPrepared {
			prepared()
		}
	}()

	a.templateMu.Lock()
	defer a.templateMu.Unlock()
	a.mu.Lock()
	code = a.bundlePublicationRefusalLocked(ctx, req)
	if code != "" {
		a.mu.Unlock()
		return refused(code), nil
	}
	old := a.dynamicTemplateDirs[req.TemplateID]
	if req.matches(old.Bundle) && a.templateReady(req.TemplateID) {
		a.mu.Unlock()
		keepPrepared = true
		info := old.info()
		return response{Template: &info}, prepared
	}
	// The preceding preparation performs all download and validation I/O.
	// The old pin allows reverting the in-memory alias if the journal fails.
	_, releaseOld, wasResident := dyn.AcquireTemplatePin(req.TemplateID)
	if wasResident {
		defer releaseOld()
	}
	meta, err := dyn.InstallTemplateBundle(ctx, src, nil)
	if err != nil {
		a.mu.Unlock()
		return refused(templateInstallCode(ctx, err)), nil
	}
	reg := templateRegistration{Bundle: b, Launch: meta.Launch}
	if !reg.matches(meta) || a.saveTemplate(ctx, reg) != nil {
		if wasResident {
			_, _ = adoptTemplateRegistration(context.Background(), dyn, old)
		} else {
			_ = dyn.UnregisterTemplate(req.TemplateID)
		}
		a.mu.Unlock()
		if ctx.Err() != nil {
			return refused("request_cancelled"), nil
		}
		return refused("template_registration_failed"), nil
	}
	a.dynamicTemplateDirs[req.TemplateID] = reg
	info := reg.info()
	next := maps.Clone(a.templates)
	next[req.TemplateID] = info
	a.updateTemplateCatalogLocked(next)
	a.mu.Unlock()
	if old.Dir != "" {
		_ = a.cleanupTemplateSource(old, false)
	}
	keepPrepared = true
	return response{Template: &info}, prepared
}

func (a *Agent) bundlePublicationRefusalLocked(ctx context.Context, req TemplateSyncRequest) string {
	if code := a.templateSyncRefusalLocked(req.TemplateID); code != "" {
		return code
	}
	if code := a.templateRetirementRefusal(ctx, req); code != "" {
		return code
	}
	if old := a.dynamicTemplateDirs[req.TemplateID]; old.Bundle.BuildID != "" && old.Bundle.BundleSHA256 != req.BundleSHA256 {
		return a.templateRemovalRefusalLocked(ctx, req.TemplateID)
	}
	return ""
}

func templateInstallCode(ctx context.Context, err error) string {
	switch {
	case ctx.Err() != nil:
		return "request_cancelled"
	case errors.Is(err, worker.ErrResourceUnavailable):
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

// Called with templateMu -> mu held. The worker predicate consults a single
// snapshot of WAL dependencies and never takes an agent lock. Invalid or
// incomplete custody conservatively blocks the entire eviction pass.
func (a *Agent) evictLRUTemplatesLocked(ctx context.Context, dyn templateBundleEngine, needed int64) error {
	if a.cfg.TemplateCacheMaxBytes == 0 && !a.resources.DiskQuotaEnabled() {
		return nil
	}
	// Snapshot journal custody before taking either worker lock. The callback
	// must never wait for SQLite, a sync.Once or another agent lock.
	deps, known := a.templateEvictionDependenciesLocked(ctx)
	ids, _, err := dyn.EvictIdleTemplates(needed, a.cfg.TemplateCacheMaxBytes, func(ids []string) bool {
		return known && a.canEvictTemplateAliasesLocked(ids, deps)
	})
	if len(ids) == 0 {
		return err
	}
	next := maps.Clone(a.templates)
	for _, id := range ids {
		reg := a.dynamicTemplateDirs[id]
		reg.Evicted = true
		a.dynamicTemplateDirs[id] = reg
		delete(next, id)
	}
	// Even a partial eviction (including pressure that remains unsatisfied)
	// removes native aliases. Publish and journal every evicted ID.
	a.updateTemplateCatalogLocked(next)
	if persistErr := a.persistTemplateEvictions(context.WithoutCancel(ctx), ids); persistErr != nil {
		return persistErr
	}
	return err
}

func (a *Agent) templateEvictionDependenciesLocked(ctx context.Context) (map[string]struct{}, bool) {
	rows, err := a.journal.reader().QueryContext(ctx, `SELECT DISTINCT CASE b.kind
		WHEN 'instance' THEN json_extract(CAST(b.payload AS TEXT),'$.templateId')
		WHEN 'snapshot' THEN json_extract(CAST(f.payload AS TEXT),'$.source.templateId') END
		FROM bindings b LEFT JOIN forks f ON f.id=b.id
		WHERE b.phase NOT IN ('removed','cancelled') AND NOT (b.kind='instance' AND b.phase='remote-hibernated')`)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	deps := make(map[string]struct{})
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil || id == "" {
			return nil, false
		}
		deps[id] = struct{}{}
	}
	for _, admission := range a.journal.admittingKeys {
		deps[admission.templateID] = struct{}{}
	}
	return deps, rows.Err() == nil
}

func (a *Agent) canEvictTemplateAliasesLocked(ids []string, dependencies map[string]struct{}) bool {
	for _, id := range ids {
		_, used := dependencies[id]
		if reg, known := a.dynamicTemplateDirs[id]; used || !known || reg.Dir != "" || a.templatePreparing[reg.Bundle.ManifestSHA256].users != 0 {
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
