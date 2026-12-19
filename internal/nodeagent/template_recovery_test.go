package nodeagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
)

type templateSuspensionEngine struct {
	*suspensionStateEngine
	worker.DynamicTemplateEngine
}

func (e *templateSuspensionEngine) ProveInstance(ctx context.Context, i core.Instance, storage core.Storage) error {
	registry := e.DynamicTemplateEngine.(*templateSyncTestEngine)
	registry.mu.Lock()
	_, installed := registry.installed[i.TemplateID]
	registry.mu.Unlock()
	if !installed {
		return errors.New("running proof preceded template recovery")
	}
	return e.suspensionStateEngine.ProveInstance(ctx, i, storage)
}

func (f *templateSyncFixture) restart(t *testing.T, native *suspensionStateEngine) *templateSyncTestEngine {
	t.Helper()
	f.stop()
	registry := &templateSyncTestEngine{stateEngine: f.engine, defaultID: f.cfg.TemplateID, installed: make(map[string]worker.TemplateMetadata)}
	var engine worker.Engine = registry
	if native != nil {
		engine = &templateSuspensionEngine{native, registry}
	}
	service, err := NewLocal(f.cfg, engine, f.resources)
	mustOK(t, err)
	f.agent, f.service = service.(*Agent), service
	return registry
}

func TestTemplateRecoveryRestoresRunningAndSuspendedBeforeProofs(t *testing.T) {
	ctx := t.Context()
	f := newTemplateSyncFixture(t, false, nil)
	native := &suspensionStateEngine{stateEngine: f.engine, paused: map[string]bool{}, freeze: map[string]string{}, pauseACK: map[string]bool{}, completed: map[string]worker.SuspensionIntent{}}
	f.restart(t, native)
	req := f.publish(t, "online", "build-1")
	want, err := f.agent.SyncTemplate(ctx, req)
	mustOK(t, err)
	var instances []core.Instance
	for _, mode := range []string{"running", "resident", "hibernate"} {
		create := f.request()
		create.TemplateID = req.TemplateID
		i, err := f.agent.Create(ctx, create)
		mustOK(t, err)
		if mode != "running" {
			i, err = f.agent.Suspend(ctx, i.ID, mode, "suspend-"+mode)
			mustOK(t, err)
		}
		instances = append(instances, i)
	}
	// A restart must work offline, without consulting the build store.
	mustOK(t, os.RemoveAll(filepath.Join(f.cfg.TemplateStore.LocalDir, req.TemplateID)))
	registry := f.restart(t, native)
	info, err := f.agent.Info(ctx)
	mustOK(t, err)
	recovered := registry.installed[req.TemplateID]
	if !slices.Contains(info.TemplateCatalog, want) || recovered.ManifestSHA256 != want.ManifestSHA256 ||
		recovered.Launch == nil || !slices.Equal(recovered.Launch.Command, []string{"/bin/sh", "-c", "exec /usr/local/bin/app"}) {
		t.Fatal("recovered worker and advertised catalog disagree")
	}
	for _, original := range instances {
		got, err := f.agent.Instance(ctx, original.ID)
		mustOK(t, err)
		sameSuspensionIdentity(t, original, got, original.State)
		if got.State != "running" {
			resumed, err := f.agent.Resume(ctx, got.ID, "resume-"+got.State)
			mustOK(t, err)
			sameSuspensionIdentity(t, original, resumed, "running")
		}
		mustOK(t, f.agent.Remove(ctx, got.ID))
	}
	mustOK(t, f.agent.RemoveTemplate(ctx, req.TemplateID))
	registry = f.restart(t, native)
	if len(registry.installed) != 0 || f.agent.templateReady(req.TemplateID) {
		t.Fatal("removed registration returned after restart")
	}
}

func TestTemplateRecoveryIsolatesLostOrCorruptCachesAndReplaysReplacement(t *testing.T) {
	ctx := t.Context()
	f := newTemplateSyncFixture(t, false, nil)
	var replacement TemplateSyncRequest
	for _, id := range []string{"lost", "corrupt", "launch", "kept", "kept"} {
		build := "first"
		if replacement.TemplateID == id {
			build = "replacement"
		}
		req := f.publish(t, id, build)
		_, err := f.agent.SyncTemplate(ctx, req)
		mustOK(t, err)
		dir := filepath.Join(f.cfg.TemplateCacheDir, id+"-"+req.ManifestSHA256[:16])
		switch id {
		case "lost":
			create := f.request()
			create.TemplateID = id
			_, err = f.agent.Create(ctx, create)
			mustOK(t, err)
			mustOK(t, os.RemoveAll(dir))
		case "corrupt":
			mustOK(t, os.WriteFile(filepath.Join(dir, "snapshot.mem"), []byte("damaged"), 0600))
		case "launch":
			mustOK(t, os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{}"), 0600))
		case "kept":
			replacement = req
		}
	}
	registry := f.restart(t, nil)
	if len(registry.installed) != 1 || registry.installed["kept"].ManifestSHA256 != replacement.ManifestSHA256 || !f.agent.templateReady("kept") {
		t.Fatalf("recovery registered wrong templates: %v", registry.installed)
	}
	requireTemplateCode(t, f.agent.RemoveTemplate(ctx, "lost"), "template_in_use")
	mustOK(t, f.agent.RemoveTemplate(ctx, "corrupt"))
	mustOK(t, f.agent.RemoveTemplate(ctx, "launch"))
}

func TestTemplateRemovalAndReplacementFenceRetainedSnapshot(t *testing.T) {
	for _, operation := range []string{"delete", "replace"} {
		t.Run(operation, func(t *testing.T) {
			ctx := t.Context()
			f := newTemplateSyncFixture(t, false, nil)
			req := f.publish(t, "online", "first")
			next := f.publish(t, req.TemplateID, "second")
			_, err := f.agent.SyncTemplate(ctx, req)
			mustOK(t, err)
			create := f.request()
			create.TemplateID = req.TemplateID
			i, err := f.agent.Create(ctx, create)
			mustOK(t, err)
			snap, err := f.agent.Capture(ctx, i.ID, "retained")
			mustOK(t, err)
			mustOK(t, f.agent.Remove(ctx, i.ID))
			change := func() error {
				if operation == "delete" {
					return f.agent.RemoveTemplate(ctx, req.TemplateID)
				}
				_, err := f.agent.SyncTemplate(ctx, next)
				return err
			}
			requireTemplateCode(t, change(), "template_in_use")
			// A private runtime backing has the same durable fork but is no
			// longer a public ready snapshot. Unknown custody must fail closed.
			_, err = f.agent.journal.db.Exec("UPDATE bindings SET phase=? WHERE id=?", suspensionBackingPhase, snap.ID)
			mustOK(t, err)
			requireTemplateCode(t, change(), "template_in_use")
			_, err = f.agent.journal.db.Exec("UPDATE bindings SET phase='ready' WHERE id=?", snap.ID)
			mustOK(t, err)
			var saved []byte
			mustOK(t, f.agent.journal.db.QueryRow("SELECT payload FROM forks WHERE id=?", snap.ID).Scan(&saved))
			_, err = f.agent.journal.db.Exec("UPDATE forks SET payload='invalid' WHERE id=?", snap.ID)
			mustOK(t, err)
			requireTemplateCode(t, change(), "template_use_unknown")
			_, err = f.agent.journal.db.Exec("UPDATE forks SET payload=? WHERE id=?", saved, snap.ID)
			mustOK(t, err)
			fork := f.request()
			fork.TemplateID = req.TemplateID
			child, err := f.agent.RestoreSandbox(ctx, snap.ID, fork)
			mustOK(t, err)
			mustOK(t, f.agent.Remove(ctx, child.ID))
			mustOK(t, f.agent.RemoveSnapshot(ctx, snap.ID))
			mustOK(t, change())
		})
	}
}
