package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/testtemplate"
)

// A fresh controller has its own execution observations, manager and DB handle.
// Only the node services, artifact store and policy database survive the handoff.
func onlineTemplatePeer(t *testing.T, f *controllerHTTPFixture, db store.Config) *controllerHTTPFixture {
	t.Helper()
	build := *f.app.cfg.TemplateBuild
	peer := onlineTemplateController(t, &build, 0, db)
	peer.resources = f.resources
	for _, old := range f.app.router.nodes() {
		info, err := old.service.Info(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		n := &executionNode{config: old.config, service: old.service, info: info, heartbeat: info.Heartbeat, seen: time.Now(), policyVersion: info.PolicyVersion, maxSnapshots: info.MaxSnapshots, capabilityObserved: true}
		if err := peer.app.router.install(n); err != nil {
			t.Fatal(err)
		}
		peer.heartbeats = append(peer.heartbeats, info.Heartbeat)
	}
	return peer
}

func TestOnlineTemplateRestartRetainsBuildAndDeletionAuthority(t *testing.T) {
	cfg := &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}
	f := newOnlineTemplateController(t, cfg, 1)
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"runtime","alias":"py","image":"python","tags":["v1"],"buildArgs":{"APP":"demo"}}`, nil, 202)
	path, status := awaitOnlineTemplate(t, f, build, "ready")
	f.server.Close()
	if err := f.app.templateBuilds.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.app.policy.Close(); err != nil {
		t.Fatal(err)
	}
	peer := onlineTemplatePeer(t, f, store.Config{DataDir: f.app.cfg.DataDir})
	got := peer.request(peer.public, "GET", path, "", nil, 200)
	for _, field := range []string{"status", "templateID", "alias", "buildID", "manifestSHA256", "bundleSHA256", "bundleBytes", "syncedNodes", "syncErrors", "createdAt", "updatedAt", "finishedAt", "logs", "logEntries", "logsOffset"} {
		if !reflect.DeepEqual(got[field], status[field]) {
			t.Fatalf("restart changed %s: %v -> %v", field, status[field], got[field])
		}
	}
	rec, err := peer.app.templateBuilds.GetTemplate(t.Context(), "runtime")
	if err != nil || !reflect.DeepEqual(rec.Spec.Tags, []string{"v1"}) || rec.Spec.BuildArgs != nil || !rec.Spec.HasBuildArgs || rec.Spec.MemoryMB != 128 {
		t.Fatalf("lost canonical build specification: %+v, %v", rec.Spec, err)
	}
	peer.request(peer.public, "POST", "/v3/templates", `{"name":"py","image":"alpine"}`, nil, 409)
	created := peer.request(peer.public, "POST", "/sandboxes", `{"templateID":"py"}`, nil, 201)
	if created["templateID"] != "runtime" {
		t.Fatalf("alias not resolved after restart: %v", created)
	}
	peer.request(peer.public, "DELETE", "/v3/templates/runtime", "", nil, 409)
	peer.request(peer.public, "GET", "/templates/aliases/py", "", nil, 200)
	peer.request(peer.public, "DELETE", "/sandboxes/"+created["sandboxID"].(string), "", nil, 204)
	foreign := filepath.Join(cfg.Store.LocalDir, "runtime", "foreign-build")
	if err := os.Mkdir(foreign, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(foreign, "bundle.json"), []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	peer.request(peer.public, "DELETE", "/templates/runtime", "", nil, 204)
	peer.request(peer.public, "GET", path, "", nil, 404)
	peer.request(peer.public, "GET", "/templates/aliases/py", "", nil, 404)
	if _, err := os.Stat(filepath.Join(cfg.Store.LocalDir, "runtime", rec.BuildID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned build not removed: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(foreign, "bundle.json")); err != nil || string(data) != "preserve" {
		t.Fatalf("foreign build changed: %s, %v", data, err)
	}
}

func TestOnlineTemplateDeleteRetainedSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		nodes int
		want  string
	}{
		{"unavailable registration", 1, templatebuild.StatusReady},
		{"partial removal", 2, templatebuild.StatusDeleting},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, tc.nodes)
			build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"runtime","alias":"py","image":"python"}`, nil, 202)
			path, status := awaitOnlineTemplate(t, f, build, "ready")
			nodes := f.app.router.nodes()
			n := nodes[0]
			i, err := n.service.Create(ctx, nodeagent.CreateRequest{TemplateID: "runtime", TimeoutSeconds: 60, StorageMode: "none"})
			if err != nil {
				t.Fatal(err)
			}
			snap, err := n.service.Capture(ctx, i.ID, "retained")
			if err != nil {
				t.Fatal(err)
			}
			if err := n.service.Remove(ctx, i.ID); err != nil {
				t.Fatal(err)
			}
			base := f.engines[0]
			cfg := onlineTemplateNodeConfig(f.app.cfg.ClusterID, n.config, base.cfg, &f.app.cfg.TemplateBuild.Store)
			restart := func() {
				t.Helper()
				if err := n.service.Close(); err != nil {
					t.Fatal(err)
				}
				engine := &onlineTemplateEngine{controllerStateEngine: base, Cache: testtemplate.New(base.cfg.Home, f.resources)}
				service, err := nodeagent.NewLocal(cfg, engine, f.resources)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { service.Close() })
				n.service = service
				if err := f.app.refreshNodeCatalog(ctx, n, nil); err != nil {
					t.Fatal(err)
				}
				if _, ok := f.app.router.nodeTemplate(n, "runtime"); ok {
					t.Fatal("missing source was advertised")
				}
			}
			if err := os.RemoveAll(filepath.Join(cfg.Worker.Home, "snapshots", "template-"+status["manifestSHA256"].(string))); err != nil {
				t.Fatal(err)
			}
			restart()
			bundle := filepath.Join(cfg.TemplateStore.LocalDir, "runtime", build["buildID"].(string), "bundle.tar.zst")
			for range 2 {
				// On retry the second node has no registration. Its not_found
				// must not undo the first attempt's successful removal.
				got := f.request(f.public, "DELETE", "/v3/templates/runtime", "", nil, 409)
				if got["message"] != templatebuild.ErrTemplateInUse.Error() {
					t.Fatalf("lost retained fork: %v", got)
				}
				if got := f.request(f.public, "GET", path, "", nil, 200); got["status"] != tc.want {
					t.Fatalf("wrong publication after refusal: %v", got)
				}
				if _, err := os.Stat(bundle); err != nil {
					t.Fatal(err)
				}
			}
			if tc.nodes == 2 {
				if _, ok := f.app.router.nodeTemplate(nodes[1], "runtime"); ok {
					t.Fatal("second node was not removed")
				}
				f.request(f.public, "GET", "/templates/aliases/py", "", nil, 404)
			}
			f.request(f.public, "DELETE", "/templates/"+snap.ID, "", nil, 204)
			f.request(f.public, "DELETE", "/v3/templates/runtime", "", nil, 204)
			f.request(f.public, "GET", path, "", nil, 404)
			if _, err := os.Stat(bundle); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("bundle still exists: %v", err)
			}
			restart()
			if err := n.service.(nodeagent.TemplateSyncService).RemoveTemplate(ctx, "runtime"); !errors.Is(err, nodeagent.ErrNotFound) {
				t.Fatalf("unavailable registration survived deletion: %v", err)
			}
		})
	}
}

type gatedTemplateRemoval struct {
	nodeagent.Service
	nodeagent.TemplateSyncService
	entered chan struct{}
	release chan struct{}
}

func (g *gatedTemplateRemoval) RemoveTemplate(ctx context.Context, id string) error {
	close(g.entered)
	select {
	case <-g.release:
		return g.TemplateSyncService.RemoveTemplate(ctx, id)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestOnlineTemplateActiveActivePostgres(t *testing.T) {
	pg := testpg.New(t)
	db := store.Config{DataDir: pg.DataDir, DSNFile: pg.DSNFile, Schema: pg.Schema}
	gate := make(chan struct{})
	releaseBuild := sync.OnceFunc(func() { close(gate) })
	defer releaseBuild()
	cfg := &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{OnBuild: func(templatebuild.BuildRequest) { <-gate }}}
	a := onlineTemplateController(t, cfg, 1, db)
	build := a.request(a.public, "POST", "/v3/templates", `{"templateID":"runtime","alias":"py","image":"python"}`, nil, 202)
	db.DataDir = filepath.Join(t.TempDir(), "replica")
	b := onlineTemplatePeer(t, a, db)
	path, _ := awaitOnlineTemplate(t, b, build, "building")
	for _, body := range []string{
		`{"templateID":"runtime","alias":"other","image":"alpine"}`, `{"templateID":"py","alias":"other","image":"alpine"}`,
		`{"templateID":"other","alias":"runtime","image":"alpine"}`, `{"templateID":"other","alias":"py","image":"alpine"}`,
	} {
		b.request(b.public, "POST", "/v3/templates", body, nil, 409)
	}
	b.request(b.public, "DELETE", "/v3/templates/runtime", "", nil, 409)
	releaseBuild()
	_, status := awaitOnlineTemplate(t, b, build, "ready")
	if status["alias"] != "py" || status["manifestSHA256"] == "" || !reflect.DeepEqual(status["syncedNodes"], []any{"node-a"}) {
		t.Fatalf("peer did not see publication: %v", status)
	}
	if alias := b.request(b.public, "GET", "/templates/aliases/py", "", nil, 200); alias["templateID"] != "runtime" {
		t.Fatalf("peer resolved wrong template: %v", alias)
	}
	n := b.app.router.nodes()[0]
	remove := &gatedTemplateRemoval{Service: n.service, TemplateSyncService: n.service.(nodeagent.TemplateSyncService), entered: make(chan struct{}), release: make(chan struct{})}
	n.service = remove
	releaseDelete := sync.OnceFunc(func() { close(remove.release) })
	defer releaseDelete()
	done := make(chan error, 1)
	go func() { done <- b.app.templateBuilds.DeleteTemplate(t.Context(), "runtime") }()
	select {
	case <-remove.entered:
	case err := <-done:
		t.Fatalf("peer never removed installed template: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("peer never began removal")
	}
	if got := a.request(a.public, "GET", path, "", nil, 200); got["status"] != "deleting" {
		t.Fatalf("deletion not visible to builder: %v", got)
	}
	a.request(a.public, "DELETE", "/templates/runtime", "", nil, 409)
	requireTemplateHidden(t, a, "template deletion in progress")
	releaseDelete()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	a.request(a.public, "GET", path, "", nil, 404)
	a.request(a.public, "GET", "/templates/aliases/py", "", nil, 404)
	if _, err := os.Stat(filepath.Join(cfg.Store.LocalDir, "runtime")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("peer left published artifacts: %v", err)
	}
	// The replica that completed removal has refreshed the node and can reuse both names.
	next := b.request(b.public, "POST", "/v3/templates", `{"templateID":"py","alias":"runtime","image":"alpine"}`, nil, 202)
	awaitOnlineTemplate(t, a, next, "ready")
}
