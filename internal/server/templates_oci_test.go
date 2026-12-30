package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/testtemplate"
	"github.com/cwj2001/cellglen/internal/worker"
)

type countingImageResolver struct{ calls atomic.Int32 }

func (r *countingImageResolver) ResolveManifestDigest(_ context.Context, image, arch string) (string, string, error) {
	r.calls.Add(1)
	digest := "sha256:" + strings.Repeat("b", 64)
	return image + "@" + digest, digest, nil
}

func TestOCIPullCannotTakeManagedTemplateAlias(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	f.app.cfg.OCIImageResolver = templatebuild.DigestImageResolver{}
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"runtime","alias":"py","image":"python"}`, nil, 202)
	awaitOnlineTemplate(t, f, build, "ready")
	image := "alpine@sha256:" + strings.Repeat("a", 64)
	pulled := f.request(f.public, "POST", "/v3/templates/pull", `{"image":"`+image+`"}`, nil, 202)
	awaitOnlineTemplate(t, f, pulled, "ready")
	f.request(f.public, "POST", "/v3/templates/pull", `{"image":"`+image+`","alias":"py"}`, nil, 409)
	if got := f.request(f.public, "GET", "/templates/aliases/py", "", nil, 200); got["templateID"] != "runtime" {
		t.Fatalf("alias changed after rejected pull: %v", got)
	}
}

func TestOCITemplatePullAndImageCreateSingleflight(t *testing.T) {
	t.Run("pull-and-create", func(t *testing.T) {
		var builds atomic.Int32
		f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{OnBuild: func(templatebuild.BuildRequest) { builds.Add(1) }}}, 1)
		resolver := new(countingImageResolver)
		f.app.cfg.OCIImageResolver = templatebuild.DigestImageResolver{}
		if err := f.app.initTemplateCache(t.Context()); err != nil {
			t.Fatal(err)
		}
		digest := "sha256:" + strings.Repeat("a", 64)
		image := "python@" + digest
		create := `{"image":"` + image + `"}`
		pull := `{"image":"` + image + `","alias":"tools"}`
		for _, bad := range []string{`{"image":"python","templateID":"base"}`, `{"autoImport":true}`, `{"memoryMB":512}`, `{"image":null}`, `{"image":"python","image":"other"}`} {
			f.request(f.public, "POST", "/v2/sandboxes", bad, nil, 400)
		}
		for _, body := range []string{create, `{"image":"python:3.12-slim"}`} {
			got := f.request(f.public, "POST", "/v2/sandboxes", body, nil, 404)
			if got["error_code"] != "image_not_cached" || got["hint"] == nil {
				t.Fatalf("miss: %v", got)
			}
		}
		f.request(f.public, "POST", "/v3/templates/pull", `{"image":"python","alias":"base"}`, nil, 409)
		first := f.request(f.public, "POST", "/v3/templates/pull", pull, nil, 202)
		if first["manifestDigest"] != digest || first["cacheHit"] != false || len(first["templateID"].(string)) != 68 {
			t.Fatalf("submitted pull: %v", first)
		}
		awaitOnlineTemplate(t, f, first, "ready")
		f.app.cfg.OCIImageResolver = resolver
		hit := f.request(f.public, "POST", "/v3/templates/pull", pull, nil, 200)
		if hit["templateID"] != first["templateID"] || hit["buildID"] != first["buildID"] || hit["cacheHit"] != true {
			t.Fatalf("digest hit: %v", hit)
		}
		start := time.Now()
		created := f.request(f.public, "POST", "/v2/sandboxes", create, nil, 201)
		elapsed := time.Since(start)
		if elapsed >= 120*time.Millisecond || created["templateID"] != hit["templateID"] || resolver.calls.Load() != 0 || builds.Load() != 1 {
			t.Fatalf("digest hit took %s, template %v, %d resolutions, %d builds", elapsed, created["templateID"], resolver.calls.Load(), builds.Load())
		}
		t.Logf("cached create (journal + execution adapter): %v", elapsed)
		f.request(f.public, "DELETE", "/sandboxes/"+created["sandboxID"].(string), "", nil, 204)
		next := f.request(f.public, "POST", "/v3/templates/pull", `{"image":"python:3.12-slim","alias":"tools"}`, nil, 202)
		awaitOnlineTemplate(t, f, next, "ready")
		if got := f.request(f.public, "GET", "/templates/aliases/tools", "", nil, 200); got["templateID"] != next["templateID"] || next["templateID"] == first["templateID"] {
			t.Fatalf("repointed alias: %v", got)
		}
		for _, body := range []string{`{"image":"docker.io/library/python:3.12-slim"}`, `{"templateID":"tools"}`} {
			got := f.request(f.public, "POST", "/v2/sandboxes", body, nil, 201)
			if got["templateID"] != next["templateID"] || resolver.calls.Load() != 1 {
				t.Fatalf("tag/alias did not use latest cached digest: %v", got["templateID"])
			}
			f.request(f.public, "DELETE", "/sandboxes/"+got["sandboxID"].(string), "", nil, 204)
		}
		f.request(f.public, "POST", "/v2/sandboxes", `{"image":"python:3.12-slim","cpuCount":2}`, nil, 404)
	})
	t.Run("cold-node", func(t *testing.T) {
		f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}, AutoSyncNodes: new(false)}, 1)
		body := `{"image":"alpine@sha256:` + strings.Repeat("d", 64) + `"}`
		pull := f.request(f.public, "POST", "/v3/templates/pull", body, nil, 202)
		awaitOnlineTemplate(t, f, pull, "ready")
		if got := f.request(f.public, "POST", "/v2/sandboxes", body, nil, 201); got["templateID"] != pull["templateID"] {
			t.Fatal("cold create failed to install exact build")
		}
	})
	t.Run("two-controllers", testOCIImportHA)
}

func testOCIImportHA(t *testing.T) {
	pg := testpg.New(t)
	db := store.Config{DataDir: pg.DataDir, DSNFile: pg.DSNFile, Schema: pg.Schema}
	gate := make(chan struct{})
	var builds atomic.Int32
	release := sync.OnceFunc(func() { close(gate) })
	defer release()
	cfg := &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{OnBuild: func(req templatebuild.BuildRequest) { builds.Add(1); <-gate }}}
	a := onlineTemplateController(t, cfg, 0, db)
	const count = 32
	const slots = count + 4
	nc, state := newJournalHTTPNode(t, "base", 15)
	nc.ClusterID, nc.TemplateStore = a.app.cfg.ClusterID, &cfg.Store
	nc.MaxInstances, nc.PortMin, nc.PortMax = slots, 41000, 41000+slots-1
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 8 << 30, StartupOverflow: &worker.StartupOverflowConfig{Mode: "queue", MaxQueued: slots, MaxWaitSeconds: 30}}, burstResources(slots))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	engine := &onlineTemplateEngine{controllerStateEngine: state, Cache: testtemplate.New(nc.Worker.Home, resources)}
	svc, err := nodeagent.NewLocal(nc, engine, resources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { svc.Close() })
	requireControllerResourceReady(t, resources, nc.Worker)
	info, err := svc.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	node := core.NodeConfig{ID: nc.ID, TemplateID: nc.TemplateID, CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, MaxInstances: slots, PortMin: nc.PortMin, PortMax: nc.PortMax}
	if err := a.app.router.install(&executionNode{config: node, service: svc, info: info, heartbeat: info.Heartbeat, seen: time.Now(), policyVersion: info.PolicyVersion, maxSnapshots: info.MaxSnapshots, capabilityObserved: true}); err != nil {
		t.Fatal(err)
	}
	a.resources = resources
	db.DataDir = filepath.Join(t.TempDir(), "peer")
	b := onlineTemplatePeer(t, a, db)
	resolver := new(countingImageResolver)
	peers := []*controllerHTTPFixture{a, b}
	for _, f := range peers {
		f.app.cfg.OCIImageResolver = resolver
		f.app.cfg.Worker = nc.Worker
		f.app.wakeBaseCtx = t.Context()
		if err := f.app.initTemplateCache(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := f.app.idempotency.initPostgres(t.Context(), f.app.policy.db.PostgresDB(), f.app.policy.db.DefaultStatementTimeoutInjected()); err != nil {
			t.Fatal(err)
		}
		f.app.handler = f.app.routes()
		f.server = httptest.NewServer(f.app.handler)
		t.Cleanup(f.server.Close)
		f.public = f.server.Client()
	}
	const body = `{"image":"python:3.12-slim","autoImport":true}`
	type acceptance struct{ SandboxID, TemplateID, BuildID, EnvdAccessToken, State string }
	var results [count]acceptance
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range count {
		wg.Go(func() {
			<-start
			w := submitAsync(peers[i%2], "/v2/sandboxes", "", fmt.Sprintf("import-%d", i), body)
			got := &results[i]
			if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), got) != nil || got.State != "queued" || got.SandboxID == "" || got.EnvdAccessToken == "" || got.BuildID == "" || w.Header().Get("Location") != "/v2/sandboxes/"+got.SandboxID || w.Header().Get("Retry-After") != "2" {
				var failure struct{ Message string }
				_ = json.Unmarshal(w.Body.Bytes(), &failure)
				t.Errorf("create %d: HTTP %d, state %s, retry %s, message %s", i, w.Code, got.State, w.Header().Get("Retry-After"), failure.Message)
			}
		})
	}
	close(start)
	wg.Wait()
	if t.Failed() {
		return
	}
	seen := make(map[string]bool)
	for i, got := range results {
		if seen[got.SandboxID] || got.BuildID != results[0].BuildID || got.TemplateID != results[0].TemplateID {
			t.Fatalf("non-unique ID or divergent build at %d", i)
		}
		seen[got.SandboxID] = true
		peer := peers[1-i%2]
		if queued := peer.request(peer.public, "GET", "/v2/sandboxes/"+got.SandboxID, "", nil, 200); queued["state"] != "queued" {
			t.Fatalf("peer state %v", queued["state"])
		}
	}
	if resolver.calls.Load() != 1 || builds.Load() != 1 {
		t.Fatalf("resolutions=%d builds=%d", resolver.calls.Load(), builds.Load())
	}
	if got := b.request(b.public, "POST", "/v2/sandboxes", `{"image":"python:3.12-slim"}`, nil, 409); got["error_code"] != "image_import_in_progress" || got["buildID"] != results[0].BuildID {
		t.Fatalf("in flight: %v", got)
	}
	if bad := submitAsync(a, "/v2/sandboxes/batch", "", "", `{"items":[{"op":"create","image":"python","templateID":"base"}]}`); bad.Code != 400 {
		t.Fatalf("batch conflict: %d", bad.Code)
	}
	batch := submitAsync(a, "/v2/sandboxes/batch", "", "", `{"items":[{"op":"create","image":"python:3.12-slim","autoImport":true,"cpuCount":1,"memoryMB":128,"diskSizeMB":1},{"op":"create","image":"other"}]}`)
	var report batchResponse
	if batch.Code != 202 || json.Unmarshal(batch.Body.Bytes(), &report) != nil || report.Succeeded != 1 || report.Failed != 1 || report.Results[0].BuildID != results[0].BuildID || report.Results[0].Status != 202 || report.Results[1].ErrorCode != "image_not_cached" {
		t.Fatalf("mixed batch: HTTP %d, successes %d, failures %d", batch.Code, report.Succeeded, report.Failed)
	}
	release()
	for i, got := range results {
		owner, err := peers[1-i%2].app.router.resolve(got.SandboxID)
		if err != nil {
			t.Fatal(err)
		}
		ready, err := owner.service.(interface {
			WaitReady(context.Context, string) (core.Instance, error)
		}).WaitReady(t.Context(), got.SandboxID)
		if err != nil || ready.State != "running" || ready.TemplateID != got.TemplateID {
			t.Fatalf("wait %d: %s %v", i, ready.State, err)
		}
	}
	var replay acceptance
	w := submitAsync(b, "/v2/sandboxes", "", "import-0", body)
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &replay) != nil || replay != results[0] || w.Header().Get("Retry-After") != "2" {
		t.Fatal("cross-replica keyed replay lost original acceptance")
	}
	if builds.Load() != 1 || resolver.calls.Load() != 1 {
		t.Fatal("acceptance replay restarted the import")
	}
}
