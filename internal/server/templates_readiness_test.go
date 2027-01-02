package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func readOnlyTemplatePeer(t *testing.T, builder *controllerHTTPFixture) *controllerHTTPFixture {
	t.Helper()
	peer := newOnlineTemplateController(t, nil, 0)
	peer.app.templateMetadata = builder.app.policy.db
	peer.app.router = builder.app.router
	peer.resources, peer.heartbeats = builder.resources, builder.heartbeats
	peer.app.cfg.TemplateID = "runtime"
	return peer
}

func requireTemplateHidden(t *testing.T, f *controllerHTTPFixture, message string) {
	t.Helper()
	if known, _ := f.app.router.templateStatus("runtime"); !known {
		t.Fatal("test requires an independently observed, installed node template")
	}
	for _, name := range []string{"runtime", "py"} {
		for _, route := range []string{"/sandboxes", "/v2/sandboxes"} {
			got := f.request(f.public, "POST", route, `{"templateID":"`+name+`"}`, nil, 409)
			if got["message"] != message {
				t.Fatalf("%s %s: %v", route, name, got)
			}
		}
		f.request(f.public, "GET", "/templates/aliases/"+name, "", nil, 404)
		f.request(f.public, "POST", "/v1/checkpoints/cp/restore", `{"templateID":"`+name+`","manifestSHA256":"`+strings.Repeat("b", 64)+`"}`, nil, 409)
	}
	intent := strings.Replace(intentFixtureBody(t, f, "managed"), `"templateID":"test"`, `"templateID":"runtime"`, 1)
	if got := f.request(f.public, "POST", "/v1/create-intents", intent, nil, 409); got["acceptance"] != "unaccepted" || got["code"] != "template_not_ready" {
		t.Fatalf("fresh create intent bypassed managed state: %v", got)
	}
	for _, route := range []string{"/v1/templates", "/v2/templates", "/v3/templates"} {
		resp, raw := doE2BReq(t, f.server, f.key, "GET", route, "")
		var cat templateCatalogResponse
		var err error
		if route == "/v1/templates" {
			err = json.Unmarshal(raw, &cat)
		} else {
			err = json.Unmarshal(raw, &cat.Templates)
		}
		if resp.StatusCode != 200 || err != nil || cat.DefaultTemplateID == "runtime" || len(cat.Templates) != 1 || cat.Templates[0].TemplateID != "base" {
			t.Fatalf("%s exposed a non-ready template or hid a static template: %d %s", route, resp.StatusCode, raw)
		}
	}
}

type catalogInfoService struct {
	nodeagent.Service
	nodeagent.TemplateSyncService
	info func(context.Context) (nodeagent.NodeInfo, error)
}

func (s *catalogInfoService) Info(ctx context.Context) (nodeagent.NodeInfo, error) {
	return s.info(ctx)
}

func TestOnlineTemplateConcurrentCatalogRefresh(t *testing.T) {
	for _, tc := range []struct {
		name  string
		want  string
		calls int32
	}{
		{"matching", "ready", 2},
		{"predates-install", "ready", 3},
		{"rejected-owner", "error", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
			n := f.app.router.nodes()[0]
			base := n.service
			before, err := base.Info(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			defer resume()
			var calls atomic.Int32
			n.service = &catalogInfoService{Service: base, TemplateSyncService: base.(nodeagent.TemplateSyncService), info: func(ctx context.Context) (nodeagent.NodeInfo, error) {
				call := calls.Add(1)
				info, err := base.Info(ctx)
				if call == 1 {
					close(entered)
					select {
					case <-release:
					case <-ctx.Done():
						return nodeagent.NodeInfo{}, ctx.Err()
					}
				} else if tc.name == "rejected-owner" {
					info.Owner.Incarnation = "wrong-owner"
				} else if call == 2 && tc.name == "predates-install" {
					return before, nil
				} else if call > tc.calls {
					return nodeagent.NodeInfo{}, errors.New("unexpected extra refresh")
				}
				return info, err
			}}
			build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"runtime","image":"alpine"}`, nil, 202)
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("post-install Info never started")
			}
			// Use the background observer's actual generation and validation path.
			_, recorded, err := f.app.router.refreshNode(t.Context(), n, f.app.cfg.ClusterID, false)
			if err != nil || recorded != (tc.name != "rejected-owner") {
				t.Fatalf("independent observation recorded=%t: %v", recorded, err)
			}
			resume()
			_, status := awaitOnlineTemplate(t, f, build, tc.want)
			if calls.Load() != tc.calls {
				t.Fatalf("Info calls = %d, want %d", calls.Load(), tc.calls)
			}
			if tc.want == "ready" {
				if !slices.Equal(status["syncedNodes"].([]any), []any{"node-a"}) || len(status["syncErrors"].(map[string]any)) != 0 {
					t.Fatalf("lost successful sync: %v", status)
				}
			} else if status["syncErrors"].(map[string]any)["node-a"] != "template_catalog_unavailable" {
				t.Fatalf("unvalidated catalog accepted: %v", status)
			}
		})
	}
}

type installedTemplateGate struct {
	nodeagent.Service
	nodeagent.TemplateSyncService
	installed  chan struct{}
	release    chan struct{}
	rejectNext atomic.Bool
}

func (g *installedTemplateGate) SyncTemplate(ctx context.Context, req nodeagent.TemplateSyncRequest) (nodeagent.TemplateInfo, error) {
	installed, err := g.TemplateSyncService.SyncTemplate(ctx, req)
	if err != nil {
		return installed, err
	}
	close(g.installed)
	select {
	case <-g.release:
		g.rejectNext.Store(true)
		return installed, nil
	case <-ctx.Done():
		return nodeagent.TemplateInfo{}, ctx.Err()
	}
}

func (g *installedTemplateGate) Info(ctx context.Context) (nodeagent.NodeInfo, error) {
	info, err := g.Service.Info(ctx)
	if g.rejectNext.Swap(false) {
		info.PoolIdentity = "foreign-pool"
	}
	return info, err
}

func TestTemplatePublishedCacheSurvivesOutageAndTracksDeletion(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	if err := f.app.initTemplateCache(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"missing"}`, nil, 404)
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"runtime","alias":"py","image":"python"}`, nil, 202)
	awaitOnlineTemplate(t, f, build, "ready")
	f.app.templateMetadata = stalledTemplateReader{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.app.listManagedTemplates(ctx); err == nil {
		t.Fatal("expected failed metadata refresh")
	}
	for _, name := range []string{"runtime", "py", "base"} {
		got := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"`+name+`"}`, nil, 201)
		f.request(f.public, "DELETE", "/sandboxes/"+got["sandboxID"].(string), "", nil, 204)
	}
	f.app.templateMetadata = f.app.policy.db
	previous, err := f.app.policy.db.BeginTemplateDelete(t.Context(), "runtime")
	if err != nil {
		t.Fatal(err)
	}
	f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"py"}`, nil, 409)
	if err := f.app.policy.db.AbortTemplateDelete(t.Context(), previous); err != nil {
		t.Fatal(err)
	}
	f.app.templateMetadata = stalledTemplateReader{}
	if id, _, buildID, err := f.app.resolveTemplate(ctx, "py"); err != nil || id != "runtime" || buildID != build["buildID"] {
		t.Fatalf("rollback lost cached publication: %q/%q %v", id, buildID, err)
	}
	f.request(f.public, "DELETE", "/v3/templates/runtime", "", nil, 204)
	for _, name := range []string{"runtime", "py"} {
		if _, _, _, err := f.app.resolveTemplate(ctx, name); !errors.Is(err, context.Canceled) {
			t.Fatalf("deleted name %q still resolved during outage: %v", name, err)
		}
	}
}

type stalledTemplateReader struct{}

func (stalledTemplateReader) LookupTemplate(ctx context.Context, _ string) (templatebuild.BuildRecord, error) {
	<-ctx.Done()
	return templatebuild.BuildRecord{}, ctx.Err()
}

func (stalledTemplateReader) ListManagedTemplates(ctx context.Context) ([]templatebuild.BuildRecord, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// Hold negative snapshots after the store read, not while it holds a database lock.
type delayedTemplateMiss struct {
	templatebuild.MetadataReader
	started chan struct{}
	release chan struct{}
}

func (r delayedTemplateMiss) LookupTemplate(ctx context.Context, name string) (templatebuild.BuildRecord, error) {
	rec, err := r.MetadataReader.LookupTemplate(ctx, name)
	if errors.Is(err, templatebuild.ErrNotFound) {
		r.started <- struct{}{}
		<-r.release
	}
	return rec, err
}

func (r delayedTemplateMiss) ListManagedTemplates(ctx context.Context) ([]templatebuild.BuildRecord, error) {
	list, err := r.MetadataReader.ListManagedTemplates(ctx)
	if err == nil && len(list) == 0 {
		r.started <- struct{}{}
		<-r.release
	}
	return list, err
}

func TestOnlineTemplateLateMissPreservesReservation(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	reader := delayedTemplateMiss{f.app.templateMetadata, make(chan struct{}, 2), make(chan struct{})}
	f.app.templateMetadata = reader
	resume := sync.OnceFunc(func() { close(reader.release) })
	var reads sync.WaitGroup
	defer func() { resume(); reads.Wait() }()
	ctx := t.Context()
	reads.Go(func() { _, _ = f.app.lookupCachedTemplate(ctx, "base", "") })
	reads.Go(func() { _, _, _ = f.app.visibleTemplates(ctx, false) })
	for range 2 {
		select {
		case <-reader.started:
		case <-time.After(5 * time.Second):
			t.Fatal("metadata reads did not capture the empty namespace")
		}
	}

	rec := templatebuild.BuildRecord{BuildID: "build-1", Spec: templatebuild.BuildSpec{TemplateID: "base", Alias: "reserved"}, CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := f.app.policy.db.ReserveTemplate(ctx, rec); err != nil {
		t.Fatal(err)
	}
	f.request(f.public, "POST", "/sandboxes", `{"templateID":"base"}`, nil, 409)
	resume()
	reads.Wait()
	if err := f.app.policy.Close(); err != nil {
		t.Fatal(err)
	}
	f.request(f.public, "GET", "/v2/templates", "", nil, 503)
	f.request(f.public, "POST", "/sandboxes", `{"templateID":"base"}`, nil, 503)
}

type pausedTemplateReads struct {
	templatebuild.MetadataReader
	afterLookup, afterList func()
}

func (r pausedTemplateReads) LookupTemplate(ctx context.Context, name string) (templatebuild.BuildRecord, error) {
	rec, err := r.MetadataReader.LookupTemplate(ctx, name)
	r.afterLookup()
	return rec, err
}

func (r pausedTemplateReads) ListManagedTemplates(ctx context.Context) ([]templatebuild.BuildRecord, error) {
	list, err := r.MetadataReader.ListManagedTemplates(ctx)
	r.afterList()
	return list, err
}

// Pause only after the DB read has finished, without holding any database lock.
func pauseTemplateRead(t *testing.T) (hold, await, resume func()) {
	started, released := make(chan struct{}), make(chan struct{})
	hold = func() {
		close(started)
		<-released
	}
	await = func() {
		t.Helper()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("template metadata read did not finish")
		}
	}
	return hold, await, sync.OnceFunc(func() { close(released) })
}

func TestOnlineTemplateLookupRacesCacheRefresh(t *testing.T) {
	for _, change := range []string{"building snapshot", "deletion", "replacement"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			builder := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 0)
			peer := readOnlyTemplatePeer(t, builder)
			db := builder.app.policy.db
			now := time.Unix(100, 0)
			rec := templatebuild.BuildRecord{
				BuildID: "build-original", Spec: templatebuild.BuildSpec{TemplateID: "runtime", Alias: "py"},
				CreatedAt: now, UpdatedAt: now,
			}
			if err := db.ReserveTemplate(ctx, rec); err != nil {
				t.Fatal(err)
			}
			if _, err := peer.app.listManagedTemplates(ctx); err != nil {
				t.Fatal(err)
			}
			peer.app.cacheTemplates = true
			holdLookup, awaitLookup, resumeLookup := pauseTemplateRead(t)
			holdList, awaitList, resumeList := pauseTemplateRead(t)
			peer.app.templateMetadata = pausedTemplateReads{db, holdLookup, holdList}
			var reads sync.WaitGroup
			defer func() {
				resumeList()
				resumeLookup()
				reads.Wait()
			}()
			var listErr error
			listDone := make(chan struct{})
			refresh := func() {
				reads.Go(func() {
					_, listErr = peer.app.listManagedTemplates(ctx)
					close(listDone)
				})
				awaitList()
			}
			if change == "building snapshot" {
				refresh()
			}
			// The same timestamp still represents a forward status transition.
			rec.Status, rec.ManifestSHA256 = templatebuild.StatusReady, strings.Repeat("a", 64)
			if err := db.UpdateTemplateBuild(ctx, rec); err != nil {
				t.Fatal(err)
			}
			var got cachedTemplate
			var lookupErr error
			lookupDone := make(chan struct{})
			reads.Go(func() {
				got, lookupErr = peer.app.lookupCachedTemplate(ctx, "py", "")
				close(lookupDone)
			})
			awaitLookup()
			want := rec
			if change != "building snapshot" {
				previous, err := db.BeginTemplateDelete(ctx, "runtime")
				if err != nil {
					t.Fatal(err)
				}
				if err := db.CompleteTemplateDelete(ctx, previous); err != nil {
					t.Fatal(err)
				}
				if change == "replacement" {
					want.BuildID, want.ManifestSHA256 = "build-replacement", strings.Repeat("b", 64)
					want.UpdatedAt = now.Add(time.Second)
					if err := db.ReserveTemplate(ctx, want); err != nil {
						t.Fatal(err)
					}
					if err := db.UpdateTemplateBuild(ctx, want); err != nil {
						t.Fatal(err)
					}
				}
				refresh()
			}
			resumeList()
			<-listDone
			if listErr != nil {
				t.Fatal(listErr)
			}
			resumeLookup()
			<-lookupDone

			if change == "deletion" {
				if !errors.Is(lookupErr, templatebuild.ErrNotFound) {
					t.Fatalf("late lookup resurrected a deleted publication: %+v, %v", got, lookupErr)
				}
			} else if lookupErr != nil || got.status != templatebuild.StatusReady || got.buildID != want.BuildID || got.manifestSHA256 != want.ManifestSHA256 {
				t.Fatalf("lookup resolved %s/%s (%s), want ready %s/%s: %v", got.buildID, got.manifestSHA256, got.status, want.BuildID, want.ManifestSHA256, lookupErr)
			}
			peer.app.templateMetadata = stalledTemplateReader{}
			ctx, cancel := context.WithCancel(ctx)
			cancel()
			for _, name := range []string{"runtime", "py"} {
				id, manifest, buildID, err := peer.app.resolveTemplate(ctx, name)
				if change == "deletion" {
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("deleted name %q remained cached: %q/%q/%q, %v", name, id, manifest, buildID, err)
					}
				} else if err != nil || id != "runtime" || manifest != want.ManifestSHA256 || buildID != want.BuildID {
					t.Fatalf("cached resolution for %q: %q/%q/%q, %v", name, id, manifest, buildID, err)
				}
			}
		})
	}
}

func TestOnlineTemplateCreateInvalidatesRemotelyReplacedPublication(t *testing.T) {
	builder := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	build := builder.request(builder.public, "POST", "/v3/templates", `{"templateID":"runtime","alias":"py","image":"python"}`, nil, 202)
	_, status := awaitOnlineTemplate(t, builder, build, "ready")
	staleManifest := status["manifestSHA256"].(string)
	peer := readOnlyTemplatePeer(t, builder)
	if _, err := peer.app.listManagedTemplates(t.Context()); err != nil {
		t.Fatal(err)
	}
	peer.app.cacheTemplates = true

	builder.request(builder.public, "DELETE", "/v3/templates/runtime", "", nil, 204)
	next := builder.request(builder.public, "POST", "/v3/templates", `{"templateID":"runtime","alias":"next-py","image":"python","cpuCount":2}`, nil, 202)
	_, status = awaitOnlineTemplate(t, builder, next, "ready")
	if status["manifestSHA256"] == staleManifest {
		t.Fatal("replacement did not change the node's publication")
	}

	// The peer observed the new node catalog, but still resolves the old alias
	// to the deleted publication. Placement must refuse that first create.
	peer.request(peer.public, "POST", "/v2/sandboxes", `{"templateID":"py"}`, nil, 503)
	peer.request(peer.public, "POST", "/v2/sandboxes", `{"templateID":"py"}`, nil, 404)
	create := func(name string) {
		t.Helper()
		got := peer.request(peer.public, "POST", "/v2/sandboxes", `{"templateID":"`+name+`"}`, nil, 201)
		path := "/sandboxes/" + got["sandboxID"].(string)
		info := peer.request(peer.public, "GET", path, "", nil, 200)
		if info["templateID"] != "runtime" || info["cpuCount"] != float64(2) {
			t.Fatalf("create through %q did not use the replacement: %v", name, info)
		}
		peer.request(peer.public, "DELETE", path, "", nil, 204)
	}
	create("runtime")

	// A second stale request can learn about the mismatch after the cache has
	// already been repopulated. The replacement must survive its invalidation.
	peer.app.invalidateManagedTemplate("runtime", staleManifest, build["buildID"].(string))
	peer.app.templateMetadata = stalledTemplateReader{}
	create("next-py")
}

func TestOnlineTemplateStalledMetadataAllowsStaticRequests(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	f.app.templateMetadata = stalledTemplateReader{}
	f.public.Timeout = time.Second
	f.request(f.public, "GET", "/v2/templates", "", nil, 200)
	if got := f.request(f.public, "GET", "/v3/templates/base", "", nil, 200); got["managed"] != false || got["readyNodes"] != float64(1) {
		t.Fatalf("missing static detail during metadata outage: %v", got)
	}
	f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"base"}`, nil, 201)
}

func requireOnlyStaticTemplate(t *testing.T, f *controllerHTTPFixture) {
	t.Helper()
	for _, route := range []string{"/v2/templates", "/v3/templates"} {
		resp, raw := doE2BReq(t, f.server, f.key, "GET", route, "")
		var list []templateCatalogEntry
		if resp.StatusCode != 200 || json.Unmarshal(raw, &list) != nil || len(list) != 1 || list[0].TemplateID != "base" {
			t.Fatalf("%s: expected only the static template: %d %s", route, resp.StatusCode, raw)
		}
	}
}

func TestOnlineTemplateInstalledButUnpublished(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	n := f.app.router.nodes()[0]
	gate := &installedTemplateGate{Service: n.service, TemplateSyncService: n.service.(nodeagent.TemplateSyncService), installed: make(chan struct{}), release: make(chan struct{})}
	n.service = gate
	resume := sync.OnceFunc(func() { close(gate.release) })
	defer resume()
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"runtime","alias":"py","image":"python"}`, nil, 202)
	select {
	case <-gate.installed:
	case <-time.After(5 * time.Second):
		t.Fatal("node never installed template")
	}
	if _, recorded, err := f.app.router.refreshNode(t.Context(), n, f.app.cfg.ClusterID, false); err != nil || !recorded {
		t.Fatalf("node catalog not observed: %v", err)
	}
	statusPath, publishing := awaitOnlineTemplate(t, f, build, "building")
	if len(publishing["manifestSHA256"].(string)) != 64 || len(publishing["bundleSHA256"].(string)) != 64 || publishing["bundleBytes"].(float64) <= 0 || publishing["finishedAt"] != nil {
		t.Fatalf("published identity missing during install: %v", publishing)
	}
	peer := readOnlyTemplatePeer(t, f)
	status := peer.request(peer.public, "GET", statusPath, "", nil, 200)
	if status["buildID"] != build["buildID"] || status["status"] != "building" || status["manifestSHA256"] != publishing["manifestSHA256"] {
		t.Fatalf("read-only replica lost persisted build status: %v", status)
	}
	// This replica saw the installation but has never read the reservation.
	cold := readOnlyTemplatePeer(t, f)
	cold.app.templateMetadata = stalledTemplateReader{}
	cold.public.Timeout = time.Second
	cold.request(cold.public, "POST", "/v2/sandboxes", `{"templateID":"runtime"}`, nil, 503)
	requireOnlyStaticTemplate(t, cold)

	t.Run("older-agent-omits-managed", func(t *testing.T) {
		peer := readOnlyTemplatePeer(t, f)
		peer.app.templateMetadata = stalledTemplateReader{}
		router := peer.app.router
		router.mu.Lock()
		catalog := n.info.TemplateCatalog
		n.info.TemplateCatalog = slices.Clone(catalog)
		for i := range n.info.TemplateCatalog {
			n.info.TemplateCatalog[i].Managed = nil
		}
		router.mu.Unlock()
		defer func() {
			router.mu.Lock()
			n.info.TemplateCatalog = catalog
			router.mu.Unlock()
		}()

		if tpl, ok := router.nodeTemplate(n, "runtime"); !ok || matchesPublication(tpl, "") {
			t.Fatal("expected an installed template without proof of static ownership")
		}
		peer.request(peer.public, "GET", "/v2/templates", "", nil, 503)
		peer.request(peer.public, "GET", "/templates/aliases/runtime", "", nil, 503)
		peer.request(peer.public, "POST", "/v2/sandboxes", `{"templateID":"runtime"}`, nil, 503)
	})

	requireTemplateHidden(t, f, "template is not ready")
	requireTemplateHidden(t, peer, "template is not ready")
	if got := peer.request(peer.public, "DELETE", "/templates/runtime", "", nil, 501); got["message"] != templatebuild.ErrDisabled.Error() {
		t.Fatalf("managed template mistaken for a static one: %v", got)
	}
	// A subsequent invalid Info is not a generation conflict. The earlier
	// matching catalog must not make that unvalidated response successful.
	resume()
	_, failed := awaitOnlineTemplate(t, f, build, "error")
	if failed["syncErrors"].(map[string]any)["node-a"] != "template_catalog_unavailable" || failed["manifestSHA256"] != publishing["manifestSHA256"] {
		t.Fatalf("lost failure or artifact identity: %v", failed)
	}
	requireTemplateHidden(t, f, "template is not ready")
	requireTemplateHidden(t, peer, "template is not ready")
	previous, err := f.app.policy.db.BeginTemplateDelete(t.Context(), "runtime")
	if err != nil {
		t.Fatal(err)
	}
	requireTemplateHidden(t, f, "template deletion in progress")
	requireTemplateHidden(t, peer, "template deletion in progress")
	if err := f.app.policy.db.AbortTemplateDelete(t.Context(), previous); err != nil {
		t.Fatal(err)
	}
	f.request(f.public, "DELETE", "/v3/templates/runtime", "", nil, 204)
	if known, _ := f.app.router.templateStatus("runtime"); known {
		t.Fatal("deleting a failed build left the installed template behind")
	}
}

type generationAttempts struct {
	mu      sync.Mutex
	nodeIDs []string
}

type generationCreateService struct {
	nodeagent.Service
	attempts *generationAttempts
	nodeID   string
	want     string
}

func (s generationCreateService) Create(ctx context.Context, req nodeagent.CreateRequest) (core.Instance, error) {
	s.attempts.mu.Lock()
	first := len(s.attempts.nodeIDs) == 0
	s.attempts.nodeIDs = append(s.attempts.nodeIDs, s.nodeID)
	s.attempts.mu.Unlock()
	if req.TemplateManifestSHA256 != s.want {
		return core.Instance{}, errors.New("wrong generation pin")
	}
	if first {
		return core.Instance{}, &nodeagent.Error{Code: "template_manifest_mismatch", Cleaned: true}
	}
	return s.Service.Create(ctx, req)
}

func TestOnlineTemplateReadOnlyReplicaAndGenerationRetry(t *testing.T) {
	for _, count := range []int{1, 2} {
		f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, count)
		build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"runtime","alias":"py","image":"python"}`, nil, 202)
		_, status := awaitOnlineTemplate(t, f, build, "ready")
		peer := readOnlyTemplatePeer(t, f)
		if got := peer.request(peer.public, "GET", "/templates/aliases/py", "", nil, 200); got["templateID"] != "runtime" || got["readyNodes"] != float64(count) {
			t.Fatalf("published alias unavailable on replica: %v", got)
		}
		for _, id := range []string{"base", "py"} {
			got := peer.request(peer.public, "POST", "/sandboxes", `{"templateID":"`+id+`"}`, nil, 201)
			peer.request(peer.public, "DELETE", "/sandboxes/"+got["sandboxID"].(string), "", nil, 204)
		}
		if count == 1 {
			// A different generation appeared on the node after a static
			// catalog observation. The unpinned command would have succeeded.
			n := peer.app.router.nodes()[0]
			peer.app.router.mu.Lock()
			n.info.TemplateCatalog = slices.Clone(n.info.TemplateCatalog)
			n.info.TemplateCatalog[0].ManifestSHA256 = strings.Repeat("c", 64)
			peer.app.router.mu.Unlock()
			peer.request(peer.public, "POST", "/sandboxes", `{"templateID":"base"}`, nil, 409)
		}
		var attempts generationAttempts
		var owners []string
		for _, n := range peer.app.router.nodes() {
			owners = append(owners, n.config.ID)
			n.service = generationCreateService{Service: n.service, attempts: &attempts, nodeID: n.config.ID, want: status["manifestSHA256"].(string)}
		}
		want := 409
		if count == 2 {
			want = 201
		}
		peer.request(peer.public, "POST", "/v2/sandboxes", `{"templateID":"py"}`, nil, want)
		attempts.mu.Lock()
		got := slices.Clone(attempts.nodeIDs)
		attempts.mu.Unlock()
		slices.Sort(got)
		slices.Sort(owners)
		if len(got) != count || !slices.Equal(got, owners) {
			t.Fatalf("generation refusal: attempted %v, want each owner once: %v", got, owners)
		}
	}
}

func TestOnlineTemplateReadOnlyMetadataPromotion(t *testing.T) {
	for _, via := range []string{"static", "startup", "lookup", "alias", "list", "delete"} {
		t.Run(via, func(t *testing.T) {
			f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 1)
			f.request(f.public, "GET", "/v2/templates", "", nil, 200)
			if via != "static" {
				rec := templatebuild.BuildRecord{BuildID: "build-1", Spec: templatebuild.BuildSpec{TemplateID: "test", Alias: "reserved"}, CreatedAt: time.Now(), UpdatedAt: time.Now()}
				if err := f.app.policy.db.ReserveTemplate(t.Context(), rec); err != nil {
					t.Fatal(err)
				}
				switch via {
				case "startup":
					restartIntentController(t, f, f.app.cfg)
				case "lookup":
					f.create(409)
				case "alias":
					f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"reserved"}`, nil, 409)
				case "list":
					f.request(f.public, "GET", "/templates/aliases/test", "", nil, 404)
				case "delete":
					got := f.request(f.public, "DELETE", "/templates/test", "", nil, 501)
					if got["message"] != templatebuild.ErrDisabled.Error() {
						t.Fatalf("managed reservation mistaken for static: %v", got)
					}
				}
			}
			if err := f.app.policy.Close(); err != nil {
				t.Fatal(err)
			}
			if via == "static" {
				f.request(f.public, "GET", "/v2/templates", "", nil, 200)
				f.request(f.public, "GET", "/templates/aliases/test", "", nil, 200)
				f.request(f.public, "DELETE", "/templates/test", "", nil, 501)
				f.request(f.public, "POST", "/sandboxes", `{"templateID":"test","envVars":{"PRIVATE":"retained"}}`, nil, 201)
				return
			}
			f.request(f.public, "GET", "/v2/templates", "", nil, 503)
			f.create(503)
		})
	}
}

func TestOnlineTemplateMetadataUnavailableFailsClosed(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"runtime","alias":"py","image":"python"}`, nil, 202)
	path, _ := awaitOnlineTemplate(t, f, build, "ready")
	peer := readOnlyTemplatePeer(t, f)
	if err := f.app.policy.Close(); err != nil {
		t.Fatal(err)
	}
	for _, replica := range []*controllerHTTPFixture{peer, f} {
		replica.request(replica.public, "GET", "/v1/templates", "", nil, 200)
		requireOnlyStaticTemplate(t, replica)
		replica.request(replica.public, "GET", "/templates/aliases/base", "", nil, 200)
		replica.request(replica.public, "GET", "/v3/templates/base", "", nil, 200)
		replica.request(replica.public, "GET", "/v3/templates/runtime", "", nil, 503)
		replica.request(replica.public, "POST", "/sandboxes", `{"templateID":"base"}`, nil, 201)
		for _, name := range []string{"runtime", "py"} {
			replica.request(replica.public, "POST", "/sandboxes", `{"templateID":"`+name+`"}`, nil, 503)
			replica.request(replica.public, "GET", "/templates/aliases/"+name, "", nil, 503)
		}
	}
	peer.request(peer.public, "DELETE", "/templates/runtime", "", nil, 503)
	// Static discovery above remains readable, not the unavailable build record.
	f.request(f.public, "GET", path, "", nil, 503)
	f.request(f.public, "POST", strings.TrimSuffix(path, "/status"), "", nil, 503)
	f.request(f.public, "DELETE", "/v3/templates/runtime", "", nil, 503)
}
