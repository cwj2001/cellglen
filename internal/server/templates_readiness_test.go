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

	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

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
		if resp.StatusCode != 200 || err != nil || len(cat.Templates) != 1 || cat.Templates[0].TemplateID != "base" {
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
			f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Backend: "fake"}, 1)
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

func TestOnlineTemplateInstalledButUnpublished(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Backend: "fake"}, 1)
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
	_, publishing := awaitOnlineTemplate(t, f, build, "building")
	if len(publishing["manifestSHA256"].(string)) != 64 || len(publishing["bundleSHA256"].(string)) != 64 || publishing["bundleBytes"].(float64) <= 0 || publishing["finishedAt"] != nil {
		t.Fatalf("published identity missing during install: %v", publishing)
	}
	requireTemplateHidden(t, f, "template is not ready")
	// A subsequent invalid Info is not a generation conflict. The earlier
	// matching catalog must not make that unvalidated response successful.
	resume()
	_, failed := awaitOnlineTemplate(t, f, build, "error")
	if failed["syncErrors"].(map[string]any)["node-a"] != "template_catalog_unavailable" || failed["manifestSHA256"] != publishing["manifestSHA256"] {
		t.Fatalf("lost failure or artifact identity: %v", failed)
	}
	requireTemplateHidden(t, f, "template is not ready")
	previous, err := f.app.policy.db.BeginTemplateDelete(t.Context(), "runtime")
	if err != nil {
		t.Fatal(err)
	}
	requireTemplateHidden(t, f, "template deletion in progress")
	if err := f.app.policy.db.AbortTemplateDelete(t.Context(), previous); err != nil {
		t.Fatal(err)
	}
	f.request(f.public, "DELETE", "/v3/templates/runtime", "", nil, 204)
	if known, _ := f.app.router.templateStatus("runtime"); known {
		t.Fatal("deleting a failed build left the installed template behind")
	}
}

func TestOnlineTemplateMetadataUnavailableFailsClosed(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Backend: "fake"}, 1)
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"runtime","alias":"py","image":"python"}`, nil, 202)
	path, _ := awaitOnlineTemplate(t, f, build, "ready")
	if err := f.app.policy.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"runtime", "py", "base"} {
		f.request(f.public, "POST", "/sandboxes", `{"templateID":"`+name+`"}`, nil, 503)
		f.request(f.public, "GET", "/templates/aliases/"+name, "", nil, 503)
	}
	for _, route := range []string{"/v1/templates", "/v2/templates", "/v3/templates", path} {
		f.request(f.public, "GET", route, "", nil, 503)
	}
	f.request(f.public, "POST", strings.TrimSuffix(path, "/status"), "", nil, 503)
	f.request(f.public, "DELETE", "/v3/templates/runtime", "", nil, 503)
}
