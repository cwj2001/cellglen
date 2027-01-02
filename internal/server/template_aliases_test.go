package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func TestUserTemplateAliasesAndSpawnScope(t *testing.T) {
	s, node := newSpawnFixture(t)
	s.cfg.TemplateAliases = map[string]string{"base": "test"}
	admin := func(method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		return spawnRequest(t, s, method, path, body, status, "X-API-KEY", spawnTestAPIKey, "Content-Type", "application/json")
	}
	const body = `{"templateID":"base"}`
	for _, path := range []string{"/sandboxes", "/v2/sandboxes"} {
		id, _ := spawnResponse(t, admin("POST", path, body, 201))
		if node.instances[id].TemplateID != "test" {
			t.Fatal("alias not resolved on create")
		}
	}
	w := admin("POST", batchTestPath, `{"items":[{"op":"create","templateID":"base"}]}`, 200)
	var batch batchResponse
	if json.Unmarshal(w.Body.Bytes(), &batch) != nil || len(batch.Results) != 1 || batch.Results[0].TemplateID != "test" || batch.Results[0].Status != 201 {
		t.Fatal("batch failed to resolve alias")
	}
	var alias struct{ TemplateID string }
	if json.Unmarshal(admin("GET", "/templates/aliases/base", "", 200).Body.Bytes(), &alias) != nil || alias.TemplateID != "test" {
		t.Fatal("discovery disagrees with admission")
	}
	if id, _, _, err := s.resolveTemplate(t.Context(), "base"); err != nil || id != "base" {
		t.Fatal("pinned template ID was reinterpreted")
	}
	root := spawnAdminCreate(t, s, `{}`)
	for _, tc := range []struct {
		allowed string
		status  int
	}{{`"base"`, 403}, {`"test"`, 403}, {`"base","test"`, 201}} {
		token := spawnMint(t, s, root, fmt.Sprintf(`{"depth":1,"maxChildren":1,"allowedTemplates":[%s]}`, tc.allowed))
		spawnRequest(t, s, "POST", "/v2/sandboxes", body, tc.status, spawnTokenHeader, token)
	}
}

func TestUserTemplateAliasPrecedence(t *testing.T) {
	const sdk = "code-interpreter-v1"
	s, _ := newSpawnFixture(t)
	check := func(name, want string) {
		t.Helper()
		id, _, _, err := s.resolveUserTemplateAlias(t.Context(), name)
		if err != nil || id != want {
			t.Fatalf("resolve %q: %q, %v; want %q", name, id, err, want)
		}
	}
	check(sdk, sdk)
	s.cfg.TemplateAliases = map[string]string{"test": "other"}
	check("test", "test") // installed static name wins
	managed := templatebuild.BuildRecord{Status: templatebuild.StatusReady, Spec: templatebuild.BuildSpec{TemplateID: "code-interpreter", Alias: "ci"}}
	s.templateMetadata = templateCacheTestMetadata{records: []templatebuild.BuildRecord{managed}}
	check(sdk, "code-interpreter")
	s.cfg.TemplateAliases = map[string]string{sdk: "test"}
	check(sdk, "test")
	managed.Spec.Alias = sdk
	s.templateMetadata = templateCacheTestMetadata{records: []templatebuild.BuildRecord{managed}}
	check(sdk, "code-interpreter")
	managed.Status = templatebuild.StatusBuilding
	s.templateMetadata = templateCacheTestMetadata{records: []templatebuild.BuildRecord{managed}}
	if _, _, _, err := s.resolveUserTemplateAlias(t.Context(), sdk); !errors.Is(err, templatebuild.ErrNotReady) {
		t.Fatal("unfinished reservation did not mask alias")
	}
	s.templateMetadata = templateCacheTestMetadata{lookup: func(context.Context, string) (templatebuild.BuildRecord, error) {
		return templatebuild.BuildRecord{}, errors.New("metadata unavailable")
	}}
	spawnRequest(t, s, "POST", "/sandboxes", `{"templateID":"code-interpreter-v1"}`, 503, "X-API-KEY", spawnTestAPIKey)
	spawnRequest(t, s, "GET", "/templates/aliases/"+sdk, "", 503, "X-API-KEY", spawnTestAPIKey)
}

func TestUserTemplateAliasRequiresCompleteCatalog(t *testing.T) {
	s, _ := newSpawnFixture(t)
	s.cfg.TemplateAliases = map[string]string{"base": "test"}
	d := s.router
	known := d.nodes()[0]
	unknown := &executionNode{
		config:     core.NodeConfig{ID: "registered"},
		info:       nodeagent.NodeInfo{RouteTag: "registered-route"},
		service:    &capacityTestService{err: errors.New("not yet observed")},
		draining:   true,
		registered: true,
	}
	if err := d.install(unknown); err != nil {
		t.Fatal(err)
	}
	admin := func(method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		return spawnRequest(t, s, method, path, body, status, "X-API-KEY", spawnTestAPIKey, "Content-Type", "application/json")
	}
	admin("POST", "/sandboxes", `{"templateID":"base"}`, 503)
	admin("GET", "/templates/aliases/base", "", 503)
	w := admin("POST", batchTestPath, `{"items":[{"op":"create","templateID":"base"}]}`, 200)
	var batch batchResponse
	if json.Unmarshal(w.Body.Bytes(), &batch) != nil || len(batch.Results) != 1 || batch.Results[0].Status != 503 {
		t.Fatalf("batch substituted on incomplete observations: %s", w.Body)
	}

	// A known exact static template, as well as pinned resolution, is not gated.
	s.cfg.TemplateAliases = map[string]string{"test": "other"}
	admin("POST", "/sandboxes", `{"templateID":"test"}`, 201)
	admin("GET", "/templates/aliases/test", "", 200)
	s.cfg.TemplateAliases = map[string]string{"base": "test"}
	if id, _, _, err := s.resolveTemplate(t.Context(), "base"); err != nil || id != "base" {
		t.Fatalf("pinned ID changed to %q: %v", id, err)
	}

	const sdk = "code-interpreter-v1"
	managed := templatebuild.BuildRecord{
		BuildID: "build", Status: templatebuild.StatusReady, ManifestSHA256: strings.Repeat("a", 64),
		Spec: templatebuild.BuildSpec{TemplateID: "code-interpreter", Alias: sdk, CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
	}
	s.templateMetadata = templateCacheTestMetadata{records: []templatebuild.BuildRecord{managed}}
	if id, _, build, err := s.resolveUserTemplateAlias(t.Context(), sdk); err != nil || id != managed.Spec.TemplateID || build != managed.BuildID {
		t.Fatalf("exact managed template did not win: id=%q build=%q err=%v", id, build, err)
	}
	managed.Spec.Alias = "ci"
	s.templateMetadata = templateCacheTestMetadata{records: []templatebuild.BuildRecord{managed}}
	admin("GET", "/templates/aliases/"+sdk, "", 503)

	// An installed managed entry is not a static reservation without metadata.
	d.mu.Lock()
	profile := imagespec.Profile{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256}
	known.info.TemplateCatalog = []nodeagent.TemplateInfo{
		{TemplateID: "base", Managed: new(true), Profile: profile, ManifestSHA256: strings.Repeat("b", 64), Ready: true},
		{TemplateID: "test", Managed: new(false), Profile: profile, Ready: true},
	}
	d.mu.Unlock()
	admin("GET", "/templates/aliases/base", "", 503)

	// A degraded static entry owns the exact name, even if another node is
	// unobserved. Discovery keeps it unavailable rather than finding the alias.
	d.mu.Lock()
	known.info.TemplateCatalog[0] = nodeagent.TemplateInfo{TemplateID: "base", Managed: new(false), Profile: profile, LoadError: nodeagent.TemplateArtifactsInvalid}
	d.mu.Unlock()
	admin("GET", "/templates/aliases/base", "", 404)

	d.mu.Lock()
	known.info.TemplateCatalog = nil
	unknown.capabilityObserved = true
	d.mu.Unlock()
	w = admin("POST", "/sandboxes", `{"templateID":"base"}`, 201)
	var created struct{ TemplateID string }
	if json.Unmarshal(w.Body.Bytes(), &created) != nil || created.TemplateID != "test" {
		t.Fatalf("complete catalog did not permit fallback: %s", w.Body)
	}
	admin("GET", "/templates/aliases/base", "", 200)
	admin("GET", "/templates/aliases/"+sdk, "", 200)
}

func TestControllerTemplateAliasesReload(t *testing.T) {
	cfg := registryControllerConfig(t, newControllerCA(t))
	cfg.TemplateAliases = map[string]string{"base": "boot"}
	path := filepath.Join(t.TempDir(), "controller.json")
	writeReloadConfig(t, path, cfg)
	if _, err := NewServerHotReloader(path, &cfg); err != nil {
		t.Fatal(err)
	}
	s, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	check := func(want string) {
		t.Helper()
		if got, _, _, err := s.resolveUserTemplateAlias(t.Context(), "base"); err != nil || got != want {
			t.Fatalf("base resolved to %q, %v; want %q", got, err, want)
		}
	}
	cfg.TemplateAliases["base"] = "updated"
	check("boot")
	writeReloadConfig(t, path, cfg)
	if err := s.ReloadCredentials(); err != nil {
		t.Fatal(err)
	}
	check("boot")
	boot := s.liveConfig()
	if err := s.ReloadLocalConfig(); err != nil {
		t.Fatal(err)
	}
	check("updated")
	if got := boot.TemplateAliases["base"]; got != "boot" {
		t.Fatalf("reload modified previous generation: %q", got)
	}

	publish := func(seconds int) {
		t.Helper()
		if _, _, err := s.commitPolicy(t.Context(), controlstreams.PolicyBundle{
			SchemaVersion: 1,
			ClusterID:     cfg.ClusterID,
			Scope:         controlstreams.PolicyScope{Kind: controlstreams.ScopeCluster},
			Governance:    &controlstreams.GovernancePolicy{DefaultTimeoutSeconds: &seconds},
		}); err != nil {
			t.Fatal(err)
		}
	}
	publish(15)
	check("updated")

	// An invalid reload may not replace the last good map; omitting the field
	// in a valid subsequent reload removes the aliases completely.
	cfg.TemplateAliases = nil
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, aliases := range []string{
		`"templateAliases":{"base":"bad","b\u0061se":"overwrite"}`,
		`"templateAliases":null,"templateAlias\u0065s":{"base":"overwrite"}`,
	} {
		bad := []byte("{" + aliases + "," + string(raw[1:]))
		if err := os.WriteFile(path, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if s.ReloadLocalConfig() == nil {
			t.Fatal("reload accepted duplicate aliases")
		}
		check("updated")
	}
	writeReloadConfig(t, path, cfg)
	if err := s.ReloadLocalConfig(); err != nil {
		t.Fatal(err)
	}
	publish(20)
	check("base")

	cfg.TemplateAliases = map[string]string{"base": "owned"}
	if err := s.reloadLocalPolicy(t.Context(), &cfg, true); err != nil {
		t.Fatal(err)
	}
	cfg.TemplateAliases["base"] = "caller-mutated"
	check("owned")
}

func TestE2BConnectResumeAndCredentialScope(t *testing.T) {
	f, _ := autoPauseHTTPFixture(t, false)
	created := f.request(f.public, "POST", "/sandboxes", `{}`, nil, 201)
	id, token := created["sandboxID"].(string), created["envdAccessToken"].(string)
	path := "/sandboxes/" + id
	check := func(result map[string]any, authorized bool) {
		t.Helper()
		if authorized {
			if result["envdAccessToken"] != token || result["trafficAccessToken"] != guestproxy.DeriveTrafficAccessToken(token, id) {
				t.Fatal("missing or inconsistent descriptor credentials")
			}
		} else {
			for _, key := range []string{"envdAccessToken", "trafficAccessToken"} {
				if _, exposed := result[key]; exposed {
					t.Fatalf("unexpected %s in non-credential response", key)
				}
			}
		}
	}
	check(created, true)
	check(f.request(f.public, "POST", path+"/connect", `{}`, nil, 200), true)
	for _, body := range []string{`{"operationID":null}`, `{"operationID":"a","timeout":30}`, `{"operationID":"a","operationID":"b"}`, `{"pausedRetentionSeconds":60}`, `{"requireHealthyGuest":true}`} {
		check(f.request(f.public, "POST", path+"/resume", body, nil, 400), false)
	}
	for i, body := range []string{`{"operationID":"explicit"}`, `{}`, `{"timeout":300}`} {
		check(f.request(f.public, "POST", "/v1"+path+"/suspend", fmt.Sprintf(`{"level":"resident","operationID":"pause-%d"}`, i), nil, 200), false)
		check(f.request(f.public, "GET", path, "", nil, 200), false)
		rows := suspensionList(t, f, "")
		if len(rows) != 1 {
			t.Fatalf("expected one suspended sandbox, got %d", len(rows))
		}
		check(rows[0], false)
		status := 201
		if i == 0 {
			status = 200
		}
		check(f.request(f.public, "POST", path+"/resume", body, nil, status), true)
	}
}
