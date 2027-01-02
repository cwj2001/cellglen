package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/cwj2001/cellglen/internal/guestproxy"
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
