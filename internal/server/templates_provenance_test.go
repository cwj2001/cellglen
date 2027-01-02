package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func TestTemplateProvenance(t *testing.T) {
	const recipe = "FROM alpine\nRUN echo built\n"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(recipe)))
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}, 1)
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"app","alias":"tools","image":"alpine","dockerfile":"FROM alpine\nRUN echo built\n","buildArgs":{"FLAG":"private-argument"},"tags":["v1"],"startCmd":"start","readyCmd":"ready","withS3FS":true}`, nil, 202)
	path, status := awaitOnlineTemplate(t, f, build, "ready")
	if err := f.app.policy.db.UpsertTemplateAlias(t.Context(), "extra", "app"); err != nil {
		t.Fatal(err)
	}
	peer := readOnlyTemplatePeer(t, f)
	for _, client := range []*controllerHTTPFixture{f, peer} {
		for _, route := range []string{"/v3/templates/app", "/v3/templates/tools", "/v3/templates/extra", strings.TrimSuffix(path, "/status")} {
			got := client.request(client.public, "GET", route, "", nil, 200)
			if got["templateID"] != "app" || got["buildID"] != build["buildID"] || got["managed"] != true || got["status"] != "ready" ||
				got["manifestSHA256"] != status["manifestSHA256"] || got["readyNodes"] != float64(1) || got["baseImage"] != "alpine" ||
				got["dockerfile"] != recipe || got["dockerfileSHA256"] != digest || got["hasDockerfile"] != true || got["hasBuildArgs"] != true ||
				got["startCmd"] != "start" || got["readyCmd"] != "ready" || got["withS3FS"] != true ||
				!slices.Equal(got["aliases"].([]any), []any{"extra", "tools"}) || !slices.Equal(got["tags"].([]any), []any{"v1"}) {
				t.Fatalf("%s returned wrong provenance: %v", route, got)
			}
			if _, ok := got["buildArgs"]; ok || strings.Contains(fmt.Sprint(got), "private-argument") {
				t.Fatalf("%s exposed build arguments", route)
			}
		}
		client.request(client.public, "GET", "/v3/templates/app/builds/other", "", nil, 404)
		client.request(client.public, "GET", "/v3/templates/missing", "", nil, 404)
		static := client.request(client.public, "GET", "/v3/templates/base", "", nil, 200)
		if static["managed"] != false || static["templateID"] != "base" || static["readyNodes"] != float64(1) {
			t.Fatalf("static fallback: %v", static)
		}
	}
	for _, route := range []string{"/v1/templates", "/v2/templates", "/v3/templates"} {
		resp, raw := doE2BReq(t, peer.server, peer.key, "GET", route, "")
		if resp.StatusCode != 200 || bytes.Contains(raw, []byte(`"dockerfile"`)) || bytes.Contains(raw, []byte(`"buildArgs"`)) || bytes.Contains(raw, []byte("private-argument")) {
			t.Fatalf("%s: invalid or sensitive list response", route)
		}
		var catalog struct{ Templates []map[string]any }
		var target any = &catalog.Templates
		if route == "/v1/templates" {
			target = &catalog
		}
		if err := json.Unmarshal(raw, target); err != nil {
			t.Fatal(err)
		}
		if len(catalog.Templates) != 2 || catalog.Templates[0]["templateID"] != "app" {
			t.Fatalf("%s missing managed template: %s", route, raw)
		}
		row := catalog.Templates[0]
		if route == "/v2/templates" {
			for _, key := range []string{"managed", "baseImage", "preset", "dockerfileSHA256", "hasDockerfile", "hasBuildArgs"} {
				if _, ok := row[key]; ok {
					t.Errorf("v2 list gained %s", key)
				}
			}
		} else if row["baseImage"] != "alpine" || row["dockerfileSHA256"] != digest || row["hasDockerfile"] != true || row["hasBuildArgs"] != true {
			t.Fatalf("%s summary: %v", route, row)
		}
	}

	// Neither a stale generation of the same ID nor a matching digest under
	// a different ID may contribute readiness to this build.
	router := peer.app.router
	n := router.nodes()[0]
	router.mu.Lock()
	n.info.TemplateCatalog = slices.Clone(n.info.TemplateCatalog)
	for i := range n.info.TemplateCatalog {
		entry := &n.info.TemplateCatalog[i]
		if entry.TemplateID == "app" {
			entry.ManifestSHA256 = strings.Repeat("c", 64)
		} else {
			entry.ManifestSHA256 = status["manifestSHA256"].(string)
		}
	}
	router.mu.Unlock()
	got := peer.request(peer.public, "GET", "/v3/templates/tools", "", nil, 200)
	if got["readyNodes"] != float64(0) || got["manifestSHA256"] != status["manifestSHA256"] {
		t.Fatalf("joined the wrong publication: %v", got)
	}
}
