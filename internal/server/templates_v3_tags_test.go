package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func TestOnlineTemplateTagsMatchManifestGenerationAndStayV3Only(t *testing.T) {
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Backend: "firecracker", Builder: templatebuild.FakeBuilder{}}, 1)
	assertTags := func(row map[string]any) {
		t.Helper()
		if tags, ok := row["tags"].([]any); !ok || !slices.Equal(tags, []any{"release-2", "stable"}) {
			t.Fatalf("missing persisted tags: %+v", row)
		}
	}
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"tagged","alias":"runtime","image":"alpine","tags":["release-2","stable"]}`, nil, 202)
	assertTags(build)
	statusPath, status := awaitOnlineTemplate(t, f, build, "ready")
	assertTags(status)
	triggerPath := strings.TrimSuffix(statusPath, "/status")
	for _, body := range []string{`{"tags":["different"]}`, ""} {
		ack := f.request(f.public, "POST", triggerPath, body, nil, 202)
		assertTags(ack)
		if ack["buildID"] != build["buildID"] || ack["status"] != "ready" {
			t.Fatalf("trigger did not acknowledge the existing ready build: %+v", ack)
		}
	}

	list := func(path string) map[string]map[string]any {
		t.Helper()
		resp, raw := doE2BReq(t, f.server, f.key, http.MethodGet, path, "")
		var rows []map[string]any
		if err := json.Unmarshal(raw, &rows); resp.StatusCode != 200 || err != nil {
			t.Fatalf("list %s: HTTP %d, response %s, decode error %v", path, resp.StatusCode, raw, err)
		}
		out := make(map[string]map[string]any, len(rows))
		for _, row := range rows {
			id, ok := row["templateID"].(string)
			if !ok || out[id] != nil {
				t.Fatalf("invalid or duplicate template row: %+v", row)
			}
			out[id] = row
		}
		return out
	}
	v3 := list("/v3/templates")
	assertTags(v3["tagged"])
	if v3["tagged"]["buildID"] != build["buildID"] || v3["tagged"]["readyNodes"] != float64(1) {
		t.Fatalf("matching generation is not advertised as ready: %+v", v3["tagged"])
	}
	if _, exists := v3["base"]["tags"]; exists || v3["base"] == nil {
		t.Fatalf("unexpected tags on static template: %+v", v3["base"])
	}
	v2 := list("/v2/templates")["tagged"]
	if _, exists := v2["tags"]; exists || v2["buildID"] != build["buildID"] {
		t.Fatalf("v2 list changed shape: %+v", v2)
	}

	// The node now reports a different manifest for the same ID. Tags belong
	// to the persisted build generation, not the node's observation.
	router := f.app.router
	node := router.nodes()[0]
	router.mu.Lock()
	catalog := slices.Clone(node.info.TemplateCatalog)
	for i := range catalog {
		if catalog[i].TemplateID == "tagged" {
			catalog[i].ManifestSHA256 = strings.Repeat("f", 64)
		}
	}
	node.info.TemplateCatalog = catalog
	router.mu.Unlock()

	fallback := list("/v3/templates")["tagged"]
	assertTags(fallback)
	if fallback["readyNodes"] != float64(0) || fallback["buildID"] != build["buildID"] {
		t.Fatalf("stale manifest inherited the persisted build's tags or readiness: %+v", fallback)
	}
}
