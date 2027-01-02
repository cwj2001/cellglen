package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/templatebuild"
)

type diagnosticBuilder struct {
	logged chan struct{}
	finish chan struct{}
}

func (b diagnosticBuilder) Build(ctx context.Context, req templatebuild.BuildRequest, logf func(string)) (templatebuild.BuildArtifact, error) {
	value := req.Spec.BuildArgs["ACCESS_TOKEN"]
	if value == "" {
		close(b.logged)
		return templatebuild.BuildArtifact{}, errors.New("missing execution input")
	}
	logf("preparing with " + value)
	close(b.logged)
	select {
	case <-ctx.Done():
		return templatebuild.BuildArtifact{}, ctx.Err()
	case <-b.finish:
		return templatebuild.BuildArtifact{}, errors.New("command failed with " + value)
	}
}

func TestTemplateStatusRedactsBuildArguments(t *testing.T) {
	builder := diagnosticBuilder{logged: make(chan struct{}), finish: make(chan struct{})}
	f := newOnlineTemplateController(t, &templatebuild.Config{Enabled: true, Builder: builder}, 0)
	const value = "diagnostic-canary"
	build := f.request(f.public, "POST", "/v3/templates", `{"templateID":"app","image":"alpine","buildArgs":{"ACCESS_TOKEN":"`+value+`"}}`, nil, 202)
	path := "/v3/templates/app/builds/" + build["buildID"].(string) + "/status"
	select {
	case <-builder.logged:
	case <-time.After(5 * time.Second):
		t.Fatal("builder did not log")
	}
	check := func(peer *controllerHTTPFixture, phase string) {
		t.Helper()
		resp, raw := doE2BReq(t, peer.server, peer.key, "GET", path, "")
		if resp.StatusCode != 200 || bytes.Contains(raw, []byte(value)) || !bytes.Contains(raw, []byte(phase)) {
			t.Fatalf("unsafe or missing %s diagnostics, status %d", phase, resp.StatusCode)
		}
	}
	check(f, "preparing with")
	close(builder.finish)
	awaitOnlineTemplate(t, f, build, "error")
	check(f, "command failed with")
	check(readOnlyTemplatePeer(t, f), "command failed with")

	// A legacy metadata reader may still supply values alongside diagnostics.
	rec := templatebuild.BuildRecord{
		Spec:    templatebuild.BuildSpec{TemplateID: "app", BuildArgs: map[string]string{"ACCESS_TOKEN": value}},
		BuildID: build["buildID"].(string), Status: templatebuild.StatusError, Error: "legacy failure: " + value,
		Logs: []string{value}, LogTimes: []time.Time{time.Now()}, SyncErrors: map[string]string{"node": value},
	}
	peer := readOnlyTemplatePeer(t, f)
	peer.app.templateMetadata = templateCacheTestMetadata{records: []templatebuild.BuildRecord{rec}}
	check(peer, "legacy failure")
}

func TestTemplateStatusLegacyStoredLogs(t *testing.T) {
	cfg := &templatebuild.Config{Enabled: true, Builder: templatebuild.FakeBuilder{}}
	f := newOnlineTemplateController(t, cfg, 0)
	for _, tc := range []struct {
		id, status, suffix string
		hasArgs            bool
	}{
		{"legacy-live", "building", ".logs.live.json", true},
		{"legacy-final", "error", ".logs.json", true},
		{"legacy-fallback", "error", ".logs.live.json", true},
		{"plain-live", "building", ".logs.live.json", false},
		{"plain-final", "error", ".logs.json", false},
	} {
		t.Run(tc.id, func(t *testing.T) {
			// Model the post-migration record: the argument values are gone.
			rec := templatebuild.BuildRecord{
				Spec:    templatebuild.BuildSpec{TemplateID: tc.id, Alias: tc.id, HasBuildArgs: tc.hasArgs},
				BuildID: "attempt", Status: "building", CreatedAt: time.Now(), UpdatedAt: time.Now(),
			}
			if err := f.app.policy.db.ReserveTemplate(t.Context(), rec); err != nil {
				t.Fatal(err)
			}
			if tc.status != rec.Status {
				rec.Status = tc.status
				if err := f.app.policy.db.UpdateTemplateBuild(t.Context(), rec); err != nil {
					t.Fatal(err)
				}
			}
			dir := filepath.Join(cfg.Store.LocalDir, tc.id)
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			const line = "legacy-canary"
			wire := fmt.Sprintf(`{"schema":"cellglen.template.build-logs/1","templateID":%q,"buildID":"attempt","logOffset":7,"logs":[%q],"logTimes":["2026-01-01T00:00:00Z"]}`, tc.id, line)
			if err := os.WriteFile(filepath.Join(dir, rec.BuildID+tc.suffix), []byte(wire), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := f.app.templateBuilds.GetBuild(t.Context(), tc.id, rec.BuildID, 1)
			if err != nil {
				t.Fatal(err)
			}
			path := "/v3/templates/" + tc.id + "/builds/attempt/status?logsOffset=1"
			resp, raw := doE2BReq(t, f.server, f.key, "GET", path, "")
			var status struct {
				Logs       []string
				LogEntries []templateBuildLog
				LogsOffset int
			}
			if resp.StatusCode != 200 || json.Unmarshal(raw, &status) != nil {
				t.Fatalf("invalid status response: HTTP %d", resp.StatusCode)
			}
			if tc.hasArgs {
				if len(got.Logs) != 0 || len(got.LogTimes) != 0 || got.LogOffset != 0 || len(status.Logs) != 0 ||
					len(status.LogEntries) != 0 || status.LogsOffset != 0 || bytes.Contains(raw, []byte(line)) {
					t.Fatal("exposed legacy diagnostics after argument scrubbing")
				}
			} else if !slices.Equal(got.Logs, []string{line}) || len(got.LogTimes) != 1 || got.LogOffset != 7 ||
				!slices.Equal(status.Logs, got.Logs) || len(status.LogEntries) != 1 || status.LogEntries[0].Message != line || status.LogsOffset != 7 {
				t.Fatal("lost legacy logs for a build without arguments")
			}
		})
	}
}

func TestTemplateDetailPrefersReadyStaticGeneration(t *testing.T) {
	f := newOnlineTemplateController(t, nil, 0)
	router, nodes := capacityTestRouter(t, 3)
	f.app.router = router
	for i, n := range nodes {
		entry := nodeagent.TemplateInfo{TemplateID: "test", Profile: router.defaultProfile, Managed: new(false), Ready: true}
		switch i {
		case 0:
			entry.Profile.MemoryMB *= 2
			entry.LoadError, entry.Ready = nodeagent.TemplateArtifactsInvalid, false
		case 1:
			entry.ManifestSHA256 = strings.Repeat("a", 64)
			n.heartbeat.Accepting = false
		case 2:
			entry.ManifestSHA256 = strings.Repeat("b", 64)
		}
		n.info.TemplateCatalog = []nodeagent.TemplateInfo{entry}
	}
	got := f.request(f.public, "GET", "/v3/templates/test", "", nil, 200)
	if got["managed"] != false || got["status"] != "ready" || got["readyNodes"] != float64(1) || got["manifestSHA256"] != strings.Repeat("b", 64) {
		t.Fatalf("wrong static generation: %v", got)
	}
	for _, key := range []string{"hasBuildArgs", "hasDockerfile", "tags", "chromiumFlags"} {
		if _, ok := got[key]; ok {
			t.Errorf("static detail includes %s", key)
		}
	}
	pinned := f.request(f.public, "GET", "/v3/templates/test/builds/"+strings.Repeat("a", 64), "", nil, 200)
	if pinned["manifestSHA256"] != strings.Repeat("a", 64) || pinned["readyNodes"] != float64(0) {
		t.Fatalf("ignored explicit build: %v", pinned)
	}
}

func TestTemplateListCannotJoinUnpublishedBuild(t *testing.T) {
	f := newOnlineTemplateController(t, nil, 0)
	f.app.router, _ = capacityTestRouter(t, 1)
	f.app.templateMetadata = templateCacheTestMetadata{records: []templatebuild.BuildRecord{{
		Spec: templatebuild.BuildSpec{TemplateID: "test", Alias: "test"}, BuildID: "not-published", Status: templatebuild.StatusReady,
	}}}
	for _, route := range []string{"/v2/templates", "/v3/templates"} {
		resp, raw := doE2BReq(t, f.server, f.key, "GET", route, "")
		var rows []struct{ BuildID string }
		if resp.StatusCode != 200 || json.Unmarshal(raw, &rows) != nil || len(rows) != 1 || rows[0].BuildID != "test" {
			t.Fatalf("%s joined metadata without a publication: %s", route, raw)
		}
	}
}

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
			if _, ok := got["chromiumFlags"]; ok {
				t.Fatalf("%s included empty chromiumFlags", route)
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
