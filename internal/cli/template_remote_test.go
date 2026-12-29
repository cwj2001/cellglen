package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/templatebuild"
)

func TestTemplateRemoteBuildWaitsForReadyAndDeletes(t *testing.T) {
	var polls, creates, deletes atomic.Int32
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "ops-management-secret" || r.Header.Get("X-Access-Token") != "" {
			t.Error("remote template request was not authenticated with the management API key")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /v3/templates":
			creates.Add(1)
			var spec templatebuild.BuildSpec
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil || spec.TemplateID != "qa-template" || spec.Preset != "python" ||
				spec.BaseImage != "" || spec.CPUCount != 2 || spec.MemoryMB != 768 || spec.DiskSizeMB != 2048 || !spec.WithS3FS {
				t.Errorf("unexpected remote build specification: %+v (%v)", spec, err)
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = fmt.Fprint(w, `{"templateID":"qa-template","buildID":"build-qp","status":"building"}`)
		case "GET /v3/templates/qa-template/builds/build-qp/status":
			if !r.URL.Query().Has("logsOffset") {
				t.Error("status-only build wait requested the full build logs")
			}
			status := "building"
			if polls.Add(1) >= 2 {
				status = "ready"
			}
			_, _ = fmt.Fprintf(w, `{"templateID":"qa-template","buildID":"build-qp","status":%q}`, status)
		case "DELETE /v3/templates/qa-template":
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected template route: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
	code, result, diag := h.runJSON("template", "build", "--remote", "--id", "qa-template", "--preset", "python", "--vcpus", "2", "--memory", "768", "--disk-size-mib", "2048", "--with-s3fs")
	data, _ := result["data"].(map[string]any)
	if code != 0 || creates.Load() != 1 || polls.Load() != 2 || data["status"] != "ready" || data["templateID"] != "qa-template" || data["buildID"] != "build-qp" {
		t.Fatalf("remote build exit=%d, creates=%d polls=%d result=%v stderr=%q", code, creates.Load(), polls.Load(), result, diag)
	}
	code, result, diag = h.runJSON("template", "delete", "qa-template")
	data, _ = result["data"].(map[string]any)
	if code != 0 || deletes.Load() != 1 || result["httpStatus"] != float64(204) || data["templateID"] != "qa-template" {
		t.Fatalf("remote deletion exit=%d, deletes=%d result=%v stderr=%q", code, deletes.Load(), result, diag)
	}
}

func TestTemplateRemoteBuildReportsFailedBuildAndGeneratedID(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v3/templates":
			var spec templatebuild.BuildSpec
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil || spec.TemplateID != "" || spec.Preset != "base" {
				t.Errorf("expected controller to generate ID for the base preset; got %+v (%v)", spec, err)
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = fmt.Fprint(w, `{"templateID":"tpl-id","buildID":"build-id","status":"building"}`)
		case "GET /v3/templates/tpl-id/builds/build-id/status":
			_, _ = fmt.Fprint(w, `{"templateID":"tpl-id","buildID":"build-id","status":"error","error":"API_KEY=ops-management-secret","syncErrors":{"node-b":"template_catalog_unavailable","node-a":"closed","invalid\nnode":"offline","node-c":"API_KEY=ops-management-secret"}}`)
		default:
			t.Errorf("unexpected template route: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
	code, result, diag := h.runJSON("template", "build", "--remote=true")
	data, _ := result["data"].(map[string]any)
	failure, _ := result["error"].(map[string]any)
	if code == 0 || result["status"] != "failed" || failure["code"] != "template_build_failed" || data["templateID"] != "tpl-id" || data["buildID"] != "build-id" {
		t.Fatalf("failed remote build exit=%d, result=%v stderr=%q", code, result, diag)
	}
	errs, _ := data["syncErrors"].(map[string]any)
	if len(errs) != 2 || errs["node-a"] != "closed" || errs["node-b"] != "template_catalog_unavailable" ||
		strings.Contains(diag, "ops-management-secret") {
		t.Fatalf("failed build sync errors=%v stderr=%q", errs, diag)
	}
}

func TestTemplateRemoteBuildPrintsPartialSyncErrorsInNodeOrder(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v3/templates":
			w.WriteHeader(http.StatusAccepted)
			_, _ = fmt.Fprint(w, `{"templateID":"tpl-id","buildID":"build-id","status":"building"}`)
		case "GET /v3/templates/tpl-id/builds/build-id/status":
			_, _ = fmt.Fprint(w, `{"templateID":"tpl-id","buildID":"build-id","status":"ready","syncedNodes":["node-b"],"syncErrors":{"node-z":"template_catalog_unavailable","node-c":"template_sync_failed","node-a":"closed"}}`)
		default:
			t.Errorf("unexpected template route: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
	var out, diag bytes.Buffer
	code := Run(t.Context(), []string{"--config", h.config, "template", "build", "--remote"}, nil, &out, &diag)
	want := "Remote template tpl-id, build build-id\n" +
		"Template sync on node-a: closed\n" +
		"Template sync on node-c: template_sync_failed\n" +
		"Template sync on node-z: template_catalog_unavailable\n"
	if code != 0 || diag.String() != want {
		t.Fatalf("remote build exit=%d stdout=%q stderr=%q, want status 0 and stderr=%q", code, out.String(), diag.String(), want)
	}
}

func TestTemplateRemoteBuildRejectsLocalOnlyOutputPath(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("invalid remote options dispatched %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	})
	var out, diag bytes.Buffer
	code := Run(t.Context(), []string{"--config", h.config, "template", "build", "--remote", "--out", "/tmp/template-local"}, nil, &out, &diag)
	if code != 2 || !strings.Contains(diag.String(), "out") {
		t.Fatalf("local-only remote flag exit=%d, stdout=%q, stderr=%q", code, out.String(), diag.String())
	}
}
