package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTemplatePull(t *testing.T) {
	id := "tpl-" + strings.Repeat("c", 64)
	var polls atomic.Int32
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v3/templates/pull":
			var spec struct {
				Image, Alias                   string
				CPUCount, MemoryMB, DiskSizeMB int
			}
			if json.NewDecoder(r.Body).Decode(&spec) != nil || spec.Image != "python:3.12-slim" || spec.Alias != "tools" || spec.CPUCount != 2 || spec.MemoryMB != 512 || spec.DiskSizeMB != 2048 {
				t.Errorf("unexpected pull request: %+v", spec)
			}
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprintf(w, `{"templateID":%q,"buildID":"build-1","status":"building","alias":"tools"}`, id)
		case "GET /v3/templates/" + id + "/builds/build-1/status":
			polls.Add(1)
			fmt.Fprintf(w, `{"templateID":%q,"buildID":"build-1","status":"ready","logs":["packing snapshot"],"logsOffset":0}`, id)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	args := []string{"template", "pull", "python:3.12-slim", "--as", "tools", "--vcpus", "2", "--memory", "512", "--disk-size-mib", "2048"}
	code, result, diag := h.runJSON(append(args, "--no-wait")...)
	if code != 0 || result["schemaVersion"] != float64(1) || result["command"] != "template pull" || result["data"].(map[string]any)["status"] != "building" || polls.Load() != 0 {
		t.Fatalf("no-wait: %d %v %s", code, result, diag)
	}
	var out, logs bytes.Buffer
	if code := Run(t.Context(), append([]string{"--config", h.config}, args...), nil, &out, &logs); code != 0 || polls.Load() != 1 || !strings.Contains(logs.String(), "packing snapshot") || !strings.Contains(out.String(), id) || !strings.Contains(out.String(), "ready") {
		t.Fatalf("wait: %d %s %s", code, out.String(), logs.String())
	}
}
