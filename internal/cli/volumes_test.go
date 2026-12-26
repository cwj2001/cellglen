package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/volumes"
)

func TestVolumesCLI(t *testing.T) {
	const volume = `{"id":"vol_a","name":"cache","size_mib":16,"mount_path":"/mnt/cache","state":"available","revision":7}`
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "ops-management-secret" || len(r.TLS.PeerCertificates) != 0 {
			t.Error("expected management authentication")
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /v2/volumes":
			var spec volumes.VolumeSpec
			if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&spec) != nil || spec.Name != "cache" || spec.SizeMiB != 16 || spec.MountPath != "/mnt/cache" || spec.Labels["team"] != "a+b" {
				t.Errorf("bad create request: %+v", spec)
			}
			w.WriteHeader(201)
			io.WriteString(w, volume)
		case "GET /v2/volumes":
			q := r.URL.Query()
			if q.Get("cursor") != "page1" || q.Get("label") != "team=a+b" || q.Get("limit") != "2" || q.Get("state") != "available" {
				t.Errorf("bad query: %s", r.URL.RawQuery)
			}
			io.WriteString(w, `{"volumes":[`+volume+`],"next_cursor":"page2"}`)
		case "GET /v2/volumes/vol_a":
			io.WriteString(w, volume)
		case "POST /v1/volumes/vol_a/force-detach":
			var req map[string]string
			if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&req) != nil ||
				len(req) != 2 || req["nodeID"] != "node-a" || req["sandboxID"] != "box" {
				t.Errorf("bad force-detach request: %+v", req)
			}
			io.WriteString(w, `{"volumeID":"vol_a","nodeID":"node-a","evictedCount":1,"newFenceToken":4}`)
		case "DELETE /v2/volumes/vol_a":
			if r.URL.Query().Get("expectedRevision") != "7" {
				t.Error("missing revision")
			}
			w.WriteHeader(204)
		default:
			http.NotFound(w, r)
		}
	})
	for _, tc := range []struct {
		args   []string
		status int
	}{
		{[]string{"create", "cache", "--size-mib", "16", "--mount-path", "/mnt/cache", "--label", "team=a+b"}, 201},
		{[]string{"get", "vol_a"}, 200}, {[]string{"delete", "vol_a", "--expected-revision", "7"}, 204},
	} {
		exit, got, diag := h.runJSON(append([]string{"volumes"}, tc.args...)...)
		if exit != 0 || got["command"] != "volumes "+tc.args[0] || got["httpStatus"] != float64(tc.status) {
			t.Fatalf("%v: %v %s", tc.args, got, diag)
		}
		if tc.status != 204 && got["data"].(map[string]any)["id"] != "vol_a" {
			t.Fatalf("missing volume: %v", got)
		}
	}
	var out, diag bytes.Buffer
	exit := Run(t.Context(), []string{"--config", h.config, "volumes", "list", "--label", "team=a+b", "--state", "available", "--limit", "2", "--cursor", "page1"}, nil, &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), "vol_a") || !strings.Contains(out.String(), "Next cursor: page2") {
		t.Fatalf("list: %s %s", out.String(), diag.String())
	}
	if exit, _, _ := h.runJSON("volumes", "get", "missing"); exit != 4 {
		t.Fatalf("missing volume exit=%d", exit)
	}
	exit, got, message := h.runJSON("volumes", "force-detach", "vol_a", "--node", "node-a", "--sandbox", "box")
	if exit != 0 || got["httpStatus"] != float64(http.StatusOK) || got["data"].(map[string]any)["newFenceToken"] != float64(4) {
		t.Fatalf("force detach: exit=%d result=%v diag=%s", exit, got, message)
	}
	for _, args := range [][]string{
		{"create", "bad"}, {"get", "../bad"}, {"delete", "vol_a", "--expected-revision", "0"}, {"list", "--limit", "501"},
		{"force-detach", "vol_a", "--node", ""}, {"force-detach", "vol_a", "--sandbox", "../box"},
	} {
		if exit, _, _ := h.runJSON(append([]string{"volumes"}, args...)...); exit != 2 {
			t.Errorf("%v: got exit %d", args, exit)
		}
	}
	out.Reset()
	if Run(t.Context(), []string{"volumes", "--help"}, nil, &out, &diag) != 0 || !strings.Contains(out.String(), "--size-mib") {
		t.Fatalf("volumes help: %s", out.String())
	}
}
