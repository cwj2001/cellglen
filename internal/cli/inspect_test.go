package cli

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestSandboxInspectExitAndTail(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.RequestURI != "/v2/sandboxes/vm/logs?limit=2&since=100" || r.Header.Get("X-API-KEY") != "ops-management-secret" {
			t.Errorf("invalid inspect request %s %s", r.Method, r.RequestURI)
		}
		io.WriteString(w, `{"sandboxID":"vm","state":"removed","exit":{"timestamp":"2026-01-01T00:00:00Z","reason":"oom_killed","signal":9,"oomKilled":true},"serialTail":["out of memory"]}`)
	})
	args := []string{"sandbox", "inspect", "vm", "--limit", "2", "--since", "100"}
	exit, env, diag := h.runJSON(args...)
	if exit != 0 || env["data"].(map[string]any)["exit"].(map[string]any)["oomKilled"] != true {
		t.Fatalf("inspect exit=%d: %v %s", exit, env, diag)
	}
	var out bytes.Buffer
	if rc := Run(t.Context(), append([]string{"--config", h.config}, args...), nil, &out, io.Discard); rc != 0 || !strings.Contains(out.String(), "oom_killed") || !strings.Contains(out.String(), "out of memory") {
		t.Fatalf("inspect exit=%d: %s", rc, out.String())
	}
}

func TestWritableVolumeHintIsShownAndSanitized(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		if strings.HasSuffix(r.URL.Path, "/rewind") {
			io.WriteString(w, `{"code":409,"error_code":"writable_volumes_attached","message":"conflict","hint":"token=ops-management-secret"}`)
			return
		}
		io.WriteString(w, `{"code":409,"error_code":"writable_volumes_attached","message":"conflict","hint":"First use cellglen sandbox volume detach"}`)
	})
	for _, verb := range []string{"step", "rewind"} {
		var diag bytes.Buffer
		rc := Run(t.Context(), []string{"--config", h.config, "sandbox", verb, "vm", "one"}, nil, io.Discard, &diag)
		if rc != 5 || strings.Contains(diag.String(), "ops-management-secret") || (verb == "step" && !strings.Contains(diag.String(), "volume detach")) {
			t.Fatalf("%s exit=%d: %s", verb, rc, diag.String())
		}
	}
}
