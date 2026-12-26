package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxCreateAutoPause(t *testing.T) {
	bodies := make(chan map[string]any, 4)
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if r.Method != "POST" || r.URL.Path != "/v2/sandboxes" || json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("expected sandbox creation JSON")
			w.WriteHeader(400)
			return
		}
		bodies <- body
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		io.WriteString(w, `{"sandboxID":"sbx-auto","templateID":"base","envdAccessToken":"private-token"}`)
	})
	file := filepath.Join(h.dir, "create.json")
	for _, tc := range []struct {
		request string
		flags   []string
		want    any
	}{
		{"", []string{"--template", "base", "--auto-pause"}, true},
		{`{"templateID":"base","timeout":80,"autoResume":{"enabled":false}}`, []string{"--auto-pause"}, true},
		{`{"templateID":"base","autoPause":false}`, nil, false},
		{"", []string{"--template", "base"}, nil},
	} {
		args := []string{"sandbox", "create"}
		if tc.request != "" {
			if err := os.WriteFile(file, []byte(tc.request), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--request-file", file)
		}
		if exit, _, diag := h.runJSON(append(args, tc.flags...)...); exit != 0 {
			t.Fatalf("sandbox create failed: %s", diag)
		}
		body := <-bodies
		if strings.Contains(tc.request, "autoResume") {
			option, _ := body["autoResume"].(map[string]any)
			if option["enabled"] != false {
				t.Fatalf("merging --auto-pause lost the traffic wake opt-out: %v", body)
			}
		}
		if body["autoPause"] != tc.want || body["templateID"] != "base" || strings.Contains(tc.request, "timeout") && body["timeout"] != float64(80) {
			t.Fatalf("unexpected create request: %v", body)
		}
	}
	if _, err := parseLifecyclePrecheck([]string{"sandbox", "create", "--auto-pause", "--request-file", file}); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("conflicting autoPause flag was not rejected: %v", err)
	}
	if _, err := parseLifecyclePrecheck([]string{"sandbox", "list", "--auto-pause"}); err == nil {
		t.Fatal("auto-pause accepted outside sandbox create")
	}
}
