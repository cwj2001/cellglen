package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNodeActiveDrainCLI(t *testing.T) {
	requests := make(chan activeDrainRequest, 4)
	request := func() activeDrainRequest {
		t.Helper()
		select {
		case req := <-requests:
			return req
		default:
			t.Fatal("active drain was not dispatched")
			return activeDrainRequest{}
		}
	}
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.RequestURI() != "/v2/nodes/node-1/drain" || r.Header.Get("X-API-KEY") != "ops-management-secret" || len(r.TLS.PeerCertificates) != 0 {
			t.Errorf("unexpected drain dispatch: %s %s", r.Method, r.URL)
		}
		var req activeDrainRequest
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if err := d.Decode(&req); err != nil {
			t.Error(err)
		}
		requests <- req
		switch {
		case req.DryRun:
			_, _ = io.WriteString(w, `{"nodeId":"node-1","status":"planned","dryRun":true,"hibernated":2}`)
		case req.Count == 0 && req.Percent == 0:
			w.WriteHeader(http.StatusConflict)
		case req.Percent != 0:
			_, _ = io.WriteString(w, `{"nodeId":"node-1","status":"partial","remaining":1}`)
		default:
			_, _ = io.WriteString(w, `{"nodeId":"node-1","status":"completed","remaining":0}`)
		}
	})
	var out, diag bytes.Buffer
	args := []string{"node", "drain", "node-1", "--config", h.config, "--grace-period", "1m30s", "--max-unavailable", "2", "--max-unavailable-percent", "50", "--dry-run", "--json"}
	var result struct {
		Data struct {
			Status     string `json:"status"`
			Hibernated int    `json:"hibernated"`
		} `json:"data"`
	}
	if exit := Run(t.Context(), args, nil, &out, &diag); exit != 0 || json.Unmarshal(out.Bytes(), &result) != nil || result.Data.Status != "planned" || result.Data.Hibernated != 2 {
		t.Fatalf("drain preview: exit=%d out=%q diag=%q", exit, out.String(), diag.String())
	}
	if got := request(); got != (activeDrainRequest{GraceSeconds: 90, Count: 2, Percent: 50, DryRun: true}) {
		t.Fatalf("preview: %+v", got)
	}
	exit, env, _ := h.runJSON("node", "drain", "node-1", "--grace-period", "15", "--max-unavailable-percent", "25")
	if got := request(); got != (activeDrainRequest{GraceSeconds: 15, Percent: 25}) || exit != 8 || env["data"].(map[string]any)["remaining"] != float64(1) {
		t.Fatalf("partial drain: %+v, exit=%d env=%v", got, exit, env)
	}
	exit, _, _ = h.runJSON("node", "drain", "node-1", "--max-unavailable", "0")
	if got := request(); got.Count != 0 || exit != 5 {
		t.Fatalf("explicit zero budget: %+v, exit=%d", got, exit)
	}
	h.config = filepath.Join(t.TempDir(), "management.json")
	debugTestProfile(t, h.config, h.server, map[string]string{"ops": "ops-management-secret"}, "ops")
	exit, env, _ = h.runJSON("node", "drain", "node-1")
	if got := request(); got != (activeDrainRequest{Count: 1}) || exit != 0 || env["status"] != "succeeded" {
		t.Fatalf("default active drain: %+v, exit=%d env=%v", got, exit, env)
	}
}

func TestNodeDrainOutlivesProfileTimeout(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(1100 * time.Millisecond):
			_, _ = io.WriteString(w, `{"status":"completed"}`)
		}
	})
	data, err := os.ReadFile(h.config)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte(`"clusterId":`), []byte(`"requestTimeoutSeconds":1,"clusterId":`), 1)
	if err := os.WriteFile(h.config, data, 0600); err != nil {
		t.Fatal(err)
	}
	if exit, env, _ := h.runJSON("node", "drain", "node-1", "--max-unavailable", "1"); exit != 0 || env["data"].(map[string]any)["status"] != "completed" {
		t.Fatalf("long drain: exit=%d env=%v", exit, env)
	}
	if exit, env, _ := h.runJSON("node", "drain", "node-1", "--dry-run"); exit != 8 || env["error"].(map[string]any)["code"] != "request_failed" {
		t.Fatalf("preview lost profile timeout: exit=%d env=%v", exit, env)
	}
}

func TestClusterOpsEventsCLI(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/v2/cluster/events?after=9007199254740993&limit=5&node=node-1" || r.Header.Get("X-API-KEY") != "ops-management-secret" || len(r.TLS.PeerCertificates) != 0 {
			t.Errorf("wrong events request: %s %s", r.Method, r.URL)
		}
		_, _ = io.WriteString(w, `{"events":[{"id":9007199254740994,"kind":"node.cordoned"}],"nextSinceId":9007199254740994,"hasMore":false}`)
	})
	var out, diag bytes.Buffer
	args := []string{"cluster", "events", "--node", "node-1", "--after", "9007199254740993", "--limit", "5", "--json", "--config", h.config}
	if exit := Run(t.Context(), args, nil, &out, &diag); exit != 0 || !strings.Contains(out.String(), `"nextSinceId":9007199254740994`) || !strings.Contains(out.String(), "node.cordoned") {
		t.Fatalf("events: exit=%d out=%q diag=%q", exit, out.String(), diag.String())
	}
}

func TestNodeAndClusterOpsFlagValidation(t *testing.T) {
	for _, args := range []string{
		"node drain ../bad --dry-run", "node drain a --dry-run --wait", "node drain a --max-unavailable -1",
		"node drain a --grace-period -1s", "node drain a --grace-period 500ms", "node drain a --grace-period 9223372037",
		"node drain a --max-unavailable-percent 101", "node drain a --dry-run --reason maintenance",
		"node cordon a --max-unavailable 1", "node cordon a --wait",
		"node evacuate a --reason maintenance", "node evacuate a --wait",
		"node quiesce a --dry-run", "node quiesce a --wait-timeout 0",
		"node explain ../bad", "node explain a b",
		"cluster events --node ../bad", "cluster events --limit 0", "cluster events --limit 1001", "cluster events --after -1",
	} {
		var diag bytes.Buffer
		argv := append([]string{"--config", "/does-not-exist"}, strings.Fields(args)...)
		if exit := Run(context.Background(), argv, nil, io.Discard, &diag); exit != 2 || !strings.Contains(diag.String(), "invalid_arguments") {
			t.Errorf("%s: exit=%d diag=%q", args, exit, diag.String())
		}
	}
}
