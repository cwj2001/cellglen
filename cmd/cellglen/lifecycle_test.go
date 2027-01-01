package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLifecycleEntrypoint(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	binary := filepath.Join(dir, "cellglen")
	build := exec.Command("go", "build", "-o", binary, ".")
	build.Env = append(os.Environ(), "GOFLAGS=-buildvcs=false")
	if b, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build %v: %s", e, b)
	}
	var creates atomic.Int64
	var timeouts atomic.Int64
	var original string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "management-secret" || len(r.TLS.PeerCertificates) != 0 {
			t.Error("management authority mismatch")
		}
		switch {
		case r.URL.Path == "/v1/create-intents":
			var request map[string]any
			_ = json.NewDecoder(r.Body).Decode(&request)
			state, _ := request["key"].(string)
			response := map[string]any{"version": 1, "descriptor": "saved-descriptor", "operationId": "original-server-id", "sandboxID": "sandbox-one", "acceptance": "accepted", "state": state}
			if state == "ready" {
				response["sandbox"] = map[string]any{"sandboxID": "sandbox-one", "envdAccessToken": "capability-secret"}
				w.WriteHeader(201)
			} else if state == "pending" {
				w.WriteHeader(202)
			}
			_ = json.NewEncoder(w).Encode(response)
		case strings.HasPrefix(r.URL.Path, "/v1/create-intents/"):
			_, _ = io.WriteString(w, `{"version":1,"descriptor":"saved-descriptor","operationId":"original-server-id","sandboxID":"sandbox-one","acceptance":"accepted","state":"failed"}`)
		case strings.HasPrefix(r.URL.Path, "/v1/snapshots/") && r.Method == "GET":
			_, _ = io.WriteString(w, `{"id":"snapshot-one","sourceId":"sandbox-one","state":"ready"}`)
		case strings.HasSuffix(r.URL.Path, "/snapshots"):
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"id":"snapshot-one","sourceId":"sandbox-one","state":"ready"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v2/sandboxes/sandbox-failed/connect":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusGone)
			_, _ = io.WriteString(w, `{"code":410,"error_code":"sandbox_oom_killed","message":"Sandbox ran out of memory","hint":"Inspect GET /v2/sandboxes/sandbox-failed or /logs for termination details, or DELETE to dismiss."}`)
		case strings.HasSuffix(r.URL.Path, "/restore") || strings.HasSuffix(r.URL.Path, "/connect") || strings.HasSuffix(r.URL.Path, "/resume"):
			if strings.HasSuffix(r.URL.Path, "/restore") {
				w.WriteHeader(201)
			}
			_, _ = io.WriteString(w, `{"sandboxID":"sandbox-one","envdAccessToken":"capability-secret"}`)
		case strings.HasSuffix(r.URL.Path, "/suspend"):
			_, _ = io.WriteString(w, `{"sandboxID":"sandbox-one","state":"paused"}`)
		case r.URL.Path == "/v2/sandboxes" && r.Method == "POST":
			creates.Add(1)
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), "lost") {
				h := w.(http.Hijacker)
				c, _, _ := h.Hijack()
				c.Close()
				return
			}
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"sandboxID":"sandbox-one","clientID":"cluster","envdAccessToken":"capability-secret","envdVersion":"0.1.0"}`)
		case strings.HasSuffix(r.URL.Path, "/timeout"):
			timeouts.Add(1)
			id := r.Header.Get("X-CellGlen-Operation-ID")
			if id == "" {
				t.Error("missing retained operation identity")
			}
			if original == "" {
				original = id
			} else if original != id {
				t.Error("recovery changed operation identity")
			}
			w.WriteHeader(204)
		case r.Method == "DELETE":
			w.WriteHeader(204)
		case r.Method == http.MethodGet && r.URL.Path == "/v2/sandboxes/sandbox-one":
			_, _ = io.WriteString(w, `{"sandboxID":"sandbox-one","state":"running"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	ca := write("ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.TLS.Certificates[0].Certificate[0]}))
	api := write("api", []byte("management-secret"))
	configBytes, _ := json.Marshal(map[string]any{"version": 1, "currentProfile": "p", "profiles": map[string]any{"p": map[string]any{"clusterId": "cluster", "managementOrigin": server.URL, "dataOrigin": server.URL, "caFile": ca, "managementKeyFile": api}}})
	config := write("config", configBytes)
	run := func(want int, args ...string) map[string]any {
		t.Helper()
		c := exec.Command(binary, append([]string{"--config", config, "-o", "json"}, args...)...)
		c.Env = append(os.Environ(), "XDG_STATE_HOME="+filepath.Join(dir, "state"))
		var stdout, stderr bytes.Buffer
		c.Stdout = &stdout
		c.Stderr = &stderr
		e := c.Run()
		got := 0
		if e != nil {
			if x, ok := e.(*exec.ExitError); ok {
				got = x.ExitCode()
			} else {
				t.Fatal(e)
			}
		}
		if got != want {
			t.Fatalf("%v got %d want %d: %s %s", args, got, want, stdout.String(), stderr.String())
		}
		if strings.Contains(stdout.String(), "capability-secret") || strings.Contains(stderr.String(), "capability-secret") {
			t.Fatal("capability escaped")
		}
		var m map[string]any
		if json.Unmarshal(stdout.Bytes(), &m) != nil {
			t.Fatal("missing structured result", stdout.String())
		}
		return m
	}
	created := run(0, "sandbox", "create", "--template", "base")
	if created["handle"] == nil || created["receipt"] == nil || created["cliOperationId"] == "" {
		t.Fatal("success missing private recovery outputs", created)
	}
	if creates.Load() != 1 {
		t.Fatal("create replayed")
	}
	lost := run(6, "sandbox", "create", "--template", "lost")
	if lost["status"] != "unknown" || lost["cliOperationId"] == "" || lost["receipt"] == nil {
		t.Fatal("lost reply not retained", lost)
	}
	if creates.Load() != 2 {
		t.Fatal("lost create replayed")
	}
	run(2, "operation", "recover", "--receipt", lost["receipt"].(string))
	if creates.Load() != 2 {
		t.Fatal("ordinary create recovery replayed")
	}
	extended := run(0, "sandbox", "timeout", "sandbox-one", "--seconds", "300")
	run(0, "operation", "recover", "--receipt", extended["receipt"].(string))
	if timeouts.Load() != 2 {
		t.Fatal("exact recovery missing")
	}
	run(0, "sandbox", "get", "sandbox-one")
	run(0, "sandbox", "delete", "sandbox-one")
	run(0, "operation", "get", "--receipt", created["receipt"].(string))
	run(0, "sandbox", "connect", "sandbox-one")
	gone := run(5, "sandbox", "connect", "sandbox-failed")
	if gone["status"] != "failed" || gone["httpStatus"] != float64(http.StatusGone) {
		t.Fatal("terminal connect should be a definite refusal", gone)
	}
	run(0, "sandbox", "pause", "sandbox-one")
	run(0, "sandbox", "hibernate", "sandbox-one")
	run(0, "sandbox", "resume", "sandbox-one")
	run(0, "snapshot", "create", "sandbox-one")
	run(0, "snapshot", "get", "snapshot-one")
	run(0, "snapshot", "restore", "snapshot-one")
	run(0, "snapshot", "delete", "snapshot-one")
	for _, tc := range []struct {
		state string
		exit  int
	}{{"ready", 0}, {"pending", 0}, {"failed", 5}} {
		request, _ := json.Marshal(map[string]any{"version": 1, "clusterId": "cluster", "owner": map[string]any{"nodeId": "node-a", "incarnation": "inc-a", "generation": 1}, "key": tc.state, "spec": map[string]any{"templateID": "base", "storageBindingID": "storage-a", "timeout": 300}})
		file := write("intent-"+tc.state, request)
		result := run(tc.exit, "sandbox", "create-intent", "--request-file", file)
		if tc.state == "pending" && result["status"] != "accepted" {
			t.Fatal("pending intent not accepted", result)
		}
		run(5, "sandbox", "intent-get", "--request-file", file)
	}
}
