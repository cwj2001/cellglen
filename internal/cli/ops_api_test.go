package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type opsTestHarness struct {
	t      *testing.T
	dir    string
	config string
	server *httptest.Server
}

func generateTestRoleCert(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "controller"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})
}

func newOpsHarness(t *testing.T, handler http.HandlerFunc) *opsTestHarness {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	roleCert, roleKey := generateTestRoleCert(t)
	rolePool := x509.NewCertPool()
	rolePool.AppendCertsFromPEM(roleCert)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  rolePool,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.TLS.Certificates[0].Certificate[0]}))
	key := write("mgmt-key", []byte("ops-management-secret\n"))
	rc := write("role.crt", roleCert)
	rk := write("role.key", roleKey)

	profBytes, _ := json.Marshal(map[string]any{
		"version":        1,
		"currentProfile": "ops",
		"profiles": map[string]any{
			"ops": map[string]any{
				"clusterId":         "cluster-ops",
				"managementOrigin":  srv.URL,
				"dataOrigin":        srv.URL,
				"caFile":            ca,
				"managementKeyFile": key,
				"operatorTLS": map[string]string{
					"certFile": rc,
					"keyFile":  rk,
				},
			},
		},
	})
	cfgPath := write("config.json", profBytes)
	return &opsTestHarness{t: t, dir: dir, config: cfgPath, server: srv}
}

func (h *opsTestHarness) runJSON(args ...string) (int, map[string]any, string) {
	h.t.Helper()
	var out, diag bytes.Buffer
	argv := append([]string{"--config", h.config, "-o", "json"}, args...)
	exit := Run(context.Background(), argv, bytes.NewReader(nil), &out, &diag)
	if strings.Contains(out.String(), "ops-management-secret") || strings.Contains(diag.String(), "ops-management-secret") {
		h.t.Fatal("management API key leaked")
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		h.t.Fatalf("invalid json output for %v: %v (stdout=%q stderr=%q)", args, err, out.String(), diag.String())
	}
	return exit, m, diag.String()
}

func TestTemplateListAPI(t *testing.T) {
	var seenPath, seenMethod string
	var statusToReturn = http.StatusOK
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		seenMethod, seenPath = r.Method, r.URL.RequestURI()
		if r.Header.Get("X-API-KEY") != "ops-management-secret" || len(r.TLS.PeerCertificates) != 0 {
			t.Errorf("template list must use management API key without role mTLS cert")
		}
		if statusToReturn != http.StatusOK {
			w.WriteHeader(statusToReturn)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"defaultTemplateID":"base","complete":true,"templates":[{"templateID":"base","default":true,"cpuCount":1,"memoryMB":512,"diskSizeMB":1024,"readyNodes":1}]}`)
	})

	exit, env, _ := h.runJSON("template", "list")
	if exit != 0 || seenMethod != http.MethodGet || seenPath != "/v1/templates" {
		t.Fatalf("template list failed: exit=%d method=%s path=%s env=%v", exit, seenMethod, seenPath, env)
	}
	data, _ := env["data"].(map[string]any)
	if data["defaultTemplateID"] != "base" || data["complete"] != true {
		t.Fatalf("unexpected template catalog data: %v", data)
	}

	// Extra arguments rejected before dispatch.
	exit, _, _ = h.runJSON("template", "list", "extra")
	if exit != 2 {
		t.Fatalf("extra args exit=%d want 2", exit)
	}

	// 401/403 maps to exit 3.
	statusToReturn = http.StatusUnauthorized
	exit, _, _ = h.runJSON("template", "list")
	if exit != 3 {
		t.Fatalf("401 exit=%d want 3", exit)
	}
}

func TestNodeDrainReadyAndActionAPIs(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	var lastBody map[string]any
	var postStatus = http.StatusNoContent
	var actionStatus = http.StatusOK

	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		// Enforce controller-role mTLS and strict absence of X-API-KEY.
		if r.Header.Get("X-API-KEY") != "" {
			t.Errorf("internal node route %s unexpectedly received X-API-KEY", r.URL.Path)
		}
		if len(r.TLS.PeerCertificates) != 1 || r.TLS.PeerCertificates[0].Subject.CommonName != "controller" {
			t.Errorf("internal node route %s missing verified controller mTLS cert", r.URL.Path)
		}
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		ps := postStatus
		as := actionStatus
		mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/internal/nodes/node-1/policy":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"node-1","incarnation":"inc-42","revision":7,"state":"ready","maxInstances":8,"maxSnapshots":32}`)
		case r.Method == http.MethodPost && (r.URL.Path == "/internal/nodes/node-1/drain" || r.URL.Path == "/internal/nodes/node-1/ready"):
			b, _ := io.ReadAll(r.Body)
			var parsed map[string]any
			if err := json.Unmarshal(b, &parsed); err != nil {
				t.Errorf("invalid json body: %v", err)
			}
			// Mirror server's strict 5-field decodeNodePolicyAction contract!
			if len(parsed) != 5 {
				t.Errorf("expected exact 5 fields in wire body, got %d: %v", len(parsed), parsed)
			}
			for _, field := range []string{"actionId", "incarnation", "expectedRevision", "maxInstances", "maxSnapshots"} {
				if _, ok := parsed[field]; !ok {
					t.Errorf("missing required wire field %q in %v", field, parsed)
				}
			}
			if _, hasReason := parsed["reason"]; hasReason {
				t.Errorf("reason must NEVER be sent in strict 5-field wire body: %v", parsed)
			}
			mu.Lock()
			lastBody = parsed
			mu.Unlock()
			if ps != http.StatusNoContent {
				w.WriteHeader(ps)
				_, _ = io.WriteString(w, `{"code":503,"message":"node policy not yet applied"}`)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/internal/node-policy-actions/"):
			if as != http.StatusOK {
				w.WriteHeader(as)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"actionId":"act-123","clusterId":"cluster-ops","nodeId":"node-1","incarnation":"inc-42","generation":1,"decision":"committed","application":"applied","relevance":"current"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	// 1. Auto-CAS drain with --reason (fetches GET /policy, sends exact 5-field POST /drain, retains reason locally).
	exit, env, _ := h.runJSON("node", "drain", "node-1", "--reason", "kernel patch")
	if exit != 0 || env["status"] != "succeeded" || env["httpStatus"] != float64(204) {
		t.Fatalf("node drain failed: exit=%d env=%v", exit, env)
	}
	data := env["data"].(map[string]any)
	if data["state"] != "draining" || data["reason"] != "kernel patch" || data["incarnation"] != "inc-42" || data["expectedRevision"] != float64(7) {
		t.Fatalf("unexpected drain data: %v", data)
	}
	if env["receipt"] == nil || env["protocolOperationId"] == "" {
		t.Fatalf("drain missing receipt/protocolOperationId: %v", env)
	}
	mu.Lock()
	if len(calls) != 2 || calls[0] != "GET /internal/nodes/node-1/policy" || calls[1] != "POST /internal/nodes/node-1/drain" {
		t.Fatalf("unexpected auto-CAS call sequence: %v", calls)
	}
	calls = nil
	mu.Unlock()

	// 2. Explicit-CAS ready skips GET and sends exact --action-id directly.
	exit, env, _ = h.runJSON("node", "ready", "node-1",
		"--action-id", "act-explicit-1",
		"--incarnation", "inc-42",
		"--expected-revision", "8",
		"--max-instances", "8",
		"--max-snapshots", "32",
		"--reason", "patch verified",
	)
	if exit != 0 || env["status"] != "succeeded" || env["protocolOperationId"] != "act-explicit-1" {
		t.Fatalf("explicit node ready failed: exit=%d env=%v", exit, env)
	}
	mu.Lock()
	if len(calls) != 1 || calls[0] != "POST /internal/nodes/node-1/ready" || lastBody["actionId"] != "act-explicit-1" || lastBody["expectedRevision"] != float64(8) {
		t.Fatalf("unexpected explicit ready call: calls=%v body=%v", calls, lastBody)
	}
	mu.Unlock()

	// 3. Partial CAS flags refused locally with exit 2 before dispatch.
	exit, _, _ = h.runJSON("node", "drain", "node-1", "--expected-revision", "8")
	if exit != 2 {
		t.Fatalf("partial CAS exit=%d want 2", exit)
	}

	// 4. 503 on ready returns UNKNOWN exit 6 with actionId guidance!
	mu.Lock()
	postStatus = http.StatusServiceUnavailable
	mu.Unlock()
	exit, env, _ = h.runJSON("node", "ready", "node-1", "--action-id", "act-unknown-1")
	if exit != 6 || env["status"] != "unknown" {
		t.Fatalf("503 ready did not return UNKNOWN exit 6: exit=%d env=%v", exit, env)
	}
	unkData := env["data"].(map[string]any)
	if unkData["actionId"] != "act-unknown-1" || !strings.Contains(unkData["guidance"].(string), "cellglen node action act-unknown-1") {
		t.Fatalf("missing actionId guidance on UNKNOWN: %v", unkData)
	}

	// 5. 409 conflict returns definite refusal exit 5.
	mu.Lock()
	postStatus = http.StatusConflict
	mu.Unlock()
	exit, _, _ = h.runJSON("node", "drain", "node-1")
	if exit != 5 {
		t.Fatalf("409 drain exit=%d want 5", exit)
	}

	// 6. node action ACTION_ID (200, 404, invalid ID).
	exit, env, _ = h.runJSON("node", "action", "act-123")
	if exit != 0 || env["data"].(map[string]any)["decision"] != "committed" {
		t.Fatalf("node action failed: exit=%d env=%v", exit, env)
	}
	mu.Lock()
	actionStatus = http.StatusNotFound
	mu.Unlock()
	exit, _, _ = h.runJSON("node", "action", "act-missing")
	if exit != 4 {
		t.Fatalf("node action 404 exit=%d want 4", exit)
	}
	exit, _, _ = h.runJSON("node", "action", "../bad")
	if exit != 2 {
		t.Fatalf("node action invalid id exit=%d want 2", exit)
	}
}

func TestNodeListHealthAndDrainWait(t *testing.T) {
	// 1. Verify renderNodeListTable surfaces online/offline/full health and readyTemplates.
	var tbl bytes.Buffer
	ok, err := renderTableData(&tbl, "node list", []any{
		map[string]any{"id": "w1", "address": "https://10.0.0.1:9443", "state": "ready", "leaseFresh": true, "accepting": true, "activeInstances": float64(3), "maxInstances": float64(16), "readyTemplates": []any{"base", "python"}, "incarnation": "inc-1", "tieredDemotionSource": "persisted_policy"},
		map[string]any{"id": "w2", "address": "https://10.0.0.2:9443", "state": "ready", "leaseFresh": false, "accepting": true, "activeInstances": float64(5), "maxInstances": float64(16), "templateId": "base", "incarnation": "inc-2"},
		map[string]any{"id": "w3", "address": "https://10.0.0.3:9443", "state": "ready", "leaseFresh": true, "accepting": false, "activeInstances": float64(16), "maxInstances": float64(16), "readyTemplates": []any{"base"}, "incarnation": "inc-3"},
	})
	if err != nil || !ok {
		t.Fatalf("renderNodeListTable failed: ok=%v err=%v", ok, err)
	}
	got := tbl.String()
	for _, want := range []string{"HEALTH", "TEMPLATES", "online", "offline", "full", "base,python", "persisted_policy"} {
		if !strings.Contains(got, want) {
			t.Fatalf("node list table missing %q:\n%s", want, got)
		}
	}

	// 2. Verify node drain --wait polls until activeInstances == 0, fails fast on offline node, and honors timeout.
	oldPoll := drainWaitPollInterval
	drainWaitPollInterval = 10 * time.Millisecond
	t.Cleanup(func() { drainWaitPollInterval = oldPoll })

	var mu sync.Mutex
	polls := 0
	offline := false
	stuckActive := false
	stateOverride := "draining"
	incOverride := "inc-42"
	hideNode := false
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/internal/nodes/node-1/policy":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"node-1","incarnation":"inc-42","revision":7,"state":"ready","maxInstances":8,"maxSnapshots":32}`))
		case r.Method == http.MethodPost && r.URL.Path == "/internal/nodes/node-1/drain":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/internal/nodes":
			polls++
			w.Header().Set("Content-Type", "application/json")
			if hideNode {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			active := 2
			if !stuckActive && polls >= 3 {
				active = 0
			}
			leaseFresh := !offline
			_, _ = fmt.Fprintf(w, `[{"id":"node-1","state":%q,"incarnation":%q,"leaseFresh":%t,"activeInstances":%d}]`, stateOverride, incOverride, leaseFresh, active)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	// 2a. Succeeds once activeInstances drains to 0.
	exit, env, _ := h.runJSON("node", "drain", "node-1", "--wait", "--wait-timeout", "2s")
	if exit != 0 || env["status"] != "succeeded" {
		t.Fatalf("node drain --wait failed: exit=%d env=%v", exit, env)
	}
	data := env["data"].(map[string]any)
	if data["drained"] != true || data["activeInstances"] != float64(0) {
		t.Fatalf("unexpected drain --wait data: %v", data)
	}

	// 2b. Offline node fails fast with node_offline_while_draining (does not wait full timeout).
	mu.Lock()
	offline = true
	polls = 0
	mu.Unlock()
	exit, env, _ = h.runJSON("node", "drain", "node-1", "--wait", "--wait-timeout", "5s")
	if exit != 8 || env["error"].(map[string]any)["code"] != "node_offline_while_draining" {
		t.Fatalf("expected node_offline_while_draining exit 8, got exit=%d env=%v", exit, env)
	}

	// 2c. Stuck active instances hit drain_wait_timeout.
	mu.Lock()
	offline = false
	stuckActive = true
	polls = 0
	mu.Unlock()
	exit, env, _ = h.runJSON("node", "drain", "node-1", "--wait", "--wait-timeout", "80ms")
	if exit != 8 || env["error"].(map[string]any)["code"] != "drain_wait_timeout" {
		t.Fatalf("expected drain_wait_timeout exit 8, got exit=%d env=%v", exit, env)
	}

	// 2c2. Node returned to ready while waiting fails fast with drain_superseded (exit 5).
	mu.Lock()
	stuckActive = false
	stateOverride = "ready"
	polls = 3
	mu.Unlock()
	exit, env, _ = h.runJSON("node", "drain", "node-1", "--wait", "--wait-timeout", "2s")
	if exit != 5 || env["error"].(map[string]any)["code"] != "drain_superseded" {
		t.Fatalf("expected drain_superseded exit 5 when state flips to ready, got exit=%d env=%v", exit, env)
	}

	// 2c3. Node incarnation changed while waiting fails fast with drain_superseded (exit 5).
	mu.Lock()
	stateOverride = "draining"
	incOverride = "inc-99"
	polls = 3
	mu.Unlock()
	exit, env, _ = h.runJSON("node", "drain", "node-1", "--wait", "--wait-timeout", "2s")
	if exit != 5 || env["error"].(map[string]any)["code"] != "drain_superseded" {
		t.Fatalf("expected drain_superseded exit 5 when incarnation changes, got exit=%d env=%v", exit, env)
	}

	// 2c4. Node disappearing from /internal/nodes fails fast with node_not_found_while_draining (exit 4).
	mu.Lock()
	incOverride = "inc-42"
	hideNode = true
	mu.Unlock()
	exit, env, _ = h.runJSON("node", "drain", "node-1", "--wait", "--wait-timeout", "2s")
	if exit != 4 || env["error"].(map[string]any)["code"] != "node_not_found_while_draining" {
		t.Fatalf("expected node_not_found_while_draining exit 4, got exit=%d env=%v", exit, env)
	}

	// 2d. --wait rejected on node ready.
	exit, _, _ = h.runJSON("node", "ready", "node-1", "--wait")
	if exit != 2 {
		t.Fatalf("expected exit 2 for --wait on node ready, got %d", exit)
	}
}

func TestNodeSandboxesAndSnapshotListCLI(t *testing.T) {
	var seenSnapQuery string
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/internal/nodes/node-1/sandboxes":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"nodeId":"node-1","items":[{"sandboxID":"sbx_node1_a","templateID":"base","state":"running","startedAt":"2026-12-10T00:00:00Z","endAt":"2026-12-10T01:00:00Z"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/snapshots":
			seenSnapQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Next-Token", "tok-next")
			_, _ = w.Write([]byte(`[{"snapshotID":"snap_abc","names":["snap_abc"]}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	// 1. cellglen node sandboxes node-1 (table output renders sandbox table).
	var out, diag bytes.Buffer
	exit := Run(context.Background(), []string{"--config", h.config, "node", "sandboxes", "node-1"}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), "sbx_node1_a") || !strings.Contains(out.String(), "ID") {
		t.Fatalf("node sandboxes failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	// 2. cellglen snapshot list --sandbox sbx_1 --limit 10 (table + nextToken).
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"--config", h.config, "snapshot", "list", "--sandbox", "sbx_1", "--limit", "10"}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), "SNAPSHOT_ID") || !strings.Contains(out.String(), "snap_abc") || !strings.Contains(out.String(), "Next token: tok-next") {
		t.Fatalf("snapshot list failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	if !strings.Contains(seenSnapQuery, "sandboxID=sbx_1") || !strings.Contains(seenSnapQuery, "limit=10") {
		t.Fatalf("unexpected snapshot list query: %q", seenSnapQuery)
	}
}

func TestCheckpointPublishGetRestoreAPIs(t *testing.T) {
	validSHA := strings.Repeat("a", 64)
	var mu sync.Mutex
	var publishMode = "201"
	var restoreMode = "201"
	var lastPath, lastMethod string
	var lastReqBody map[string]any

	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "ops-management-secret" || len(r.TLS.PeerCertificates) != 0 {
			t.Errorf("checkpoint route %s must use management API key only", r.URL.Path)
		}
		bodyBytes, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		if len(bodyBytes) > 0 {
			_ = json.Unmarshal(bodyBytes, &parsed)
		}
		mu.Lock()
		lastMethod, lastPath, lastReqBody = r.Method, r.URL.RequestURI(), parsed
		pm, rm := publishMode, restoreMode
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/snapshots/snap-1/publish":
			switch pm {
			case "201":
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"version":1,"id":"ckpt-1","manifestSHA256":"`+validSHA+`"}`)
			case "202":
				w.WriteHeader(http.StatusAccepted)
				_, _ = io.WriteString(w, `{"version":1,"snapshotID":"snap-1","operationID":"op-pub-1","nodeID":"node-1","nodeIncarnation":"inc-1","generation":1,"state":"unknown"}`)
			case "501":
				w.WriteHeader(http.StatusNotImplemented)
				_, _ = io.WriteString(w, `{"code":501,"message":"shared checkpoints are not configured on this node"}`)
			}
		case r.Method == http.MethodGet && r.URL.Path == "/v1/checkpoints/ckpt-1":
			_, _ = io.WriteString(w, `{"id":"ckpt-1","templateID":"base","archiveBytes":4096,"archiveSHA256":"`+validSHA+`"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/checkpoints/ckpt-1/restore":
			switch rm {
			case "201":
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"sandboxID":"sbx-restored","clientID":"cluster-ops","envdAccessToken":"super-secret-ckpt-token","envdVersion":"0.10.0"}`)
			case "202":
				w.WriteHeader(http.StatusAccepted)
				_, _ = io.WriteString(w, `{"version":1,"state":"unknown","checkpointID":"ckpt-1","manifestSHA256":"`+validSHA+`","nodeID":"node-1","operationID":"op-rst-1","sandboxID":"sbx-pending"}`)
			case "501":
				w.WriteHeader(http.StatusNotImplemented)
				_, _ = io.WriteString(w, `{"code":501,"message":"shared checkpoints are not configured on this node"}`)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	// 1. checkpoint publish -> 201 succeeded
	exit, env, _ := h.runJSON("checkpoint", "publish", "snap-1", "--operation-id", "op-pub-1")
	if exit != 0 || env["status"] != "succeeded" || env["httpStatus"] != float64(201) {
		t.Fatalf("checkpoint publish 201 failed: exit=%d env=%v", exit, env)
	}
	mu.Lock()
	if lastMethod != http.MethodPost || lastPath != "/v1/snapshots/snap-1/publish" || lastReqBody["operationID"] != "op-pub-1" {
		t.Fatalf("unexpected publish request: %s %s %v", lastMethod, lastPath, lastReqBody)
	}
	publishMode = "202"
	mu.Unlock()

	// 2. checkpoint publish -> 202 accepted
	exit, env, _ = h.runJSON("checkpoint", "publish", "snap-1")
	if exit != 0 || env["status"] != "accepted" || env["httpStatus"] != float64(202) {
		t.Fatalf("checkpoint publish 202 failed: exit=%d env=%v", exit, env)
	}

	// 3. checkpoint publish -> 501 typed unsupported -> exit 7
	mu.Lock()
	publishMode = "501"
	mu.Unlock()
	exit, env, _ = h.runJSON("checkpoint", "publish", "snap-1")
	if exit != 7 || env["error"].(map[string]any)["code"] != "checkpoint_unsupported" {
		t.Fatalf("checkpoint publish 501 failed: exit=%d env=%v", exit, env)
	}

	// 4. checkpoint get -> verifies manifestSHA256 & optional nodeID query params
	exit, env, _ = h.runJSON("checkpoint", "get", "ckpt-1", "--manifest-sha256", validSHA, "--node", "node-1")
	if exit != 0 || env["data"].(map[string]any)["id"] != "ckpt-1" {
		t.Fatalf("checkpoint get failed: exit=%d env=%v", exit, env)
	}
	mu.Lock()
	if lastMethod != http.MethodGet || lastPath != "/v1/checkpoints/ckpt-1?manifestSHA256="+validSHA+"&nodeID=node-1" {
		t.Fatalf("unexpected checkpoint get path: %s %s", lastMethod, lastPath)
	}
	mu.Unlock()

	// Missing --manifest-sha256 rejected locally before dispatch.
	exit, _, _ = h.runJSON("checkpoint", "get", "ckpt-1")
	if exit != 2 {
		t.Fatalf("checkpoint get missing sha exit=%d want 2", exit)
	}

	// 5. checkpoint restore -> 201 saves handle & redacts envdAccessToken
	reqFile := filepath.Join(h.dir, "restore-req.json")
	if err := os.WriteFile(reqFile, []byte(`{"manifestSHA256":"`+validSHA+`","storageMode":"none","timeout":600}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	exit = Run(context.Background(), []string{"--config", h.config, "-o", "json", "checkpoint", "restore", "ckpt-1", "--request-file", reqFile}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 {
		t.Fatalf("checkpoint restore 201 failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	if strings.Contains(out.String(), "super-secret-ckpt-token") || strings.Contains(diag.String(), "super-secret-ckpt-token") {
		t.Fatal("envdAccessToken leaked during checkpoint restore")
	}
	var restoreEnv map[string]any
	if err := json.Unmarshal(out.Bytes(), &restoreEnv); err != nil {
		t.Fatal(err)
	}
	if restoreEnv["handle"] == nil || restoreEnv["status"] != "succeeded" {
		t.Fatalf("checkpoint restore missing handle: %v", restoreEnv)
	}

	// 6. checkpoint restore -> 202 accepted without requiring envdAccessToken
	mu.Lock()
	restoreMode = "202"
	mu.Unlock()
	exit, env, _ = h.runJSON("checkpoint", "restore", "ckpt-1", "--manifest-sha256", validSHA, "--node", "node-1", "--operation-id", "op-rst-1")
	if exit != 0 || env["status"] != "accepted" || env["httpStatus"] != float64(202) {
		t.Fatalf("checkpoint restore 202 failed: exit=%d env=%v", exit, env)
	}

	// 7. checkpoint restore -> 501 typed unsupported -> exit 7
	mu.Lock()
	restoreMode = "501"
	mu.Unlock()
	exit, env, _ = h.runJSON("checkpoint", "restore", "ckpt-1", "--manifest-sha256", validSHA)
	if exit != 7 || env["error"].(map[string]any)["code"] != "checkpoint_unsupported" {
		t.Fatalf("checkpoint restore 501 failed: exit=%d env=%v", exit, env)
	}

	// 8. Conflicting flag vs --request-file refused locally with exit 2.
	exit, _, _ = h.runJSON("checkpoint", "restore", "ckpt-1", "--request-file", reqFile, "--manifest-sha256", strings.Repeat("b", 64))
	if exit != 2 {
		t.Fatalf("conflicting restore flags exit=%d want 2", exit)
	}
}

func TestSubcommandHelpOutputs(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--help"}, "artifacts fetch"},
		{[]string{"node", "--help"}, "node drain ID"},
		{[]string{"node", "drain", "--help"}, "node ready ID"},
		{[]string{"node", "action", "--help"}, "node action ACTION_ID"},
		{[]string{"checkpoint", "--help"}, "checkpoint publish"},
		{[]string{"checkpoint", "restore", "--help"}, "checkpoint restore"},
		{[]string{"host", "--help"}, "host setup"},
		{[]string{"host", "setup", "--help"}, "host policy-apply"},
		{[]string{"doctor", "--help"}, "cellglen doctor"},
		{[]string{"artifacts", "--help"}, "cellglen artifacts fetch"},
		{[]string{"artifacts", "fetch", "--help"}, "--artifacts-file"},
		{[]string{"egress", "--help"}, "cellglen egress audit"},
		{[]string{"template", "--help"}, "template list"},
	} {
		var out, diag bytes.Buffer
		code := Run(context.Background(), tc.args, bytes.NewReader(nil), &out, &diag)
		if code != 0 || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%v: exit=%d out=%q want substring %q", tc.args, code, out.String(), tc.want)
		}
	}
}
