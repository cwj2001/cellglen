package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxRolloutCLI(t *testing.T) {
	const batch = `{
  "deterministic":{"seed":1,"fixedClockUnix":0},
  "items":[{"op":"create","templateID":"base","timeoutSeconds":300,"metadata":{"k":"v"}},
           {"op":"rewind","sandboxID":"sb1","step":"s1"},
           {"op":"delete","sandboxID":"old"}]
}`
	const batchReply = `{"succeeded":2,"failed":1,"results":[
		{"index":0,"op":"create","status":201,"sandboxID":"new","accessToken":"private-capability","templateID":"base","envdPort":49983},
		{"index":1,"op":"rewind","status":404,"error":"step or sandbox not found"},
		{"index":2,"op":"delete","status":204,"sandboxID":"old"}]}`
	const forkPath = "/v2/sandboxes/sb1/checkpoints/step/fork"
	const forkReply = `{"sourceSandboxID":"sb1","step":"s1","artifactRef":"ref-1","created":1,"failed":0,
		"branches":[{"branch":0,"sandboxID":"new","accessToken":"private-capability"}]}`
	const rollbackReply = `{"sourceSandboxID":"sb1","step":"s1","artifactRef":"ref-1","created":0,"failed":1,
		"branches":[{"branch":0,"sandboxID":"new","accessToken":"private-capability","rolledBack":true},{"branch":1,"error":"spawn failed"}]}`
	for _, tc := range []struct {
		args, path, body, reply, table string
	}{
		{"batch --file batch.json", "/v2/sandboxes/batch", batch, batchReply, "1 rewind 404 - - - step or sandbox not found"},
		{"batch --file -", "/v2/sandboxes/batch", batch, batchReply, "2 delete 204 old"},
		{"fork-step sb1 s1 --count 1", forkPath, `{"step":"s1","count":1}`, forkReply, "0 new false"},
		{"fork-step sb1 s1 --count 2 --rollback-on-error --seed 1 --fixed-clock 0", forkPath, `{"step":"s1","count":2,"rollbackOnError":true,"deterministic":{"seed":1,"fixedClockUnix":0}}`, rollbackReply, "0 new true - 1 - false spawn failed"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-API-KEY") != "ops-management-secret" || len(r.TLS.PeerCertificates) != 0 {
					t.Error("expected management API key without a client certificate")
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method != http.MethodPost || r.RequestURI != tc.path || r.Header.Get("Content-Type") != "application/json" || string(body) != tc.body {
					t.Errorf("unexpected request: %s %s body=%q err=%v", r.Method, r.RequestURI, body, err)
				}
				io.WriteString(w, tc.reply)
			})
			t.Chdir(h.dir)
			if err := os.WriteFile("batch.json", []byte(batch), 0600); err != nil {
				t.Fatal(err)
			}
			p, err := loadProfile(h.config, "ops")
			if err != nil {
				t.Fatal(err)
			}
			old, err := saveCachedHandle(p, "old", "delete-me")
			if err != nil {
				t.Fatal(err)
			}
			args := strings.Fields("sandbox " + tc.args)
			for _, mode := range []string{"json", "table"} {
				var out, diag bytes.Buffer
				var input io.Reader
				if tc.args == "batch --file -" {
					input = strings.NewReader(batch)
				}
				exit := Run(t.Context(), append(args, "--config", h.config, "--profile", "ops", "-o", mode), input, &out, &diag)
				if exit != 0 || strings.Contains(out.String()+diag.String(), "private-capability") || strings.Contains(out.String(), "accessToken") {
					t.Fatalf("exit=%d out=%s diag=%s", exit, out.String(), diag.String())
				}
				if mode == "table" {
					if !strings.Contains(strings.Join(strings.Fields(out.String()), " "), tc.table) {
						t.Fatalf("missing %q in table: %s", tc.table, out.String())
					}
					continue
				}
				var env envelope
				if err := json.Unmarshal(out.Bytes(), &env); err != nil || env.Command != "sandbox "+args[1] || env.Status != "succeeded" || env.HTTPStatus != 200 {
					t.Fatalf("unexpected envelope: %s (err=%v)", out.String(), err)
				}
				data := env.Data.(map[string]any)
				if args[1] == "batch" {
					if data["failed"] != float64(1) || data["results"].([]any)[1].(map[string]any)["status"] != float64(404) {
						t.Fatalf("lost partial batch result: %v", data)
					}
					if _, err := os.Stat(old); !os.IsNotExist(err) {
						t.Fatalf("successful delete left cached handle: %v", err)
					}
				} else if data["artifactRef"] != "ref-1" || data["branches"].([]any)[0].(map[string]any)["sandboxID"] != "new" {
					t.Fatalf("lost fork details: %v", data)
				}
			}
			path, _ := cachedHandlePath("new")
			if tc.reply == rollbackReply {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("cached a rolled-back branch: %v", err)
				}
			} else if handle, err := loadHandle(path, p, "new"); err != nil || handle.Token != "private-capability" {
				t.Fatalf("missing or invalid private handle: %v", err)
			}
		})
	}
}

func TestForkStepHandleFailure(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != `{"step":"s1","count":64,"deterministic":{"seed":0,"fixedClockUnix":1700000000}}` {
			t.Errorf("fork request: %s err=%v", body, err)
		}
		io.WriteString(w, `{"step":"s1","created":1,"failed":63,"branches":[{"branch":0,"sandboxID":"new","accessToken":"private-token"}]}`)
	})
	// A file in place of the state directory prevents any handle writes.
	t.Setenv("XDG_STATE_HOME", h.config)
	exit, env, diag := h.runJSON("sandbox", "fork-step", "sb1", "s1", "--count", "64", "--seed", "0", "--fixed-clock", "1700000000")
	data, _ := env["data"].(map[string]any)
	failure, _ := env["error"].(map[string]any)
	if exit != 1 || failure["code"] != "handle_persistence_failed" || data["created"] != float64(1) || strings.Contains(diag, "private-token") {
		t.Fatalf("exit=%d env=%v diag=%s", exit, env, diag)
	}
	if _, leaked := data["branches"].([]any)[0].(map[string]any)["accessToken"]; leaked {
		t.Fatal("failed handle write leaked an access token")
	}
}

func TestSandboxBatchInputLimits(t *testing.T) {
	const create = `{"op":"create","templateID":"base"}`
	batch := func(n int) string { return `{"items":[` + strings.Repeat(create+",", n-1) + create + `]}` }
	full := batch(64)
	full += strings.Repeat(" ", (256<<10)-len(full))
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != full {
			t.Error("expected only the valid 64-item, 256 KiB request")
		}
		http.Error(w, "unavailable", 503)
	})
	args := []string{"--config", h.config, "sandbox", "batch", "--file", "-"}
	if exit := Run(t.Context(), args, strings.NewReader(full), io.Discard, io.Discard); exit != 8 {
		t.Fatalf("valid boundary request: exit=%d, want remote 503", exit)
	}
	for _, input := range []string{
		"", `{`, `{"items":[]}`, batch(65), full + " ", batch(1) + `{}`, `{"items":[],"items":[` + create + `]}`,
		`{"items":[{"op":"create","templateID":"base","extra":true}]}`, `{"items":[{"op":"unknown"}]}`,
		`{"deterministic":{"unknown":1},"items":[` + create + `]}`,
		`{"items":[{"op":"create"}]}`, `{"items":[{"op":"delete","sandboxID":"../bad"}]}`,
		`{"items":[{"op":"rewind","sandboxID":"sb1","step":".bad"}]}`,
	} {
		var diag bytes.Buffer
		exit := Run(t.Context(), args, strings.NewReader(input), io.Discard, &diag)
		if exit != 2 || !strings.Contains(diag.String(), "invalid_arguments") {
			t.Errorf("invalid batch %.80q: exit=%d diag=%s", input, exit, diag.String())
		}
	}
	for _, file := range []string{"-", filepath.Join(h.dir, "missing.json")} {
		if exit, _, _ := h.runJSON("sandbox", "batch", "--file", file); exit != 2 {
			t.Errorf("missing batch input: exit=%d", exit)
		}
	}
}
