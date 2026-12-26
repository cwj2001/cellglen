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
  "items":[{"op":"create","templateID":"base","timeoutSeconds":300,"metadata":{"k":"v"},
            "envVars":{"RUN":"local"},"httpPorts":[],"tcpPorts":[9000],"allowInternetAccess":false,"autoPause":true},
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

func TestForkStepRollbackSurvivors(t *testing.T) {
	const reply = `{"sourceSandboxID":"sb1","step":"s1","artifactRef":"build-1","created":2,"failed":1,
		"branches":[{"branch":0,"sandboxID":"fork-first","accessToken":"first-private-capability","error":"rollback_failed"},
		            {"branch":1,"rolledBack":true},
		            {"branch":2,"sandboxID":"fork-second","accessToken":"second-private-capability","error":"rollback_failed"},
		            {"branch":3,"error":"spawn_failed"}]}`
	for _, mode := range []string{"table", "json"} {
		t.Run(mode, func(t *testing.T) {
			h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if r.Method != http.MethodPost || r.URL.Path != "/v2/sandboxes/sb1/checkpoints/step/fork" ||
					r.Header.Get("X-API-KEY") != "ops-management-secret" || len(r.TLS.PeerCertificates) != 0 ||
					r.Header.Get("Content-Type") != "application/json" || err != nil ||
					string(body) != `{"step":"s1","count":4,"rollbackOnError":true}` {
					t.Errorf("unexpected authenticated fork-step request: %s %s", r.Method, r.URL)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, reply)
			})
			var out, diag bytes.Buffer
			exit := Run(t.Context(), []string{"--config", h.config, "-o", mode, "sandbox", "fork-step", "sb1", "s1", "--count", "4", "--rollback-on-error"}, nil, &out, &diag)
			if exit != 8 || strings.Contains(out.String()+diag.String(), "private-capability") || strings.Contains(out.String()+diag.String(), "accessToken") {
				t.Fatalf("rollback failed exit/status or capability redaction: exit=%d", exit)
			}
			if mode == "table" {
				table := strings.Join(strings.Fields(out.String()), " ")
				want := "BRANCH SANDBOX ROLLED BACK ERROR 0 fork-first false rollback_failed 1 - true - 2 fork-second false rollback_failed 3 - false spawn_failed"
				if !strings.Contains(table, want) || !strings.Contains(diag.String(), "some sandboxes are still running") {
					t.Fatalf("missing rollback warning or branch table: out=%q diag=%q", out.String(), diag.String())
				}
			} else {
				var env envelope
				if err := json.Unmarshal(out.Bytes(), &env); err != nil || env.Status != "failed" ||
					env.HTTPStatus != http.StatusInternalServerError || env.Error == nil || env.Error.Code != "fork_step_rollback_incomplete" {
					t.Fatalf("wrong failed envelope: out=%s, err=%v", out.String(), err)
				}
				data, _ := env.Data.(map[string]any)
				rows, _ := data["branches"].([]any)
				if data["created"] != float64(2) || data["failed"] != float64(1) || len(rows) != 4 ||
					mapStr(rows[0].(map[string]any), "sandboxID") != "fork-first" ||
					mapStr(rows[2].(map[string]any), "sandboxID") != "fork-second" || !strings.Contains(env.Error.Message, "some sandboxes are still running") {
					t.Fatalf("missing redacted partial result: %s", out.String())
				}
			}
			p, err := loadProfile(h.config, "ops")
			if err != nil {
				t.Fatal(err)
			}
			for sid, token := range map[string]string{"fork-first": "first-private-capability", "fork-second": "second-private-capability"} {
				path, err := cachedHandlePath(sid)
				if err != nil {
					t.Fatal(err)
				}
				handle, err := loadHandle(path, p, sid)
				if err != nil || handle.Token != token {
					t.Fatalf("missing or invalid survivor handle for %s: %v", sid, err)
				}
			}
		})
	}
}

func TestForkStepRollbackSkipsBadHandlesAndKeepsProcessing(t *testing.T) {
	const reply = `{"sourceSandboxID":"sb1","step":"s1","created":2,"failed":1,"unexpected":{"envdAccessToken":"extra-private-value"},
		"branches":[null,
		            {"branch":1,"sandboxID":"../bad","accessToken":"bad-private-value","error":"<html>bad</html>"},
		            {"branch":2,"sandboxID":"rolled-out","accessToken":"old-private-value","rolledBack":true},
		            {"branch":3,"sandboxID":"broken-token","accessToken":"bad\u0000private-value"},
		            {"branch":4,"sandboxID":"blocked-cache","accessToken":"uncached-private-value","error":"rollback_failed"},
		            {"branch":5,"sandboxID":"last-survivor","accessToken":"last-private-value","error":"rollback_failed"}]}`
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, reply)
	})
	p, err := loadProfile(h.config, "ops")
	if err != nil {
		t.Fatal(err)
	}
	blocked, err := statePath("handles", "blocked-cache.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	exit, env, _ := h.runJSON("sandbox", "fork-step", "sb1", "s1", "--count", "6", "--rollback-on-error")
	rendered, _ := json.Marshal(env)
	failure, _ := env["error"].(map[string]any)
	if exit != 8 || env["httpStatus"] != float64(500) || env["status"] != "failed" ||
		!strings.Contains(mapStr(failure, "message"), "Could not cache") || !strings.Contains(string(rendered), "last-survivor") {
		t.Fatalf("lost failure status, warning, or surviving identity: exit=%d", exit)
	}
	for _, forbidden := range []string{"private-value", "accessToken", "envdAccessToken", `\u003c`, "../bad", "rolled-out"} {
		if bytes.Contains(rendered, []byte(forbidden)) {
			t.Fatalf("unsafe rollback result field: %q", forbidden)
		}
	}
	for _, sid := range []string{"rolled-out", "broken-token"} {
		path, err := cachedHandlePath(sid)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("unexpected cached handle for %s: %v", sid, err)
		}
	}
	path, err := cachedHandlePath("last-survivor")
	if err != nil {
		t.Fatal(err)
	}
	if handle, err := loadHandle(path, p, "last-survivor"); err != nil || handle.Token != "last-private-value" {
		t.Fatalf("earlier malformed rows or failed persistence prevented caching the last survivor: %v", err)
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

func TestProfileJSONRemoteErrorDetails(t *testing.T) {
	rawToken := strings.Repeat("a", 48)
	for _, tc := range []struct {
		name, body, message string
		status, exit        int
		serverCode          any
	}{
		{"structured conflict", `{"code":409,"message":"step fork rolled back"}`, "step fork rolled back", 409, 5, float64(409)},
		{"stable server subtype", `{"code":404,"error_code":"step_not_found","message":"step not found"}`, "step not found", 404, 4, "step_not_found"},
		{"string code", `{"code":"temporarily_unavailable","message":"step service unavailable"}`, "step service unavailable", 503, 8, "temporarily_unavailable"},
		{"HTML response", `<html>private-detail</html>`, "", 502, 8, nil},
		{"HTML message", `{"code":500,"message":"<html>private-detail</html>"}`, "", 500, 8, float64(500)},
		{"control message", `{"code":401,"message":"private-detail\u001b[31m\nsecond line"}`, "", 401, 3, float64(401)},
		{"bidi control", `{"code":403,"message":"private-detail\u202e"}`, "", 403, 3, float64(403)},
		{"management key", `{"code":409,"message":"request used ops-management-secret"}`, "", 409, 5, float64(409)},
		{"known response capability", `{"code":500,"message":"request used private-detail","nested":{"accessToken":"private-detail"}}`, "", 500, 8, float64(500)},
		{"unlabeled CellGlen token", `{"code":500,"message":"request used ` + rawToken + `"}`, "", 500, 8, float64(500)},
		{"bearer token", `{"code":500,"message":"Bearer private-detail"}`, "", 500, 8, float64(500)},
		{"invalid code", `{"code":"bad\ncode","message":"private-detail"}`, "", 400, 5, nil},
		{"trailing JSON", `{"code":403,"message":"private-detail"}{}`, "", 403, 3, nil},
		{"oversized JSON", `{"code":404,"message":"private-detail"}` + strings.Repeat(" ", maxResponse), "", 404, 4, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			for _, mode := range []string{"json", "table"} {
				var out, diag bytes.Buffer
				exit := Run(t.Context(), []string{"--config", h.config, "-o", mode, "sandbox", "fork-step", "sb1", "s1", "--count", "1", "--rollback-on-error"}, nil, &out, &diag)
				if exit != tc.exit {
					t.Errorf("%s exit=%d, want %d", mode, exit, tc.exit)
				}
				for _, s := range []string{"private-detail", rawToken, "ops-management-secret", "<html>", "\x1b", "\u202e"} {
					if strings.Contains(out.String()+diag.String(), s) {
						t.Fatalf("%s exposed unsafe error data", mode)
					}
				}
				if mode == "table" {
					if out.Len() != 0 || !strings.Contains(diag.String(), "remote_refusal") ||
						tc.message != "" && !strings.Contains(diag.String(), tc.message) {
						t.Errorf("missing refusal diagnostic: out=%q diag=%q", out.String(), diag.String())
					}
					continue
				}
				var env envelope
				if err := json.Unmarshal(out.Bytes(), &env); err != nil || env.Status != "failed" || env.HTTPStatus != tc.status ||
					env.Data != nil || env.Error == nil || env.Error.Code != "remote_refusal" ||
					env.Error.ServerCode != tc.serverCode || env.Error.Message != tc.message {
					t.Errorf("unexpected failed envelope: %s (err=%v)", out.String(), err)
				}
			}
		})
	}
}

func TestForkStepRefusalCannotCacheOtherSources(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"sourceSandboxID":"other-source","step":"s1","created":1,"failed":1,
			"branches":[{"branch":0,"sandboxID":"unrelated","accessToken":"unrelated-private-token","error":"rollback_failed"}]}`)
	})
	exit, env, _ := h.runJSON("sandbox", "fork-step", "sb1", "s1", "--count", "1", "--rollback-on-error")
	failure, _ := env["error"].(map[string]any)
	if exit != 8 || failure["code"] != "remote_refusal" || env["data"] != nil {
		t.Fatalf("unrelated response was treated as the result of this fork: exit=%d", exit)
	}
	path, err := cachedHandlePath("unrelated")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("cached a capability for an unrelated fork: %v", err)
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
