package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestSandboxRewindCLI(t *testing.T) {
	const checkpoint = `{"name":"s1","sandboxID":"sb-1","createdAt":"2026-12-01T10:00:00Z","sequence":7,"active":true,"artifactRef":"ref-7"}`
	const stepTable = "NAME SEQUENCE ACTIVE CREATED ARTIFACT\ns1 7 true 2026-12-01T10:00:00Z ref-7"
	for _, tc := range []struct {
		args     []string
		request  string
		body     string
		status   int
		response string
		table    string
	}{
		{
			[]string{"step", "sb-1", "s1", "--overwrite"}, "POST /v2/sandboxes/sb-1/checkpoints/step",
			`{"step":"s1","overwrite":true}`, 201, checkpoint, stepTable,
		},
		{
			[]string{"steps", "sb-1"}, "GET /v2/sandboxes/sb-1/checkpoints/steps", "", 200,
			`{"sandboxID":"sb-1","generation":3,"steps":[` + checkpoint + `,{"name":"s0","sandboxID":"sb-1","createdAt":"2026-12-01T09:00:00Z","sequence":6,"active":false,"artifactRef":"ref-6"}]}`,
			"Generation: 3\n" + stepTable + "\ns0 6 false 2026-12-01T09:00:00Z ref-6",
		},
		{
			[]string{"rewind", "sb-1", "s1"}, "POST /v2/sandboxes/sb-1/rewind", `{"step":"s1"}`, 200,
			`{"sandboxID":"sb-1","step":"s1","generation":4,"previousGeneration":3,"restoredAt":"2026-12-01T10:05:00Z","identityPreserved":true,"envdPort":49983,"templateID":"base","leaseDeadline":"2026-12-01T11:00:00Z"}`,
			"SANDBOX STEP GENERATION PREVIOUS RESTORED\nsb-1 s1 4 3 2026-12-01T10:05:00Z",
		},
	} {
		t.Run(tc.args[0], func(t *testing.T) {
			h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-API-KEY") != "ops-management-secret" || len(r.TLS.PeerCertificates) != 0 {
					t.Error("expected management authentication")
				}
				if r.Method+" "+r.RequestURI != tc.request {
					t.Errorf("unexpected request: %s %s", r.Method, r.RequestURI)
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != tc.body || tc.body != "" && r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("content-type=%q body=%q err=%v", r.Header.Get("Content-Type"), body, err)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.response)
			})
			args := append([]string{"sandbox"}, tc.args...)
			exit, env, stderr := h.runJSON(args...)
			var data any
			if err := json.Unmarshal([]byte(tc.response), &data); err != nil {
				t.Fatal(err)
			}
			if exit != 0 || env["command"] != "sandbox "+tc.args[0] || env["status"] != "succeeded" || env["httpStatus"] != float64(tc.status) || !reflect.DeepEqual(env["data"], data) {
				t.Fatalf("exit=%d envelope=%v diag=%q", exit, env, stderr)
			}
			var out, diag bytes.Buffer
			exit = Run(t.Context(), append([]string{"--config", h.config}, args...), nil, &out, &diag)
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			for i, line := range lines {
				lines[i] = strings.Join(strings.Fields(line), " ")
			}
			if exit != 0 || strings.Join(lines, "\n") != tc.table {
				t.Fatalf("exit=%d table=%q diag=%q", exit, out.String(), diag.String())
			}
		})
	}
}

func TestSandboxRewindConflicts(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/sandboxes/sb-1/checkpoints/step" {
			if body, err := io.ReadAll(r.Body); err != nil || string(body) != `{"step":"s1","overwrite":false}` {
				t.Errorf("default step body=%q err=%v", body, err)
			}
		}
		w.WriteHeader(http.StatusConflict)
	})
	for _, tc := range []struct{ verb, hint string }{
		{"step", "step refused (409): step exists (pass --overwrite), sandbox busy, or writable volumes attached"},
		{"rewind", "rewind refused (409): sandbox busy or writable volumes attached"},
	} {
		var diag bytes.Buffer
		exit := Run(t.Context(), []string{"--config", h.config, "sandbox", tc.verb, "sb-1", "s1"}, nil, io.Discard, &diag)
		if exit != 5 || !strings.Contains(diag.String(), tc.hint) {
			t.Errorf("%s: exit=%d diag=%q", tc.verb, exit, diag.String())
		}
	}
}

func TestSandboxRewindArguments(t *testing.T) {
	for _, args := range []string{
		"step sb-1 ../bad", "rewind sb-1 _invalid", "step sb-1", "steps ../bad", "steps sb-1 extra",
		"step sb-1 s1 extra", "rewind sb-1 s1 --overwrite", "steps sb-1 --overwrite",
	} {
		var diag bytes.Buffer
		argv := append([]string{"--config", "/nonexistent/rewind.json", "sandbox"}, strings.Fields(args)...)
		exit := Run(t.Context(), argv, nil, io.Discard, &diag)
		if exit != 2 || !strings.Contains(diag.String(), "invalid_arguments") {
			t.Errorf("%s: exit=%d diag=%q", args, exit, diag.String())
		}
	}
	for _, mode := range []string{"raw", "jsonl"} {
		var out, diag bytes.Buffer
		exit := Run(t.Context(), []string{"--config", "/nonexistent/rewind.json", "-o", mode, "sandbox", "steps", "sb-1"}, nil, &out, &diag)
		if exit != 2 || !strings.Contains(out.String()+diag.String(), "unsupported_output") {
			t.Errorf("mode=%s: exit=%d out=%q diag=%q", mode, exit, out.String(), diag.String())
		}
	}
}
