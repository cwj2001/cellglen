package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIVersionWorksWithGlobalFlagsAndShortFlags(t *testing.T) {
	cases := [][]string{
		{"version"},
		{"--version"},
		{"-v"},
		{"--config", "/nonexistent/does-not-exist.json", "version"},
		{"-o", "json", "version"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var out, diag bytes.Buffer
			code := Run(context.Background(), args, strings.NewReader(""), &out, &diag)
			if code != 0 {
				t.Fatalf("expected exit 0 for %v, got %d (out=%q diag=%q)", args, code, out.String(), diag.String())
			}
			var decoded map[string]any
			if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
				t.Fatalf("expected JSON buildinfo for %v, got %q: %v", args, out.String(), err)
			}
			if decoded["command"] != "cellglen" {
				t.Fatalf("unexpected command for %v: %v", args, decoded)
			}
		})
	}
	var out, diag bytes.Buffer
	if code := Run(context.Background(), []string{"version", "extra"}, strings.NewReader(""), &out, &diag); code != 2 || !strings.Contains(diag.String(), "usage: cellglen version") {
		t.Fatalf("expected usage hint for extra version arg, got exit=%d diag=%q", code, diag.String())
	}
}

func TestCLIInvalidArgumentsReturnActionableHintsBeforeProfileLoad(t *testing.T) {
	// Point --config at a nonexistent path so any command that accidentally loads
	// the profile BEFORE validating CLI arguments fails with invalid_profile.
	missingCfg := []string{"--config", "/nonexistent/cellglen-cli-audit.json"}

	cases := []struct {
		name         string
		args         []string
		wantCode     int
		wantDiagPart string
	}{
		// Positional ID commands given a leading --flag
		{"egress-audit-leading-flag", []string{"egress", "audit", "--sandbox", "sbx-1", "--limit", "20"}, 2, "usage: cellglen egress audit SID"},
		{"egress-audit-extra-arg", []string{"egress", "audit", "sbx-1", "extra"}, 2, "usage: cellglen egress audit SID"},
		{"egress-audit-bad-limit", []string{"egress", "audit", "sbx-1", "--limit", "500"}, 2, "--limit must be 1..100"},
		{"node-sandboxes-missing-id", []string{"node", "sandboxes"}, 2, "usage: cellglen node sandboxes NODE_ID"},
		{"node-sandboxes-leading-flag", []string{"node", "sandboxes", "--node", "local"}, 2, "usage: cellglen node sandboxes NODE_ID"},
		{"node-list-extra-arg", []string{"node", "list", "extra"}, 2, "usage: cellglen node list"},
		{"node-policy-missing-get", []string{"node", "policy"}, 2, "usage: cellglen node policy get NODE_ID"},
		{"node-policy-get-missing-id", []string{"node", "policy", "get"}, 2, "usage: cellglen node policy get NODE_ID"},
		{"node-drain-leading-flag", []string{"node", "drain", "--wait", "worker-1"}, 2, "usage: cellglen node drain NODE_ID"},
		{"node-action-missing-id", []string{"node", "action"}, 2, "usage: cellglen node action ACTION_ID"},
		{"registry-extra-arg", []string{"node", "registry", "extra"}, 2, "usage: cellglen node registry"},
		{"register-missing-fields", []string{"node", "register", "n1"}, 2, "--address"},
		{"register-http", []string{"node", "register", "n1", "--identity", "n1", "--address", "http://n1", "--incarnation", "i1"}, 2, "HTTPS"},
		{"register-invalid-id", []string{"node", "register", "../bad"}, 2, "usage: cellglen node register"},
		{"remove-missing-revision", []string{"node", "remove", "n1"}, 2, "--revision"},
		{"remove-revision-overflow", []string{"node", "remove", "n1", "--revision", "9223372036854775808"}, 2, "--revision"},
		{"label-zero-revision", []string{"node", "label", "n1", "--revision", "0", "--label", "zone=a"}, 2, "--revision"},
		{"label-empty", []string{"node", "label", "n1", "--revision", "1"}, 2, "--label"},
		{"label-duplicate", []string{"node", "label", "n1", "--revision", "1", "--label", "a=b", "--label", "a=c"}, 2, "--label"},
		{"label-invalid", []string{"node", "label", "n1", "--revision", "1", "--label", "bad key=x"}, 2, "--label"},
		{"label-missing-value", []string{"node", "label", "n1", "--revision", "1", "--label", "bad"}, 2, "KEY=VALUE"},
		{"fence-missing-incarnation", []string{"node", "fence", "n1"}, 2, "--incarnation"},
		{"fence-invalid-incarnation", []string{"node", "fence", "n1", "--incarnation", "i/1"}, 2, "--incarnation"},
		{"fence-wrong-flag", []string{"node", "fence", "n1", "--revision", "1"}, 2, "not defined"},
		{"batch-no-file", []string{"sandbox", "batch"}, 2, "--file"},
		{"batch-extra-arg", []string{"sandbox", "batch", "--file", "-", "extra"}, 2, "usage: cellglen sandbox batch"},
		{"fork-id", []string{"sandbox", "fork-step", "../bad", "s1", "--count", "1"}, 2, "usage: cellglen sandbox fork-step"},
		{"fork-step", []string{"sandbox", "fork-step", "sb1", "_bad", "--count", "1"}, 2, "usage: cellglen sandbox fork-step"},
		{"fork-count-required", []string{"sandbox", "fork-step", "sb1", "s1"}, 2, "--count"},
		{"fork-count-low", []string{"sandbox", "fork-step", "sb1", "s1", "--count", "0"}, 2, "1..64"},
		{"fork-count-high", []string{"sandbox", "fork-step", "sb1", "s1", "--count", "65"}, 2, "1..64"},
		{"fork-missing-clock", []string{"sandbox", "fork-step", "sb1", "s1", "--count", "1", "--seed", "0"}, 2, "--fixed-clock"},
		{"fork-missing-seed", []string{"sandbox", "fork-step", "sb1", "s1", "--count", "1", "--fixed-clock", "0"}, 2, "--seed"},
		{"fork-invalid-seed", []string{"sandbox", "fork-step", "sb1", "s1", "--count", "1", "--seed", "-1"}, 2, "invalid value"},

		// Secret & sandbox network validate arguments BEFORE loading profile
		{"secret-missing-sub", []string{"secret"}, 2, "usage: cellglen secret"},
		{"secret-create-extra-pos", []string{"secret", "create", "openai", "extra", "--value-stdin"}, 2, "unexpected positional argument"},
		{"secret-update-extra-pos", []string{"secret", "update", "openai", "extra", "--value-stdin"}, 2, "unexpected positional argument"},
		{"secret-create-missing-value", []string{"secret", "create", "openai"}, 2, "--value-file or --value-stdin"},
		{"secret-get-missing-id", []string{"secret", "get"}, 2, "usage: cellglen secret get"},
		{"secret-delete-leading-flag", []string{"secret", "delete", "--name", "openai"}, 2, "usage: cellglen secret delete"},
		{"secret-list-bad-limit", []string{"secret", "list", "--limit", "0"}, 2, "usage: cellglen secret list"},
		{"sandbox-network-missing-set", []string{"sandbox", "network"}, 2, "usage: cellglen sandbox network set SID"},
		{"sandbox-network-extra-pos", []string{"sandbox", "network", "set", "sbx-1", "extra"}, 2, "unexpected positional argument"},
		{"sandbox-network-bad-rule", []string{"sandbox", "network", "set", "sbx-1", "--rule", "broken"}, 2, "--rule must use HOST:HEADER=VALUE"},
		{"sandbox-network-clear-conflict", []string{"sandbox", "network", "set", "sbx-1", "--clear", "--allow-internet"}, 2, "--clear cannot be combined"},
		{"diag-node-zero-limit", []string{"diagnostics", "node", "local", "--limit", "0"}, 2, "--limit and --cursor are not supported"},
		{"diag-sandbox-zero-limit", []string{"diagnostics", "sandbox", "sbx-1", "--limit", "0"}, 2, "--limit must be 1.."},

		// Lifecycle commands return actionable hints instead of bare invalid_arguments_or_receipt
		{"sandbox-get-missing-id", []string{"sandbox", "get"}, 2, "usage: cellglen sandbox get ID"},
		{"sandbox-get-leading-flag", []string{"sandbox", "get", "--id", "sbx-1"}, 2, "usage: cellglen sandbox get ID"},
		{"sandbox-list-bad-limit", []string{"sandbox", "list", "--limit", "5000"}, 2, "--limit must be 1..1000"},
		{"snapshot-list-bad-limit", []string{"snapshot", "list", "--limit", "5000"}, 2, "--limit must be 1..1000"},
		{"sandbox-timeout-missing-seconds", []string{"sandbox", "timeout", "sbx-1"}, 2, "--seconds is required"},
		{"sandbox-suspend-missing-level", []string{"sandbox", "suspend", "sbx-1"}, 2, "--level must be resident, hibernate, or remote"},
		{"sandbox-pause-disallows-level", []string{"sandbox", "pause", "sbx-1", "--level", "hibernate"}, 2, "--level is not supported by sandbox pause"},
		{"sandbox-resume-disallows-level", []string{"sandbox", "resume", "sbx-1", "--level", "resident"}, 2, "--level is not supported by sandbox resume"},
		{"sandbox-get-disallows-receipt", []string{"sandbox", "get", "sbx-1", "--receipt", "/tmp/r.json"}, 2, "--receipt is only supported"},

		// Diagnostics commands return actionable hints
		{"diag-node-missing-id", []string{"diagnostics", "node"}, 2, "usage: cellglen diagnostics node NODE_ID"},
		{"diag-sandbox-leading-flag", []string{"diagnostics", "sandbox", "--limit", "5", "sbx-1"}, 2, "usage: cellglen diagnostics sandbox SID"},
		{"diag-node-disallows-limit", []string{"diagnostics", "node", "local", "--limit", "5"}, 2, "--limit and --cursor are not supported"},
		{"diag-backlog-missing-node", []string{"diagnostics", "backlog"}, 2, "--node ID is required"},
		{"diag-backlog-extra-pos", []string{"diagnostics", "backlog", "--node", "local", "extra"}, 2, "unexpected positional argument"},
		{"diag-ops-disallows-key", []string{"diagnostics", "operations", "--node", "local", "--key", "k"}, 2, "--key is only supported"},
		{"diag-metrics-table-refused", []string{"diagnostics", "metrics", "--node", "local", "-o", "table"}, 2, "only supports -o raw Prometheus output"},

		// Config check
		{"config-check-extra-pos", []string{"config", "check", "extra"}, 2, "takes no positional arguments"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, diag bytes.Buffer
			fullArgs := append(append([]string{}, missingCfg...), tc.args...)
			code := Run(context.Background(), fullArgs, strings.NewReader(""), &out, &diag)
			if code != tc.wantCode {
				t.Fatalf("args=%v exit=%d want=%d (out=%q diag=%q)", tc.args, code, tc.wantCode, out.String(), diag.String())
			}
			gotDiag := diag.String()
			if strings.Contains(gotDiag, "invalid_profile") {
				t.Fatalf("args=%v loaded profile before validating arguments: %q", tc.args, gotDiag)
			}
			if !strings.Contains(gotDiag, tc.wantDiagPart) {
				t.Fatalf("args=%v diag=%q missing expected hint %q", tc.args, gotDiag, tc.wantDiagPart)
			}
		})
	}
}

func TestCLIHelpListsSandboxNetworkAndAllGroupsRenderHelp(t *testing.T) {
	groups := []string{
		"up", "artifacts", "init", "env", "ca", "cluster", "host", "service", "serve", "doctor",
		"template", "sandbox", "exec", "file", "tcp", "snapshot", "checkpoint",
		"node", "secret", "egress", "diagnostics", "config",
	}
	for _, g := range groups {
		var out, diag bytes.Buffer
		if code := Run(context.Background(), []string{g, "--help"}, strings.NewReader(""), &out, &diag); code != 0 {
			t.Fatalf("%s --help exited %d (diag=%q)", g, code, diag.String())
		}
		if !strings.Contains(out.String(), "Usage:") {
			t.Fatalf("%s --help missing Usage header: %q", g, out.String())
		}
		if g == "sandbox" {
			for _, cmd := range []string{"sandbox network set", "sandbox step ", "sandbox steps ", "sandbox rewind ", "sandbox batch ", "sandbox fork-step ", "sandbox volume attach ", "sandbox volume detach ", "sandbox volume list "} {
				if !strings.Contains(out.String(), cmd) {
					t.Fatalf("sandbox --help must document %q: %q", cmd, out.String())
				}
			}
		}
		if g == "node" {
			for _, cmd := range []string{"node registry", "node register ID", "node label ID", "node taints ID", "node fence ID", "node remove ID"} {
				if !strings.Contains(out.String(), cmd) {
					t.Fatalf("node --help must document %q: %q", cmd, out.String())
				}
			}
		}
		if g == "tcp" && !strings.Contains(out.String(), "tcp endpoint SID --port PORT") {
			t.Fatalf("tcp --help missing native TLS command: %q", out.String())
		}
		if g == "tcp" && !strings.Contains(out.String(), `ProxyCommand="cellglen tcp forward SID 22 --stdio"`) {
			t.Fatalf("tcp --help missing SSH example: %q", out.String())
		}
	}

	// serve subcommand --help after flags must print help and exit 0 (not exit 1).
	for _, args := range [][]string{
		{"serve", "controller", "--help"},
		{"serve", "controller", "--config", "/tmp/c.json", "--help"},
		{"serve", "node-agent", "--help"},
		{"serve", "gateway", "--help"},
	} {
		var out, diag bytes.Buffer
		if code := Run(context.Background(), args, strings.NewReader(""), &out, &diag); code != 0 || !strings.Contains(out.String(), "Usage:") {
			t.Fatalf("%v exited %d (out=%q diag=%q)", args, code, out.String(), diag.String())
		}
	}

	// Empty --config= or --profile= must fail with exit 2.
	for _, args := range [][]string{
		{"--config=", "sandbox", "list"},
		{"--profile=", "sandbox", "list"},
	} {
		var out, diag bytes.Buffer
		if code := Run(context.Background(), args, strings.NewReader(""), &out, &diag); code != 2 {
			t.Fatalf("%v exited %d, want 2 (diag=%q)", args, code, diag.String())
		}
	}
}

func TestRemoteRefusalDoesNotEchoNestedSandboxTokens(t *testing.T) {
	for _, field := range []string{"envdAccessToken", "TrAfFiCAccessToken"} {
		t.Run(field, func(t *testing.T) {
			const secret = "private-sandbox-capability"
			data := map[string]any{
				"code": "bad_request", "message": "refused " + secret, "hint": "do not expose " + secret,
				"nested": []any{map[string]any{field: secret}},
			}
			got := remoteJSONError(data, http.StatusBadRequest, "", nil)
			if got.ServerCode != "bad_request" || got.Message != "" || got.Hint != "" {
				t.Fatalf("wrong safe refusal: %+v", got)
			}
		})
	}
}

func TestCLIBatch2HardeningRegressions(t *testing.T) {
	// 1. sandbox connect returning HTTP 201 (wake from pause/hibernate) succeeds,
	//    writes handle with real token, and redacts token in receipt!
	var connectSecret = "tok-super-secret-wake-201"
	const trafficSecret = "private-traffic-capability"
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/sandboxes/sbx-wake/connect":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sandboxID":          "sbx-wake",
				"templateID":         "base",
				"state":              "running",
				"envdAccessToken":    connectSecret,
				"trafficAccessToken": trafficSecret,
				"envdVersion":        "0.10.0+cellglen.native1",
				"nested": []any{map[string]any{
					"envdAccessToken":    connectSecret + "-nested",
					"TrAfFiCAccessToken": trafficSecret + "-nested",
					"state":              "running",
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/files":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/process.Process/Start":
			w.Header().Set("Content-Type", "application/connect+json")
			w.WriteHeader(http.StatusOK)
			trailer := []byte(`{"error":{"code":"not_found","message":"missing cmd"}}`)
			frame := connectFrame(trailer)
			frame[0] = 2
			_, _ = w.Write(frame)
		case r.Method == http.MethodGet && r.URL.Path == "/secrets":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Next-Token", "tok-page-2")
			_ = json.NewEncoder(w).Encode([]map[string]any{{"secretID": "sec-1", "name": "openai", "currentVersion": 1}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	privDir := filepath.Join(t.TempDir(), "priv")
	if err := os.Mkdir(privDir, 0700); err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(privDir, "connect.jsonl")
	exit, env, diag := h.runJSON("sandbox", "connect", "sbx-wake", "--receipt", receiptPath)
	if exit != 0 || env["status"] != "succeeded" || env["httpStatus"] != float64(201) {
		t.Fatalf("sandbox connect 201 failed: exit=%d env=%v diag=%s", exit, env, diag)
	}
	receiptBytes, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	output, err := json.Marshal(env["data"])
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{output, receiptBytes, []byte(diag)} {
		for _, secret := range []string{connectSecret, trafficSecret, "envdAccessToken", "trafficAccessToken"} {
			if bytes.Contains(bytes.ToLower(data), []byte(strings.ToLower(secret))) {
				t.Fatal("sandbox connect emitted a sandbox token or its field")
			}
		}
	}
	if !bytes.Contains(output, []byte(`"nested":[{"state":"running"}]`)) {
		t.Fatalf("redaction discarded unrelated response data: %s", output)
	}
	handlePath, _ := env["handle"].(string)
	if handlePath == "" {
		t.Fatalf("sandbox connect did not persist handle: %v", env)
	}
	handleBytes, err := os.ReadFile(handlePath)
	if err != nil || !strings.Contains(string(handleBytes), connectSecret) {
		t.Fatalf("handle file missing real token: err=%v", err)
	}
	if bytes.Contains(handleBytes, []byte(trafficSecret)) {
		t.Fatal("command persisted traffic token in an envd handle")
	}

	// 2. Data client has Timeout == 0 (for long streaming exec) while keeping ResponseHeaderTimeout > 0.
	p, err := loadProfile(h.config, "")
	if err != nil {
		t.Fatal(err)
	}
	dataClient, _, err := newClient(p, "data")
	if err != nil {
		t.Fatal(err)
	}
	defer closeClient(dataClient)
	if dataClient.Timeout != 0 {
		t.Fatalf("data client Timeout = %v, want 0 for streaming exec", dataClient.Timeout)
	}
	if tr, ok := dataClient.Transport.(*http.Transport); !ok || tr.ResponseHeaderTimeout <= 0 {
		t.Fatalf("data client missing ResponseHeaderTimeout: %+v", dataClient.Transport)
	}

	// 3. file get on 404 MUST NOT create a 0-byte file at --out!
	outFile := filepath.Join(privDir, "missing.txt")
	exit, _, _ = h.runJSON("file", "get", "sbx-wake", "/no/such/file", "--handle", handlePath, "--out", outFile)
	if exit != 4 {
		t.Fatalf("file get 404 exit=%d want 4", exit)
	}
	if _, statErr := os.Lstat(outFile); !os.IsNotExist(statErr) {
		t.Fatalf("file get 404 left output file behind: err=%v", statErr)
	}

	// 4. exec run returning pre-start Connect trailer error not_found exits 4 (definite), not 6 (unknown)!
	var execOut, execDiag bytes.Buffer
	execExit := Run(context.Background(), []string{"--config", h.config, "-o", "raw", "exec", "run", "sbx-wake", "--handle", handlePath, "--", "/no-such-bin"}, strings.NewReader(""), &execOut, &execDiag)
	if execExit != 4 {
		t.Fatalf("pre-start Connect trailer not_found exited %d, want 4 (diag=%q)", execExit, execDiag.String())
	}

	// 5. secret list -o json includes nextToken, and secret create rejects NUL / invalid UTF-8!
	exit, env, _ = h.runJSON("secret", "list")
	if exit != 0 {
		t.Fatalf("secret list -o json failed: exit=%d env=%v", exit, env)
	}
	secData, _ := env["data"].(map[string]any)
	if secData["nextToken"] != "tok-page-2" {
		t.Fatalf("secret list -o json missing nextToken: %v", secData)
	}
	var badSecOut, badSecDiag bytes.Buffer
	badSecCode := Run(context.Background(), []string{"--config", h.config, "secret", "create", "bin", "--value-stdin"}, bytes.NewReader([]byte("abc\x00def")), &badSecOut, &badSecDiag)
	if badSecCode != 2 || !strings.Contains(badSecDiag.String(), "UTF-8") {
		t.Fatalf("NUL secret value not rejected: exit=%d diag=%q", badSecCode, badSecDiag.String())
	}
}
