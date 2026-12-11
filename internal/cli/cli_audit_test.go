package cli

import (
	"bytes"
	"context"
	"encoding/json"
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
		"up", "artifacts", "init", "cluster", "host", "service", "serve", "doctor",
		"template", "sandbox", "exec", "file", "snapshot", "checkpoint",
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
		if g == "sandbox" && !strings.Contains(out.String(), "sandbox network set") {
			t.Fatalf("sandbox --help must document 'sandbox network set': %q", out.String())
		}
	}
}
