package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTemplateInspectOutput(t *testing.T) {
	id := "tpl-" + strings.Repeat("a", 64)
	manifest, bundle, recipe := strings.Repeat("1", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	dockerfile := "FROM debian:stable\nRUN echo hello > /tmp/greeting && echo ready\n"
	data := map[string]any{
		"templateID": id, "buildID": "build-one", "managed": true, "status": "ready",
		"manifestSHA256": manifest, "bundleSHA256": bundle, "dockerfileSHA256": recipe,
		"baseImage": "debian:stable", "preset": "browser", "dockerfile": dockerfile,
		"hasDockerfile": true, "hasBuildArgs": true, "buildArgs": map[string]string{"PRIVATE_LABEL": "private-argument-value"},
		"withS3FS": false, "startCmd": "service browser start", "readyCmd": "test -s /run/browser.pid",
		"shmMiB": 512, "cpuCount": 2, "memoryMB": 2048, "diskSizeMB": 4096, "readyNodes": 1,
		"chromiumFlags": []string{"--no-sandbox", "--headless"}, "tags": []string{"v1", "stable"}, "aliases": []string{"browser"},
	}
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/v3/templates/"+id || r.Header.Get("X-API-KEY") != "ops-management-secret" {
			t.Errorf("unexpected template detail request %s %s or incorrect API authorization", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(data)
	})

	for _, tc := range []struct {
		name string
		args []string
		show bool
	}{
		{name: "default"},
		{name: "explicit false", args: []string{"--show-dockerfile=false"}},
		{name: "flag", args: []string{"--show-dockerfile"}, show: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diag bytes.Buffer
			args := append([]string{"--config", h.config, "template", "inspect", id}, tc.args...)
			code := Run(t.Context(), args, nil, &out, &diag)
			if code != 0 || diag.Len() != 0 {
				t.Fatalf("inspect exit=%d; stderr=%q", code, diag.String())
			}
			table, preview, shown := strings.Cut(out.String(), "\nDockerfile:\n")
			if shown != tc.show || (shown && preview != "  "+strings.ReplaceAll(strings.TrimSuffix(dockerfile, "\n"), "\n", "\n  ")+"\n") || strings.Contains(table, "FROM debian:stable") {
				t.Fatalf("Dockerfile visibility or layout mismatch: %q", out.String())
			}
			rows := make(map[string]string)
			for _, line := range strings.Split(table, "\n") {
				if label, value, ok := strings.Cut(line, ":"); ok {
					rows[label] = strings.TrimSpace(value)
				}
			}
			for label, want := range map[string]string{
				"Template ID": id, "Build ID": "build-one", "Managed": "true", "Status": "ready",
				"Manifest SHA-256": manifest, "Bundle SHA-256": bundle, "Dockerfile SHA-256": recipe,
				"Base image": "debian:stable", "Preset": "browser", "Has Dockerfile": "true", "Has build args": "true",
				"With S3FS": "false", "Start command": "service browser start", "Ready command": "test -s /run/browser.pid",
				"Shared memory (MiB)": "512", "Chromium flags": "--no-sandbox, --headless", "vCPUs": "2",
				"Memory (MiB)": "2048", "Disk (MiB)": "4096", "Ready nodes": "1", "Tags": "v1, stable", "Aliases": "browser",
			} {
				if rows[label] != want {
					t.Errorf("%s = %q, want %q", label, rows[label], want)
				}
			}
			if strings.Contains(out.String(), "private-argument-value") || strings.Contains(out.String(), "PRIVATE_LABEL") {
				t.Fatal("table exposed build arguments")
			}
		})
	}
}

func TestTemplateInspectPinnedImageAndCommands(t *testing.T) {
	image := "ubuntu@sha256:" + strings.Repeat("a", 64)
	alias := "tpl-" + strings.Repeat("b", 64)
	const start = "serve < input > output 2>&1 &"
	const ready = "cat < output | grep ready && test -s output"
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"templateID": "app", "baseImage": image, "aliases": []string{alias, "bad/alias", "bad\x1b[2J"},
			"startCmd": start, "readyCmd": ready,
		})
	})
	var out, diag bytes.Buffer
	if code := Run(t.Context(), []string{"--config", h.config, "template", "inspect", "app"}, nil, &out, &diag); code != 0 {
		t.Fatalf("inspect exit=%d: %s", code, diag.String())
	}
	for _, value := range []string{image, alias, start, ready} {
		if !strings.Contains(out.String(), value) {
			t.Errorf("missing %q in %q", value, out.String())
		}
	}
	if strings.Contains(out.String(), "bad") {
		t.Errorf("displayed an invalid alias: %q", out.String())
	}
}

func TestTemplateInspectEscapesAndBoundsTableButKeepsFullJSONRecipe(t *testing.T) {
	const id = "test-template"
	const firstLines = "FROM scratch\n\tRUN echo café\x1b[2J\r\x00\u009b\u202e\n"
	dockerfile := firstLines + strings.Repeat("漢\x1b", 3000) + "\nRECIPE_END\n"
	badDigest := strings.Repeat("z", 64)
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"templateID": id, "managed": true, "status": "ready", "dockerfile": dockerfile, "hasDockerfile": true,
			"manifestSHA256": badDigest, "bundleSHA256": strings.Repeat("b", 63), "dockerfileSHA256": "\x1b[2J",
			"baseImage": "bad\x1b[2J", "startCmd": "first\nInjected row:", "readyCmd": "token=elsewhere",
			"tags": []string{"stable", "\u202e"}, "hasBuildArgs": true, "buildArgs": map[string]string{"BUILD_VALUE": "do-not-print"},
		})
	})
	var out, diag bytes.Buffer
	if code := Run(t.Context(), []string{"--config", h.config, "template", "inspect", id, "--show-dockerfile"}, nil, &out, &diag); code != 0 {
		t.Fatalf("inspect exit=%d; stderr=%q", code, diag.String())
	}
	table, preview, found := strings.Cut(out.String(), "\nDockerfile:\n")
	if !found || !strings.HasPrefix(preview, "  FROM scratch\n  "+`\tRUN echo café\x1b[2J\r\x00\u009b\u202e`+"\n") ||
		!strings.HasSuffix(preview, "  [truncated]\n") || len(preview) > 8300 || !utf8.ValidString(preview) || strings.Contains(preview, "RECIPE_END") {
		t.Fatalf("unsafe or unbounded preview of %d bytes: %.200q", len(preview), preview)
	}
	for _, forbidden := range []string{"\x1b", "\r", "\t", "\x00", "\u009b", "\u202e", "Injected row", "token=elsewhere", "BUILD_VALUE", "do-not-print"} {
		if strings.Contains(out.String(), forbidden) {
			t.Errorf("table exposed %q", forbidden)
		}
	}
	for _, label := range []string{"Manifest SHA-256:", "Bundle SHA-256:", "Dockerfile SHA-256:", "Base image:", "Start command:", "Ready command:"} {
		_, row, ok := strings.Cut(table, label)
		if value, _, _ := strings.Cut(row, "\n"); !ok || strings.TrimSpace(value) != "-" {
			t.Errorf("invalid %s cell was not suppressed", label)
		}
	}
	if !strings.Contains(table, "stable") {
		t.Error("safe tags were lost with the unsafe tag")
	}

	for _, extra := range [][]string{nil, {"--show-dockerfile"}} {
		code, result, stderr := h.runJSON(append([]string{"template", "inspect", id}, extra...)...)
		fields, _ := result["data"].(map[string]any)
		if code != 0 || stderr != "" || result["command"] != "template inspect" || fields["dockerfile"] != dockerfile || fields["hasBuildArgs"] != true {
			t.Fatalf("JSON inspect failed or altered the recipe: exit=%d stderr=%q", code, stderr)
		}
		encoded, _ := json.Marshal(result)
		if _, ok := fields["buildArgs"]; ok || bytes.Contains(encoded, []byte("do-not-print")) || bytes.Contains(encoded, []byte("BUILD_VALUE")) {
			t.Fatal("JSON exposed build arguments")
		}
	}
}

func TestTemplateInspectResolvesAlias(t *testing.T) {
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/templates/py" {
			t.Errorf("unexpected alias path %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"templateID":"runtime","aliases":["py"],"managed":true}`))
	})
	code, result, stderr := h.runJSON("template", "inspect", "py")
	if code != 0 || stderr != "" || result["data"].(map[string]any)["templateID"] != "runtime" {
		t.Fatalf("inspect alias: exit=%d, result=%v, stderr=%q", code, result, stderr)
	}
}

func TestTemplateInspectStaticIDWithDots(t *testing.T) {
	const id = "base.v2"
	manifest := strings.Repeat("a", 64)
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/templates/"+id {
			t.Errorf("unexpected static template detail path %q", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"templateID": id, "managed": false, "status": "ready", "buildID": manifest, "manifestSHA256": manifest,
		})
	})
	var out, diag bytes.Buffer
	code := Run(t.Context(), []string{"--config", h.config, "template", "inspect", id, "--show-dockerfile"}, nil, &out, &diag)
	if code != 0 || strings.Count(out.String(), manifest) != 2 || strings.Contains(out.String(), "\nDockerfile:\n") {
		t.Fatalf("static inspect exit=%d, stdout=%q, stderr=%q", code, out.String(), diag.String())
	}
}

func TestTemplateInspectDockerfilePreviewBoundsLineCount(t *testing.T) {
	preview := formatDockerfilePreview(strings.Repeat("# line\n", 1000) + "RUN final\n")
	if lines := strings.Count(preview, "\n"); lines > 100 || !strings.HasPrefix(preview, "  # line\n  # line\n") ||
		!strings.HasSuffix(preview, "  [truncated]\n") || strings.Contains(preview, "RUN final") {
		t.Fatalf("expected bounded, indented output with a truncation notice, got %d lines", lines)
	}
}

func TestTemplateInspectHelpAndArgumentValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		exit int
		want string
	}{
		{name: "help", args: []string{"--help"}, want: "--show-dockerfile"},
		{name: "missing ID", exit: 2, want: "invalid_arguments"},
		{name: "path instead of ID", args: []string{"../test-template"}, exit: 2, want: "invalid_arguments"},
		{name: "extra ID", args: []string{"one", "two"}, exit: 2, want: "invalid_arguments"},
		{name: "invalid flag value", args: []string{"one", "--show-dockerfile=maybe"}, exit: 2, want: "invalid_arguments"},
		{name: "unknown flag", args: []string{"one", "--unknown"}, exit: 2, want: "invalid_arguments"},
		{name: "unsupported output", args: []string{"one", "-o", "raw"}, exit: 2, want: "unsupported_output"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diag bytes.Buffer
			args := append([]string{"--config", "missing-inspect-config", "template", "inspect"}, tc.args...)
			if code := Run(t.Context(), args, nil, &out, &diag); code != tc.exit || !strings.Contains(out.String()+diag.String(), tc.want) {
				t.Fatalf("inspect exit=%d, stdout=%q, stderr=%q", code, out.String(), diag.String())
			}
		})
	}
}

func TestTemplateInspectRejectsMismatchedReplyAndDoesNotEchoRefusal(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		http int
		exit int
		code string
	}{
		{name: "mismatched ID", body: `{"templateID":"other","dockerfile":"refusal-detail"}`, http: 200, exit: 8, code: "invalid_response"},
		{name: "not found", body: `{"code":"not_found","message":"refusal-detail"}`, http: 404, exit: 4, code: "remote_refusal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.http)
				_, _ = w.Write([]byte(tc.body))
			})
			var out, diag bytes.Buffer
			code := Run(t.Context(), []string{"--config", h.config, "template", "inspect", "sample", "--show-dockerfile"}, nil, &out, &diag)
			if code != tc.exit || !strings.Contains(diag.String(), tc.code) || strings.Contains(out.String()+diag.String(), "refusal-detail") {
				t.Fatalf("inspect exit=%d, stdout=%q, stderr=%q", code, out.String(), diag.String())
			}
		})
	}
}
