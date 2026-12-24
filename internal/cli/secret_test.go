package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestSecretAndSandboxNetworkCLI(t *testing.T) {
	var lastMethod, lastPath string
	var lastBody map[string]any
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		lastMethod = r.Method
		lastPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		lastBody = nil
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &lastBody)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/secrets":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"secretID":       "sec_0123456789abcdef01234567",
				"name":           "openai",
				"currentVersion": 1,
				"metadata":       map[string]string{"env": "prod"},
				"createdAt":      "2026-12-09T00:00:00Z",
				"updatedAt":      "2026-12-09T00:00:00Z",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/secrets":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"secretID":       "sec_0123456789abcdef01234567",
				"name":           "openai",
				"currentVersion": 1,
				"updatedAt":      "2026-12-09T00:00:00Z",
			}})
		case r.Method == http.MethodDelete && r.URL.Path == "/secrets/openai":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPut && r.URL.Path == "/sandboxes/sb-123/network":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	run := func(stdin string, args ...string) (int, string, string) {
		var out, diag bytes.Buffer
		full := append([]string{"--config", h.config}, args...)
		code := Run(context.Background(), full, strings.NewReader(stdin), &out, &diag)
		return code, out.String(), diag.String()
	}

	// 1. secret create via --value-stdin
	code, out, diag := run("fixture-token-123\n", "-o", "json", "secret", "create", "openai", "--value-stdin", "--metadata", "env=prod")
	if code != 0 || lastMethod != http.MethodPost || lastPath != "/secrets" || lastBody["value"] != "fixture-token-123" {
		t.Fatalf("secret create failed: code=%d method=%s path=%s body=%v out=%s diag=%s", code, lastMethod, lastPath, lastBody, out, diag)
	}
	if strings.Contains(out, "fixture-token-123") {
		t.Fatalf("secret create output leaked value: %s", out)
	}

	// 2. secret list in table format
	code, out, diag = run("", "secret", "list")
	if code != 0 || !strings.Contains(out, "sec_0123456789abcdef01234567") || !strings.Contains(out, "openai") {
		t.Fatalf("secret list failed: code=%d out=%s diag=%s", code, out, diag)
	}

	// 3. secret delete
	code, _, diag = run("", "secret", "delete", "openai")
	if code != 0 || lastMethod != http.MethodDelete || lastPath != "/secrets/openai" {
		t.Fatalf("secret delete failed: code=%d method=%s path=%s diag=%s", code, lastMethod, lastPath, diag)
	}

	// 4. sandbox network set with allow-out + dynamic rule
	code, out, diag = run("", "-o", "json", "sandbox", "network", "set", "sb-123",
		"--allow-out", "api.openai.com",
		"--rule", "api.openai.com:Authorization=Bearer ${e2b.secrets.openai}")
	if code != 0 || lastMethod != http.MethodPut || lastPath != "/sandboxes/sb-123/network" {
		t.Fatalf("sandbox network set failed: code=%d method=%s path=%s out=%s diag=%s", code, lastMethod, lastPath, out, diag)
	}
	if _, hasRules := lastBody["rules"]; !hasRules {
		t.Fatalf("expected rules in PUT body, got %+v", lastBody)
	}

	// 5. sandbox network set --clear sends empty object {}
	code, _, diag = run("", "sandbox", "network", "set", "sb-123", "--clear")
	if code != 0 || len(lastBody) != 0 {
		t.Fatalf("sandbox network set --clear expected empty body, got code=%d body=%+v diag=%s", code, lastBody, diag)
	}
}

func TestSecretCLIRefusalDoesNotEchoSubmittedValue(t *testing.T) {
	const secret = "write-only-fixture"
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"code":400,"message":"could not save `+secret+`"}`)
	})
	for _, mode := range []string{"json", "table"} {
		var out, diag bytes.Buffer
		exit := Run(t.Context(), []string{"--config", h.config, "-o", mode, "secret", "create", "name", "--value-stdin"}, strings.NewReader(secret), &out, &diag)
		if rendered := out.String() + diag.String(); exit != 5 || strings.Contains(rendered, secret) ||
			!strings.Contains(rendered, "remote_refusal") || !strings.Contains(rendered, "400") {
			t.Errorf("%s lost refusal details or exposed write-only value: exit=%d", mode, exit)
		}
	}
}
