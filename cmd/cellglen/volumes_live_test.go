package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cwj2001/cellglen/internal/cli"
)

const sandboxVolumeTestKey = "test-management-volume-key"

func TestRunSandboxVolumeCommand(t *testing.T) {
	tests := []struct {
		name, method, suffix string
		args                 []string
		body                 map[string]any
		status               int
		response             string
	}{
		{
			name: "attach with options", args: []string{"attach", "sandbox-1", "cache-1", "--mount-path", "/mnt/cache", "--read-only"},
			method: http.MethodPost, suffix: "/attach", body: map[string]any{"volumeID": "cache-1", "mountPath": "/mnt/cache", "readOnly": true},
			status: http.StatusCreated, response: `{"volumeID":"cache-1","mountPath":"/mnt/cache","readOnly":true,"slot":2}`,
		},
		{
			name: "attach with defaults", args: []string{"attach", "sandbox-1", "cache-1"},
			method: http.MethodPost, suffix: "/attach", body: map[string]any{"volumeID": "cache-1"},
			status: http.StatusCreated, response: `{"volumeID":"cache-1","mountPath":"/workspace","readOnly":false,"slot":0}`,
		},
		{
			name: "detach", args: []string{"detach", "sandbox-1", "cache-1"},
			method: http.MethodPost, suffix: "/detach", body: map[string]any{"volumeID": "cache-1"},
			status: http.StatusOK, response: `{"detached":true}`,
		},
		{
			name: "list", args: []string{"list", "sandbox-1"}, method: http.MethodGet,
			status: http.StatusOK, response: `{"volumes":[{"volumeID":"cache-1","mountPath":"/mnt/cache","readOnly":true,"slot":2}]}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || r.Header.Get("X-API-KEY") != sandboxVolumeTestKey {
					t.Error("management HTTPS credentials missing")
				}
				if r.Method != tc.method || r.URL.RequestURI() != "/v2/sandboxes/sandbox-1/volumes"+tc.suffix {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
				}
				if tc.body != nil {
					var got map[string]any
					if r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&got) != nil || !reflect.DeepEqual(got, tc.body) {
						t.Errorf("unexpected request JSON: %#v", got)
					}
				} else if body, err := io.ReadAll(r.Body); err != nil || len(body) != 0 {
					t.Error("list request must not have a body")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.response)
			}))
			defer server.Close()
			config, _ := sandboxVolumeTestProfile(t, server, server.URL)
			t.Setenv("CELLGLEN_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
			t.Setenv("CELLGLEN_PROFILE", "missing")
			args := append([]string{"--config=" + config, "sandbox", "volume"}, tc.args...)
			args = append(args, "--profile", "test")
			var out, diag bytes.Buffer
			if got := cli.Run(t.Context(), args, nil, &out, &diag); got != 0 || diag.Len() != 0 {
				t.Fatalf("exit %d: %s", got, &diag)
			}
			var got, want any
			if json.Unmarshal(out.Bytes(), &got) != nil || json.Unmarshal([]byte(tc.response), &want) != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("result %s, want %s", &out, tc.response)
			}
		})
	}
}

func TestRunSandboxVolumeCommandConfigFallback(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != sandboxVolumeTestKey || r.URL.Path != "/v2/sandboxes/sandbox-1/volumes" {
			t.Error("incorrect management profile or endpoint")
		}
		_, _ = io.WriteString(w, `{"volumes":[]}`)
	}))
	defer server.Close()
	config, _ := sandboxVolumeTestProfile(t, server, server.URL)
	xdg := t.TempDir()
	if err := os.Mkdir(filepath.Join(xdg, "cellglen"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(config, filepath.Join(xdg, "cellglen", "config.json")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CELLGLEN_CONFIG", "")
	t.Setenv("CELLGLEN_PROFILE", "")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	var out, diag bytes.Buffer
	if got := cli.Run(t.Context(), []string{"sandbox", "volume", "list", "sandbox-1"}, nil, &out, &diag); got != 0 || strings.TrimSpace(out.String()) != `{"volumes":[]}` {
		t.Fatalf("default config/current profile failed: exit %d, %s", got, &diag)
	}
}

func TestRunSandboxVolumeCommandRejectsArgumentsBeforeConfig(t *testing.T) {
	const privateValue = "untrusted-do-not-echo"
	for _, args := range [][]string{
		{"attach", "sandbox-1"},
		{"attach", "sandbox-1", "cache-1", "--mount-path=/etc/settings"},
		{"attach", "sandbox-1", "cache-1", "--mount-path="},
		{"attach", "sandbox-1", "cache-1", "--read-only=" + privateValue},
		{"attach", "sandbox-1", "cache-1", "--sandbox-id=" + privateValue},
		{"detach", "sandbox-1", "cache%2f.."},
		{"detach", "sandbox-1", "cache-1", "--read-only"},
		{"list", "../sandbox-1"},
		{"list", "sandbox-1", "--profile"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var out, diag bytes.Buffer
			args = append([]string{"--config", filepath.Join(t.TempDir(), "missing.json"), "sandbox", "volume"}, args...)
			if got := cli.Run(t.Context(), args, nil, &out, &diag); got != 2 || out.Len() != 0 || !strings.Contains(diag.String(), "invalid_arguments:") || strings.Contains(diag.String(), privateValue) {
				t.Fatalf("exit %d, stdout=%q, stderr=%q", got, &out, &diag)
			}
		})
	}
}

func TestRunSandboxVolumeCommandRefusal(t *testing.T) {
	for _, tc := range []struct{ status, exit int }{
		{http.StatusTemporaryRedirect, 5}, {http.StatusForbidden, 3}, {http.StatusNotFound, 4},
		{http.StatusConflict, 5}, {http.StatusNotImplemented, 8},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			var redirected atomic.Bool
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/unexpected-redirect" {
					redirected.Store(true)
					_, _ = io.WriteString(w, `{"volumes":[]}`)
					return
				}
				w.Header().Set("Location", "/unexpected-redirect")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, sandboxVolumeTestKey)
			}))
			defer server.Close()
			config, _ := sandboxVolumeTestProfile(t, server, server.URL)
			t.Setenv("CELLGLEN_CONFIG", config)
			t.Setenv("CELLGLEN_PROFILE", "test")
			var out, diag bytes.Buffer
			got := cli.Run(t.Context(), []string{"sandbox", "volume", "list", "sandbox-1"}, nil, &out, &diag)
			if got != tc.exit || out.Len() != 0 || redirected.Load() || strings.Contains(diag.String(), sandboxVolumeTestKey) || !strings.Contains(diag.String(), fmt.Sprintf("HTTP %d", tc.status)) {
				t.Fatalf("exit %d, stdout=%q, stderr=%q, redirected=%t", got, &out, &diag, redirected.Load())
			}
		})
	}
}

func TestRunSandboxVolumeCommandRejectsPlainHTTPAndUnsafeKey(t *testing.T) {
	var requested atomic.Bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requested.Store(true)
		_, _ = io.WriteString(w, `{"volumes":[]}`)
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	tlsServer := httptest.NewTLSServer(handler)
	defer tlsServer.Close()
	plainConfig, _ := sandboxVolumeTestProfile(t, tlsServer, plain.URL)
	tlsConfig, key := sandboxVolumeTestProfile(t, tlsServer, tlsServer.URL)
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--config", plainConfig, "--profile=test", "sandbox", "volume", "list", "sandbox-1"},
		{"--config", tlsConfig, "--profile=test", "sandbox", "volume", "list", "sandbox-1"},
	} {
		var out, diag bytes.Buffer
		if got := cli.Run(t.Context(), args, nil, &out, &diag); got != 2 || out.Len() != 0 || requested.Load() || strings.Contains(diag.String(), sandboxVolumeTestKey) {
			t.Fatalf("exit %d, stdout=%q, stderr=%q, requested=%t", got, &out, &diag, requested.Load())
		}
	}
}

func TestRunSandboxVolumeCommandRejectsOversizedResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		space := strings.Repeat(" ", 1024)
		_, _ = io.WriteString(w, `{"volumes":[]`)
		for range 4096 {
			if _, err := io.WriteString(w, space); err != nil {
				return
			}
		}
		_, _ = io.WriteString(w, `}`)
	}))
	defer server.Close()
	config, _ := sandboxVolumeTestProfile(t, server, server.URL)
	var out, diag bytes.Buffer
	got := cli.Run(t.Context(), []string{"--config", config, "--profile=test", "sandbox", "volume", "list", "sandbox-1"}, nil, &out, &diag)
	if got != 8 || out.Len() != 0 || !strings.Contains(diag.String(), "size limit") {
		t.Fatalf("exit %d, stdout size=%d, stderr=%q", got, out.Len(), &diag)
	}
}

func sandboxVolumeTestProfile(t *testing.T, tlsServer *httptest.Server, origin string) (config, key string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ca := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw}), 0644)
	key = write("management.key", []byte(sandboxVolumeTestKey+"\n"), 0400)
	profile, err := json.Marshal(map[string]any{
		"version": 1, "currentProfile": "test",
		"profiles": map[string]any{"test": map[string]any{
			"clusterId": "test-cluster", "managementOrigin": origin, "caFile": ca, "managementKeyFile": key,
			"dataOrigin": "https://data.invalid", "requestTimeoutSeconds": 5,
			"operatorTLS": map[string]string{"certFile": "/unneeded/cert.pem", "keyFile": "/unneeded/key.pem"},
			"defaults":    map[string]any{"templateID": "sample", "timeoutSeconds": 42},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return write("config.json", profile, 0644), key
}
