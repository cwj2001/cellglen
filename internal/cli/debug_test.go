package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
)

func debugTestNoProfile(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("CELLGLEN_CONFIG", "")
	t.Setenv("CELLGLEN_PROFILE", "")
}

func debugTestRun(t *testing.T, gf globalFlags, args ...string) (string, string, int) {
	t.Helper()
	var out, diag bytes.Buffer
	argv := []string{"debug", "bundle"}
	if gf.config != "" {
		argv = append(argv, "--config", gf.config)
	}
	if gf.profile != "" {
		argv = append(argv, "--profile", gf.profile)
	}
	code := Run(context.Background(), append(argv, args...), nil, &out, &diag)
	return strings.TrimSuffix(out.String(), "\n"), diag.String(), code
}

func debugTestArchive(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		t.Fatalf("bundle mode = %v, want regular 0600", st.Mode())
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := make(map[string]string)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg || h.Mode != 0600 || filepath.Base(h.Name) != h.Name {
			t.Fatalf("unexpected archive header: %+v", h)
		}
		if _, exists := files[h.Name]; exists {
			t.Fatalf("duplicate archive entry %q", h.Name)
		}
		b, err := io.ReadAll(tr)
		if err != nil || !json.Valid(b) {
			t.Fatalf("%q is not a JSON snapshot: %v", h.Name, err)
		}
		files[h.Name] = string(b)
	}
	if _, err := io.Copy(io.Discard, gz); err != nil {
		t.Fatal(err)
	}
	return files
}

func debugTestLocal(t *testing.T, files map[string]string) {
	t.Helper()
	var version struct {
		Command       string `json:"command"`
		GoVersion     string `json:"goVersion"`
		SchemaVersion int    `json:"schemaVersion"`
	}
	if json.Unmarshal([]byte(files["version.json"]), &version) != nil || version.Command != "cellglen" || version.SchemaVersion != 1 {
		t.Fatalf("missing build version: %q", files["version.json"])
	}
	if info, ok := debug.ReadBuildInfo(); ok && version.GoVersion != info.GoVersion {
		t.Fatalf("archived Go version = %q, want %q", version.GoVersion, info.GoVersion)
	}
	for _, name := range []string{"hardware.json", "cgroup.json", "effective-config-summary.json"} {
		var snapshot map[string]any
		if json.Unmarshal([]byte(files[name]), &snapshot) != nil || len(snapshot) == 0 {
			t.Fatalf("missing local snapshot: %q = %q", name, files[name])
		}
	}
}

func TestDebugBundleDefaultAndOffline(t *testing.T) {
	debugTestNoProfile(t)
	t.Chdir(t.TempDir())
	path, diag, code := debugTestRun(t, globalFlags{})
	if code != 0 || diag != "" || !strings.HasPrefix(path, "cellglen-debug-") || !strings.HasSuffix(path, ".tar.gz") {
		t.Fatalf("default bundle: code=%d path=%q diag=%q", code, path, diag)
	}
	files := debugTestArchive(t, path)
	debugTestLocal(t, files)
	var summary debugConfigSummary
	if b := files["effective-config-summary.json"]; json.Unmarshal([]byte(b), &summary) != nil ||
		summary.ProfileStatus != "unavailable" || summary.NodeObservations != "not-reported" {
		t.Fatalf("offline profile summary: %s", b)
	}
	if len(files) != 4 {
		t.Fatalf("unexpected unconfigured snapshots: %v", files)
	}
	path, diag, code = debugTestRun(t, globalFlags{}, "--out", "offline.tar.gz", "--url", "http://127.0.0.1:0")
	if code != 0 || diag != "" || path != "offline.tar.gz" {
		t.Fatalf("offline bundle: code=%d path=%q diag=%q", code, path, diag)
	}
	files = debugTestArchive(t, path)
	debugTestLocal(t, files)
	if len(files) != 4 {
		t.Fatalf("unexpected offline snapshots: %v", files)
	}
}

func TestDebugBundleExclusivePathAndCleanup(t *testing.T) {
	debugTestNoProfile(t)
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.tar.gz")
	dangling := filepath.Join(dir, "dangling.tar.gz")
	missing := filepath.Join(dir, "missing.tar.gz")
	linkDir := filepath.Join(t.TempDir(), "link")
	if err := os.WriteFile(existing, []byte("do not overwrite"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(missing, dangling); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	partial := filepath.Join(dir, "partial.tar.gz")
	for _, path := range []string{existing, dangling, filepath.Join(linkDir, "partial.tar.gz")} {
		if out, diag, code := debugTestRun(t, globalFlags{}, "--out", path); code == 0 || out != "" || diag == "" {
			t.Fatalf("accepted unsafe path %q: code=%d out=%q diag=%q", path, code, out, diag)
		}
	}
	if got, err := os.ReadFile(existing); err != nil || string(got) != "do not overwrite" {
		t.Fatalf("existing file changed: %q, %v", got, err)
	}
	if got, err := os.Readlink(dangling); err != nil || got != missing {
		t.Fatalf("dangling link changed: %q, %v", got, err)
	}
	wantErr := errors.New("archive write failed")
	err := createDebugBundle(partial, func(w io.Writer) error {
		if _, err := io.WriteString(w, "partial archive"); err != nil {
			return err
		}
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("write failure = %v", err)
	}
	for _, path := range []string{missing, partial} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected file %q: %v", path, err)
		}
	}
}

func debugTestProfile(t *testing.T, path string, srv *httptest.Server, keys map[string]string, current string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	config := profileFile{Version: 1, Current: current, Profiles: make(map[string]profile)}
	for name, secret := range keys {
		keyPath := filepath.Join(dir, "key-"+name)
		if err := os.WriteFile(keyPath, []byte(secret), 0600); err != nil {
			t.Fatal(err)
		}
		config.Profiles[name] = profile{ClusterID: "secret-profile-cluster", ManagementOrigin: srv.URL, CAFile: ca, ManagementKeyFile: keyPath}
	}
	b, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestDebugBundleProfileAndRedaction(t *testing.T) {
	const (
		headerSecret = "secret-header-value"
		bearerSecret = "secret-bearer-value"
		password     = "secret-password-value"
		dsn          = "postgres://dbuser:secret-dsn-value@db.example/db"
		pemSecret    = "secret-pem-body"
		unknownKind  = "secret-event-kind"
		unknownCheck = "secret-readiness-check"
	)
	requests := make(chan string, 8)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-API-KEY")
		w.Header().Set("X-API-KEY", headerSecret)
		w.WriteHeader(http.StatusServiceUnavailable)
		switch r.URL.Path {
		case "/readyz":
			if key != "" || !r.URL.Query().Has("verbose") || r.Method != http.MethodGet {
				t.Error("readiness must be an anonymous verbose GET")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ready": false, "checks": map[string]bool{"nodes": true, "pg": false, unknownCheck: true}, "reason": dsn,
			})
		case "/v2/cluster/events":
			if r.Method != http.MethodGet || r.URL.Query().Get("limit") == "" {
				t.Error("events must use a bounded GET")
			}
			requests <- key
			_ = json.NewEncoder(w).Encode(map[string]any{
				"events": []map[string]any{
					{"id": 4, "time": "2026-01-02T03:04:05Z", "kind": "node.cordoned", "nodeId": password, "reason": dsn,
						"message":    fmt.Sprintf("X-API-KEY: %s\nAuthorization: Bearer %s\n{\"password\":\"%s\"}\n-----BEGIN PRIVATE KEY-----\n%s\n-----END PRIVATE KEY-----", key, bearerSecret, password, pemSecret),
						"unexpected": map[string]string{"password": password}},
					{"id": 5, "time": "2026-01-02T03:04:06Z", "kind": unknownKind, "sandboxId": password, "message": dsn},
				},
				"nextSinceId": 5, "hasMore": true, "truncated": true, "newSecretField": pemSecret,
			})
		default:
			t.Errorf("unexpected debug request: %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	keys := map[string]string{"default": "secret-default-key", "env": "secret-env-key", "flag": "secret-flag-key"}
	xdg := t.TempDir()
	defaultConfig := filepath.Join(xdg, "cellglen", "config.json")
	envConfig := filepath.Join(t.TempDir(), "environment.json")
	debugTestProfile(t, defaultConfig, srv, map[string]string{"default": keys["default"], "flag": keys["flag"]}, "default")
	debugTestProfile(t, envConfig, srv, map[string]string{"env": keys["env"], "flag": keys["flag"]}, "flag")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	for _, tt := range []struct {
		name, envConfig, envProfile, selected string
		configSource, profileSource           string
		flags                                 globalFlags
	}{
		{name: "default", selected: "default", configSource: "default", profileSource: "json"},
		{name: "environment", envConfig: envConfig, envProfile: "env", selected: "env", configSource: "env", profileSource: "env"},
		{name: "flags", envConfig: envConfig + ".missing", envProfile: "env", selected: "flag", configSource: "flag", profileSource: "flag", flags: globalFlags{config: defaultConfig, profile: "flag"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CELLGLEN_CONFIG", tt.envConfig)
			t.Setenv("CELLGLEN_PROFILE", tt.envProfile)
			path := filepath.Join(t.TempDir(), "bundle.tar.gz")
			out, diag, code := debugTestRun(t, tt.flags, "--out", path)
			if code != 0 || diag != "" || out != path {
				t.Fatalf("profile bundle: code=%d out=%q diag=%q", code, out, diag)
			}
			select {
			case key := <-requests:
				if key != keys[tt.selected] {
					t.Fatal("events request did not use selected profile key")
				}
			default:
				t.Fatal("no events request was made")
			}
			files := debugTestArchive(t, path)
			debugTestLocal(t, files)
			for name, want := range map[string]string{
				"readyz.json":                   `{"ready":false,"checks":{"nodes":true,"pg":false}}`,
				"events.json":                   `{"events":[{"id":4,"time":"2026-01-02T03:04:05Z","kind":"node.cordoned"},{"id":5,"time":"2026-01-02T03:04:06Z","kind":"other"}],"nextSinceId":5,"hasMore":true,"truncated":true}`,
				"effective-config-summary.json": fmt.Sprintf(`{"schemaVersion":1,"configSource":%q,"profileSource":%q,"profileStatus":"loaded","nodeObservations":"not-reported"}`, tt.configSource, tt.profileSource),
			} {
				var gotJSON, wantJSON any
				if json.Unmarshal([]byte(files[name]), &gotJSON) != nil || json.Unmarshal([]byte(want), &wantJSON) != nil || !reflect.DeepEqual(gotJSON, wantJSON) {
					t.Errorf("%s = %s, want %s", name, files[name], want)
				}
			}
			if len(files) != 6 {
				t.Fatalf("unexpected profile snapshots: %v", files)
			}
			for _, secret := range []string{headerSecret, bearerSecret, password, "secret-dsn-value", pemSecret, unknownKind, unknownCheck, keys[tt.selected], "secret-profile-cluster", defaultConfig, envConfig} {
				if strings.Contains(out+diag, secret) {
					t.Fatal("credential or private profile data in command output")
				}
				for name, contents := range files {
					if strings.Contains(contents, secret) {
						t.Fatalf("secret in bundle entry %s", name)
					}
				}
			}
		})
	}
}

func TestDebugBundleURLDoesNotForwardCredentials(t *testing.T) {
	debugTestNoProfile(t)
	var alternativeCalls atomic.Int32
	alternative := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		alternativeCalls.Add(1)
		if r.Header.Get("X-API-KEY") != "" || r.Header.Get("Authorization") != "" {
			t.Error("alternative origin received a credential")
		}
		switch r.URL.Path {
		case "/readyz":
			_, _ = io.WriteString(w, `{"ready":true,"checks":{"nodes":true}}`)
		case "/v2/cluster/events":
			_, _ = io.WriteString(w, `{"events":null,"nextSinceId":0,"hasMore":false}`)
		default:
			t.Errorf("unexpected alternate request: %s", r.URL.Path)
		}
	}))
	defer alternative.Close()

	const key = "secret-configured-origin-key"
	var configuredCalls atomic.Int32
	configured := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		configuredCalls.Add(1)
		if r.URL.Path == "/v2/cluster/events" && r.Header.Get("X-API-KEY") != key {
			t.Error("configured events request did not authenticate")
		}
		http.Redirect(w, r, alternative.URL+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	}))
	defer configured.Close()

	config := filepath.Join(t.TempDir(), "config.json")
	debugTestProfile(t, config, configured, map[string]string{"default": key}, "default")
	gf := globalFlags{config: config}
	for _, tt := range []struct {
		name, origin string
		files        int
	}{{"matching origin ignores redirects", configured.URL + "/", 4}, {"alternate origin is anonymous", alternative.URL, 6}} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bundle.tar.gz")
			_, diag, code := debugTestRun(t, gf, "--out", path, "--url", tt.origin)
			if code != 0 || diag != "" {
				t.Fatalf("bundle: code=%d diag=%q", code, diag)
			}
			if files := debugTestArchive(t, path); len(files) != tt.files {
				t.Fatalf("unexpected snapshots: %v", files)
			}
			if want := int32(tt.files - 4); alternativeCalls.Load() != want || configuredCalls.Load() != 2 {
				t.Errorf("configured calls = %d, alternate calls = %d; want 2 and %d", configuredCalls.Load(), alternativeCalls.Load(), want)
			}
		})
	}
}

func TestDebugBundleURLValidationAndResponseLimit(t *testing.T) {
	debugTestNoProfile(t)
	path := filepath.Join(t.TempDir(), "bundle.tar.gz")
	for _, raw := range []string{"", "file:///secret", "http://user:secret@example.test", "https://example.test/path", "https://example.test/?", "https://example.test/#secret"} {
		out, diag, code := debugTestRun(t, globalFlags{}, "--out", path, "--url", raw)
		if code != 2 || out != "" || diag == "" || strings.Contains(diag, "secret") {
			t.Fatalf("invalid origin diagnostics: code=%d out=%q diag=%q", code, out, diag)
		}
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid origins created a bundle: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "" || r.Header.Get("Authorization") != "" {
			t.Error("explicit HTTP origin received a credential")
		}
		switch r.URL.Path {
		case "/readyz":
			_, _ = io.WriteString(w, `{"ready":true,"checks":{"nodes":true}}`+strings.Repeat(" ", debugResponseLimit))
		case "/v2/cluster/events":
			_, _ = io.WriteString(w, `{"events":null,"nextSinceId":0,"hasMore":false}`)
		}
	}))
	defer srv.Close()
	_, diag, code := debugTestRun(t, globalFlags{}, "--out", path, "--url", srv.URL)
	if code != 0 || diag != "" {
		t.Fatalf("explicit bundle: code=%d diag=%q", code, diag)
	}
	files := debugTestArchive(t, path)
	if len(files) != 5 || files["readyz.json"] != "" || files["events.json"] == "" {
		t.Fatalf("oversized response should not prevent collecting events: %v", files)
	}
}
