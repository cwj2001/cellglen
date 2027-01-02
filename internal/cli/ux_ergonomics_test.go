package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKubectlStyleHelpAndAdvancedHelp(t *testing.T) {
	// 1. Top-level help is concise, categorized, and leaks ZERO low-level plumbing flags/commands.
	var out, diag bytes.Buffer
	exit := Run(context.Background(), []string{"--help"}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 {
		t.Fatalf("--help failed: exit=%d diag=%s", exit, diag.String())
	}
	top := out.String()
	lines := strings.Split(strings.TrimSpace(top), "\n")
	if len(lines) > 35 {
		t.Fatalf("top-level --help too long (%d lines):\n%s", len(lines), top)
	}
	for _, want := range []string{
		"Setup & Cluster:",
		"Sandboxes & Templates:",
		"Operations & Diagnostics:",
		"Global Flags:",
		"Run 'cellglen <command> --help'",
	} {
		if !strings.Contains(top, want) {
			t.Fatalf("top-level --help missing %q:\n%s", want, top)
		}
	}
	for _, forbidden := range []string{
		"create-intent",
		"intent-get",
		"operation get",
		"--uid-base",
		"--slots",
		"--cgroup-root",
		"--cpu-quota-us",
		"--egress-audit-group",
		"--incarnation",
		"--expected-revision",
		"node register",
		"sandbox batch",
		"fork-step",
		"--receipt",
		"--handle",
		"--sudoers-file",
	} {
		if strings.Contains(top, forbidden) {
			t.Fatalf("top-level --help leaked low-level token %q:\n%s", forbidden, top)
		}
	}

	// 2. Top-level --help-advanced exposes advanced commands & low-level flags.
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"--help-advanced"}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), "create-intent") || !strings.Contains(out.String(), "--uid-base") {
		t.Fatalf("--help-advanced failed: exit=%d out=%s", exit, out.String())
	}

	// 3. Primary command groups return clean per-group help with Examples and zero config reads.
	groups := []string{
		"up", "serve", "cluster", "service", "host", "doctor", "artifacts", "init", "env", "ca", "upgrade",
		"template", "sandbox", "exec", "file", "snapshot", "checkpoint",
		"node", "egress", "diagnostics", "config",
	}
	for _, g := range groups {
		out.Reset()
		diag.Reset()
		exit := Run(context.Background(), []string{g, "--help"}, bytes.NewReader(nil), &out, &diag)
		if exit != 0 {
			t.Fatalf("%s --help exited %d (diag=%s)", g, exit, diag.String())
		}
		if !strings.Contains(out.String(), "Usage: cellglen "+g) || !strings.Contains(out.String(), "Examples:") {
			t.Fatalf("%s --help missing Usage or Examples:\n%s", g, out.String())
		}
	}

	// 4. Advanced help on groups exposes low-level tuning flags.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"init", "--help-advanced"}, "--uid-base"},
		{[]string{"cluster", "init", "--help-advanced"}, "--controller-uid"},
		{[]string{"cluster", "controller-bundle", "--help-advanced"}, "--controller-uid"},
		{[]string{"cluster", "node-bundle", "--help-advanced"}, "--egress-audit-group"},
		{[]string{"cluster", "gateway-bundle", "--help-advanced"}, "--node-incarnation"},
		{[]string{"cluster", "publish", "--help-advanced"}, "--expected-revision"},
		{[]string{"cluster", "node-remove", "--help-advanced"}, "--expected-revision"},
		{[]string{"host", "--help-advanced"}, "--sudoers-file"},
		{[]string{"node", "--help-advanced"}, "--incarnation"},
		{[]string{"node", "register", "--help-advanced"}, "--address HTTPS_ORIGIN --identity CN"},
		{[]string{"node", "label", "--help-advanced"}, "--revision N (--label KEY=VALUE ... | --clear)"},
		{[]string{"sandbox", "--help-advanced"}, "create-intent"},
		{[]string{"sandbox", "batch", "--help-advanced"}, "--file FILE|-"},
		{[]string{"sandbox", "fork-step", "--help-advanced"}, "--seed S --fixed-clock UNIX"},
		{[]string{"exec", "--help-advanced"}, "--handle"},
		{[]string{"file", "--help-advanced"}, "--handle"},
		{[]string{"doctor", "--help-advanced"}, "--helper-config"},
	} {
		out.Reset()
		diag.Reset()
		exit := Run(context.Background(), tc.args, bytes.NewReader(nil), &out, &diag)
		if exit != 0 || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%v failed: exit=%d want=%q out=%s", tc.args, exit, tc.want, out.String())
		}
	}

	// 5. Leading global flags preserve subcommand --help / --help-advanced without opening --config.
	for _, tc := range []struct {
		args   []string
		want   string
		forbid string
	}{
		{[]string{"-o", "json", "sandbox", "--help"}, "Usage: cellglen sandbox", "Setup & Cluster:"},
		{[]string{"--config", "/nonexistent/cellglen/config.json", "cluster", "status", "--help"}, "Usage: cellglen cluster status", "Setup & Cluster:"},
		{[]string{"--config", "/nonexistent/cellglen/config.json", "cluster", "publish", "--help-advanced"}, "--expected-revision", "Setup & Cluster:"},
		{[]string{"--config", "/nonexistent/cellglen/config.json", "--help"}, "Setup & Cluster:", ""},
	} {
		out.Reset()
		diag.Reset()
		exit := Run(context.Background(), tc.args, bytes.NewReader(nil), &out, &diag)
		if exit != 0 || !strings.Contains(out.String(), tc.want) || (tc.forbid != "" && strings.Contains(out.String(), tc.forbid)) {
			t.Fatalf("%v failed: exit=%d want=%q forbid=%q out=%s diag=%s", tc.args, exit, tc.want, tc.forbid, out.String(), diag.String())
		}
	}
}

func TestCellglenConfigEnvAndSetDefaultProfile(t *testing.T) {
	root := t.TempDir()
	xdgConfig := filepath.Join(root, "xdg-config")
	if err := os.MkdirAll(xdgConfig, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", xdgConfig)
	t.Setenv("CELLGLEN_CONFIG", "")
	t.Setenv("CELLGLEN_PROFILE", "")

	// 1. Pre-populate an unrelated existing profile in ~/.config/cellglen/config.json to verify merge preservation.
	cfgDir := filepath.Join(xdgConfig, "cellglen")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	defaultCfgPath := filepath.Join(cfgDir, "config.json")
	existing := `{"version":1,"currentProfile":"existing","profiles":{"existing":{"clusterId":"old","managementOrigin":"https://127.0.0.1:18443","dataOrigin":"https://127.0.0.1:18443","caFile":"/tmp/ca.pem","managementKeyFile":"/tmp/key"}}}`
	if err := os.WriteFile(defaultCfgPath, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}

	// 2. cellglen init --set-default-profile installs profile into 0600 config.json and NEVER prints API key.
	localDir := filepath.Join(root, "local-deploy")
	var out, diag bytes.Buffer
	exit := Run(context.Background(), []string{
		"init", "--dir", localDir, "--cluster-id", "my-local", "--set-default-profile",
	}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 {
		t.Fatalf("init --set-default-profile failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	apiKeyBytes, err := os.ReadFile(filepath.Join(localDir, "client", "api-key"))
	if err != nil {
		t.Fatal(err)
	}
	apiKey := strings.TrimSpace(string(apiKeyBytes))
	if strings.Contains(out.String(), apiKey) || strings.Contains(diag.String(), apiKey) {
		t.Fatal("init --set-default-profile leaked management API key to stdout/stderr")
	}

	st, err := os.Stat(defaultCfgPath)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("default config.json mode wrong: err=%v mode=%v", err, st.Mode().Perm())
	}
	var merged profileFile
	raw, err := os.ReadFile(defaultCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &merged); err != nil {
		t.Fatal(err)
	}
	if merged.Current != "local" || merged.Profiles["existing"].ClusterID != "old" || merged.Profiles["local"].ClusterID != "my-local" {
		t.Fatalf("expected merged profiles with currentProfile=local (clusterId=my-local), got %+v", merged)
	}

	// 3. cellglen cluster init --set-default-profile installs cluster profile cleanly and never prints API key.
	pgDir := filepath.Join(root, "pg")
	if err := os.MkdirAll(pgDir, 0700); err != nil {
		t.Fatal(err)
	}
	pgDSN := filepath.Join(pgDir, "pg.dsn")
	if err := os.WriteFile(pgDSN, []byte("postgres://cellglen@127.0.0.1:5432/cellglen?sslmode=disable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctrlDir := filepath.Join(root, "ctrl-deploy")
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{
		"cluster", "init", "--dir", ctrlDir, "--advertise", "127.0.0.1:8443", "--postgres-dsn-file", pgDSN, "--cluster-id", "prod-cluster", "--set-default-profile",
	}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 {
		t.Fatalf("cluster init --set-default-profile failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	ctrlKeyBytes, err := os.ReadFile(filepath.Join(ctrlDir, "client", "api-key"))
	if err != nil {
		t.Fatal(err)
	}
	ctrlKey := strings.TrimSpace(string(ctrlKeyBytes))
	if strings.Contains(out.String(), ctrlKey) || strings.Contains(diag.String(), ctrlKey) {
		t.Fatal("cluster init --set-default-profile leaked management API key")
	}

	// 4. CELLGLEN_CONFIG env var selects profile when --config is omitted; explicit --config overrides it.
	envCfg := filepath.Join(localDir, "client", "config.json")
	t.Setenv("CELLGLEN_CONFIG", envCfg)
	p, err := loadProfile("", "")
	if err != nil || p.ClusterID != "my-local" {
		t.Fatalf("CELLGLEN_CONFIG not respected: err=%v p=%+v", err, p)
	}
	explicitCfg := filepath.Join(ctrlDir, "client", "config.json")
	p2, err := loadProfile(explicitCfg, "")
	if err != nil || p2.ClusterID != "prod-cluster" {
		t.Fatalf("--config did not override CELLGLEN_CONFIG: err=%v p=%+v", err, p2)
	}

	// 5. Symlink at default config.json is refused cleanly.
	symTarget := filepath.Join(root, "outside.json")
	if err := os.WriteFile(symTarget, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(defaultCfgPath)
	if err := os.Symlink(symTarget, defaultCfgPath); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{
		"init", "--dir", filepath.Join(root, "local-sym"), "--set-default-profile",
	}, bytes.NewReader(nil), &out, &diag)
	if exit != 1 || !strings.Contains(diag.String(), "default_profile_failed") {
		t.Fatalf("expected symlink default config refusal (exit 1 default_profile_failed), got exit=%d diag=%q", exit, diag.String())
	}
}

func TestSmartDefaults(t *testing.T) {
	// 1. artifacts fetch without --out defaults to /opt/cellglen; explicit empty --out "" fails.
	var out, diag bytes.Buffer
	exit := Run(context.Background(), []string{"artifacts", "fetch", "--dry-run", "-o", "json"}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), `"/opt/cellglen"`) {
		t.Fatalf("artifacts fetch default --out failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"artifacts", "fetch", "--out", "", "--dry-run"}, bytes.NewReader(nil), &out, &diag)
	if exit != 2 {
		t.Fatalf("artifacts fetch explicit empty --out should exit 2, got %d", exit)
	}

	// 2. template build without --id defaults to "base" in dry-run.
	root, recipeDir, _, _, fakeEnvd := setupTemplateStubFixture(t, "")
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{
		"template", "build", "--out", filepath.Join(root, "tpl-out"), "--source", recipeDir, "--envd", fakeEnvd, "--dry-run", "-o", "json",
	}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), `"id":"base"`) {
		t.Fatalf("template build default --id=base failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	// 3. sandbox create without --template uses profile.Defaults.TemplateID!
	var gotBody map[string]any
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v2/sandboxes" {
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &gotBody)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sandboxID":"sbx-def-1","templateID":"python-ml","envdAccessToken":"tok-def-1"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	caPath := filepath.Join(dir, "ca.pem")
	keyPath := filepath.Join(dir, "key")
	cfgPath := filepath.Join(dir, "config.json")
	_ = os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.TLS.Certificates[0].Certificate[0]}), 0600)
	_ = os.WriteFile(keyPath, []byte("mgmt-secret"), 0600)
	cfgBytes, _ := json.Marshal(map[string]any{
		"version":        1,
		"currentProfile": "dev",
		"profiles": map[string]any{
			"dev": map[string]any{
				"clusterId":         "cl-def",
				"managementOrigin":  srv.URL,
				"dataOrigin":        srv.URL,
				"caFile":            caPath,
				"managementKeyFile": keyPath,
				"defaults":          map[string]any{"templateID": "python-ml"},
			},
		},
	})
	_ = os.WriteFile(cfgPath, cfgBytes, 0600)

	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"sandbox", "create", "--config", cfgPath, "-o", "json"}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 || gotBody["templateID"] != "python-ml" {
		t.Fatalf("sandbox create did not inherit profile.Defaults.TemplateID: exit=%d body=%+v out=%s diag=%s", exit, gotBody, out.String(), diag.String())
	}
}

func connectFrameBytes(flag byte, v any) []byte {
	b, _ := json.Marshal(v)
	framed := make([]byte, len(b)+5)
	framed[0] = flag
	binary.BigEndian.PutUint32(framed[1:5], uint32(len(b)))
	copy(framed[5:], b)
	return framed
}

func TestFlexibleGlobalFlagsDefaultRawAndAutoHandleCache(t *testing.T) {
	var seenExecCmd []string
	var seenExecToken string
	var seenFileToken string

	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/sandboxes":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sandboxID":"sbx-cache-1","templateID":"base","envdAccessToken":"tok-initial"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v2/sandboxes/sbx-cache-1/connect":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sandboxID":"sbx-cache-1","templateID":"base","envdAccessToken":"tok-refreshed"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/sandboxes/sbx-cache-1":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/v2/sandboxes":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"sandboxID":"sbx-cache-1","templateID":"base","state":"running","startedAt":"2026-12-06T10:00:00Z","endAt":"2026-12-06T11:00:00Z"}]`))
		case r.Method == http.MethodPost && r.URL.Path == "/process.Process/Start":
			seenExecToken = r.Header.Get("X-Access-Token")
			raw, _ := io.ReadAll(r.Body)
			if len(raw) >= 5 {
				var req struct {
					Process struct {
						Cmd  string   `json:"cmd"`
						Args []string `json:"args"`
					} `json:"process"`
				}
				_ = json.Unmarshal(raw[5:], &req)
				seenExecCmd = append([]string{req.Process.Cmd}, req.Process.Args...)
			}
			w.Header().Set("Content-Type", "application/connect+json")
			_, _ = w.Write(connectFrameBytes(0, map[string]any{"event": map[string]any{"start": map[string]any{"pid": 77}}}))
			_, _ = w.Write(connectFrameBytes(0, map[string]any{"event": map[string]any{"data": map[string]any{"stdout": base64.StdEncoding.EncodeToString([]byte("hello-from-guest\n"))}}}))
			_, _ = w.Write(connectFrameBytes(0, map[string]any{"event": map[string]any{"end": map[string]any{"exitCode": 0, "exited": true, "status": "exited"}}}))
			_, _ = w.Write(connectFrameBytes(2, map[string]any{}))
		case r.Method == http.MethodPost && r.URL.Path == "/process.Process/Connect":
			w.Header().Set("Content-Type", "application/connect+json")
			_, _ = w.Write(connectFrameBytes(0, map[string]any{"event": map[string]any{"start": map[string]any{"pid": 77}}}))
			_, _ = w.Write(connectFrameBytes(0, map[string]any{"event": map[string]any{"data": map[string]any{"stdout": base64.StdEncoding.EncodeToString([]byte("attached-output\n"))}}}))
			_, _ = w.Write(connectFrameBytes(0, map[string]any{"event": map[string]any{"end": map[string]any{"exitCode": 0, "exited": true, "status": "exited"}}}))
			_, _ = w.Write(connectFrameBytes(2, map[string]any{}))
		case r.Method == http.MethodPost && r.URL.Path == "/filesystem.Filesystem/ListDir":
			seenFileToken = r.Header.Get("X-Access-Token")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"entries":[{"name":"app.py","type":"FILE"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/diagnostics/nodes/n1/metrics":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("cellglen_up 1\n"))
		default:
			http.NotFound(w, r)
		}
	})

	// 1. Flexible global flag position: after command == before command.
	var out1, out2, diag bytes.Buffer
	e1 := Run(context.Background(), []string{"--config", h.config, "-o", "json", "sandbox", "list"}, bytes.NewReader(nil), &out1, &diag)
	e2 := Run(context.Background(), []string{"sandbox", "list", "-o", "json", "--config", h.config}, bytes.NewReader(nil), &out2, &diag)
	if e1 != 0 || e2 != 0 || out1.String() != out2.String() {
		t.Fatalf("flexible global flag placement mismatch: e1=%d e2=%d out1=%s out2=%s", e1, e2, out1.String(), out2.String())
	}

	// 2. sandbox create automatically caches private 0600 handle in $XDG_STATE_HOME/cellglen/handles/sbx-cache-1.json.
	out1.Reset()
	diag.Reset()
	if exit := Run(context.Background(), []string{"sandbox", "create", "--template", "base", "--config", h.config, "-o", "json"}, bytes.NewReader(nil), &out1, &diag); exit != 0 {
		t.Fatalf("sandbox create failed: exit=%d out=%s diag=%s", exit, out1.String(), diag.String())
	}
	cachedPath, err := cachedHandlePath("sbx-cache-1")
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(cachedPath)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 cached handle at %s, err=%v mode=%v", cachedPath, err, st)
	}

	// 3. exec run WITHOUT -o and WITHOUT --handle:
	//    - defaults to -o raw
	//    - auto-loads cached handle
	//    - does NOT steal '-o json --config bogus' after '--'!
	out1.Reset()
	diag.Reset()
	exit := Run(context.Background(), []string{
		"exec", "run", "sbx-cache-1", "--config", h.config, "--", "echo", "-o", "json", "--config", "bogus",
	}, bytes.NewReader(nil), &out1, &diag)
	if exit != 0 || out1.String() != "hello-from-guest\n" {
		t.Fatalf("exec run default raw + auto-handle failed: exit=%d out=%q diag=%q", exit, out1.String(), diag.String())
	}
	if seenExecToken != "tok-initial" {
		t.Fatalf("expected cached token tok-initial, got %q", seenExecToken)
	}
	if strings.Join(seenExecCmd, " ") != "echo -o json --config bogus" {
		t.Fatalf("guest flags after '--' were stolen or corrupted: %v", seenExecCmd)
	}

	// 3b. '--help' after '--' is passed straight to the guest command, never intercepted as CLI help!
	seenExecCmd = nil
	out1.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{
		"--config", h.config, "exec", "run", "sbx-cache-1", "--", "echo", "--help",
	}, bytes.NewReader(nil), &out1, &diag)
	if exit != 0 || out1.String() != "hello-from-guest\n" || strings.Join(seenExecCmd, " ") != "echo --help" {
		t.Fatalf("exec run intercepted '--help' after '--': exit=%d cmd=%v out=%q diag=%q", exit, seenExecCmd, out1.String(), diag.String())
	}

	// 4. exec run with explicit -o jsonl preserves exact JSONL contract!
	out1.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{
		"exec", "run", "sbx-cache-1", "--config", h.config, "-o", "jsonl", "--", "echo", "hi",
	}, bytes.NewReader(nil), &out1, &diag)
	if exit != 0 || !strings.Contains(out1.String(), `"type":"final"`) {
		t.Fatalf("exec run -o jsonl contract broken: exit=%d out=%s diag=%s", exit, out1.String(), diag.String())
	}

	// 5. exec attach WITHOUT -o defaults to raw!
	out1.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{
		"exec", "attach", "sbx-cache-1", "--pid", "77", "--config", h.config,
	}, bytes.NewReader(nil), &out1, &diag)
	if exit != 0 || out1.String() != "attached-output\n" {
		t.Fatalf("exec attach default raw failed: exit=%d out=%q diag=%q", exit, out1.String(), diag.String())
	}

	// 6. diagnostics metrics WITHOUT -o defaults to raw, while explicit -o json fails closed!
	out1.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"diagnostics", "metrics", "--node", "n1", "--config", h.config}, bytes.NewReader(nil), &out1, &diag)
	if exit != 0 || out1.String() != "cellglen_up 1\n" {
		t.Fatalf("diagnostics metrics default raw failed: exit=%d out=%q diag=%q", exit, out1.String(), diag.String())
	}
	out1.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"diagnostics", "metrics", "--node", "n1", "--config", h.config, "-o", "json"}, bytes.NewReader(nil), &out1, &diag)
	if exit != 2 || !strings.Contains(out1.String(), `"unsupported_output"`) {
		t.Fatalf("diagnostics metrics -o json should fail closed: exit=%d out=%s", exit, out1.String())
	}

	// 7. file list WITHOUT --handle auto-uses cached handle; explicit --handle overrides!
	out1.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"file", "list", "sbx-cache-1", "/", "--config", h.config, "-o", "json"}, bytes.NewReader(nil), &out1, &diag)
	if exit != 0 || seenFileToken != "tok-initial" {
		t.Fatalf("file list auto-handle failed: exit=%d tok=%q out=%s", exit, seenFileToken, out1.String())
	}
	overrideHandle := filepath.Join(h.dir, "override.json")
	ovBytes, _ := json.Marshal(map[string]any{
		"version":          1,
		"clusterId":        "cluster-ops",
		"managementOrigin": h.server.URL,
		"dataOrigin":       h.server.URL,
		"sandboxID":        "sbx-cache-1",
		"envdAccessToken":  "tok-explicit-override",
	})
	_ = os.WriteFile(overrideHandle, ovBytes, 0600)
	out1.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"file", "list", "sbx-cache-1", "/", "--handle", overrideHandle, "--config", h.config, "-o", "json"}, bytes.NewReader(nil), &out1, &diag)
	if exit != 0 || seenFileToken != "tok-explicit-override" {
		t.Fatalf("explicit --handle did not override cached handle: exit=%d tok=%q", exit, seenFileToken)
	}

	// 8. sandbox connect refreshes cached handle token.
	out1.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"sandbox", "connect", "sbx-cache-1", "--config", h.config, "-o", "json"}, bytes.NewReader(nil), &out1, &diag)
	if exit != 0 {
		t.Fatalf("sandbox connect failed: exit=%d out=%s", exit, out1.String())
	}
	out1.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"file", "list", "sbx-cache-1", "/", "--config", h.config, "-o", "json"}, bytes.NewReader(nil), &out1, &diag)
	if exit != 0 || seenFileToken != "tok-refreshed" {
		t.Fatalf("expected refreshed cached handle tok-refreshed, got exit=%d tok=%q", exit, seenFileToken)
	}

	// 9. sandbox delete removes cached handle cleanly; subsequent file list without --handle fails closed with hint!
	out1.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"sandbox", "delete", "sbx-cache-1", "--config", h.config, "-o", "json"}, bytes.NewReader(nil), &out1, &diag)
	if exit != 0 {
		t.Fatalf("sandbox delete failed: exit=%d out=%s", exit, out1.String())
	}
	if _, err := os.Stat(cachedPath); !os.IsNotExist(err) {
		t.Fatalf("expected cached handle removed on sandbox delete, stat err=%v", err)
	}
	out1.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"file", "list", "sbx-cache-1", "/", "--config", h.config}, bytes.NewReader(nil), &out1, &diag)
	if exit != 2 || !strings.Contains(diag.String(), "invalid_or_foreign_handle") || !strings.Contains(diag.String(), "sandbox connect sbx-cache-1") {
		t.Fatalf("expected missing cached handle refusal + hint, got exit=%d diag=%q", exit, diag.String())
	}

	// 10. Foreign cluster cached handle is refused fail-closed!
	foreignBytes, _ := json.Marshal(map[string]any{
		"version":          1,
		"clusterId":        "other-cluster",
		"managementOrigin": h.server.URL,
		"dataOrigin":       h.server.URL,
		"sandboxID":        "sbx-foreign",
		"envdAccessToken":  "tok-foreign",
	})
	foreignPath, err := cachedHandlePath("sbx-foreign")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(foreignPath, foreignBytes, 0600)
	out1.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"file", "list", "sbx-foreign", "/", "--config", h.config, "-o", "json"}, bytes.NewReader(nil), &out1, &diag)
	if exit != 2 || !strings.Contains(out1.String(), `"invalid_or_foreign_handle"`) {
		t.Fatalf("foreign cached handle was not refused: exit=%d out=%s", exit, out1.String())
	}
}

func TestAlignedHumanTablesAndUntouchedJSON(t *testing.T) {
	const running = `{"sandboxID":"sbx-1","templateID":"base","state":"running","cpuCount":2,"memoryMB":1024,"diskSizeMB":2048,"startedAt":"2026-12-06T10:00:00Z","endAt":"2026-12-06T11:00:00Z"}`
	const oom = `{"sandboxID":"sbx-oom","state":"failed","errorCode":"oom_killed","failureReason":"Sandbox ran out of memory","exit":{"timestamp":"2026-12-06T10:05:00Z","reason":"oom_killed","oomKilled":true}}`
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v2/sandboxes":
			switch r.URL.RawQuery {
			case "":
				_, _ = io.WriteString(w, "["+running+"]")
			case "includeTerminal=true&state=running":
				_, _ = io.WriteString(w, "["+running+","+oom+"]")
			default:
				http.NotFound(w, r)
			}
		case "/v2/sandboxes/sbx-1":
			_, _ = io.WriteString(w, running)
		case "/v2/sandboxes/sbx-oom":
			_, _ = io.WriteString(w, oom)
		case "/v1/templates":
			_, _ = w.Write([]byte(`{"templates":[{"templateID":"base","cpuCount":1,"memoryMB":512,"diskSizeMB":1024,"readyNodes":2,"default":true}]}`))
		case "/internal/nodes":
			_, _ = w.Write([]byte(`[{"id":"w1","address":"https://10.0.0.11:9443","state":"ready","activeInstances":3,"maxInstances":16,"incarnation":"inc-w1"}]`))
		case "/v1/diagnostics/sandboxes/sbx-1/egress":
			_, _ = w.Write([]byte(`{"availability":"complete","page":{"records":[{"lastObservedAt":"2026-12-06T10:05:00Z","verdict":"denied","packet":{"destinationIP":"93.184.216.34","protocol":"tcp","ports":{"destination":443}},"ruleID":"default-deny","observedCount":4}]}}`))
		default:
			http.NotFound(w, r)
		}
	})

	cases := []struct {
		args        []string
		wantColumns []string
		wantValues  []string
	}{
		{
			args:        []string{"sandbox", "list"},
			wantColumns: []string{"ID", "TEMPLATE", "STATE", "STARTED", "END"},
			wantValues:  []string{"sbx-1", "base", "running"},
		},
		{
			args:        []string{"sandbox", "list", "--include-terminal=false"},
			wantColumns: []string{"ID", "STATE"},
			wantValues:  []string{"sbx-1", "running"},
		},
		{
			args:        []string{"sandbox", "list", "--state", "running", "--include-terminal"},
			wantColumns: []string{"ID", "STATE"},
			wantValues:  []string{"sbx-1", "running", "sbx-oom", "failed"},
		},
		{
			args:        []string{"sandbox", "get", "sbx-oom"},
			wantColumns: []string{"State:", "Error code:", "Failure reason:", "Exit:"},
			wantValues:  []string{"failed", "oom_killed", "Sandbox ran out of memory", `"oomKilled":true`},
		},
		{
			args:        []string{"sandbox", "get", "sbx-1"},
			wantColumns: []string{"ID:", "Template:", "State:", "Resources:"},
			wantValues:  []string{"sbx-1", "2 vCPU, 1024 MiB RAM, 2048 MiB disk"},
		},
		{
			args:        []string{"template", "list"},
			wantColumns: []string{"ID", "VCPUS", "MEMORY_MB", "DISK_MB", "STATE"},
			wantValues:  []string{"base", "512", "1024", "ready (2) [default]"},
		},
		{
			args:        []string{"node", "list"},
			wantColumns: []string{"ID", "ADDRESS", "STATE", "INSTANCES", "INCARNATION"},
			wantValues:  []string{"w1", "https://10.0.0.11:9443", "3/16", "inc-w1"},
		},
		{
			args:        []string{"egress", "audit", "sbx-1"},
			wantColumns: []string{"TIME", "VERDICT", "DEST", "PORT", "RULE", "COUNT"},
			wantValues:  []string{"denied", "93.184.216.34", "443/tcp", "default-deny", "4"},
		},
	}

	for _, tc := range cases {
		var out, diag bytes.Buffer
		argv := append(append([]string(nil), tc.args...), "--config", h.config)
		exit := Run(context.Background(), argv, bytes.NewReader(nil), &out, &diag)
		if exit != 0 {
			t.Fatalf("%v table failed: exit=%d diag=%s", tc.args, exit, diag.String())
		}
		got := out.String()
		if strings.Contains(got, "STATUS\tOBSERVATION") || strings.Contains(got, "STATUS\tCLI OPERATION\tOBSERVATION") {
			t.Fatalf("%v still rendered raw JSON dump table:\n%s", tc.args, got)
		}
		for _, col := range tc.wantColumns {
			if !strings.Contains(got, col) {
				t.Fatalf("%v table missing header %q:\n%s", tc.args, col, got)
			}
		}
		for _, val := range tc.wantValues {
			if !strings.Contains(got, val) {
				t.Fatalf("%v table missing value %q:\n%s", tc.args, val, got)
			}
		}

		// Verify -o json envelope stays 100% intact.
		out.Reset()
		diag.Reset()
		jsonArgv := append(append([]string(nil), tc.args...), "--config", h.config, "-o", "json")
		exit = Run(context.Background(), jsonArgv, bytes.NewReader(nil), &out, &diag)
		if exit != 0 {
			t.Fatalf("%v -o json failed: exit=%d", tc.args, exit)
		}
		var env map[string]any
		if err := json.Unmarshal(out.Bytes(), &env); err != nil || env["schemaVersion"] != float64(1) || env["status"] != "succeeded" {
			t.Fatalf("%v -o json envelope broken: %s", tc.args, out.String())
		}
	}

	// Verify service status table uses aligned tabwriter columns.
	var svcOut bytes.Buffer
	if err := writeServiceStatusTable(&svcOut, serviceStatusResult{
		Unit:                 "cellglen-controller.service",
		ActiveState:          "active",
		SubState:             "running",
		MainPID:              1234,
		UnitFileState:        "enabled",
		ActiveEnterTimestamp: "Sat 2026-12-06 10:00:00 UTC",
	}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"UNIT", "ACTIVE", "SUB", "PID", "ENABLED", "SINCE", "cellglen-controller.service", "1234"} {
		if !strings.Contains(svcOut.String(), want) {
			t.Fatalf("service status table missing %q:\n%s", want, svcOut.String())
		}
	}
}

func TestActionableSecretFreeStderrHints(t *testing.T) {
	// 1. Unknown flag produces actionable stderr hint in table mode, while -o json keeps exact safeError code schema.
	var out, diag bytes.Buffer
	exit := Run(context.Background(), []string{"sandbox", "list", "--bogus-flag"}, bytes.NewReader(nil), &out, &diag)
	if exit != 2 || !strings.Contains(diag.String(), "invalid_arguments_or_receipt") || !strings.Contains(diag.String(), "bogus-flag") {
		t.Fatalf("expected actionable unknown flag hint, got exit=%d diag=%q", exit, diag.String())
	}
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"sandbox", "list", "--bogus-flag", "-o", "json"}, bytes.NewReader(nil), &out, &diag)
	if exit != 2 {
		t.Fatalf("expected exit 2 in json mode, got %d", exit)
	}
	var errEnv struct {
		Status string     `json:"status"`
		Error  *safeError `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &errEnv); err != nil || errEnv.Status != "failed" || errEnv.Error == nil || errEnv.Error.Code != "invalid_arguments_or_receipt" {
		t.Fatalf("unexpected json error envelope: %s", out.String())
	}

	// 2. privateRead permission failure prints chmod 0600 hint and NEVER leaks API key secret!
	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	keyFile := filepath.Join(h.dir, "mgmt-key")
	if err := os.Chmod(keyFile, 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"template", "list", "--config", h.config}, bytes.NewReader(nil), &out, &diag)
	if exit != 2 || !strings.Contains(diag.String(), "invalid_credentials_or_trust") || !strings.Contains(diag.String(), "chmod 0600") {
		t.Fatalf("expected chmod 0600 hint on 0644 key file, got exit=%d diag=%q", exit, diag.String())
	}
	if strings.Contains(diag.String(), "ops-management-secret") || strings.Contains(out.String(), "ops-management-secret") {
		t.Fatal("secret leaked in permission error hint")
	}

	// 3. 0755 parent directory + 0644 secret-free config.json is accepted by config check,
	// while secret files inside that 0755 dir STILL require 0700 (chmod 0700 hint),
	// and group-writable 0664 config.json is strictly rejected (chmod go-w hint)!
	_ = os.Chmod(keyFile, 0600)
	if err := os.Chmod(h.config, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(h.dir, 0755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(h.config, 0600)
		_ = os.Chmod(h.dir, 0700)
	})
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"config", "check", "--config", h.config}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 {
		t.Fatalf("expected 0644 config.json in 0755 dir to pass config check, got exit=%d out=%q diag=%q", exit, out.String(), diag.String())
	}
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"template", "list", "--config", h.config}, bytes.NewReader(nil), &out, &diag)
	if exit != 2 || !strings.Contains(diag.String(), "invalid_credentials_or_trust") || !strings.Contains(diag.String(), "chmod 0700") {
		t.Fatalf("expected chmod 0700 hint for secret key inside 0755 dir, got exit=%d diag=%q", exit, diag.String())
	}
	if err := os.Chmod(h.config, 0664); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{"config", "check", "--config", h.config}, bytes.NewReader(nil), &out, &diag)
	if exit != 2 || !strings.Contains(diag.String(), "invalid_profile") || !strings.Contains(diag.String(), "chmod go-w") {
		t.Fatalf("expected chmod go-w hint on group-writable 0664 config.json, got exit=%d diag=%q", exit, diag.String())
	}
}

func TestSandboxCredentialFlagsAndBrokerEgressAuditCLI(t *testing.T) {
	var createBody map[string]any
	var snapRestoreBody map[string]any
	var ckptRestoreBody map[string]any

	h := newOpsHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/sandboxes":
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &createBody)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sandboxID":"sbx-cred-1","templateID":"base","envdAccessToken":"tok-cred-1","effectiveEgress":{"mode":"deny","credentialRoutes":["github","openai"]}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/snapshots/snap-cred-1/restore":
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &snapRestoreBody)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sandboxID":"sbx-cred-2","templateID":"base","envdAccessToken":"tok-cred-2"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/checkpoints/chk-cred-1/restore":
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &ckptRestoreBody)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"sandboxID":"sbx-cred-3","templateID":"base","envdAccessToken":"tok-cred-3"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/diagnostics/sandboxes/sbx-cred-1/egress":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sandboxId":"sbx-cred-1","page":{"version":1,"records":[{"id":1,"sandboxId":"sbx-cred-1","slot":1,"birth":"b1","bootId":"boot1","policyDigest":"` + strings.Repeat("a", 64) + `","generation":1,"kind":"broker_request","packet":{"family":"ipv4","protocol":"tcp","sourceIP":"172.30.0.2","destinationIP":"172.30.0.1","ports":{"source":0,"destination":443}},"verdict":"allow","ruleId":"broker:openai","class":"broker","broker":{"host":"api.openai.com","port":443,"method":"POST","status":200},"firstObservedAt":"2026-12-08T00:00:00Z","lastObservedAt":"2026-12-08T00:00:00Z","observedCount":1,"epoch":"e1"}],"counters":{"allowedFlows":1,"deniedPackets":0,"suppressedDeniedPackets":0,"lostPackets":0}}}`))
		default:
			http.NotFound(w, r)
		}
	})

	// 1. Repeatable --credential on sandbox create builds egress.credentialRoutes with mode=deny by default.
	var out, diag bytes.Buffer
	exit := Run(context.Background(), []string{
		"sandbox", "create", "--config", h.config, "--template", "base",
		"--credential", "openai", "--credential", "github", "-o", "json",
	}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 {
		t.Fatalf("sandbox create --credential failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	egressObj, _ := createBody["egress"].(map[string]any)
	routesRaw, _ := egressObj["credentialRoutes"].([]any)
	if egressObj["mode"] != "deny" || len(routesRaw) != 2 || routesRaw[0] != "github" || routesRaw[1] != "openai" {
		t.Fatalf("unexpected create egress payload: %#v", createBody)
	}

	// 2. Invalid credential route slug rejected client-side before request.
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{
		"sandbox", "create", "--config", h.config, "--credential", "../escape",
	}, bytes.NewReader(nil), &out, &diag)
	if exit == 0 {
		t.Fatalf("invalid --credential slug unexpectedly succeeded: %s", out.String())
	}

	// 3. --credential on snapshot restore sends credentialRoutes cleanly.
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{
		"snapshot", "restore", "snap-cred-1", "--config", h.config, "--credential", "github", "-o", "json",
	}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 {
		t.Fatalf("snapshot restore --credential failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	if sr, _ := snapRestoreBody["credentialRoutes"].([]any); len(sr) != 1 || sr[0] != "github" {
		t.Fatalf("unexpected snapshot restore payload: %#v", snapRestoreBody)
	}

	// 4. --credential on checkpoint restore sends credentialRoutes cleanly.
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{
		"checkpoint", "restore", "chk-cred-1", "--config", h.config,
		"--manifest-sha256", strings.Repeat("b", 64), "--credential", "openai", "-o", "json",
	}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 {
		t.Fatalf("checkpoint restore --credential failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	if cr, _ := ckptRestoreBody["credentialRoutes"].([]any); len(cr) != 1 || cr[0] != "openai" {
		t.Fatalf("unexpected checkpoint restore payload: %#v", ckptRestoreBody)
	}

	// 5. cellglen egress audit <sid> renders broker_request records in both table and JSON output.
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{
		"egress", "audit", "sbx-cred-1", "--config", h.config,
	}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), "172.30.0.1") || !strings.Contains(out.String(), "443/tcp") || !strings.Contains(out.String(), "broker") {
		t.Fatalf("egress audit table did not render broker record: exit=%d out=%q diag=%q", exit, out.String(), diag.String())
	}
	out.Reset()
	diag.Reset()
	exit = Run(context.Background(), []string{
		"egress", "audit", "sbx-cred-1", "--config", h.config, "-o", "json",
	}, bytes.NewReader(nil), &out, &diag)
	if exit != 0 || !strings.Contains(out.String(), `"kind":"broker_request"`) || !strings.Contains(out.String(), `"host":"api.openai.com"`) {
		t.Fatalf("egress audit json did not include broker details: exit=%d out=%q diag=%q", exit, out.String(), diag.String())
	}
}
