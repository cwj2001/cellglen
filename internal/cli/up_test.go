package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/worker"
)

type fakeUpState struct {
	metas         map[string]fileMeta
	userCalls     []string
	rootCalls     []string
	ensuredDir    []string
	rootfsCleaned bool
	artSkip       bool
	hostSkip      bool
	doctorFail    bool
	ensureDirErr  error
}

func newFakeUpEnv(uid int, sudoUser string) (upEnv, *fakeUpState) {
	return newFakeUpEnvWithExe(uid, sudoUser, "/usr/local/bin/cellglen")
}

func newFakeUpEnvWithExe(uid int, sudoUser, exePath string) (upEnv, *fakeUpState) {
	st := &fakeUpState{metas: map[string]fileMeta{
		kvmDevicePath: {Exists: true, IsChar: true, Mode: 0o666},
	}}
	users := map[string]upServiceUser{
		"alice": {Username: "alice", UID: 1001, GID: 1001, Groups: []uint32{1001, 108}, HomeDir: "/home/alice"},
		"root":  {Username: "root", UID: 0, GID: 0, HomeDir: "/root"},
	}
	env := upEnv{
		getuid:  func() int { return uid },
		geteuid: func() int { return uid },
		getenv: func(k string) string {
			if k == "SUDO_USER" {
				return sudoUser
			}
			return ""
		},
		lookupUser: func(name string) (upServiceUser, error) {
			if u, ok := users[name]; ok {
				return u, nil
			}
			return upServiceUser{}, errors.New("unknown user")
		},
		currentUser: func() (upServiceUser, error) {
			if uid == 0 {
				return users["root"], nil
			}
			return users["alice"], nil
		},
		selfExe: func() (string, error) { return exePath, nil },
		lstat: func(p string) (fileMeta, error) {
			if m, ok := st.metas[p]; ok {
				return m, nil
			}
			return fileMeta{}, nil
		},
		readSafeConfig: func(path string, _ int64) ([]byte, error) {
			return fmt.Appendf(nil, `{"uidBase":2000000,"slots":64,"nodeUID":1001,"home":%q,"firecracker":"/opt/cellglen/firecracker","kernel":"/opt/cellglen/vmlinux","cgroupRoot":"/sys/fs/cgroup/cellglen-workload","stateDir":"/var/lib/cellglen-vmm","maxCaptureMiB":1024,"controlAddresses":["127.0.0.1"]}`, filepath.Join(filepath.Dir(filepath.Dir(path)), "home")), nil
		},
		readKVMACL: func() ([]byte, error) { return nil, nil },
		ensureDirForUser: func(dir string, uid, gid int) error {
			st.ensuredDir = append(st.ensuredDir, dir)
			return st.ensureDirErr
		},
		fetchArtifacts: func(_ context.Context, outDir string) (bool, string, error) {
			st.rootCalls = append(st.rootCalls, "artifacts:"+outDir)
			if st.artSkip {
				return true, "already verified", nil
			}
			return false, "downloaded", nil
		},
		setupHost: func(_ context.Context, dir string) (bool, string, error) {
			st.rootCalls = append(st.rootCalls, "host:"+dir)
			if st.hostSkip {
				return true, "already provisioned", nil
			}
			return false, "provisioned", nil
		},
		buildRootfs: func(_ context.Context, exe, deployDir string, preset templatePreset, withS3FS bool, target upServiceUser, _, _ io.Writer) (string, func(), error) {
			tag := "rootfs:" + preset.baseImage + ":" + target.Username
			if withS3FS {
				tag += ":s3fs"
			}
			st.rootCalls = append(st.rootCalls, tag)
			disk := filepath.Join(deployDir, "templates", ".stage", "rootfs.ext4")
			return disk, func() { st.rootfsCleaned = true }, nil
		},
		startService: func(_ context.Context) (string, error) {
			st.rootCalls = append(st.rootCalls, "service:start")
			return "started", nil
		},
		runAsUser: func(_ context.Context, u upServiceUser, exe string, args []string, _, _ io.Writer) error {
			st.userCalls = append(st.userCalls, u.Username+"@"+exe+":"+strings.Join(args, " "))
			if len(args) > 0 && args[0] == "doctor" && st.doctorFail {
				return errors.New("doctor failed")
			}
			return nil
		},
	}
	return env, st
}

func TestUpDryRunUnprivilegedAndJSON(t *testing.T) {
	// 1. Unprivileged --dry-run resolves the service user and emits a plan without inspecting host KVM.
	env, st := newFakeUpEnv(1001, "")
	env.readKVMACL = func() ([]byte, error) {
		t.Fatal("dry-run inspected the KVM ACL")
		return nil, nil
	}
	var out, diag bytes.Buffer
	code := runUpWithEnv(context.Background(), []string{
		"--preset", "python",
		"--with-s3fs",
		"--enable-disk-quota",
		"--memory-pool-mb", "3072",
		"--sandbox-domain", "Apps.Example",
		"--dry-run",
	}, "json", &out, &diag, env)
	if code != 0 {
		t.Fatalf("dry-run json failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
	}
	if len(st.rootCalls) != 0 || len(st.userCalls) != 0 {
		t.Fatalf("dry-run executed live calls: root=%v user=%v", st.rootCalls, st.userCalls)
	}
	var resp struct {
		Status  string   `json:"status"`
		Command string   `json:"command"`
		Data    upResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode dry-run json: %v", err)
	}
	if resp.Status != "succeeded" || resp.Command != "up" || !resp.Data.DryRun {
		t.Fatalf("unexpected envelope: %+v", resp)
	}
	if resp.Data.ServiceUser != "alice" || resp.Data.ServiceUID != 1001 || resp.Data.Dir != "/home/alice/cellglen-local" {
		t.Fatalf("unexpected user/dir resolution: %+v", resp.Data)
	}
	if resp.Data.Preset != "python" || resp.Data.TemplateID != "python" || !resp.Data.WithS3FS || !resp.Data.EnableDiskQuota {
		t.Fatalf("unexpected preset/flags: %+v", resp.Data)
	}
	wantSteps := []string{"artifacts_fetch", "init", "kvm_preflight", "host_setup", "doctor", "template_build", "service_start"}
	var gotSteps []string
	for _, s := range resp.Data.Steps {
		gotSteps = append(gotSteps, s.Step)
		if s.Status != "planned" {
			t.Fatalf("dry-run step %s had status %q want planned", s.Step, s.Status)
		}
		if strings.Contains(s.Command, "sudo") {
			t.Fatalf("step %s must never invoke sudo: %q", s.Step, s.Command)
		}
	}
	if !slices.Equal(gotSteps, wantSteps) {
		t.Fatalf("step order mismatch: got %v want %v", gotSteps, wantSteps)
	}
	if resp.Data.MemoryPoolMB != 3072 || resp.Data.SandboxDomain != "apps.example" ||
		!strings.Contains(resp.Data.Steps[1].Command, "--sandbox-domain apps.example --memory-pool-mb 3072") {
		t.Fatalf("dry-run lost the requested memory pool or normalized domain: %+v", resp.Data)
	}
	if !strings.Contains(resp.Data.Steps[5].Command, "--preset python") || !strings.Contains(resp.Data.Steps[5].Command, "--with-s3fs") {
		t.Fatalf("template_build command missing --preset/--with-s3fs: %q", resp.Data.Steps[5].Command)
	}

	// 2. Table dry-run renders cleanly.
	out.Reset()
	diag.Reset()
	code = runUpWithEnv(context.Background(), []string{"--preset", "node", "--dry-run"}, "table", &out, &diag, env)
	if code != 0 {
		t.Fatalf("dry-run table failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
	}
	for _, want := range []string{"Dry-run single-host bootstrap plan", "alice", "artifacts_fetch", "template_build", "--preset node", "RAM pool:"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("table dry-run missing %q:\n%s", want, out.String())
		}
	}
}

func TestUpCustomInstallPrefixPropagation(t *testing.T) {
	customExe := "/opt/cellglen/bin/cellglen"
	// 1. Dry-run under custom prefix reflects --bin-dir and --helper in init and template commands.
	dryEnv, _ := newFakeUpEnvWithExe(1001, "", customExe)
	var out, diag bytes.Buffer
	if code := runUpWithEnv(context.Background(), []string{"--preset", "python", "--dry-run"}, "json", &out, &diag, dryEnv); code != 0 {
		t.Fatalf("custom-prefix dry-run failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
	}
	var resp struct {
		Data upResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resp.Data.Steps[1].Command, "--bin-dir /opt/cellglen/bin --helper /opt/cellglen/bin/vmm-helper") {
		t.Fatalf("init plan missing custom prefix flags: %q", resp.Data.Steps[1].Command)
	}
	if !strings.Contains(resp.Data.Steps[5].Command, "--helper /opt/cellglen/bin/vmm-helper") {
		t.Fatalf("template plan missing custom --helper: %q", resp.Data.Steps[5].Command)
	}

	// 2. Non-root refusal under custom prefix prints exact custom binary path in sudo hint.
	out.Reset()
	diag.Reset()
	if code := runUpWithEnv(context.Background(), []string{"--preset", "python"}, "table", &out, &diag, dryEnv); code != 2 {
		t.Fatalf("non-root custom prefix got exit %d want 2", code)
	}
	if !strings.Contains(diag.String(), "sudo /opt/cellglen/bin/cellglen up --user alice --preset python") {
		t.Fatalf("custom prefix sudo hint wrong: %q", diag.String())
	}

	// 3. Live execution under custom prefix forwards --bin-dir and --helper to dropped-user init & template build.
	liveEnv, st := newFakeUpEnvWithExe(0, "alice", customExe)
	out.Reset()
	diag.Reset()
	if code := runUpWithEnv(context.Background(), []string{"--dir", "/srv/cellglen", "--preset", "python"}, "json", &out, &diag, liveEnv); code != 0 {
		t.Fatalf("custom-prefix live up failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
	}
	if !strings.Contains(st.userCalls[0], "alice@/opt/cellglen/bin/cellglen:init ") || !strings.Contains(st.userCalls[0], "--bin-dir /opt/cellglen/bin --helper /opt/cellglen/bin/vmm-helper") {
		t.Fatalf("live init missing custom prefix flags: %q", st.userCalls[0])
	}
	if !strings.Contains(st.userCalls[2], "--helper /opt/cellglen/bin/vmm-helper") || !strings.Contains(st.userCalls[2], "--rootfs /srv/cellglen/templates/.stage/rootfs.ext4") {
		t.Fatalf("live template capture missing custom --helper or --rootfs: %q", st.userCalls[2])
	}
}

func TestUpNonRootAndRootServiceUserRefusals(t *testing.T) {
	// 1. Live execution as non-root exits 2 with actionable sudo hint (NEVER invokes sudo itself).
	nonRootEnv, st := newFakeUpEnv(1001, "")
	var out, diag bytes.Buffer
	code := runUpWithEnv(context.Background(), []string{"--preset", "python", "--dir", "/srv/cellglen"}, "table", &out, &diag, nonRootEnv)
	if code != 2 {
		t.Fatalf("non-root live up got exit %d want 2 (out=%s diag=%s)", code, out.String(), diag.String())
	}
	if !strings.Contains(diag.String(), "sudo cellglen up --user alice --dir /srv/cellglen --preset python") {
		t.Fatalf("non-root refusal missing actionable sudo hint: %q", diag.String())
	}
	if len(st.rootCalls) != 0 || len(st.userCalls) != 0 {
		t.Fatalf("non-root refusal unexpectedly ran commands: root=%v user=%v", st.rootCalls, st.userCalls)
	}

	// 2. Running as root WITHOUT --user or SUDO_USER hard-refuses root as service user (both dry-run and live!).
	for _, dry := range []bool{false, true} {
		rootNoSudo, _ := newFakeUpEnv(0, "")
		args := []string{}
		if dry {
			args = append(args, "--dry-run")
		}
		out.Reset()
		diag.Reset()
		code = runUpWithEnv(context.Background(), args, "json", &out, &diag, rootNoSudo)
		if code != 2 || !strings.Contains(out.String(), `"root_service_user_forbidden"`) {
			t.Fatalf("root service user (dry=%v) was not refused: code=%d out=%s", dry, code, out.String())
		}
	}

	// 3. Explicit --user root is hard-refused even with SUDO_USER=alice.
	rootExplicit, _ := newFakeUpEnv(0, "alice")
	out.Reset()
	diag.Reset()
	code = runUpWithEnv(context.Background(), []string{"--user", "root", "--dry-run"}, "json", &out, &diag, rootExplicit)
	if code != 2 || !strings.Contains(out.String(), `"root_service_user_forbidden"`) {
		t.Fatalf("--user root was not refused: code=%d out=%s", code, out.String())
	}

	// 4. Unknown --preset and relative --dir are rejected with exit 2.
	for _, args := range [][]string{
		{"--preset", "ruby", "--dry-run"},
		{"--dir", "relative/path", "--dry-run"},
		{"--listen", "not-a-host-port", "--dry-run"},
		{"--memory-pool-mb", "0", "--dry-run"},
		{"--sandbox-domain", "*.apps.example", "--dry-run"},
		{"extra-positional", "--dry-run"},
	} {
		out.Reset()
		diag.Reset()
		if code := runUpWithEnv(context.Background(), args, "table", &out, &diag, nonRootEnv); code != 2 {
			t.Fatalf("args %v got exit %d want 2", args, code)
		}
	}
}

func TestUpHostFailurePreservesSetupRemediation(t *testing.T) {
	for _, mode := range []string{"json", "table"} {
		env, _ := newFakeUpEnv(0, "alice")
		env.setupHost = func(context.Context, string) (bool, string, error) {
			return upHostSetupResult(hostSetupResult{Steps: []hostStepResult{
				{Step: "sudoers", Status: "applied", Detail: "unrelated success"},
				{Step: "cgroup_v2", Status: "failed", Detail: "refusing reduction:\n drain the node or pass --force-memory-limit\x1b"},
			}}, "cgroup_setup_failed", 1)
		}
		var out, diag bytes.Buffer
		exit := runUpWithEnv(t.Context(), []string{"--dir", "/srv/cellglen"}, mode, &out, &diag, env)
		text := out.String()
		if mode == "table" {
			text = diag.String()
		}
		if exit != 1 || !strings.Contains(text, "cgroup_setup_failed") || !strings.Contains(text, "drain the node or pass --force-memory-limit") ||
			strings.Contains(text, "unrelated success") || strings.ContainsAny(text, "\x1b") || strings.Contains(text, `\u001b`) || strings.Contains(text, `reduction:\n`) {
			t.Fatalf("%s setup error lost or exposed unsafe details: %s", mode, text)
		}
	}
}

func TestUpLiveExecutionPrivilegeDropAndIdempotency(t *testing.T) {
	// 1. Fresh live execution as root with SUDO_USER=alice builds rootfs as root, drops to alice for init/doctor/snapshot capture, and keeps root for artifacts/host/service.
	env, st := newFakeUpEnv(0, "alice")
	var out, diag bytes.Buffer
	code := runUpWithEnv(context.Background(), []string{
		"--dir", "/srv/cellglen",
		"--preset", "python",
		"--with-s3fs",
		"--memory-pool-mb", "3072",
		"--sandbox-domain", "Apps.Example",
	}, "json", &out, &diag, env)
	if code != 0 {
		t.Fatalf("live up failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
	}
	wantRoot := []string{"artifacts:/opt/cellglen", "host:/srv/cellglen", "rootfs:python:3.12-alpine:alice:s3fs", "service:start"}
	if !slices.Equal(st.rootCalls, wantRoot) {
		t.Fatalf("root calls mismatch: got %v want %v", st.rootCalls, wantRoot)
	}
	if !st.rootfsCleaned {
		t.Fatal("root staging handoff dir was not cleaned up")
	}
	if !slices.Equal(st.ensuredDir, []string{"/srv/cellglen"}) {
		t.Fatalf("expected ensureDirForUser for /srv/cellglen, got %v", st.ensuredDir)
	}
	if len(st.userCalls) != 3 {
		t.Fatalf("expected 3 dropped-user calls (init, doctor, template capture), got %v", st.userCalls)
	}
	if !strings.Contains(st.userCalls[0], "alice@/usr/local/bin/cellglen:init --dir /srv/cellglen") ||
		!strings.Contains(st.userCalls[0], "--template-id python") ||
		!strings.Contains(st.userCalls[0], "--sandbox-domain apps.example --memory-pool-mb 3072") {
		t.Fatalf("unexpected init call: %q", st.userCalls[0])
	}
	if !strings.Contains(st.userCalls[1], "alice@/usr/local/bin/cellglen:doctor --dir /srv/cellglen") {
		t.Fatalf("unexpected doctor call: %q", st.userCalls[1])
	}
	if !strings.Contains(st.userCalls[2], "alice@/usr/local/bin/cellglen:template build --preset python --out /srv/cellglen/templates/python --with-s3fs --rootfs /srv/cellglen/templates/.stage/rootfs.ext4") {
		t.Fatalf("unexpected template capture call: %q", st.userCalls[2])
	}

	// 2. Idempotent re-run validates deployDir first, then skips artifacts, init, host, AND both rootfs build + snapshot capture!
	st.rootCalls = nil
	st.userCalls = nil
	st.ensuredDir = nil
	st.rootfsCleaned = false
	st.artSkip = true
	st.hostSkip = true
	st.metas[filepath.Join("/srv/cellglen", "config", "sandboxd.json")] = fileMeta{Exists: true, IsReg: true, Mode: 0600, UID: 1001}
	st.metas[filepath.Join("/srv/cellglen", "templates", "python", "template.json")] = fileMeta{Exists: true, IsReg: true, Mode: 0644, UID: 1001}
	out.Reset()
	diag.Reset()
	code = runUpWithEnv(context.Background(), []string{
		"--dir", "/srv/cellglen",
		"--preset", "python",
	}, "json", &out, &diag, env)
	if code != 0 {
		t.Fatalf("idempotent up re-run failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
	}
	var resp struct {
		Data upResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode idempotent json: %v", err)
	}
	wantStatuses := map[string]string{
		"artifacts_fetch": "skipped",
		"init":            "skipped",
		"kvm_preflight":   "applied",
		"host_setup":      "skipped",
		"doctor":          "applied",
		"template_build":  "skipped",
		"service_start":   "applied",
	}
	for _, step := range resp.Data.Steps {
		if step.Status != wantStatuses[step.Step] {
			t.Fatalf("step %s: got status %q want %q", step.Step, step.Status, wantStatuses[step.Step])
		}
	}
	if !slices.Equal(st.ensuredDir, []string{"/srv/cellglen"}) {
		t.Fatalf("idempotent re-run must still validate deployDir before skipping init, got ensuredDir=%v", st.ensuredDir)
	}
	if len(st.userCalls) != 1 || !strings.Contains(st.userCalls[0], ":doctor ") {
		t.Fatalf("idempotent re-run should run only doctor as user, got %v", st.userCalls)
	}
	if slices.Contains(st.rootCalls, "rootfs:python:3.12-alpine:alice") {
		t.Fatalf("idempotent re-run should skip rootfs build when template.json exists, got %v", st.rootCalls)
	}

	// 3. Unsafe existing deployDir fails BEFORE skipping init even when sandboxd.json exists.
	st.ensureDirErr = errors.New("existing deployment directory must not be group/world writable")
	out.Reset()
	diag.Reset()
	if code := runUpWithEnv(context.Background(), []string{"--dir", "/srv/cellglen"}, "json", &out, &diag, env); code != 1 || !strings.Contains(out.String(), `"init_dir_failed"`) {
		t.Fatalf("unsafe existing deployDir not rejected: code=%d out=%s", code, out.String())
	}

	// 4. Help works through top-level Run().
	out.Reset()
	diag.Reset()
	if code := Run(context.Background(), []string{"up", "--help"}, bytes.NewReader(nil), &out, &diag); code != 0 {
		t.Fatalf("up --help failed: code=%d", code)
	}
	for _, want := range []string{"Usage: cellglen up", "Examples:", "--preset", "--with-s3fs", "--dry-run"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("up --help missing %q:\n%s", want, out.String())
		}
	}
}

func TestUpPassesPresetOnboardingToInitAndCapture(t *testing.T) {
	for _, tc := range []struct {
		name      string
		preset    string
		portFlags []string
		wantPorts []int
		wantAlias string
	}{
		{name: "base does not alias itself", preset: "base"},
		{name: "other preset aliases base", preset: "python", wantAlias: "python"},
		{name: "interpreter gets its private port", preset: "code-interpreter", wantAlias: "code-interpreter", wantPorts: []int{49999}},
		{name: "explicit app port is preserved", preset: "code-interpreter", wantAlias: "code-interpreter", portFlags: []string{"--http-port", "8080"}, wantPorts: []int{8080, 49999}},
		{name: "explicit interpreter port is not repeated", preset: "code-interpreter", wantAlias: "code-interpreter", portFlags: []string{"--http-port=49999", "--http-port=8080"}, wantPorts: []int{49999, 8080}},
		{name: "base allows an explicit app port", preset: "base", portFlags: []string{"--http-port=8080"}, wantPorts: []int{8080}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, state := newFakeUpEnv(0, "alice")
			runAsUser := env.runAsUser
			env.runAsUser = func(ctx context.Context, u upServiceUser, exe string, args []string, out, diag io.Writer) error {
				if args[0] == "init" {
					opts, _, err := parseInitArgs(args[1:])
					if err != nil {
						t.Fatalf("generated invalid init flags: %v", err)
					}
					if opts.sandboxDomain != "apps.example" || !slices.Equal(opts.httpPorts, tc.wantPorts) ||
						opts.templateAliases["base"] != tc.wantAlias || (tc.wantAlias == "" && len(opts.templateAliases) != 0) {
						t.Fatalf("wrong init config: domain=%q ports=%v aliases=%v", opts.sandboxDomain, opts.httpPorts, opts.templateAliases)
					}
				}
				return runAsUser(ctx, u, exe, args, out, diag)
			}
			args := append([]string{"--preset", tc.preset, "--memory-pool-mb", "3072", "--sandbox-domain", "Apps.Example"}, tc.portFlags...)
			var diag bytes.Buffer
			if exit := runUpWithEnv(t.Context(), args, "table", io.Discard, &diag, env); exit != 0 {
				t.Fatalf("up: exit=%d diag=%s", exit, &diag)
			}
			if len(state.userCalls) != 3 || !strings.Contains(state.userCalls[2], ":template build --preset "+tc.preset+" ") ||
				!strings.Contains(state.userCalls[2], "--rootfs ") {
				t.Fatalf("preset or prebuilt rootfs missing from capture: %v", state.userCalls)
			}
		})
	}
}

func TestUpReusesOnlyCompatibleCodeInterpreterDeployment(t *testing.T) {
	for _, tc := range []struct {
		name, want       string
		config           func(*server.Config)
		app              func(*imagespec.Manifest)
		noApp, tableMode bool
	}{
		{name: "compatible"},
		{
			name: "missing port", want: "authenticated port 49999", tableMode: true,
			config: func(c *server.Config) { c.HTTPPorts = []int{8080} },
		},
		{
			name: "public port", want: "never in publicAppPorts",
			config: func(c *server.Config) { c.PublicAppPorts = []int{49999} },
		},
		{
			name: "unused template directory", want: `does not configure template "code-interpreter"`,
			config: func(c *server.Config) { c.Worker.Templates[0].Dir += "-old" },
		},
		{name: "legacy template without application", want: "cannot read a safe application manifest", noApp: true},
		{
			name: "other application", want: "does not launch the code interpreter",
			app: func(m *imagespec.Manifest) { m.Launch.Command[2] = "/usr/local/bin/other-app" },
		},
		{
			name: "wrong readiness port", want: "HTTP readiness on port 49999",
			app: func(m *imagespec.Manifest) { m.Launch.Readiness.Port = 8080 },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			const preset = fctemplate.CodeInterpreterPresetName
			templateDir := filepath.Join(dir, "templates", preset)
			configPath := filepath.Join(dir, "config", "sandboxd.json")
			appPath := filepath.Join(templateDir, "manifest.json")
			for _, path := range []string{templateDir, filepath.Dir(configPath)} {
				if err := os.MkdirAll(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			writeJSON := func(path string, v any) {
				t.Helper()
				data, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := server.Config{
				TemplateID: preset, HTTPPorts: []int{49999, 8080},
				Worker: worker.Config{Templates: []worker.TemplateConfig{{ID: preset, Dir: templateDir, CPUCount: 1, MemoryMB: 1024, DiskSizeMB: 2048}}},
			}
			if tc.config != nil {
				tc.config(&cfg)
			}
			writeJSON(configPath, cfg)
			if !tc.noApp {
				build := fctemplate.BuildOptions{Out: templateDir}
				fctemplate.ApplyPresetDefaults(&build, preset)
				if err := fctemplate.WriteAppManifest(build); err != nil {
					t.Fatal(err)
				}
			}
			if tc.app != nil {
				data, err := os.ReadFile(appPath)
				if err != nil {
					t.Fatal(err)
				}
				var app imagespec.Manifest
				if err := json.Unmarshal(data, &app); err != nil {
					t.Fatal(err)
				}
				tc.app(&app)
				writeJSON(appPath, app)
			}

			env, state := newFakeUpEnv(0, "alice")
			state.metas[configPath] = fileMeta{Exists: true, IsReg: true}
			state.metas[filepath.Join(templateDir, "template.json")] = fileMeta{Exists: true, IsReg: true}
			readSafeConfig := env.readSafeConfig
			env.readSafeConfig = func(path string, limit int64) ([]byte, error) {
				if path == configPath || path == appPath {
					return osReadSafeConfigFile(path, limit)
				}
				return readSafeConfig(path, limit)
			}
			mode := "json"
			if tc.tableMode {
				mode = "table"
			}
			var out, diag bytes.Buffer
			exit := runUpWithEnv(t.Context(), []string{"--dir", dir, "--preset", preset}, mode, &out, &diag, env)
			started := slices.Contains(state.rootCalls, "service:start")
			if tc.want == "" {
				if exit != 0 || !started || len(state.userCalls) != 1 || !strings.Contains(state.userCalls[0], ":doctor ") {
					t.Fatalf("compatible deployment was not reused: exit=%d stdout=%s stderr=%s calls=%v", exit, &out, &diag, state.userCalls)
				}
				return
			}
			result := out.String() + diag.String()
			want := tc.want
			if mode == "json" {
				want = strings.ReplaceAll(want, `"`, `\"`)
			}
			if exit == 0 || started || strings.Contains(result, "bootstrap ready") ||
				!strings.Contains(result, want) || !strings.Contains(result, "re-init in an unused directory") ||
				(tc.noApp && !strings.Contains(result, "rebuild the code-interpreter template")) {
				t.Fatalf("incompatible deployment was not rejected with instructions: exit=%d stdout=%s stderr=%s", exit, &out, &diag)
			}
		})
	}
}

func TestUpHelpAdvertisesOnlySupportedPresets(t *testing.T) {
	var out, diag bytes.Buffer
	if code := Run(t.Context(), []string{"up", "--help"}, bytes.NewReader(nil), &out, &diag); code != 0 {
		t.Fatalf("up --help: exit=%d diag=%s", code, &diag)
	}
	if !strings.Contains(out.String(), "base | python | node | code-interpreter") ||
		strings.Contains(out.String(), "browser") {
		t.Fatalf("up --help advertises the wrong presets:\n%s", &out)
	}
}

func TestEnsureDeployDirForUserSecurity(t *testing.T) {
	uid := os.Getuid()
	gid := os.Getgid()
	if uid == 0 || gid == 0 {
		t.Skip("non-root filesystem ownership test")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}

	// 1. Valid existing 0700 dir owned by uid passes.
	okDir := filepath.Join(parent, "ok")
	if err := os.Mkdir(okDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ensureDeployDirForUser(okDir, uid, gid); err != nil {
		t.Fatalf("valid existing dir rejected: %v", err)
	}

	// 2. Symlink target is refused.
	symDir := filepath.Join(parent, "sym")
	if err := os.Symlink(okDir, symDir); err != nil {
		t.Fatal(err)
	}
	if err := ensureDeployDirForUser(symDir, uid, gid); err == nil {
		t.Fatal("symlink deploy dir was accepted")
	}

	// 3. Regular file target is refused.
	regFile := filepath.Join(parent, "reg")
	if err := os.WriteFile(regFile, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ensureDeployDirForUser(regFile, uid, gid); err == nil {
		t.Fatal("regular file deploy dir was accepted")
	}

	// 4. Wrong owner UID is refused.
	if err := ensureDeployDirForUser(okDir, uid+1, gid); err == nil {
		t.Fatal("wrong-owner existing dir was accepted")
	}

	// 5. Group-writable existing dir is refused.
	gwDir := filepath.Join(parent, "gw")
	if err := os.Mkdir(gwDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(gwDir, 0770); err != nil {
		t.Fatal(err)
	}
	if err := ensureDeployDirForUser(gwDir, uid, gid); err == nil {
		t.Fatal("group-writable existing dir was accepted")
	}
}
