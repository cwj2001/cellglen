package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

type fakeServiceRunner struct {
	units       map[string]bool
	uid         int
	euid        int
	uidExplicit bool
	showOutput  string
	logsOutput  string
	cmdErr      error
	streamErr   error
	cmds        []string
	streamCmds  []string
	missingTool string
}

func newFakeServiceEnv(r *fakeServiceRunner) serviceEnv {
	return serviceEnv{
		getuid: func() int {
			if r.uidExplicit {
				return r.uid
			}
			return r.euid
		},
		geteuid: func() int { return r.euid },
		lstat: func(p string) (fileMeta, error) {
			if r.units[p] {
				return fileMeta{Exists: true, IsReg: true, Mode: 0644, UID: 0}, nil
			}
			return fileMeta{}, nil
		},
		lookTool: func(name string) (string, error) {
			if name == r.missingTool {
				return nilToolErr(name)
			}
			return "/usr/bin/" + name, nil
		},
		runCmd: func(_ context.Context, name string, args []string) ([]byte, []byte, error) {
			r.cmds = append(r.cmds, filepath.Base(name)+" "+strings.Join(args, " "))
			if filepath.Base(name) == "systemctl" && len(args) > 0 && args[0] == "show" {
				return []byte(r.showOutput), nil, nil
			}
			if filepath.Base(name) == "journalctl" {
				if r.cmdErr != nil {
					return nil, []byte("journal error"), r.cmdErr
				}
				return []byte(r.logsOutput), nil, nil
			}
			if r.cmdErr != nil {
				return nil, []byte("systemctl error"), r.cmdErr
			}
			return nil, nil, nil
		},
		runStream: func(_ context.Context, name string, args []string, out, _ io.Writer) error {
			r.streamCmds = append(r.streamCmds, filepath.Base(name)+" "+strings.Join(args, " "))
			if r.streamErr != nil {
				return r.streamErr
			}
			_, err := io.WriteString(out, r.logsOutput)
			return err
		},
		unitDir: "/etc/systemd/system",
	}
}

func nilToolErr(name string) (string, error) {
	return "", errors.New(name + " not found")
}

const activeShowOutput = `Id=cellglen-local.service
LoadState=loaded
ActiveState=active
SubState=running
MainPID=4242
ActiveEnterTimestamp=Sun 2026-12-06 10:00:00 UTC
UnitFileState=enabled
`

func TestSystemdProtectsEveryDaemonFromWorkloadOOM(t *testing.T) {
	for _, role := range []string{"vmm-helper", "local", "node-agent", "controller", "data-gateway"} {
		var unit []byte
		if role == "vmm-helper" {
			unit = renderVMMHelperSystemdUnit("/usr/local/bin/vmm-helper")
		} else {
			unit = renderRoleSystemdUnit(role, "CellGlen", "/usr/local/bin/cellglen", "/etc/cellglen/config.json", 2000, 60)
		}
		_, service, _ := strings.Cut(string(unit), "[Service]\n")
		service, _, _ = strings.Cut(service, "\n[Install]")
		if strings.Count(service, "OOMScoreAdjust=") != 1 || !strings.Contains(service, "\nOOMScoreAdjust=-900\n") {
			t.Errorf("%s lacks the daemon OOM protection in [Service]:\n%s", role, unit)
		}
	}
}

func TestServiceAutoDetectAndAmbiguity(t *testing.T) {
	// 1. No CellGlen units installed -> service_not_installed (exit 4).
	r := &fakeServiceRunner{units: map[string]bool{}, euid: 1000, showOutput: activeShowOutput}
	var out, diag bytes.Buffer
	exit := runServiceWithEnv(context.Background(), []string{"status"}, "json", &out, &diag, newFakeServiceEnv(r))
	if exit != 4 || !strings.Contains(out.String(), `"service_not_installed"`) {
		t.Fatalf("expected exit 4 service_not_installed, got exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}

	// 2. Single installed unit auto-detected cleanly without --name.
	r.units["/etc/systemd/system/cellglen-node-agent.service"] = true
	r.showOutput = strings.ReplaceAll(activeShowOutput, "cellglen-local.service", "cellglen-node-agent.service")
	out.Reset()
	diag.Reset()
	exit = runServiceWithEnv(context.Background(), []string{"status"}, "json", &out, &diag, newFakeServiceEnv(r))
	if exit != 0 {
		t.Fatalf("expected exit 0, got %d out=%s diag=%s", exit, out.String(), diag.String())
	}
	var env struct {
		Status string              `json:"status"`
		Data   serviceStatusResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Status != "succeeded" || env.Data.Unit != "cellglen-node-agent.service" || env.Data.ActiveState != "active" || env.Data.MainPID != 4242 {
		t.Fatalf("unexpected status JSON: %+v", env)
	}

	// 3. Multiple installed units -> ambiguous_service (exit 2), listing detected units.
	r.units["/etc/systemd/system/cellglen-controller.service"] = true
	out.Reset()
	diag.Reset()
	exit = runServiceWithEnv(context.Background(), []string{"status"}, "table", &out, &diag, newFakeServiceEnv(r))
	if exit != 2 || !strings.Contains(diag.String(), "ambiguous_service") ||
		!strings.Contains(diag.String(), "cellglen-controller.service") ||
		!strings.Contains(diag.String(), "cellglen-node-agent.service") {
		t.Fatalf("expected ambiguity error listing both units, got exit=%d out=%q diag=%q", exit, out.String(), diag.String())
	}

	// 4. Explicit short alias resolves ambiguity cleanly.
	for short, wantUnit := range serviceShortAliases {
		r.cmds = nil
		r.showOutput = strings.ReplaceAll(activeShowOutput, "cellglen-local.service", wantUnit)
		out.Reset()
		diag.Reset()
		exit = runServiceWithEnv(context.Background(), []string{"status", "--name", short}, "table", &out, &diag, newFakeServiceEnv(r))
		if exit != 0 || !strings.Contains(out.String(), wantUnit) {
			t.Fatalf("short alias %q failed: exit=%d out=%q diag=%q", short, exit, out.String(), diag.String())
		}
	}

	// 5. Explicit full unit name works; malformed names rejected.
	r.cmds = nil
	r.showOutput = strings.ReplaceAll(activeShowOutput, "cellglen-local.service", "cellglen-custom.service")
	out.Reset()
	diag.Reset()
	exit = runServiceWithEnv(context.Background(), []string{"status", "--name", "cellglen-custom.service"}, "table", &out, &diag, newFakeServiceEnv(r))
	if exit != 0 || !strings.Contains(out.String(), "cellglen-custom.service") {
		t.Fatalf("full unit name failed: exit=%d out=%q", exit, out.String())
	}
	for _, bad := range []string{"../evil.service", "-flag.service", "unknown-alias", "foo/bar.service", "bad space.service"} {
		out.Reset()
		diag.Reset()
		exit = runServiceWithEnv(context.Background(), []string{"status", "--name", bad}, "json", &out, &diag, newFakeServiceEnv(r))
		if exit != 2 || !strings.Contains(out.String(), `"invalid_arguments"`) {
			t.Fatalf("bad unit name %q should fail exit 2, got exit=%d out=%s", bad, exit, out.String())
		}
	}
}

func TestServiceActionPermissionsAndDryRun(t *testing.T) {
	r := &fakeServiceRunner{
		units:      map[string]bool{"/etc/systemd/system/cellglen-local.service": true},
		euid:       1000,
		showOutput: activeShowOutput,
	}

	// 1. --dry-run works as non-root and runs no commands.
	for _, tc := range []struct {
		args    []string
		wantCmd string
	}{
		{[]string{"start", "--dry-run"}, "systemctl start -- cellglen-local.service"},
		{[]string{"start", "--enable", "--dry-run"}, "systemctl enable --now -- cellglen-local.service"},
		{[]string{"stop", "--dry-run"}, "systemctl stop -- cellglen-local.service"},
		{[]string{"restart", "--dry-run"}, "systemctl restart -- cellglen-local.service"},
		{[]string{"reload", "--name", "vmm-helper", "--dry-run"}, "systemctl reload -- cellglen-vmm-helper.service"},
	} {
		r.cmds = nil
		var out, diag bytes.Buffer
		exit := runServiceWithEnv(context.Background(), tc.args, "json", &out, &diag, newFakeServiceEnv(r))
		if exit != 0 || len(r.cmds) != 0 || !strings.Contains(out.String(), tc.wantCmd) {
			t.Fatalf("dry-run %v failed: exit=%d cmds=%v out=%s", tc.args, exit, r.cmds, out.String())
		}
	}

	// 2. Non-root without --dry-run is refused with root_required (exit 3).
	for _, sub := range []string{"start", "stop", "restart", "reload"} {
		r.cmds = nil
		var out, diag bytes.Buffer
		exit := runServiceWithEnv(context.Background(), []string{sub}, "json", &out, &diag, newFakeServiceEnv(r))
		if exit != 3 || !strings.Contains(out.String(), `"root_required"`) || len(r.cmds) != 0 {
			t.Fatalf("non-root %s not refused: exit=%d cmds=%v out=%s", sub, exit, r.cmds, out.String())
		}
	}

	// 2b. Setuid-root (uid=1000, euid=0) without --dry-run is ALSO refused with root_required (exit 3).
	r.uid = 1000
	r.uidExplicit = true
	r.euid = 0
	for _, sub := range []string{"start", "stop", "restart", "reload"} {
		r.cmds = nil
		var out, diag bytes.Buffer
		exit := runServiceWithEnv(context.Background(), []string{sub}, "json", &out, &diag, newFakeServiceEnv(r))
		if exit != 3 || !strings.Contains(out.String(), `"root_required"`) || len(r.cmds) != 0 {
			t.Fatalf("setuid-root %s not refused: exit=%d cmds=%v out=%s", sub, exit, r.cmds, out.String())
		}
	}
	r.uidExplicit = false

	// 3. Root start --enable runs systemctl enable --now and verifies active state.
	r.euid = 0
	r.cmds = nil
	var out, diag bytes.Buffer
	exit := runServiceWithEnv(context.Background(), []string{"start", "--enable"}, "table", &out, &diag, newFakeServiceEnv(r))
	if exit != 0 || len(r.cmds) != 2 || r.cmds[0] != "systemctl enable --now -- cellglen-local.service" || !strings.HasPrefix(r.cmds[1], "systemctl show ") {
		t.Fatalf("root start --enable failed: exit=%d cmds=%v out=%s diag=%s", exit, r.cmds, out.String(), diag.String())
	}

	// 4. Root restart verifies active state; fails with service_not_active if unit lands failed.
	r.cmds = nil
	r.showOutput = strings.ReplaceAll(activeShowOutput, "ActiveState=active", "ActiveState=failed")
	out.Reset()
	diag.Reset()
	exit = runServiceWithEnv(context.Background(), []string{"restart"}, "json", &out, &diag, newFakeServiceEnv(r))
	if exit != 1 || !strings.Contains(out.String(), `"service_not_active"`) || !strings.Contains(out.String(), `"failed"`) {
		t.Fatalf("expected service_not_active exit 1, got exit=%d out=%s", exit, out.String())
	}

	// 5. Root stop succeeds even when ActiveState is inactive.
	r.cmds = nil
	r.showOutput = strings.ReplaceAll(activeShowOutput, "ActiveState=active", "ActiveState=inactive")
	out.Reset()
	diag.Reset()
	exit = runServiceWithEnv(context.Background(), []string{"stop"}, "table", &out, &diag, newFakeServiceEnv(r))
	if exit != 0 || len(r.cmds) != 2 || r.cmds[0] != "systemctl stop -- cellglen-local.service" {
		t.Fatalf("root stop failed: exit=%d cmds=%v out=%s", exit, r.cmds, out.String())
	}
}

func TestServiceReloadDoesNotRestart(t *testing.T) {
	r := &fakeServiceRunner{showOutput: activeShowOutput}
	var out, diag bytes.Buffer
	exit := runServiceWithEnv(context.Background(), []string{"reload", "--name", "local"}, "json", &out, &diag, newFakeServiceEnv(r))
	var result struct {
		Data serviceActionResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if exit != 0 || result.Data.Action != "reloaded" || result.Data.Status == nil || result.Data.Status.MainPID != 4242 ||
		len(r.cmds) != 2 || r.cmds[0] != "systemctl reload -- cellglen-local.service" || !strings.HasPrefix(r.cmds[1], "systemctl show ") {
		t.Fatalf("reload: exit=%d commands=%v output=%s", exit, r.cmds, out.String())
	}
	r.cmds = nil
	r.cmdErr = errors.New("unit does not support reload")
	out.Reset()
	exit = runServiceWithEnv(context.Background(), []string{"reload", "--name", "local"}, "json", &out, &diag, newFakeServiceEnv(r))
	if exit != 1 || !strings.Contains(out.String(), `"systemctl_failed"`) ||
		len(r.cmds) != 1 || r.cmds[0] != "systemctl reload -- cellglen-local.service" {
		t.Fatalf("unsupported reload did not fail without a restart: exit=%d commands=%v output=%s", exit, r.cmds, out.String())
	}
}

func TestGeneratedRoleUnitsReloadMainProcess(t *testing.T) {
	for _, role := range []string{"controller", "node-agent", "data-gateway"} {
		unit := renderRoleSystemdUnit(role, "Test", "/usr/local/bin/cellglen", "/srv/cellglen/config.json", 1000, 31)
		if !bytes.Contains(unit, []byte("\nExecReload=/bin/kill -HUP $MAINPID\n")) {
			t.Fatalf("%s unit cannot reload its main process:\n%s", role, unit)
		}
	}
}

func TestServiceLogsValidationAndExecution(t *testing.T) {
	r := &fakeServiceRunner{
		units:      map[string]bool{"/etc/systemd/system/cellglen-controller.service": true},
		euid:       1000,
		logsOutput: "Dec 06 10:00:01 host cellglen-controller[10]: platform listening\n",
	}

	// 1. Default -n 100 streams journalctl with --no-pager.
	var out, diag bytes.Buffer
	exit := runServiceWithEnv(context.Background(), []string{"logs"}, "table", &out, &diag, newFakeServiceEnv(r))
	if exit != 0 || len(r.streamCmds) != 1 || r.streamCmds[0] != "journalctl -u cellglen-controller.service -n 100 --no-pager" {
		t.Fatalf("logs default failed: exit=%d cmds=%v out=%q", exit, r.streamCmds, out.String())
	}
	if !strings.Contains(out.String(), "platform listening") {
		t.Fatalf("expected streamed log output, got %q", out.String())
	}

	// 2. Follow (-f) with custom -n in dry-run and table stream.
	r.streamCmds = nil
	out.Reset()
	exit = runServiceWithEnv(context.Background(), []string{"logs", "-n", "25", "-f", "--dry-run"}, "table", &out, &diag, newFakeServiceEnv(r))
	if exit != 0 || len(r.streamCmds) != 0 || !strings.Contains(out.String(), "journalctl -u cellglen-controller.service -n 25 -f") {
		t.Fatalf("logs -f --dry-run failed: exit=%d out=%q", exit, out.String())
	}

	// 3. JSON output captures bounded non-follow logs; rejects -f without --dry-run.
	r.cmds = nil
	out.Reset()
	exit = runServiceWithEnv(context.Background(), []string{"logs", "-n", "50"}, "json", &out, &diag, newFakeServiceEnv(r))
	if exit != 0 || !strings.Contains(out.String(), "platform listening") {
		t.Fatalf("logs -o json failed: exit=%d out=%s", exit, out.String())
	}
	out.Reset()
	exit = runServiceWithEnv(context.Background(), []string{"logs", "-f"}, "json", &out, &diag, newFakeServiceEnv(r))
	if exit != 2 || !strings.Contains(out.String(), `"unsupported_output"`) {
		t.Fatalf("logs -f -o json should fail exit 2, got exit=%d out=%s", exit, out.String())
	}

	// 4. Out-of-bounds -n rejected.
	for _, n := range []string{"0", "-5", "10001"} {
		out.Reset()
		exit = runServiceWithEnv(context.Background(), []string{"logs", "-n", n}, "json", &out, &diag, newFakeServiceEnv(r))
		if exit != 2 || !strings.Contains(out.String(), `"invalid_arguments"`) {
			t.Fatalf("logs -n %s should fail exit 2, got exit=%d out=%s", n, exit, out.String())
		}
	}

	// 5. Help and unknown subcommand.
	out.Reset()
	if exit := runServiceWithEnv(context.Background(), []string{"--help"}, "table", &out, &diag, newFakeServiceEnv(r)); exit != 0 || !strings.Contains(out.String(), "Usage: cellglen service") {
		t.Fatalf("service --help failed: exit=%d out=%q", exit, out.String())
	}
	out.Reset()
	if exit := runServiceWithEnv(context.Background(), []string{"bogus"}, "json", &out, &diag, newFakeServiceEnv(r)); exit != 7 {
		t.Fatalf("service bogus expected exit 7, got %d", exit)
	}
}
