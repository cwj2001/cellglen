package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/fctemplate"
	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
	"golang.org/x/sys/unix"
)

func setupTemplateStubFixture(t *testing.T, _ string) (dir, recipeDir, unusedStub, helperFile, envdFile string) {
	t.Helper()
	dir = t.TempDir()
	recipeDir = filepath.Join(dir, "recipe")
	if err := os.Mkdir(recipeDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(recipeDir, "Dockerfile"), []byte("FROM alpine:3.23\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(recipeDir, "init.sh"), []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	helperFile = filepath.Join(dir, "vmm-helper")
	envdFile = filepath.Join(dir, "envd")
	if err := os.WriteFile(helperFile, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envdFile, []byte("envd-bytes"), 0755); err != nil {
		t.Fatal(err)
	}
	return dir, recipeDir, "", helperFile, envdFile
}

func writeValidSyntheticTemplate(opts fctemplate.BuildOptions) error {
	if err := os.MkdirAll(opts.Out, 0755); err != nil {
		return err
	}
	writeArt := func(name string, data []byte) (int64, string, error) {
		if err := os.WriteFile(filepath.Join(opts.Out, name), data, 0644); err != nil {
			return 0, "", err
		}
		sum := sha256.Sum256(data)
		return int64(len(data)), hex.EncodeToString(sum[:]), nil
	}
	rsz, rsha, err := writeArt("rootfs.ext4", make([]byte, opts.DiskMiB*1024*1024))
	if err != nil {
		return err
	}
	msz, msha, err := writeArt("snapshot.mem", []byte("snapshot-mem-content"))
	if err != nil {
		return err
	}
	ssz, ssha, err := writeArt("snapshot.state", []byte("snapshot-state-content"))
	if err != nil {
		return err
	}
	pin := strings.Repeat("a", 64)
	manifest := fctemplate.Manifest{
		Schema:              fctemplate.Schema,
		VCPUs:               opts.VCPUs,
		MemMiB:              opts.Memory,
		DiskSizeMB:          opts.DiskMiB,
		DrivePath:           firecracker.JailDisk,
		VolumeSlots:         opts.VolumeSlots,
		Vsock:               opts.Vsock,
		FirecrackerSHA256:   pin,
		KernelSHA256:        pin,
		EnvdSHA256:          pin,
		RootfsSHA256:        rsha,
		RootfsBytes:         rsz,
		SnapshotMemSHA256:   msha,
		SnapshotMemBytes:    msz,
		SnapshotStateSHA256: ssha,
		SnapshotStateBytes:  ssz,
	}
	b, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(opts.Out, "template.json"), b, 0644)
}

func TestReadBuiltTemplateChecksMeasurement(t *testing.T) {
	fixture := func(t *testing.T) (templateBuildOptions, *fctemplate.MeasuredTemplate) {
		t.Helper()
		opts := templateBuildOptions{out: t.TempDir(), vcpus: 1, memory: 128, diskSizeMiB: 1}
		if err := writeValidSyntheticTemplate(fctemplate.BuildOptions{
			Out: opts.out, VCPUs: opts.vcpus, Memory: opts.memory, DiskMiB: opts.diskSizeMiB,
		}); err != nil {
			t.Fatal(err)
		}
		m, err := fctemplate.Read(opts.out)
		if err != nil {
			t.Fatal(err)
		}
		measured, err := m.MeasureForBuild(t.Context(), opts.out)
		if err != nil {
			t.Fatal(err)
		}
		return opts, &measured
	}

	t.Run("unchanged skips reads and metadata change rehashes", func(t *testing.T) {
		opts, measured := fixture(t)
		fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		for _, name := range []string{"rootfs.ext4", "snapshot.mem", "snapshot.state"} {
			if _, err := unix.InotifyAddWatch(fd, filepath.Join(opts.out, name), unix.IN_OPEN); err != nil {
				t.Fatal(err)
			}
		}
		if got, code := readBuiltTemplate(opts, measured); code != "" || got != measured.Manifest {
			t.Fatalf("unchanged template: %+v, %s", got, code)
		}
		var events [4096]byte
		if n, err := unix.Read(fd, events[:]); !errors.Is(err, unix.EAGAIN) {
			t.Fatalf("reopened measured artifacts: event bytes=%d err=%v", n, err)
		}

		// A changed stamp is not itself corruption. Recheck the actual bytes.
		past := time.Unix(1000, 0)
		if err := os.Chtimes(filepath.Join(opts.out, "snapshot.state"), past, past); err != nil {
			t.Fatal(err)
		}
		if got, code := readBuiltTemplate(opts, measured); code != "" || got != measured.Manifest {
			t.Fatalf("metadata-only change: %+v, %s", got, code)
		}
		if n, err := unix.Read(fd, events[:]); err != nil || n <= 0 {
			t.Fatalf("changed stamp did not trigger validation: event bytes=%d err=%v", n, err)
		}
	})

	t.Run("same size and restored mtime", func(t *testing.T) {
		opts, measured := fixture(t)
		path := filepath.Join(opts.out, "snapshot.mem")
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, bytes.Repeat([]byte{'x'}, int(info.Size())), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
			t.Fatal(err)
		}
		if _, code := readBuiltTemplate(opts, measured); code != "invalid_template_artifacts" {
			t.Fatalf("tampered snapshot returned %q", code)
		}
	})

	t.Run("symlink to measured inode", func(t *testing.T) {
		opts, measured := fixture(t)
		path := filepath.Join(opts.out, "rootfs.ext4")
		if err := os.Rename(path, path+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path+".old", path); err != nil {
			t.Fatal(err)
		}
		if _, code := readBuiltTemplate(opts, measured); code != "invalid_template_artifacts" {
			t.Fatalf("symlinked artifact returned %q", code)
		}
	})

	t.Run("different valid manifest", func(t *testing.T) {
		opts, measured := fixture(t)
		changed := measured.Manifest
		changed.KernelSHA256 = strings.Repeat("b", 64)
		data, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(opts.out, "template.json"), data, 0644); err != nil {
			t.Fatal(err)
		}
		if _, code := readBuiltTemplate(opts, measured); code != "invalid_template_manifest" {
			t.Fatalf("substituted manifest returned %q", code)
		}
	})
}

func TestTemplateBuildDryRunAndInProcessExecution(t *testing.T) {
	var called bool
	var captured fctemplate.BuildOptions
	origBuild := templateBuildFunc
	templateBuildFunc = func(_ context.Context, opts fctemplate.BuildOptions) error {
		called = true
		captured = opts
		return writeValidSyntheticTemplate(opts)
	}
	t.Cleanup(func() { templateBuildFunc = origBuild })

	dir, recipeDir, _, helperFile, envdFile := setupTemplateStubFixture(t, "")
	outDir := filepath.Join(dir, "tpl-python")

	// 1. Dry-run validates and prints plan without invoking in-process builder.
	var out, diag bytes.Buffer
	code := Run(context.Background(), []string{
		"-o", "json", "template", "build",
		"--id", "python-3.12",
		"--image", "python:3.12-alpine",
		"--out", outDir,
		"--helper", helperFile,
		"--envd", envdFile,
		"--source", recipeDir,
		"--slot", "7",
		"--vcpus", "2",
		"--memory", "512",
		"--disk-size-mib", "1",
		"--volume-slots", "2",
		"--balloon",
		"--vsock",
		"--dry-run",
	}, bytes.NewReader(nil), &out, &diag)
	if code != 0 {
		t.Fatalf("dry-run failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
	}
	if called {
		t.Fatal("dry-run unexpectedly invoked templateBuildFunc")
	}
	var env struct {
		Status string              `json:"status"`
		Data   templateBuildResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("decode dry-run json: %v", err)
	}
	if !env.Data.DryRun || env.Data.BaseImage != "python:3.12-alpine" || env.Data.WorkerTemplate.ID != "python-3.12" ||
		env.Data.VolumeSlots != 2 || !env.Data.Balloon || !env.Data.Vsock {
		t.Fatalf("unexpected dry-run result: %+v", env.Data)
	}

	// 2. Real in-process execution verifies template.json + artifact SHA256s + identity.
	out.Reset()
	diag.Reset()
	code = Run(context.Background(), []string{
		"-o", "json", "template", "build",
		"--id", "python-3.12",
		"--image", "python:3.12-alpine",
		"--out", outDir,
		"--helper", helperFile,
		"--envd", envdFile,
		"--source", recipeDir,
		"--slot", "7",
		"--vcpus", "2",
		"--memory", "512",
		"--disk-size-mib", "1",
		"--volume-slots", "2",
		"--balloon",
		"--vsock",
	}, bytes.NewReader(nil), &out, &diag)
	if code != 0 {
		t.Fatalf("template build failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
	}
	var buildEnv struct {
		Status string              `json:"status"`
		Data   templateBuildResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &buildEnv); err != nil {
		t.Fatalf("decode build json: %v", err)
	}
	if !buildEnv.Data.Vsock || buildEnv.Data.ManifestSchema != fctemplate.Schema || len(buildEnv.Data.ManifestIdentity) != sha256.Size*2 {
		t.Fatalf("unexpected verified manifest metadata: %+v", buildEnv.Data)
	}
	if !called || captured.BaseImage != "python:3.12-alpine" || captured.Slot != 7 || captured.VCPUs != 2 || captured.WithS3FS ||
		captured.VolumeSlots != 2 || captured.Balloon == nil || !captured.Balloon.DeflateOnOOM || captured.Balloon.StatsPollingIntervalS == 0 || !captured.Vsock {
		t.Fatalf("unexpected in-process build opts: %+v", captured)
	}
	manifest, err := fctemplate.Read(outDir)
	if err != nil || !manifest.Vsock {
		t.Fatalf("built template missing vsock manifest metadata: %+v, %v", manifest, err)
	}

	// 3. Re-running against existing template.json MUST refuse!
	out.Reset()
	diag.Reset()
	code = Run(context.Background(), []string{
		"-o", "json", "template", "build",
		"--id", "python-3.12",
		"--out", outDir,
		"--helper", helperFile,
		"--envd", envdFile,
		"--source", recipeDir,
	}, bytes.NewReader(nil), &out, &diag)
	if code != 2 || !strings.Contains(out.String(), `"template_already_exists"`) {
		t.Fatalf("existing template overwrite was not refused: code=%d out=%s", code, out.String())
	}
}

func TestTemplateBuildManifestVersions(t *testing.T) {
	dir, recipe, _, helper, envd := setupTemplateStubFixture(t, "")
	orig := templateBuildFunc
	t.Cleanup(func() { templateBuildFunc = orig })
	templateBuildFunc = func(ctx context.Context, opts fctemplate.BuildOptions) error {
		if err := writeValidSyntheticTemplate(opts); err != nil {
			return err
		}
		m, err := fctemplate.Read(opts.Out)
		if err != nil {
			return err
		}
		m.Schema = opts.ManifestSchema()
		m, err = m.MeasureContext(ctx, opts.Out)
		if err != nil {
			return err
		}
		data, err := json.Marshal(m)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(opts.Out, "template.json"), data, 0600)
	}
	for _, tc := range []struct{ flag, schema string }{
		{"", fctemplate.SchemaV3}, {"2", fctemplate.Schema}, {"3", fctemplate.SchemaV3},
		{"0", ""}, {"1", ""}, {"4", ""}, {"bad", ""},
	} {
		t.Run("version="+tc.flag, func(t *testing.T) {
			dst := filepath.Join(dir, "tpl-"+tc.flag)
			args := []string{"-o", "json", "template", "build", "--out", dst, "--source", recipe,
				"--helper", helper, "--envd", envd, "--disk-size-mib", "1", "--vsock"}
			if tc.flag != "" {
				args = append(args, "--manifest-version", tc.flag)
			}
			var out, diag bytes.Buffer
			code := Run(t.Context(), args, bytes.NewReader(nil), &out, &diag)
			if tc.schema == "" {
				if code != 2 || !strings.Contains(out.String(), `"invalid_arguments"`) {
					t.Fatalf("invalid version: exit=%d %s %s", code, &out, &diag)
				}
				return
			}
			m, err := fctemplate.Read(dst)
			if code != 0 || err != nil || !m.Vsock || m.Schema != tc.schema || !strings.Contains(out.String(), `"manifestSchema":"`+tc.schema+`"`) {
				t.Fatalf("built schema %q, exit=%d, err=%v %s %s", m.Schema, code, err, &out, &diag)
			}
		})
	}
}

func TestTemplateBuildRejectsTamperedArtifactsAndBadInputs(t *testing.T) {
	origBuild := templateBuildFunc
	t.Cleanup(func() { templateBuildFunc = origBuild })

	// 1. Corrupt/tampered artifact digest is rejected.
	templateBuildFunc = func(_ context.Context, opts fctemplate.BuildOptions) error {
		if err := os.MkdirAll(opts.Out, 0755); err != nil {
			return err
		}
		_ = os.WriteFile(filepath.Join(opts.Out, "rootfs.ext4"), make([]byte, 1024*1024), 0644)
		_ = os.WriteFile(filepath.Join(opts.Out, "snapshot.mem"), []byte("mem"), 0644)
		_ = os.WriteFile(filepath.Join(opts.Out, "snapshot.state"), []byte("state"), 0644)
		pin := strings.Repeat("a", 64)
		manifest := fctemplate.Manifest{
			Schema:              fctemplate.Schema,
			VCPUs:               1,
			MemMiB:              512,
			DiskSizeMB:          1,
			DrivePath:           firecracker.JailDisk,
			FirecrackerSHA256:   pin,
			KernelSHA256:        pin,
			EnvdSHA256:          pin,
			RootfsSHA256:        hex.EncodeToString(make([]byte, 32)),
			RootfsBytes:         1048576,
			SnapshotMemSHA256:   pin,
			SnapshotMemBytes:    3,
			SnapshotStateSHA256: pin,
			SnapshotStateBytes:  5,
		}
		b, _ := json.Marshal(manifest)
		return os.WriteFile(filepath.Join(opts.Out, "template.json"), b, 0644)
	}
	dir, recipeDir, _, helperFile, envdFile := setupTemplateStubFixture(t, "")
	var out, diag bytes.Buffer
	code := Run(context.Background(), []string{
		"-o", "json", "template", "build",
		"--id", "corrupt-tpl",
		"--out", filepath.Join(dir, "tpl-corrupt"),
		"--helper", helperFile,
		"--envd", envdFile,
		"--source", recipeDir,
		"--disk-size-mib", "1",
	}, bytes.NewReader(nil), &out, &diag)
	if code != 1 || !strings.Contains(out.String(), `"invalid_template_artifacts"`) {
		t.Fatalf("tampered template artifacts were not rejected: code=%d out=%s", code, out.String())
	}

	// 2. Builder error fails cleanly.
	templateBuildFunc = func(context.Context, fctemplate.BuildOptions) error {
		return errors.New("docker build failed")
	}
	out.Reset()
	diag.Reset()
	code = Run(context.Background(), []string{
		"-o", "json", "template", "build",
		"--id", "fail-tpl",
		"--out", filepath.Join(dir, "tpl-fail"),
		"--helper", helperFile,
		"--envd", envdFile,
		"--source", recipeDir,
	}, bytes.NewReader(nil), &out, &diag)
	if code != 1 || !strings.Contains(out.String(), `"template_build_failed"`) {
		t.Fatalf("failed build did not return template_build_failed: code=%d out=%s", code, out.String())
	}

	// 3. Argument rejections + unsupported template subcommand stays exit 7.
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"template", "delete"}, 2},
		{[]string{"template", "unknown"}, 7},
		{[]string{"template", "list", "--help"}, 0},
		{[]string{"template", "build", "--help"}, 0},
		{[]string{"template", "--help"}, 0},
		{[]string{"template", "build", "--id", "", "--out", "/tmp/x"}, 2},
		{[]string{"template", "build", "--id", "../bad", "--out", "/tmp/x"}, 2},
		{[]string{"template", "build", "--id", "ok", "--out", "relative/dir"}, 2},
		{[]string{"template", "build", "--id", "ok", "--out", "/tmp/x", "--image", "alpine;evil"}, 2},
		{[]string{"template", "build", "--id", "ok", "--out", "/tmp/x", "--image", "-leading-dash"}, 2},
		{[]string{"template", "build", "--id", "ok", "--out", "/tmp/x", "--vcpus", "0"}, 2},
		{[]string{"-o", "raw", "template", "build", "--id", "ok", "--out", "/tmp/x"}, 2},
	} {
		out.Reset()
		diag.Reset()
		got := Run(context.Background(), tc.args, bytes.NewReader(nil), &out, &diag)
		if got != tc.want {
			t.Fatalf("args %v: got exit %d want %d (out=%s diag=%s)", tc.args, got, tc.want, out.String(), diag.String())
		}
	}
}

func TestTemplateBuildVsockFlag(t *testing.T) {
	dir, recipe, _, helper, envd := setupTemplateStubFixture(t, "")
	for _, tc := range []struct {
		name, flag, wantError string
		remote                bool
	}{
		{name: "default"},
		{name: "disabled", flag: "--vsock=false"},
		{name: "malformed", flag: "--vsock=invalid", wantError: "invalid_arguments"},
		{name: "remote", flag: "--vsock", remote: true, wantError: "flag provided but not defined: -vsock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"template", "build"}
			if tc.remote {
				args = append(args, "--remote")
			} else {
				args = append(args, "--out", filepath.Join(dir, tc.name), "--source", recipe, "--helper", helper, "--envd", envd, "--dry-run")
			}
			if tc.flag != "" {
				args = append(args, tc.flag)
			}
			var out, diag bytes.Buffer
			if tc.wantError != "" {
				if code := Run(t.Context(), args, bytes.NewReader(nil), &out, &diag); code != 2 ||
					!strings.Contains(diag.String(), tc.wantError) {
					t.Fatalf("exit=%d out=%s diag=%s", code, &out, &diag)
				}
				return
			}
			if code := Run(t.Context(), append([]string{"-o", "json"}, args...), bytes.NewReader(nil), &out, &diag); code != 0 {
				t.Fatalf("exit=%d out=%s diag=%s", code, &out, &diag)
			}
			var result struct {
				Data struct {
					Vsock *bool `json:"vsock"`
				} `json:"data"`
			}
			if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Data.Vsock == nil || *result.Data.Vsock {
				t.Fatalf("expected an explicit false vsock value: %s, err=%v", &out, err)
			}
		})
	}
}

func TestTemplateBuildRejectsVsockManifestMismatch(t *testing.T) {
	dir, recipe, _, helper, envd := setupTemplateStubFixture(t, "")
	orig := templateBuildFunc
	t.Cleanup(func() { templateBuildFunc = orig })
	templateBuildFunc = func(_ context.Context, opts fctemplate.BuildOptions) error {
		opts.Vsock = false
		return writeValidSyntheticTemplate(opts)
	}
	var out, diag bytes.Buffer
	args := []string{"-o", "json", "template", "build", "--out", filepath.Join(dir, "mismatch"),
		"--source", recipe, "--helper", helper, "--envd", envd, "--disk-size-mib", "1", "--vsock"}
	if code := Run(t.Context(), args, bytes.NewReader(nil), &out, &diag); code != 1 ||
		!strings.Contains(out.String(), `"invalid_template_manifest"`) {
		t.Fatalf("reported success without a vsock manifest: exit=%d out=%s diag=%s", code, &out, &diag)
	}
}

func TestTemplateBuildRejectsRetiredPort(t *testing.T) {
	for _, port := range []string{"0", "49990"} {
		t.Run(port, func(t *testing.T) {
			var out, diag bytes.Buffer
			args := []string{"template", "build", "--out", t.TempDir(), "--port", port, "--dry-run"}
			if code := Run(t.Context(), args, bytes.NewReader(nil), &out, &diag); code != 2 ||
				!strings.Contains(diag.String(), "flag provided but not defined: -port") {
				t.Fatalf("retired flag: exit=%d out=%s diag=%s", code, &out, &diag)
			}
		})
	}
}

func TestTemplateBuildAutoDetectsBundledEnvd(t *testing.T) {
	dir, recipeDir, _, helperFile, _ := setupTemplateStubFixture(t, "")
	// Layout simulating installed prefix: <prefix>/bin/cellglen and <prefix>/share/cellglen/envd.
	prefix := filepath.Join(dir, "prefix")
	fakeExe := filepath.Join(prefix, "bin", "cellglen")
	bundledEnvd := filepath.Join(prefix, "share", "cellglen", "envd")
	if err := os.MkdirAll(filepath.Dir(fakeExe), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(bundledEnvd), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundledEnvd, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}

	origExe := templateExecutableFunc
	templateExecutableFunc = func() (string, error) { return fakeExe, nil }
	t.Cleanup(func() { templateExecutableFunc = origExe })

	var out, diag bytes.Buffer
	code := Run(context.Background(), []string{
		"-o", "json", "template", "build",
		"--id", "auto-envd",
		"--out", filepath.Join(dir, "tpl-out"),
		"--helper", helperFile,
		"--source", recipeDir,
		"--dry-run",
	}, bytes.NewReader(nil), &out, &diag)
	if code != 0 {
		t.Fatalf("dry-run with bundled envd failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
	}
	var env struct {
		Data templateBuildResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if env.Data.EnvdBinary != bundledEnvd {
		t.Fatalf("expected auto-detected envd %q, got %q", bundledEnvd, env.Data.EnvdBinary)
	}
}

func TestUpCodeInterpreterProfile(t *testing.T) {
	env, state := newFakeUpEnv(0, "alice")
	var out, diag bytes.Buffer
	if code := runUpWithEnv(t.Context(), []string{"--preset", "code-interpreter"}, "table", &out, &diag, env); code != 0 {
		t.Fatal(diag.String())
	}
	commands := strings.Join(state.userCalls, "\n")
	if !strings.Contains(commands, "--memory-mb 1024 --disk-mb 2048") || !strings.Contains(commands, "template build --preset code-interpreter") || !strings.Contains(strings.Join(state.rootCalls, "\n"), "rootfs:python:3.12-slim:alice") {
		t.Fatalf("inconsistent bootstrap: %s, %v", commands, state.rootCalls)
	}
}

func TestTemplateBuildBrowserPlanAndOptions(t *testing.T) {
	dir, recipeDir, _, helperFile, envdFile := setupTemplateStubFixture(t, "")
	if err := os.Remove(filepath.Join(recipeDir, "Dockerfile")); err != nil {
		t.Fatal(err)
	}
	init, err := os.ReadFile("../../scripts/fc-template/init.sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(recipeDir, "init.sh"), init, 0755); err != nil {
		t.Fatal(err)
	}
	var captured fctemplate.BuildOptions
	origBuild := templateBuildFunc
	templateBuildFunc = func(_ context.Context, o fctemplate.BuildOptions) error {
		captured = o
		return errors.New("stop before snapshot capture")
	}
	t.Cleanup(func() { templateBuildFunc = origBuild })

	args := []string{"-o", "json", "template", "build", "--preset", "browser",
		"--out", filepath.Join(dir, "tpl-browser"), "--source", recipeDir, "--helper", helperFile, "--envd", envdFile}
	var out, diag bytes.Buffer
	if code := Run(t.Context(), append(slices.Clone(args), "--dry-run"), bytes.NewReader(nil), &out, &diag); code != 0 {
		t.Fatalf("browser dry run exited %d: %s %s", code, &out, &diag)
	}
	var env struct {
		Data templateBuildResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	plan, worker := env.Data, env.Data.WorkerTemplate
	if !plan.DryRun || plan.ID != "browser" || plan.Preset != "browser" || plan.BaseImage != "debian:bookworm-slim" ||
		plan.ShmMiB != 1024 || !slices.Equal(plan.ChromiumFlags, []string{"--headless=new", "--disable-gpu", "--no-first-run"}) ||
		worker.ID != "browser" || worker.CPUCount != 2 || worker.MemoryMB != 4096 || worker.DiskSizeMB != 4096 ||
		plan.VolumeSlots != 4 || captured.Out != "" {
		t.Fatalf("unexpected browser plan: %+v", plan)
	}
	out.Reset()
	args = append(args, "--id", "qa-browser", "--vcpus", "3", "--memory", "3072", "--disk-size-mib", "2048",
		"--volume-slots", "0", "--shm-mib", "512", "--chromium-flag=--headless=new", "--chromium-flag=--lang=en-GB")
	table := append(slices.Clone(args[2:]), "--dry-run")
	if code := Run(t.Context(), table, bytes.NewReader(nil), &out, &diag); code != 0 {
		t.Fatalf("browser table dry run exited %d: %s %s", code, &out, &diag)
	}
	for _, want := range []string{`"qa-browser"`, "/dev/shm:          512 MiB", "Chromium flags:    --headless=new --lang=en-GB", "volume slots:      0"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("overridden browser plan missing %q: %s", want, &out)
		}
	}
	out.Reset()
	if code := Run(t.Context(), args, bytes.NewReader(nil), &out, &diag); code != 1 || !strings.Contains(out.String(), `"template_build_failed"`) {
		t.Fatalf("did not reach browser build: exit=%d: %s %s", code, &out, &diag)
	}
	p := captured.Browser
	if p == nil || captured.BaseImage != "" || captured.VCPUs != 3 || captured.Memory != 3072 || captured.DiskMiB != 2048 ||
		captured.VolumeSlots != 0 || p.ShmMiB != 512 || !slices.Equal(p.ChromiumFlags, []string{"--headless=new", "--lang=en-GB"}) {
		t.Fatalf("browser overrides lost: %+v, browser=%+v", captured, p)
	}
}

func TestTemplateBuildRejectsInvalidBrowserOptions(t *testing.T) {
	for _, args := range [][]string{
		{"--preset", "browser", "--image", "debian:bookworm-slim"},
		{"--preset", "browser", "--rootfs", "/rootfs.ext4"},
		{"--preset", "browser", "--with-s3fs"},
		{"--preset", "browser", "--vcpus", "1"},
		{"--preset", "browser", "--memory", "2047"},
		{"--preset", "browser", "--disk-size-mib", "2047"},
		{"--preset", "browser", "--shm-mib", "0"},
		{"--preset", "browser", "--memory", "2048", "--shm-mib", "1025"},
		{"--preset", "browser", "--chromium-flag=--no-sandbox"},
		{"--preset", "browser", "--chromium-flag=--ignore-certificate-errors"},
		{"--preset", "base", "--shm-mib", "512"},
		{"--chromium-flag=--headless"},
	} {
		var out, diag bytes.Buffer
		cmd := append([]string{"-o", "json", "template", "build", "--out", filepath.Join(t.TempDir(), "out"), "--dry-run"}, args...)
		if code := Run(t.Context(), cmd, bytes.NewReader(nil), &out, &diag); code != 2 || !strings.Contains(out.String(), `"invalid_arguments"`) {
			t.Fatalf("%v: exit=%d: %s %s", args, code, &out, &diag)
		}
	}
}

func TestUpRejectsBrowserPreset(t *testing.T) {
	env, _ := newFakeUpEnv(0, "alice")
	var out, diag bytes.Buffer
	if code := runUpWithEnv(t.Context(), []string{"--preset", "browser", "--dry-run"}, "table", &out, &diag, env); code != 2 ||
		!strings.Contains(diag.String(), "--preset browser requires cellglen template build") {
		t.Fatalf("up did not reject unsupported browser bootstrap: exit=%d %s %s", code, &out, &diag)
	}
}

func TestCodeInterpreterPrebuiltCapture(t *testing.T) {
	dir, recipeDir, _, helperFile, envdFile := setupTemplateStubFixture(t, "")
	rootfs := filepath.Join(dir, "prebuilt.ext4")
	if err := os.WriteFile(rootfs, []byte("prebuilt guest image"), 0600); err != nil {
		t.Fatal(err)
	}
	origBuild := templateBuildFunc
	t.Cleanup(func() { templateBuildFunc = origBuild })
	templateBuildFunc = func(_ context.Context, opts fctemplate.BuildOptions) error {
		if opts.Rootfs != rootfs || opts.Source != "" {
			t.Fatalf("prebuilt capture options: %+v", opts)
		}
		if err := writeValidSyntheticTemplate(opts); err != nil {
			return err
		}
		return fctemplate.WriteAppManifest(opts)
	}
	dest := filepath.Join(dir, "notebook")
	args := []string{"template", "build", "--preset", "code-interpreter", "--out", dest,
		"--helper", helperFile, "--envd", envdFile, "--disk-size-mib", "1"}
	var out, diag bytes.Buffer
	if code := Run(t.Context(), append(args, "--source", recipeDir, "--dry-run"), bytes.NewReader(nil), &out, &diag); code != 2 ||
		!strings.Contains(diag.String(), "template_source_not_found") {
		t.Fatalf("recipe missing the interpreter asset should be rejected: exit=%d diag=%s", code, &diag)
	}
	out.Reset()
	diag.Reset()
	if code := Run(t.Context(), append(args, "--rootfs", rootfs), bytes.NewReader(nil), &out, &diag); code != 0 {
		t.Fatalf("prebuilt interpreter capture: exit=%d diag=%s", code, &diag)
	}
	data, err := os.ReadFile(filepath.Join(dest, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var app imagespec.Manifest
	if err := json.Unmarshal(data, &app); err != nil {
		t.Fatal(err)
	}
	p := app.Launch
	if p == nil || p.Mode != imagespec.ApplicationMode || p.User != "user" ||
		!slices.Equal(p.Command, []string{"/bin/sh", "-c", "/usr/local/bin/cellglen-code-interpreter"}) {
		t.Fatalf("prebuilt launch plan: %+v", p)
	}
	if r := p.Readiness; r == nil || r.Kind != "http" || r.Port != 49999 || r.Path != "/health" || r.TimeoutSeconds != 30 {
		t.Fatalf("prebuilt readiness: %+v", r)
	}
}

func TestTemplateBuildPresetsAndWithS3FS(t *testing.T) {
	var captured fctemplate.BuildOptions
	origBuild := templateBuildFunc
	templateBuildFunc = func(_ context.Context, opts fctemplate.BuildOptions) error {
		captured = opts
		return writeValidSyntheticTemplate(opts)
	}
	t.Cleanup(func() { templateBuildFunc = origBuild })

	dir, recipeDir, _, helperFile, envdFile := setupTemplateStubFixture(t, "")
	if err := os.WriteFile(filepath.Join(recipeDir, "codeinterp_server.py"), []byte("#!/usr/bin/env python3\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// 1. Built-in presets default the ID, base image and four volume slots, with s3fs off.
	for _, tc := range []struct {
		preset    string
		wantID    string
		wantImage string
	}{
		{"base", "base", "alpine:3.23"},
		{"python", "python", "python:3.12-alpine"},
		{"node", "node", "node:22-alpine"},
		{"code-interpreter", "code-interpreter", "python:3.12-slim"},
	} {
		t.Run("preset_"+tc.preset, func(t *testing.T) {
			var out, diag bytes.Buffer
			code := Run(context.Background(), []string{
				"-o", "json", "template", "build",
				"--preset", tc.preset,
				"--out", filepath.Join(dir, "dry-"+tc.preset),
				"--helper", helperFile,
				"--envd", envdFile,
				"--source", recipeDir,
				"--dry-run",
			}, bytes.NewReader(nil), &out, &diag)
			if code != 0 {
				t.Fatalf("preset %s dry-run failed: code=%d out=%s diag=%s", tc.preset, code, out.String(), diag.String())
			}
			var env struct {
				Status string              `json:"status"`
				Data   templateBuildResult `json:"data"`
			}
			if err := json.Unmarshal(out.Bytes(), &env); err != nil {
				t.Fatalf("decode json: %v", err)
			}
			if env.Data.ID != tc.wantID || env.Data.WorkerTemplate.ID != tc.wantID {
				t.Fatalf("preset %s: got id=%q workerID=%q want %q", tc.preset, env.Data.ID, env.Data.WorkerTemplate.ID, tc.wantID)
			}
			if env.Data.Preset != tc.preset || env.Data.BaseImage != tc.wantImage || env.Data.WithS3FS ||
				env.Data.CodeInterpreter != (tc.preset == "code-interpreter") || env.Data.VolumeSlots != 4 {
				t.Fatalf("preset %s: unexpected metadata %+v", tc.preset, env.Data)
			}
		})
	}

	// 2. Explicit --id overrides preset default (including explicit --id base on python preset).
	for _, explicitID := range []string{"custom-py", "base"} {
		t.Run("explicit_id_"+explicitID, func(t *testing.T) {
			var out, diag bytes.Buffer
			code := Run(context.Background(), []string{
				"-o", "json", "template", "build",
				"--preset", "python",
				"--id", explicitID,
				"--out", filepath.Join(dir, "dry-override-"+explicitID),
				"--helper", helperFile,
				"--envd", envdFile,
				"--source", recipeDir,
				"--dry-run",
			}, bytes.NewReader(nil), &out, &diag)
			if code != 0 {
				t.Fatalf("explicit --id %s failed: code=%d out=%s diag=%s", explicitID, code, out.String(), diag.String())
			}
			var env struct {
				Data templateBuildResult `json:"data"`
			}
			if err := json.Unmarshal(out.Bytes(), &env); err != nil {
				t.Fatalf("decode json: %v", err)
			}
			if env.Data.ID != explicitID || env.Data.WorkerTemplate.ID != explicitID || env.Data.BaseImage != "python:3.12-alpine" {
				t.Fatalf("explicit --id %s mismatch: %+v", explicitID, env.Data)
			}
		})
	}

	// 3. Table dry-run output renders preset, base image, and s3fs-fuse status cleanly.
	{
		var out, diag bytes.Buffer
		code := Run(context.Background(), []string{
			"template", "build",
			"--preset", "node",
			"--with-s3fs",
			"--out", filepath.Join(dir, "dry-node-table"),
			"--helper", helperFile,
			"--envd", envdFile,
			"--source", recipeDir,
			"--dry-run",
		}, bytes.NewReader(nil), &out, &diag)
		if code != 0 {
			t.Fatalf("table dry-run failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
		}
		for _, want := range []string{`for "node"`, "preset:            node", "base image:        node:22-alpine", "s3fs-fuse:         true", "volume slots:      4", "vsock:             false"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("table output missing %q:\n%s", want, out.String())
			}
		}
	}

	// 4. --with-s3fs forwards WithS3FS=true and BaseImage="node:22-alpine" to in-process fctemplate.Build.
	{
		var out, diag bytes.Buffer
		code := Run(context.Background(), []string{
			"-o", "json", "template", "build",
			"--preset", "node",
			"--with-s3fs",
			"--out", filepath.Join(dir, "real-node-s3fs"),
			"--helper", helperFile,
			"--envd", envdFile,
			"--source", recipeDir,
			"--disk-size-mib", "1",
		}, bytes.NewReader(nil), &out, &diag)
		if code != 0 {
			t.Fatalf("real --with-s3fs build failed: code=%d out=%s diag=%s", code, out.String(), diag.String())
		}
		var env struct {
			Data templateBuildResult `json:"data"`
		}
		if err := json.Unmarshal(out.Bytes(), &env); err != nil {
			t.Fatalf("decode json: %v", err)
		}
		if !env.Data.WithS3FS || env.Data.Preset != "node" || env.Data.BaseImage != "node:22-alpine" || env.Data.ID != "node" {
			t.Fatalf("unexpected build result: %+v", env.Data)
		}
		if !captured.WithS3FS || captured.BaseImage != "node:22-alpine" || captured.VolumeSlots != 4 {
			t.Fatalf("in-process builder received unexpected opts: %+v", captured)
		}
	}

	t.Run("vsock base build", func(t *testing.T) {
		dest := filepath.Join(dir, "isolated")
		var out, diag bytes.Buffer
		code := Run(t.Context(), []string{"template", "build", "--preset", "base", "--vsock",
			"--out", dest, "--helper", helperFile, "--envd", envdFile, "--source", recipeDir, "--disk-size-mib", "1"},
			bytes.NewReader(nil), &out, &diag)
		if code != 0 {
			t.Fatalf("vsock build: %s", &diag)
		}
		manifest, err := fctemplate.Read(dest)
		if err != nil || !manifest.Vsock {
			t.Fatalf("vsock template: manifest=%+v, error=%v", manifest, err)
		}
	})

	t.Run("code interpreter plan and build", func(t *testing.T) {
		args := []string{"template", "build", "--preset", "code-interpreter", "--id", "notebook",
			"--out", filepath.Join(dir, "notebook"), "--helper", helperFile, "--envd", envdFile, "--source", recipeDir}
		var out, diag bytes.Buffer
		if code := Run(t.Context(), append(args, "--dry-run"), bytes.NewReader(nil), &out, &diag); code != 0 {
			t.Fatalf("dry run: %s", diag.String())
		}
		for _, want := range []string{`for "notebook"`, "code-interpreter:  true", "python:3.12-slim"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("plan missing %q: %s", want, out.String())
			}
		}
		out.Reset()
		if code := Run(t.Context(), append(args, "--with-s3fs", "--disk-size-mib", "1", "--memory", "768"), bytes.NewReader(nil), &out, &diag); code != 0 {
			t.Fatalf("build: %s", diag.String())
		}
		if !captured.WithCodeInterpreter || !captured.WithS3FS || captured.BaseImage != "python:3.12-slim" ||
			captured.Memory != 768 || captured.DiskMiB != 1 || captured.StartCmd != "/usr/local/bin/cellglen-code-interpreter" {
			t.Fatalf("unexpected interpreter build: %+v", captured)
		}
	})

	// 5. Rejections for incompatible flags or invalid preset and ID values.
	for _, tc := range []struct {
		name     string
		args     []string
		wantHint string
	}{
		{
			name:     "preset and image conflict",
			args:     []string{"template", "build", "--preset", "python", "--image", "alpine:3.23", "--out", "/tmp/x"},
			wantHint: "--preset and --image",
		},
		{
			name:     "preset and empty image conflict",
			args:     []string{"template", "build", "--preset", "base", "--image", "", "--out", "/tmp/x"},
			wantHint: "--preset and --image",
		},
		{
			name:     "code interpreter with vsock",
			args:     []string{"template", "build", "--preset", "code-interpreter", "--vsock", "--out", "/tmp/x"},
			wantHint: "cannot be used with --vsock",
		},
		{
			name:     "unknown preset",
			args:     []string{"template", "build", "--preset", "ruby", "--out", "/tmp/x"},
			wantHint: "unknown --preset",
		},
		{
			name:     "empty preset",
			args:     []string{"template", "build", "--preset", "", "--out", "/tmp/x"},
			wantHint: "unknown --preset",
		},
		{
			name:     "preset with empty explicit id",
			args:     []string{"template", "build", "--preset", "python", "--id", "", "--out", "/tmp/x"},
			wantHint: "--id",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diag bytes.Buffer
			code := Run(context.Background(), tc.args, bytes.NewReader(nil), &out, &diag)
			if code != 2 {
				t.Fatalf("%s: got exit %d want 2 (out=%s diag=%s)", tc.name, code, out.String(), diag.String())
			}
			if !strings.Contains(diag.String(), tc.wantHint) {
				t.Fatalf("%s: diag %q missing hint %q", tc.name, diag.String(), tc.wantHint)
			}
		})
	}

	// 6. Help documents supported presets and omits retired flags.
	for _, args := range [][]string{
		{"template", "--help"},
		{"template", "build", "--help"},
		{"template", "--help-advanced"},
		{"template", "build", "--help-advanced"},
	} {
		var out, diag bytes.Buffer
		if code := Run(context.Background(), args, bytes.NewReader(nil), &out, &diag); code != 0 {
			t.Fatalf("%v exited %d", args, code)
		}
		for _, want := range []string{"--preset", "--with-s3fs", "--vsock", "without a guest NIC", "code-interpreter", "browser (debian:bookworm-slim)"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("%v output missing %q:\n%s", args, want, out.String())
			}
		}
		for _, retired := range []string{"--fc-template", "--port"} {
			if strings.Contains(out.String(), retired) {
				t.Fatalf("%v output still references retired %s:\n%s", args, retired, out.String())
			}
		}
	}

	// 7. --rootfs forwards prebuilt ext4 file without requiring --source and refuses symlinks/relative paths.
	{
		prebuilt := filepath.Join(dir, "prebuilt.ext4")
		if err := os.WriteFile(prebuilt, []byte("ext4"), 0600); err != nil {
			t.Fatal(err)
		}
		var out, diag bytes.Buffer
		args := []string{"template", "build", "--preset", "base", "--rootfs", prebuilt, "--vsock",
			"--out", filepath.Join(dir, "tpl-prebuilt"), "--helper", helperFile, "--envd", envdFile, "--disk-size-mib", "1"}
		for _, dryRun := range []bool{true, false} {
			out.Reset()
			diag.Reset()
			cmd := args
			want := "Built and verified template"
			if dryRun {
				cmd = append(slices.Clone(args), "--dry-run")
				want = "Dry-run template build plan"
			}
			code := Run(t.Context(), cmd, bytes.NewReader(nil), &out, &diag)
			if code != 0 || !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "vsock:             true") {
				t.Fatalf("--rootfs table output: code=%d out=%s diag=%s", code, &out, &diag)
			}
		}
		if captured.Rootfs != prebuilt || !captured.Vsock {
			t.Fatalf("--rootfs build received unexpected options: %+v", captured)
		}

		linkPath := filepath.Join(dir, "link.ext4")
		if err := os.Symlink(prebuilt, linkPath); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		diag.Reset()
		if code := Run(context.Background(), []string{
			"-o", "json", "template", "build",
			"--preset", "base",
			"--rootfs", linkPath,
			"--out", filepath.Join(dir, "tpl-symlink-rootfs"),
			"--helper", helperFile,
			"--envd", envdFile,
		}, bytes.NewReader(nil), &out, &diag); code != 2 || !strings.Contains(out.String(), `"missing_build_prerequisite"`) {
			t.Fatalf("symlink --rootfs not refused: code=%d out=%s", code, out.String())
		}

		out.Reset()
		diag.Reset()
		if code := Run(context.Background(), []string{
			"template", "build", "--preset", "base", "--rootfs", "relative.ext4", "--out", "/tmp/x",
		}, bytes.NewReader(nil), &out, &diag); code != 2 {
			t.Fatalf("relative --rootfs not refused: code=%d", code)
		}
	}
}
