package fctemplate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/imagespec"
)

func TestBuildCgroupPlacementAndCleanup(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "cgroup.subtree_control"), []byte("cpu memory\n"), 0600); err != nil {
		t.Fatal(err)
	}
	first, err := prepareBuildCgroup(root, "", BuilderVMIDPrefix+"first")
	if err != nil {
		t.Fatal(err)
	}
	second, err := prepareBuildCgroup(root, "", BuilderVMIDPrefix+"second")
	if err != nil {
		t.Fatal(err)
	}
	if first.Name == second.Name {
		t.Fatal("concurrent builds shared a cgroup")
	}
	for _, group := range []buildCgroup{first, second} {
		if !filepath.IsLocal(group.Name) || group.Name == "." || filepath.Base(group.Name) != group.Name {
			t.Fatalf("helper placement is not a leaf: %q", group.Name)
		}
		if st, err := os.Stat(filepath.Join(root, group.Name)); err != nil || !st.IsDir() {
			t.Fatalf("missing build group %q: %v", group.Name, err)
		}
	}
	if err := first.release(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, first.Name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("terminated build left its cgroup: %v", err)
	}
	unproven := errors.New("helper could not confirm VM exit")
	if err := second.release(unproven); !errors.Is(err, unproven) {
		t.Fatalf("lost termination error: %v", err)
	}
	explicit, err := prepareBuildCgroup(root, second.Name, BuilderVMIDPrefix+"third")
	if err != nil || explicit.Name != second.Name {
		t.Fatalf("explicit placement changed: %q, %v", explicit.Name, err)
	}
	if err := explicit.release(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, second.Name)); err != nil {
		t.Fatalf("removed an unproven or operator-managed group: %v", err)
	}
	legacy, err := prepareBuildCgroup(filepath.Join(root, "not-delegated"), "", BuilderVMIDPrefix+"fourth")
	if err != nil || legacy.Name != "" {
		t.Fatalf("unavailable delegation changed helper placement: %q, %v", legacy.Name, err)
	}
}

func TestRetireBuildCgroup(t *testing.T) {
	root := t.TempDir()
	id := BuilderVMIDPrefix + "orphan"
	leaf := filepath.Join(root, id)
	if err := os.Mkdir(leaf, 0700); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"", ".", "..", "sandbox", "./" + id, id + "/../" + id, leaf} {
		if err := RetireBuildCgroup(root, invalid); err == nil {
			t.Errorf("accepted invalid build ID %q", invalid)
		}
	}
	link := filepath.Join(t.TempDir(), "root")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if err := RetireBuildCgroup(link, id); err == nil {
		t.Fatal("followed symlink to cgroup root")
	}
	if _, err := os.Stat(leaf); err != nil {
		t.Fatalf("unsafe cleanup removed leaf: %v", err)
	}
	for _, path := range []string{root, root, filepath.Join(root, "missing"), ""} {
		if err := RetireBuildCgroup(path, id); err != nil {
			t.Fatalf("retire under %q: %v", path, err)
		}
	}
	if _, err := os.Stat(leaf); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan leaf remains: %v", err)
	}
}

func TestBuilderVMID(t *testing.T) {
	if !IsBuilderVMID(BuilderVMIDPrefix + strings.ToLower(rand.Text())) {
		t.Fatal("generated builder ID not recognized")
	}
	for _, id := range []string{BuilderVMIDPrefix, "sandbox", "not-" + BuilderVMIDPrefix + "abc", BuilderVMIDPrefix + "../sandbox"} {
		if IsBuilderVMID(id) {
			t.Fatalf("not a builder ID: %q", id)
		}
	}
}

func TestBuildSerialFUSEMarkerBeforeFailureTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "serial.log")
	// Split the early marker across reads and follow it with enough output to
	// exclude it from the error diagnostics, even without newlines.
	raw := strings.Repeat("x", (32<<10)-2) + "fuse" + strings.Repeat("y", 1<<20) + "\nlast diagnostic\n"
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	found, err := buildSerialHasFUSE(path)
	if err != nil || !found {
		t.Fatalf("lost early FUSE boot evidence: found=%v err=%v", found, err)
	}
	var stderr bytes.Buffer
	if err := copyBuildSerialTail(&stderr, path); err != nil {
		t.Fatal(err)
	}
	if want := raw[len(raw)-(256<<10):]; !bytes.Equal(stderr.Bytes(), []byte(want)) {
		t.Fatalf("error diagnostics did not retain the final 256 KiB: got %d bytes", stderr.Len())
	}
	if err := os.WriteFile(path, []byte(strings.Replace(raw, "fuse", "fusi", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	found, err = buildSerialHasFUSE(path)
	if err != nil || found {
		t.Fatalf("reported nonexistent FUSE boot evidence: found=%v err=%v", found, err)
	}
}

func TestDetectContainerRuntime(t *testing.T) {
	lookup := func(avail ...string) func(string) (string, error) {
		return func(name string) (string, error) {
			if slices.Contains(avail, name) {
				return "/usr/bin/" + name, nil
			}
			return "", errors.New("not found")
		}
	}
	if rt, err := detectContainerRuntime(lookup("docker", "podman")); err != nil || rt != "docker" {
		t.Fatalf("both present: got (%q, %v), want (docker, nil)", rt, err)
	}
	if rt, err := detectContainerRuntime(lookup("podman", "buildah")); err != nil || rt != "podman" {
		t.Fatalf("podman fallback: got (%q, %v), want (podman, nil)", rt, err)
	}
	if rt, err := detectContainerRuntime(lookup("buildah")); err != nil || rt != "buildah" {
		t.Fatalf("buildah fallback: got (%q, %v), want (buildah, nil)", rt, err)
	}
	if rt, err := detectContainerRuntime(lookup()); err == nil || rt != "" {
		t.Fatalf("none present: got (%q, %v), want error", rt, err)
	}
}

func TestValidateBuildOptionsAndContainerBuildArgs(t *testing.T) {
	opts := BuildOptions{
		Out:       "/srv/cellglen/templates/python",
		Helper:    "/usr/local/bin/vmm-helper",
		Envd:      "/opt/cellglen/envd",
		Source:    "/usr/local/share/cellglen/fc-template",
		Rootfs:    "/srv/cellglen/templates/.stage/rootfs.ext4",
		BaseImage: "python:3.12-alpine",
		Slot:      12,
		VCPUs:     2,
		Memory:    1024,
		DiskMiB:   2048,
	}
	if err := ValidateBuildOptions(opts); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		baseImage string
		withS3FS  bool
		want      []string
	}{
		{
			name:      "default",
			baseImage: "",
			withS3FS:  false,
			want:      []string{"build", "-t", "tag:1", "/tmp/work"},
		},
		{
			name:      "base-image without s3fs",
			baseImage: "python:3.12-alpine",
			withS3FS:  false,
			want:      []string{"build", "--build-arg", "BASE_IMAGE=python:3.12-alpine", "-t", "tag:1", "/tmp/work"},
		},
		{
			name:      "default with s3fs",
			baseImage: "",
			withS3FS:  true,
			want:      []string{"build", "--build-arg", "INCLUDE_S3FS=1", "-t", "tag:1", "/tmp/work"},
		},
		{
			name:      "base-image with s3fs",
			baseImage: "python:3.12-alpine",
			withS3FS:  true,
			want:      []string{"build", "--build-arg", "BASE_IMAGE=python:3.12-alpine", "--build-arg", "INCLUDE_S3FS=1", "-t", "tag:1", "/tmp/work"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ContainerBuildArgs("tag:1", "/tmp/work", tc.baseImage, tc.withS3FS)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ContainerBuildArgs(%q, %v): got %v want %v", tc.baseImage, tc.withS3FS, got, tc.want)
			}
		})
	}

	ci := BuildOptions{BaseImage: "python:3.12-slim", WithCodeInterpreter: true}
	for _, s3 := range []bool{false, true} {
		ci.WithS3FS = s3
		want := []string{"build", "--build-arg", "BASE_IMAGE=python:3.12-slim"}
		if s3 {
			want = append(want, "--build-arg", "INCLUDE_S3FS=1")
		}
		want = append(want, "--build-arg", "INCLUDE_CODE_INTERPRETER=1", "-t", "image", "/work")
		if got := ContainerBuildArgsWithOptions("image", "/work", ci); !slices.Equal(got, want) {
			t.Errorf("code interpreter with s3fs=%v: got %v want %v", s3, got, want)
		}
	}

	// Root execution omits sudo -n; non-root prepends sudo -n.
	directCmd := maybeSudoCmd(context.Background(), false, "docker", "build", "-t", "tag:1", "/tmp/work")
	if !slices.Equal(directCmd.Args, []string{"docker", "build", "-t", "tag:1", "/tmp/work"}) {
		t.Fatalf("direct cmd unexpected args: %v", directCmd.Args)
	}
	sudoCmd := maybeSudoCmd(context.Background(), true, "podman", "build", "-t", "tag:1", "/tmp/work")
	if !slices.Equal(sudoCmd.Args, []string{"sudo", "-n", "podman", "build", "-t", "tag:1", "/tmp/work"}) {
		t.Fatalf("sudo cmd unexpected args: %v", sudoCmd.Args)
	}
}

func TestValidateBuildOptionsBaseImageDisk(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	disk := filepath.Join(dir, "base.ext4")
	opts := BuildOptions{VCPUs: 1, Memory: 128, DiskMiB: 1, BaseImageDiskPath: disk}
	for _, size := range []int{0, 511, 513, 512, 1024} {
		if err := os.WriteFile(disk, make([]byte, size), 0600); err != nil {
			t.Fatal(err)
		}
		if err := ValidateBuildOptions(opts); (err == nil) != (size == 512 || size == 1024) {
			t.Errorf("base image size %d: %v", size, err)
		}
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(disk, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"base.ext4", dir + "/./base.ext4", dir, link, disk + ".missing"} {
		opts.BaseImageDiskPath = path
		if err := ValidateBuildOptions(opts); err == nil {
			t.Errorf("accepted base image disk %q", path)
		}
	}
}

func TestValidateBuildOptionsRejections(t *testing.T) {
	base := BuildOptions{
		VCPUs:   1,
		Memory:  512,
		DiskMiB: 1024,
	}
	for _, tc := range []struct {
		name   string
		mutate func(*BuildOptions)
	}{
		{"invalid base image whitespace", func(o *BuildOptions) { o.BaseImage = "alpine:3.23 --network=host" }},
		{"invalid base image leading dash", func(o *BuildOptions) { o.BaseImage = "-alpine" }},
		{"invalid base image traversal", func(o *BuildOptions) { o.BaseImage = "ghcr.io/org/../evil:latest" }},
		{"invalid base image semicolon", func(o *BuildOptions) { o.BaseImage = "alpine;rm" }},
		{"relative rootfs", func(o *BuildOptions) { o.Rootfs = "relative/rootfs.ext4" }},
		{"unclean rootfs", func(o *BuildOptions) { o.Rootfs = "/tmp/../rootfs.ext4" }},
		{"invalid vcpus", func(o *BuildOptions) { o.VCPUs = 0 }},
		{"invalid memory", func(o *BuildOptions) { o.Memory = 64 }},
		{"invalid disk", func(o *BuildOptions) { o.DiskMiB = 0 }},
		{"invalid container runtime", func(o *BuildOptions) { o.ContainerRuntime = "docker --debug" }},
		{"oversized Dockerfile", func(o *BuildOptions) { o.DockerfileContent = strings.Repeat("a", 256<<10+1) }},
		{"Dockerfile NUL", func(o *BuildOptions) { o.DockerfileContent = "FROM alpine\x00\n" }},
		{"build arg key", func(o *BuildOptions) { o.BuildArgs = map[string]string{"0VAR": "a"} }},
		{"build arg long key", func(o *BuildOptions) { o.BuildArgs = map[string]string{strings.Repeat("a", 65): "v"} }},
		{"build arg long value", func(o *BuildOptions) { o.BuildArgs = map[string]string{"VAR": strings.Repeat("a", 1025)} }},
		{"build arg NUL", func(o *BuildOptions) { o.BuildArgs = map[string]string{"VAR": "x\x00"} }},
		{"build arg CR", func(o *BuildOptions) { o.BuildArgs = map[string]string{"VAR": "x\r"} }},
		{"build arg LF", func(o *BuildOptions) { o.BuildArgs = map[string]string{"VAR": "x\n"} }},
		{"too many build args", func(o *BuildOptions) {
			o.BuildArgs = make(map[string]string, 33)
			for i := range 33 {
				o.BuildArgs[fmt.Sprintf("VAR%d", i)] = "x"
			}
		}},
		{"explicit base image conflict", func(o *BuildOptions) {
			o.BaseImage, o.BuildArgs = "alpine", map[string]string{"BASE_IMAGE": "debian"}
		}},
		{"explicit s3fs conflict", func(o *BuildOptions) {
			o.WithS3FS, o.BuildArgs = true, map[string]string{"INCLUDE_S3FS": "0"}
		}},
		{"reserved interpreter arg without preset", func(o *BuildOptions) {
			o.BuildArgs = map[string]string{"INCLUDE_CODE_INTERPRETER": "1"}
		}},
		{"reserved interpreter arg with preset", func(o *BuildOptions) {
			ApplyPresetDefaults(o, CodeInterpreterPresetName)
			o.BuildArgs = map[string]string{"INCLUDE_CODE_INTERPRETER": "0"}
		}},
		{"code interpreter with vsock", func(o *BuildOptions) {
			ApplyPresetDefaults(o, CodeInterpreterPresetName)
			o.Vsock = true
		}},
		{"oversized start command", func(o *BuildOptions) { o.StartCmd = strings.Repeat("a", 2049) }},
		{"start command NUL", func(o *BuildOptions) { o.StartCmd = "echo \x00" }},
		{"oversized readiness command", func(o *BuildOptions) { o.StartCmd, o.ReadyCmd = "true", strings.Repeat("a", 2049) }},
		{"readiness command NUL", func(o *BuildOptions) { o.StartCmd, o.ReadyCmd = "true", "test \x00" }},
		{"readiness without start", func(o *BuildOptions) { o.ReadyCmd = "true" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := base
			tc.mutate(&o)
			if err := ValidateBuildOptions(o); err == nil {
				t.Fatalf("expected rejection for %s (%+v)", tc.name, o)
			}
		})
	}
}

func TestContainerBuildArgsWithOptions(t *testing.T) {
	o := BuildOptions{
		VCPUs: 1, Memory: 128, DiskMiB: 1, BaseImage: "python:3.12-slim", WithS3FS: true, WithCodeInterpreter: true,
		BuildArgs: map[string]string{"Z": "$(echo 'literal'); --tag extra", "A": "", "_MID": "leading whitespace "},
	}
	for _, runtime := range []string{"", "docker", "podman", "buildah"} {
		o.ContainerRuntime = runtime
		if err := ValidateBuildOptions(o); err != nil {
			t.Fatalf("%q: valid options rejected: %v", runtime, err)
		}
		verb := "build"
		if runtime == "buildah" {
			verb = "bud"
		}
		want := []string{verb, "--build-arg", "BASE_IMAGE=python:3.12-slim", "--build-arg", "INCLUDE_S3FS=1",
			"--build-arg", "INCLUDE_CODE_INTERPRETER=1",
			"--build-arg", "A=", "--build-arg", "Z=$(echo 'literal'); --tag extra", "--build-arg", "_MID=leading whitespace ",
			"-t", "test:one", "/tmp/build context"}
		if got := ContainerBuildArgsWithOptions("test:one", "/tmp/build context", o); !slices.Equal(got, want) {
			t.Fatalf("%q argv = %q, want %q", runtime, got, want)
		}
	}
}

func TestPrepareInlineBuildContext(t *testing.T) {
	source, work := t.TempDir(), t.TempDir()
	envd := filepath.Join(t.TempDir(), "envd.bin")
	if err := os.WriteFile(filepath.Join(source, "init.sh"), []byte("guest init"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envd, []byte("guest envd"), 0600); err != nil {
		t.Fatal(err)
	}
	// The source intentionally has no stock Dockerfile. Keep the user's
	// multi-stage recipe and restore root for platform setup after USER.
	const inline = "FROM alpine AS tools\nRUN echo built >/out\nFROM debian\nCOPY --from=tools /out /out\nUSER nobody"
	o := BuildOptions{Source: source, Envd: envd, DockerfileContent: inline, StartCmd: "exec /app"}
	if err := prepareBuildContext(o, work); err != nil {
		t.Fatal(err)
	}
	copied := func(name string) string {
		t.Helper()
		content, err := os.ReadFile(filepath.Join(work, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	if got := copied("init.sh"); got != "guest init" {
		t.Fatalf("init payload = %q", got)
	}
	if got := copied("envd"); got != "guest envd" {
		t.Fatalf("envd payload = %q", got)
	}
	recipe := copied("Dockerfile")
	suffix, ok := strings.CutPrefix(recipe, inline+"\n\nUSER 0\n")
	if !ok {
		t.Fatalf("original recipe or stage boundary lost: %s", recipe)
	}
	for _, fragment := range []string{"apk add --no-cache bash", "apt-get install -y --no-install-recommends bash",
		"iproute2", "COPY envd /usr/local/bin/envd\nCOPY init.sh /init.sh", "chmod 755 /init.sh /usr/local/bin/envd",
		"COPY platform-application /usr/local/bin/platform-application", "chmod 755 /usr/local/bin/platform-application"} {
		if !strings.Contains(suffix, fragment) {
			t.Errorf("composed recipe missing %q", fragment)
		}
	}
}

func TestInterpreterPresetBuildIsolation(t *testing.T) {
	source, err := filepath.Abs("../../scripts/fc-template")
	if err != nil {
		t.Fatal(err)
	}
	envd := filepath.Join(t.TempDir(), "envd")
	if err := os.WriteFile(envd, []byte("guest envd"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"base", "python", "node", "browser", "vsock", CodeInterpreterPresetName} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			o := BuildOptions{Source: source, Envd: envd, Out: work, Vsock: name == "vsock"}
			switch name {
			case BrowserPresetName:
				p := DefaultBrowserPreset()
				o.Browser, o.VCPUs, o.Memory, o.DiskMiB = &p, p.VCPUs, p.MemoryMiB, p.DiskMiB
			case "vsock":
				ApplyPresetDefaults(&o, "base")
			default:
				ApplyPresetDefaults(&o, name)
			}
			if err := ValidateBuildOptions(o); err != nil {
				t.Fatal(err)
			}
			if err := prepareBuildContext(o, work); err != nil {
				t.Fatal(err)
			}
			if err := WriteAppManifest(o); err != nil {
				t.Fatal(err)
			}
			argv := ContainerBuildArgsWithOptions("image", work, o)
			wantInterpreter := name == CodeInterpreterPresetName
			if got := slices.Contains(argv, "INCLUDE_CODE_INTERPRETER=1"); got != wantInterpreter {
				t.Fatalf("interpreter package stage selected = %t, build argv: %q", got, argv)
			}
			for _, asset := range []string{"codeinterp_server.py", applicationLauncher, "manifest.json"} {
				_, err := os.Stat(filepath.Join(work, asset))
				if wantInterpreter && err != nil || !wantInterpreter && !errors.Is(err, os.ErrNotExist) {
					t.Errorf("unexpected %s in build output: %v", asset, err)
				}
			}
		})
	}
}

func TestWriteAppManifest(t *testing.T) {
	for _, tc := range []struct{ name, start, ready, wantReady string }{
		{name: "agent"},
		{name: "default readiness", start: "exec /app --label 'two words'", wantReady: ":"},
		{name: "custom readiness", start: "exec /app", ready: "test -f /tmp/ready", wantReady: "test -f /tmp/ready"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := BuildOptions{Out: t.TempDir(), VCPUs: 2, Memory: 256, DiskMiB: 4, StartCmd: tc.start, ReadyCmd: tc.ready}
			if err := WriteAppManifest(o); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(filepath.Join(o.Out, "manifest.json"))
			if tc.start == "" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("agent-mode manifest read error = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var m imagespec.Manifest
			if err := json.Unmarshal(b, &m); err != nil {
				t.Fatal(err)
			}
			p := m.Launch
			if m.Version != 2 || p == nil || p.Mode != imagespec.ApplicationMode || p.User != "user" || p.WorkingDir != "/" ||
				!slices.Equal(p.Command, []string{"/bin/sh", "-c", tc.start}) {
				t.Fatalf("invalid launch manifest: %+v, launch %+v", m, p)
			}
			if r := p.Readiness; r == nil || r.Kind != "command" || r.TimeoutSeconds != 30 ||
				!slices.Equal(r.Command, []string{"/bin/sh", "-c", tc.wantReady}) {
				t.Fatalf("invalid readiness: %+v", r)
			}
		})
	}
}

func TestBuildHealthVerifiesBootstrapCapabilities(t *testing.T) {
	const (
		network = "X-Envd-Guest-Network"
		env     = "X-Envd-Process-Env-Mode"
		init    = "X-Envd-Init-Ready"
		version = "X-Envd-Version"
	)
	verified := BootstrapCapabilities{
		GuestNetwork: "native-v1", ProcessEnvMode: "explicit-v1",
		InitReady: "init-ready-v1", EnvdVersion: "0.10.7+cellglen.fixture",
	}
	for _, tc := range []struct {
		name, header string
		values       []string
		want         BootstrapCapabilities
	}{
		{name: "complete", want: verified},
		{name: "legacy", header: init},
		{name: "missing network", header: network},
		{name: "missing explicit mode", header: env},
		{name: "missing version", header: version},
		{name: "unsupported network", header: network, values: []string{"native-v2"}},
		{name: "unsupported env mode", header: env, values: []string{"inherit-v1"}},
		{name: "init acknowledgement is not health readiness", header: init, values: []string{"ready-v1"}},
		{name: "invalid version", header: version, values: []string{"not a version"}},
		{name: "duplicate native", header: network, values: []string{"native-v1", "native-v1"}},
		{name: "duplicate process env", header: env, values: []string{"explicit-v1", "explicit-v1"}},
		{name: "duplicate init readiness", header: init, values: []string{"init-ready-v1", "init-ready-v1"}},
		{name: "duplicate version", header: version, values: []string{verified.EnvdVersion, verified.EnvdVersion}},
		{name: "joined readiness", header: init, values: []string{"init-ready-v1, init-ready-v1"}},
		{name: "joined version", header: version, values: []string{"0.10.0, 0.10.7"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{
				network: {verified.GuestNetwork}, env: {verified.ProcessEnvMode},
				init: {verified.InitReady}, version: {verified.EnvdVersion},
			}
			if tc.name == "legacy" {
				h.Del(env)
			}
			if tc.header != "" {
				h[tc.header] = tc.values
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/health" {
					t.Errorf("probe sent %s %s, want GET /health only", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				for key, values := range h {
					for _, value := range values {
						w.Header().Add(key, value)
					}
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer srv.Close()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			got, err := waitBuildHealth(ctx, srv.Client(), srv.URL+"/health")
			if err != nil || got != tc.want {
				t.Fatalf("observed capabilities = %+v, err = %v, want %+v", got, err, tc.want)
			}
		})
	}
}

func TestBuildHealthCancelsInFlightRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, release := make(chan struct{}, 1), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)
	done := make(chan error, 1)
	go func() {
		_, err := waitBuildHealth(ctx, srv.Client(), srv.URL)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("health probe did not send a request")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("health probe returned %v after cancellation", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("health probe request ignored cancellation")
	}
}

func TestBuildahBuildFromMount(t *testing.T) {
	bin, work := t.TempDir(), t.TempDir()
	tree := t.TempDir()
	if err := os.WriteFile(filepath.Join(tree, "guest-file"), []byte("mounted root"), 0600); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "runtime-commands")
	scripts := map[string]string{
		"buildah": `#!/bin/sh
set -eu
printf '%s\n' "$*" >>"$BUILD_LOG"
case "$1" in
  bud|from|umount|rm|rmi) ;;
  mount) printf '%s\n' "$BUILD_TREE" ;;
  *) exit 1 ;;
esac
`,
		"mkfs.ext4": `#!/bin/sh
set -eu
[ "$3" = "-d" ]
cat "$4/guest-file" >"$5"
`,
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("BUILD_TREE", tree)
	t.Setenv("BUILD_LOG", log)
	o := BuildOptions{ContainerRuntime: "buildah", DiskMiB: 1}
	for _, name := range []string{"disk-a.ext4", "disk-b.ext4"} {
		disk := filepath.Join(work, name)
		if err := buildContainerDisk(context.Background(), io.Discard, io.Discard, false, o, work, disk); err != nil {
			t.Fatal(err)
		}
		payload, err := os.ReadFile(disk)
		if err != nil || string(payload) != "mounted root" {
			t.Fatalf("disk payload = %q, %v", payload, err)
		}
	}
	commands, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(commands)), "\n")
	if len(lines) != 12 {
		t.Fatalf("incomplete Buildah lifecycle: %s", commands)
	}
	var priorTag string
	for i := 0; i < len(lines); i += 6 {
		tag, ok := strings.CutPrefix(lines[i], "bud -t ")
		tag, _, _ = strings.Cut(tag, " ")
		_, container, from := strings.Cut(lines[i+1], "from --pull=never --name ")
		container, _, _ = strings.Cut(container, " ")
		if !ok || !from || tag == "" || container == "" || tag == priorTag ||
			lines[i+1] != "from --pull=never --name "+container+" "+tag ||
			lines[i+2] != "mount "+container || lines[i+3] != "umount "+container ||
			lines[i+4] != "rm "+container || lines[i+5] != "rmi "+tag {
			t.Fatalf("wrong or colliding Buildah lifecycle: %q", lines[i:i+6])
		}
		priorTag = tag
	}
}

func TestRetireBuildCgroupIgnoresInaccessibleLegacyRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory mode 0000")
	}
	root := filepath.Join(t.TempDir(), "legacy-root")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0700) })
	if err := RetireBuildCgroup(root, "template-builder-1234abcd"); err != nil {
		t.Fatalf("RetireBuildCgroup on inaccessible legacy root = %v, want nil", err)
	}
	// Non-writable legacy root (mode 0500) must also be skipped cleanly.
	if err := os.Chmod(root, 0500); err != nil {
		t.Fatal(err)
	}
	if err := RetireBuildCgroup(root, "template-builder-1234abcd"); err != nil {
		t.Fatalf("RetireBuildCgroup on read-only legacy root = %v, want nil", err)
	}
}
