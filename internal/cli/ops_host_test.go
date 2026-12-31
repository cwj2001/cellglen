package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/cwj2001/cellglen/internal/deploymentcheck"
	"github.com/cwj2001/cellglen/internal/hostboot"
	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func makeFirecrackerTarGz(t *testing.T, entryName string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Name:     entryName,
		Mode:     0755,
		Size:     int64(len(payload)),
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestEmbeddedArtifactsMatchesRepoFile(t *testing.T) {
	repoFile := filepath.Join("..", "..", "scripts", "fc-template", "artifacts.json")
	repoBytes, err := os.ReadFile(repoFile)
	if err != nil {
		t.Fatalf("read %s: %v", repoFile, err)
	}
	want, err := decodePinnedArtifacts(repoBytes)
	if err != nil {
		t.Fatalf("decode repo artifacts.json: %v", err)
	}
	got, err := decodePinnedArtifacts(embeddedArtifactsJSON)
	if err != nil {
		t.Fatalf("decode embedded artifacts_pinned.json: %v", err)
	}
	if got != want {
		t.Fatalf("embedded artifacts_pinned.json drifted from scripts/fc-template/artifacts.json:\ngot:  %+v\nwant: %+v", got, want)
	}
}

func TestArtifactsClientProxyAndRedirectPolicy(t *testing.T) {
	c := newDefaultArtifactsClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("expected *http.Transport, got %T", c.Transport)
	}
	if tr.Proxy == nil {
		t.Fatal("artifacts client Transport.Proxy is nil; must honor ProxyFromEnvironment")
	}
	if reflect.ValueOf(tr.Proxy).Pointer() != reflect.ValueOf(http.ProxyFromEnvironment).Pointer() {
		t.Fatal("artifacts client Transport.Proxy is not http.ProxyFromEnvironment")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected TLS 1.2+ config, got %+v", tr.TLSClientConfig)
	}

	// Verify CheckRedirect permits bounded HTTPS redirects and refuses downgrades, userinfo, and excess hops.
	httpsReq := &http.Request{URL: &url.URL{Scheme: "https", Host: "objects.githubusercontent.com", Path: "/asset"}}
	if err := c.CheckRedirect(httpsReq, make([]*http.Request, maxArtifactRedirects-1)); err != nil {
		t.Fatalf("expected valid HTTPS redirect to succeed, got %v", err)
	}
	if err := c.CheckRedirect(httpsReq, make([]*http.Request, maxArtifactRedirects)); err == nil {
		t.Fatal("expected excess redirect hop to be refused")
	}
	httpReq := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com", Path: "/asset"}}
	if err := c.CheckRedirect(httpReq, make([]*http.Request, 1)); err == nil {
		t.Fatal("expected HTTP downgrade redirect to be refused")
	}
	userInfoReq := &http.Request{URL: &url.URL{Scheme: "https", User: url.User("u"), Host: "example.com", Path: "/asset"}}
	if err := c.CheckRedirect(userInfoReq, make([]*http.Request, 1)); err == nil {
		t.Fatal("expected userinfo HTTPS redirect to be refused")
	}
}

func TestArtifactsFetchHappyPathIdempotentSkipAndMismatch(t *testing.T) {
	fcBytes := []byte("#!/bin/sh\necho firecracker-v1.17.0\n")
	kernelBytes := []byte("ELF-fake-fuse-vmlinux-6.18.56")
	archiveBytes := makeFirecrackerTarGz(t, "release-v1.17.0-x86_64/firecracker-v1.17.0-x86_64", fcBytes)

	var hits atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/firecracker.tgz":
			_, _ = w.Write(archiveBytes)
		case "/vmlinux":
			_, _ = w.Write(kernelBytes)
		case "/redirect-http":
			http.Redirect(w, r, "http://127.0.0.1/downgrade", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	origFactory := artifactsHTTPClientFactory
	artifactsHTTPClientFactory = func() *http.Client {
		c := srv.Client()
		c.CheckRedirect = newDefaultArtifactsClient().CheckRedirect
		return c
	}
	t.Cleanup(func() { artifactsHTTPClientFactory = origFactory })

	dir := t.TempDir()
	outDir := filepath.Join(dir, "opt-cellglen")
	manifestPath := filepath.Join(dir, "artifacts.json")
	manifest := pinnedArtifacts{
		FirecrackerVersion:   "v1.17.0",
		ArchiveURL:           srv.URL + "/firecracker.tgz",
		ArchiveSHA256:        sha256Hex(archiveBytes),
		FirecrackerSHA256:    sha256Hex(fcBytes),
		KernelURL:            srv.URL + "/vmlinux",
		KernelEmbeddedConfig: "CONFIG_FUSE_FS=y",
		KernelSHA256:         sha256Hex(kernelBytes),
	}
	mBytes, _ := json.Marshal(manifest)
	if err := os.WriteFile(manifestPath, mBytes, 0644); err != nil {
		t.Fatal(err)
	}

	// 1. --dry-run makes zero HTTP requests and creates no files.
	var out, diag bytes.Buffer
	code := Run(context.Background(), []string{"-o", "json", "artifacts", "fetch", "--out", outDir, "--artifacts-file", manifestPath, "--dry-run"}, bytes.NewReader(nil), &out, &diag)
	if code != 0 || hits.Load() != 0 {
		t.Fatalf("dry-run failed: code=%d hits=%d out=%s diag=%s", code, hits.Load(), out.String(), diag.String())
	}
	if _, err := os.Lstat(outDir); !os.IsNotExist(err) {
		t.Fatal("dry-run created output directory")
	}

	// 2. First fetch downloads, verifies SHA-256, and atomically installs firecracker (0755) + vmlinux (0644).
	out.Reset()
	diag.Reset()
	code = Run(context.Background(), []string{"-o", "json", "artifacts", "fetch", "--out", outDir, "--artifacts-file", manifestPath}, bytes.NewReader(nil), &out, &diag)
	if code != 0 || hits.Load() != 2 {
		t.Fatalf("first fetch failed: code=%d hits=%d out=%s diag=%s", code, hits.Load(), out.String(), diag.String())
	}
	fcSt, err := os.Lstat(filepath.Join(outDir, "firecracker"))
	if err != nil || fcSt.Mode().Perm() != 0755 {
		t.Fatalf("firecracker mode wrong: st=%v err=%v", fcSt, err)
	}
	kSt, err := os.Lstat(filepath.Join(outDir, "vmlinux"))
	if err != nil || kSt.Mode().Perm() != 0644 {
		t.Fatalf("vmlinux mode wrong: st=%v err=%v", kSt, err)
	}
	gotFC, _ := os.ReadFile(filepath.Join(outDir, "firecracker"))
	gotK, _ := os.ReadFile(filepath.Join(outDir, "vmlinux"))
	if !bytes.Equal(gotFC, fcBytes) || !bytes.Equal(gotK, kernelBytes) {
		t.Fatal("installed artifact bytes mismatch")
	}

	// 3. Second fetch skips both files with ZERO network requests!
	out.Reset()
	diag.Reset()
	code = Run(context.Background(), []string{"-o", "json", "artifacts", "fetch", "--out", outDir, "--artifacts-file", manifestPath}, bytes.NewReader(nil), &out, &diag)
	if code != 0 || hits.Load() != 2 {
		t.Fatalf("idempotent skip failed: code=%d hits=%d out=%s", code, hits.Load(), out.String())
	}
	var skipEnv struct {
		Data artifactsFetchResult `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &skipEnv); err != nil {
		t.Fatal(err)
	}
	for _, item := range skipEnv.Data.Items {
		if item.Action != "skipped" {
			t.Fatalf("expected skipped action, got %+v", item)
		}
	}

	// 3b. Non-executable firecracker (0644) matching SHA-256 is NOT skipped; re-installed as 0755!
	if err := os.Chmod(filepath.Join(outDir, "firecracker"), 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	diag.Reset()
	code = Run(context.Background(), []string{"-o", "json", "artifacts", "fetch", "--out", outDir, "--artifacts-file", manifestPath}, bytes.NewReader(nil), &out, &diag)
	if code != 0 || hits.Load() != 3 {
		t.Fatalf("non-exec firecracker should trigger reinstall: code=%d hits=%d out=%s", code, hits.Load(), out.String())
	}
	if st, err := os.Lstat(filepath.Join(outDir, "firecracker")); err != nil || st.Mode().Perm() != 0755 {
		t.Fatalf("reinstalled firecracker not 0755: st=%v err=%v", st, err)
	}

	// 3c. downloadToTempWithSHA exceeding size limit removes its temp file (no named-return defer leak)!
	tmpDir := t.TempDir()
	if _, _, _, err := downloadToTempWithSHA(context.Background(), srv.Client(), srv.URL+"/vmlinux", tmpDir, ".tmp-*", 4); err == nil {
		t.Fatal("expected size-limit error from downloadToTempWithSHA")
	}
	if leftovers, _ := os.ReadDir(tmpDir); len(leftovers) != 0 {
		t.Fatalf("downloadToTempWithSHA leaked temp files on error: %v", leftovers)
	}

	// 4. SHA-256 mismatch refuses cleanly and leaves existing target bytes completely untouched!
	for _, tc := range []struct {
		name     string
		mutate   func(*pinnedArtifacts)
		wantCode string
	}{
		{"archive-mismatch", func(p *pinnedArtifacts) {
			p.ArchiveSHA256 = strings.Repeat("0", 64)
			p.FirecrackerSHA256 = strings.Repeat("1", 64)
		}, "archive_sha256_mismatch"},
		{"binary-mismatch", func(p *pinnedArtifacts) { p.FirecrackerSHA256 = strings.Repeat("2", 64) }, "firecracker_sha256_mismatch"},
		{"kernel-mismatch", func(p *pinnedArtifacts) { p.KernelSHA256 = strings.Repeat("3", 64) }, "kernel_sha256_mismatch"},
		{"http-redirect-downgrade", func(p *pinnedArtifacts) {
			p.KernelURL = srv.URL + "/redirect-http"
			p.KernelSHA256 = strings.Repeat("4", 64)
		}, "artifact_download_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := manifest
			tc.mutate(&bad)
			badFile := filepath.Join(dir, tc.name+".json")
			b, _ := json.Marshal(bad)
			_ = os.WriteFile(badFile, b, 0644)
			var bOut, bDiag bytes.Buffer
			gotCode := Run(context.Background(), []string{"-o", "json", "artifacts", "fetch", "--out", outDir, "--artifacts-file", badFile}, bytes.NewReader(nil), &bOut, &bDiag)
			if gotCode != 1 || !strings.Contains(bOut.String(), tc.wantCode) {
				t.Fatalf("%s: exit=%d out=%s want error %q", tc.name, gotCode, bOut.String(), tc.wantCode)
			}
			// Existing verified files MUST remain intact!
			curFC, _ := os.ReadFile(filepath.Join(outDir, "firecracker"))
			curK, _ := os.ReadFile(filepath.Join(outDir, "vmlinux"))
			if !bytes.Equal(curFC, fcBytes) || !bytes.Equal(curK, kernelBytes) {
				t.Fatalf("%s corrupted existing verified targets", tc.name)
			}
		})
	}
}

func healthyDoctorEnv(t *testing.T, initDir string) (doctorEnv, map[string]fileMeta, map[string][]byte, map[string]string) {
	t.Helper()
	pinned, err := decodePinnedArtifacts(embeddedArtifactsJSON)
	if err != nil {
		t.Fatal(err)
	}
	helperCfgBytes, err := os.ReadFile(filepath.Join(initDir, "config", "vmm-helper.json"))
	if err != nil {
		t.Fatal(err)
	}
	sandboxdBytes, err := os.ReadFile(filepath.Join(initDir, "config", "sandboxd.json"))
	if err != nil {
		t.Fatal(err)
	}

	uid := uint32(os.Geteuid())
	metas := map[string]fileMeta{
		"/dev/kvm":                            {Exists: true, IsChar: true, Mode: 0666},
		"/usr/local/bin/vmm-helper":           {Exists: true, IsReg: true, Mode: 0755, UID: 0},
		"/etc/cellglen/vmm-helper.json":       {Exists: true, IsReg: true, Mode: 0644, UID: 0},
		"/var/lib/cellglen-vmm":               {Exists: true, IsDir: true, Mode: 0711, UID: 0},
		"/sys/fs/cgroup/cellglen-workload":    {Exists: true, IsDir: true, Mode: 0755, UID: uid},
		"/opt/cellglen/firecracker":           {Exists: true, IsReg: true, Mode: 0755, UID: 0},
		"/opt/cellglen/vmlinux":               {Exists: true, IsReg: true, Mode: 0644, UID: 0},
		"/usr/local/share/cellglen/envd":      {Exists: true, IsReg: true, Mode: 0755, UID: 0},
		firecracker.DefaultHelperDaemonSocket: {Exists: true, IsSock: true, Mode: 0660, UID: 0},
	}
	files := map[string][]byte{
		"/proc/meminfo":                                           []byte("MemTotal: 8388608 kB\n"),
		"/proc/sys/fs/protected_hardlinks":                        []byte("1\n"),
		"/proc/sys/net/ipv4/ip_forward":                           []byte("1\n"),
		"/proc/sys/net/ipv4/ip_local_port_range":                  []byte("32768\t60999\n"),
		"/proc/sys/net/ipv4/neigh/default/gc_thresh3":             []byte("1024\n"),
		procSysctl(conntrackSysctl):                               []byte("262144\n"),
		hostSysctlConfPath:                                        []byte("fs.protected_hardlinks = 1\nnet.ipv4.ip_forward = 1\nnet.ipv4.neigh.default.gc_thresh3 = 4096\nnet.netfilter.nf_conntrack_max = 262144\n"),
		"/etc/sudo.conf":                                          []byte("Set probe_interfaces false\n"),
		"/etc/cellglen/vmm-helper.json":                           helperCfgBytes,
		filepath.Join(initDir, "config", "vmm-helper.json"):       helperCfgBytes,
		filepath.Join(initDir, "config", "sandboxd.json"):         sandboxdBytes,
		"/sys/fs/cgroup/cgroup.subtree_control":                   []byte("cpu memory pids\n"),
		"/sys/fs/cgroup/cellglen-workload/cgroup.subtree_control": []byte("cpu memory\n"),
		"/sys/fs/cgroup/cellglen-workload/cpu.max":                []byte("800000 100000\n"),
		"/sys/fs/cgroup/cellglen-workload/memory.max":             []byte("7516192768\n"),
	}
	hashes := map[string]string{
		"/opt/cellglen/firecracker": pinned.FirecrackerSHA256,
		"/opt/cellglen/vmlinux":     pinned.KernelSHA256,
	}

	env := doctorEnv{
		lstat: func(p string) (fileMeta, error) {
			if m, ok := metas[p]; ok {
				return m, nil
			}
			return fileMeta{}, nil
		},
		statfsFlags: func(p string) (int64, error) {
			if p == "/var/lib/cellglen-vmm" {
				return unix.ST_NOSUID | unix.ST_NOEXEC, nil
			}
			return 0, errors.New("not mounted")
		},
		readFile: func(p string) ([]byte, error) {
			if b, ok := files[p]; ok {
				return b, nil
			}
			return nil, os.ErrNotExist
		},
		statfsType:   func(string) (int64, error) { return unix.EXT4_SUPER_MAGIC, nil },
		accessRW:     func(string) error { return nil },
		readKVMACL:   func() ([]byte, error) { return nil, nil },
		lookTool:     func(name string) (string, error) { return "/usr/sbin/" + name, nil },
		probeReflink: func(dir string) error { return nil },
		sha256File: func(p string) (string, error) {
			if s, ok := hashes[p]; ok {
				return s, nil
			}
			return "", os.ErrNotExist
		},
		geteuid:              func() int { return int(uid) },
		executable:           func() (string, error) { return "/usr/local/bin/cellglen", nil },
		checkDeploy:          deploymentcheck.Check,
		inspectForwardPolicy: func() (string, bool) { return "ACCEPT", true },
	}
	return env, metas, files, hashes
}

func TestDoctorHealthyAndFailingStates(t *testing.T) {
	parent := t.TempDir()
	_ = os.Chmod(parent, 0700)
	initDir := filepath.Join(parent, "local")
	var out, diag bytes.Buffer
	if code := Run(context.Background(), []string{"init", "--dir", initDir, "--memory-pool-mb", "4096", "--enable-disk-quota"}, bytes.NewReader(nil), &out, &diag); code != 0 {
		t.Fatalf("init failed: %s %s", out.String(), diag.String())
	}

	// 1. All checks pass; the density advisory requires a configured execution role.
	env, _, _, _ := healthyDoctorEnv(t, initDir)
	res := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, env)
	if !res.OK || res.Failed != 0 || res.Warned != 0 || !hasPassingDensityCheck(res) {
		t.Fatalf("expected all local checks passing, got %+v", res)
	}
	var probedNoDir string
	envNoDir, _, _, _ := healthyDoctorEnv(t, initDir)
	envNoDir.statfsType = func(path string) (int64, error) {
		t.Fatalf("probed disk quota without a configured disk pool: %s", path)
		return 0, nil
	}
	envNoDir.probeReflink = func(dir string) error {
		probedNoDir = dir
		return nil
	}
	resNoDir := executeDoctor(doctorOptions{helperConfig: "/etc/cellglen/vmm-helper.json"}, envNoDir)
	if !resNoDir.OK || resNoDir.Failed != 0 || resNoDir.Warned != 0 {
		t.Fatalf("expected no-dir checks to pass, got %+v", resNoDir)
	}
	wantHome := filepath.Join(initDir, "home")
	if probedNoDir != wantHome {
		t.Fatalf("doctor without --dir probed %q for reflink, want jc.Home %q", probedNoDir, wantHome)
	}
	var tbl bytes.Buffer
	if err := writeDoctorTable(&tbl, res); err != nil || !strings.Contains(tbl.String(), fmt.Sprintf("%d passed, 0 warnings, 0 failed", len(res.Checks))) {
		t.Fatalf("unexpected doctor table: %v\n%s", err, tbl.String())
	}

	t.Run("service user denied despite allowed jail", func(t *testing.T) {
		env, _, _, _ := healthyDoctorEnv(t, initDir)
		env.accessRW = func(path string) error {
			if path != kvmDevicePath {
				t.Fatalf("unexpected access check: %s", path)
			}
			return os.ErrPermission
		}
		res := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, env)
		if res.OK || !slices.ContainsFunc(res.Checks, func(c doctorCheck) bool {
			return c.Name == "kvm" && c.Required && c.Status == "fail" &&
				strings.Contains(c.Fix, `sudo setfacl -m "u:$USER:rw" /dev/kvm`) && !strings.Contains(c.Fix, "usermod")
		}) {
			t.Fatalf("missing service-user ACL remediation: %+v", res.Checks)
		}
	})

	t.Run("unknown jail uses advisory default range", func(t *testing.T) {
		env, metas, _, _ := healthyDoctorEnv(t, initDir)
		delete(metas, "/etc/cellglen/vmm-helper.json")
		metas[kvmDevicePath] = fileMeta{Exists: true, IsChar: true, Mode: 0660, GID: 108}
		res := executeDoctor(doctorOptions{helperConfig: "/etc/cellglen/vmm-helper.json"}, env)
		if !slices.ContainsFunc(res.Checks, func(c doctorCheck) bool {
			return c.Name == "kvm_jail_access" && !c.Required && c.Status == "warn" &&
				strings.Contains(c.Fix, "2000001 2000064") && strings.Contains(c.Fix, "setfacl")
		}) {
			t.Fatalf("missing advisory default jail range: %+v", res.Checks)
		}
	})

	// 1b. Host FORWARD DROP policy emits non-fatal warning referencing Issue #158 (still OK=true).
	envDrop, _, _, _ := healthyDoctorEnv(t, initDir)
	envDrop.inspectForwardPolicy = func() (string, bool) { return "DROP", true }
	resDrop := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, envDrop)
	if !resDrop.OK || resDrop.Failed != 0 || resDrop.Warned != 1 {
		t.Fatalf("expected 1 non-fatal FORWARD DROP warning, got %+v", resDrop)
	}
	found158 := false
	for _, c := range resDrop.Checks {
		if c.Name == "host_forward_policy" && c.Status == "warn" && strings.Contains(c.Detail, "#158") && strings.Contains(c.Fix, "cgv+") {
			found158 = true
		}
	}
	if !found158 {
		t.Fatalf("expected host_forward_policy warn referencing #158 and cgv+, got %+v", resDrop.Checks)
	}
	if !slices.ContainsFunc(resDrop.Checks, func(c doctorCheck) bool {
		return c.Name == "host_forward_policy" && strings.Contains(c.Fix, "DOCKER-USER") &&
			strings.Contains(c.Fix, "--ctstate ESTABLISHED,RELATED") && strings.Contains(c.Fix, "nftables")
	}) {
		t.Fatalf("forward remediation omitted Docker, stateful return traffic, or nftables: %+v", resDrop.Checks)
	}

	// 1c. Unobservable FORWARD policy with docker0 present also emits non-fatal #158 warning.
	envDocker, metasDocker, _, _ := healthyDoctorEnv(t, initDir)
	envDocker.inspectForwardPolicy = func() (string, bool) { return "", false }
	metasDocker["/sys/class/net/docker0"] = fileMeta{Exists: true, IsDir: true, Mode: 0755}
	resDocker := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, envDocker)
	if !resDocker.OK || resDocker.Failed != 0 || resDocker.Warned != 1 {
		t.Fatalf("expected 1 non-fatal docker0 FORWARD warning, got %+v", resDocker)
	}

	// 2. Non-default firecracker digest produces warning only (still OK=true).
	envWarn, _, _, hashesWarn := healthyDoctorEnv(t, initDir)
	hashesWarn["/opt/cellglen/firecracker"] = strings.Repeat("f", 64)
	resWarn := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, envWarn)
	if !resWarn.OK || resWarn.Warned != 1 || resWarn.Failed != 0 {
		t.Fatalf("expected 1 warning with OK=true, got %+v", resWarn)
	}

	// 2b. Missing CoW reflink (e.g. ext4 with working sparse copy fallback) emits non-fatal warn (OK=true).
	envExt4, _, _, _ := healthyDoctorEnv(t, initDir)
	envExt4.probeReflink = func(string) error { return fmt.Errorf("%w: operation not supported", errReflinkUnsupported) }
	resExt4 := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, envExt4)
	if !resExt4.OK || resExt4.Warned != 1 || resExt4.Failed != 0 {
		t.Fatalf("expected ext4 reflink fallback to warn with OK=true, got %+v", resExt4)
	}
	foundReflinkWarn := false
	for _, c := range resExt4.Checks {
		if c.Name == "reflink" && c.Status == "warn" && !c.Required && strings.Contains(c.Detail, "sparse copy") {
			foundReflinkWarn = true
		}
	}
	if !foundReflinkWarn {
		t.Fatalf("expected friendly reflink sparse-copy warn check in %+v", resExt4.Checks)
	}

	// Both storage roots must be supported, independently of reflink support.
	for _, tc := range []struct {
		name, dir string
		fs        int64
		err       error
		allowed   bool
	}{
		{"xfs", "home", unix.XFS_SUPER_MAGIC, nil, true},
		{"ext4", "resources", unix.EXT4_SUPER_MAGIC, nil, true},
		{"tmpfs", "resources", unix.TMPFS_MAGIC, nil, true},
		{"btrfs", "resources", unix.BTRFS_SUPER_MAGIC, nil, false},
		{"overlay", "home", unix.OVERLAYFS_SUPER_MAGIC, nil, false},
		{"unknown", "resources", 0x12345678, nil, false},
		{"unreadable", "home", 0, os.ErrPermission, false},
	} {
		t.Run("disk quota on "+tc.name, func(t *testing.T) {
			env, _, _, _ := healthyDoctorEnv(t, initDir)
			target := filepath.Join(initDir, tc.dir)
			env.statfsType = func(path string) (int64, error) {
				if path == target {
					return tc.fs, tc.err
				}
				return unix.EXT4_SUPER_MAGIC, nil
			}
			res := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, env)
			if res.OK != tc.allowed || !tc.allowed && !slices.ContainsFunc(res.Checks, func(c doctorCheck) bool {
				return c.Name == "disk_quota_filesystem" && c.Required && c.Status == "fail" && c.Fix != "" &&
					strings.Contains(c.Detail, target) && (tc.name != "btrfs" || strings.Contains(c.Detail, "btrfs"))
			}) {
				t.Fatalf("quota readiness for %s: %+v", tc.name, res)
			}
		})
	}

	t.Run("unsupported quota stops up before template build", func(t *testing.T) {
		doctor, _, _, _ := healthyDoctorEnv(t, initDir)
		doctor.statfsType = func(string) (int64, error) { return unix.OVERLAYFS_SUPER_MAGIC, nil }
		up, st := newFakeUpEnv(0, "alice")
		st.metas[filepath.Join(initDir, "config", "sandboxd.json")] = fileMeta{Exists: true, IsReg: true, Mode: 0600, UID: 1001}
		up.runAsUser = func(_ context.Context, _ upServiceUser, _ string, args []string, _, _ io.Writer) error {
			if args[0] != "doctor" {
				t.Fatalf("unexpected step %v", args)
			}
			opts, _, err := parseDoctorArgs(args[1:])
			if err != nil {
				t.Fatal(err)
			}
			if !executeDoctor(opts, doctor).OK {
				return errors.New("host not ready")
			}
			return nil
		}
		var out bytes.Buffer
		exit := runUpWithEnv(t.Context(), []string{"--dir", initDir, "--enable-disk-quota"}, "json", &out, io.Discard, up)
		if exit != 1 || !strings.Contains(out.String(), "doctor_failed") ||
			!slices.Equal(st.rootCalls, []string{"artifacts:/opt/cellglen", "host:" + initDir}) {
			t.Fatalf("unsupported quota proceeded to build: exit=%d steps=%v output=%s", exit, st.rootCalls, out.String())
		}
	})

	// 3. Individual required failure cases set OK=false with actionable fix.
	for _, tc := range []struct {
		name      string
		checkName string
		breakEnv  func(*doctorEnv, map[string]fileMeta, map[string][]byte)
	}{
		{"missing-kvm", "kvm", func(e *doctorEnv, m map[string]fileMeta, _ map[string][]byte) { delete(m, "/dev/kvm") }},
		{"kvm-eacces", "kvm_jail_access", func(_ *doctorEnv, m map[string]fileMeta, _ map[string][]byte) {
			m["/dev/kvm"] = fileMeta{Exists: true, IsChar: true, Mode: 0o660, GID: 108}
		}},
		{"memory-pool-exceeds-reserve", "memory_pool", func(_ *doctorEnv, _ map[string]fileMeta, f map[string][]byte) {
			f["/proc/meminfo"] = []byte("MemTotal: 8388607 kB\n")
		}},
		{"missing-nft", "nftables", func(e *doctorEnv, _ map[string]fileMeta, _ map[string][]byte) {
			e.lookTool = func(string) (string, error) { return "", errors.New("not found") }
		}},
		{"hardlinks-zero", "protected_hardlinks", func(_ *doctorEnv, _ map[string]fileMeta, f map[string][]byte) {
			f["/proc/sys/fs/protected_hardlinks"] = []byte("0\n")
		}},
		{"reflink-unwritable", "reflink", func(e *doctorEnv, _ map[string]fileMeta, _ map[string][]byte) {
			e.probeReflink = func(string) error { return os.ErrPermission }
		}},
		{"state-dir-missing-noexec", "vmm_state_dir", func(e *doctorEnv, _ map[string]fileMeta, _ map[string][]byte) {
			e.statfsFlags = func(string) (int64, error) { return unix.ST_NOSUID, nil }
		}},
		{"state-dir-mode-0755", "vmm_state_dir", func(_ *doctorEnv, m map[string]fileMeta, _ map[string][]byte) {
			sd := m["/var/lib/cellglen-vmm"]
			sd.Mode = 0755
			m["/var/lib/cellglen-vmm"] = sd
		}},
		{"firecracker-non-root", "firecracker", func(_ *doctorEnv, m map[string]fileMeta, _ map[string][]byte) {
			fc := m["/opt/cellglen/firecracker"]
			fc.UID = 1000
			m["/opt/cellglen/firecracker"] = fc
		}},
		{"kernel-non-root", "kernel", func(_ *doctorEnv, m map[string]fileMeta, _ map[string][]byte) {
			k := m["/opt/cellglen/vmlinux"]
			k.UID = 1000
			m["/opt/cellglen/vmlinux"] = k
		}},
		{"firecracker-missing-fix-has-sudo", "firecracker", func(_ *doctorEnv, m map[string]fileMeta, _ map[string][]byte) {
			delete(m, "/opt/cellglen/firecracker")
		}},
		{"cgroup-unlimited-cpu-max", "cgroup_v2", func(_ *doctorEnv, _ map[string]fileMeta, f map[string][]byte) {
			f["/sys/fs/cgroup/cellglen-workload/cpu.max"] = []byte("max 100000\n")
		}},
		{"cgroup-missing-parent-cpu", "cgroup_v2", func(_ *doctorEnv, _ map[string]fileMeta, f map[string][]byte) {
			f["/sys/fs/cgroup/cgroup.subtree_control"] = []byte("memory pids\n")
		}},
		{"helper-not-root-owned", "vmm_helper_binary", func(_ *doctorEnv, m map[string]fileMeta, _ map[string][]byte) {
			h := m["/usr/local/bin/vmm-helper"]
			h.UID = 1000
			m["/usr/local/bin/vmm-helper"] = h
		}},
		{"missing-envd", "envd", func(_ *doctorEnv, m map[string]fileMeta, _ map[string][]byte) {
			delete(m, "/usr/local/share/cellglen/envd")
		}},
		{"bad-deployment-config", "deployment_config", func(e *doctorEnv, _ map[string]fileMeta, _ map[string][]byte) {
			e.checkDeploy = func(deploymentcheck.Options) deploymentcheck.Result {
				return deploymentcheck.Result{OK: false, Problems: []deploymentcheck.Problem{{Role: "controller", Code: "invalid_fields"}}}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, m, f, _ := healthyDoctorEnv(t, initDir)
			tc.breakEnv(&e, m, f)
			r := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, e)
			if r.OK || r.Failed == 0 {
				t.Fatalf("%s: expected doctor failure, got %+v", tc.name, r)
			}
			found := false
			for _, c := range r.Checks {
				if c.Name == tc.checkName && c.Status == "fail" && c.Fix != "" {
					if tc.name == "firecracker-missing-fix-has-sudo" && !strings.Contains(c.Fix, "sudo cellglen artifacts fetch") {
						t.Fatalf("firecracker missing fix lacks sudo: %q", c.Fix)
					}
					found = true
				}
			}
			if !found {
				t.Fatalf("%s: expected failed check %q with fix in %+v", tc.name, tc.checkName, r.Checks)
			}
		})
	}
}

func TestDoctorProbeReflinkRealFS(t *testing.T) {
	// Read-only directory must fail hard (NOT errReflinkUnsupported).
	roDir := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(roDir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0700) })
	if os.Geteuid() != 0 {
		err := osProbeReflink(roDir)
		if err == nil || errors.Is(err, errReflinkUnsupported) {
			t.Fatalf("unwritable directory should fail hard, got err=%v", err)
		}
	}

	// Standard temp dir succeeds (nil on XFS/btrfs, errReflinkUnsupported on ext4/tmpfs).
	if err := osProbeReflink(t.TempDir()); err != nil && !errors.Is(err, errReflinkUnsupported) {
		t.Fatalf("unexpected osProbeReflink error on writable dir: %v", err)
	}

	// Real non-reflink tmpfs (/dev/shm) must classify as errReflinkUnsupported when sparse copy succeeds.
	if shmDir, err := os.MkdirTemp("/dev/shm", "cellglen-doctor-reflink-*"); err == nil {
		t.Cleanup(func() { _ = os.RemoveAll(shmDir) })
		if err := osProbeReflink(shmDir); !errors.Is(err, errReflinkUnsupported) {
			t.Fatalf("expected errReflinkUnsupported on tmpfs %s, got %v", shmDir, err)
		}
	}
}

func TestDoctorCgroupMemoryIsolation(t *testing.T) {
	const root = "/sys/fs/cgroup/cellglen-workload"
	for _, tc := range []struct{ name, subtree, limit, status string }{
		{"finite whitespace", "cpu memory\n", "\t7516192768\n", "pass"},
		{"missing delegation", "cpu notmemory\n", "7516192768\n", "warn"},
		{"missing controller file", "", "7516192768\n", "warn"},
		{"unlimited", "cpu memory\n", "max\n", "warn"},
		{"missing limit", "cpu memory\n", "", "warn"},
		{"negative", "cpu memory\n", "-1\n", "warn"},
		{"zero", "cpu memory\n", "0\n", "warn"},
		{"multiple tokens", "cpu memory\n", "1 2\n", "warn"},
		{"garbled", "cpu memory\n", "bad\n", "warn"},
		{"overflow", "cpu memory\n", "18446744073709551616\n", "warn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{root + "/cgroup.subtree_control": tc.subtree, root + "/memory.max": tc.limit}
			env := doctorEnv{readFile: func(path string) ([]byte, error) {
				if files[path] == "" {
					return nil, os.ErrNotExist
				}
				return []byte(files[path]), nil
			}}
			check := checkDoctorCgroupMemoryIsolation(root, 0, "host setup", env)
			if check.Name != "cgroup_memory_isolation" || check.Required || check.Status != tc.status || (tc.status == "warn" && check.Fix == "") {
				t.Fatalf("unexpected check: %+v", check)
			}
		})
	}
}

func TestDoctorDedicatedMemoryPool(t *testing.T) {
	const root = "/sys/fs/cgroup/cellglen-workload"
	env := doctorEnv{readFile: func(path string) ([]byte, error) {
		switch path {
		case root + "/cgroup.subtree_control":
			return []byte("cpu memory\n"), nil
		case root + "/memory.max":
			return []byte("4294967296\n"), nil
		}
		return nil, os.ErrNotExist
	}}
	if c := checkDoctorCgroupMemoryIsolation(root, 4<<30, "host setup", env); c.Status != "pass" {
		t.Fatalf("dedicated limit was charged a second system reserve: %+v", c)
	}
	if c := checkDoctorCgroupMemoryIsolation(root, 4<<30+1, "host setup", env); c.Status != "fail" || !c.Required ||
		!strings.Contains(c.Detail, "memoryPoolBytes") || !strings.Contains(c.Detail, "memory.max") || c.Fix == "" {
		t.Fatalf("oversized pool escaped readiness checks: %+v", c)
	}
}

type fakeHostFS struct {
	files                         map[string][]byte
	metas                         map[string]fileMeta
	mountFlags                    map[string]int64
	cmds                          []string
	visudoFail                    bool
	tmpSeq                        int
	policyLocked                  bool
	assessmentErr, publicationErr error
}

type fakeHostUpdate struct {
	fs   *fakeHostFS
	path string
}

func (u fakeHostUpdate) Close() error {
	u.fs.policyLocked = false
	return nil
}

func (u fakeHostUpdate) Prepare(input io.Reader, initial bool) (func() error, error) {
	if u.fs.assessmentErr != nil {
		return nil, u.fs.assessmentErr
	}
	return func() error {
		if !u.fs.policyLocked {
			return errors.New("policy lock lost before publication")
		}
		return u.fs.replacePolicy(u.path, input, initial)
	}, nil
}

func (fs *fakeHostFS) replacePolicy(path string, input io.Reader, initial bool) error {
	if fs.publicationErr != nil {
		return fs.publicationErr
	}
	data, err := io.ReadAll(input)
	if err != nil {
		return err
	}
	cmd := "policy-replace"
	if initial {
		cmd += " --initial"
	}
	fs.cmds = append(fs.cmds, cmd)
	fs.files[path] = data
	fs.metas[path] = fileMeta{Exists: true, IsReg: true, Mode: 0644, UID: 0, Nlink: 1, Size: int64(len(data))}
	return nil
}

func loadHostInputs(t *testing.T, fs *fakeHostFS, dir string, rels []string) {
	t.Helper()
	uid := uint32(os.Geteuid())
	if slices.Contains(rels, "config/vmm-helper.json") {
		raw, err := os.ReadFile(filepath.Join(dir, "config/vmm-helper.json"))
		if err != nil {
			t.Fatal(err)
		}
		jail, err := firecracker.DecodeJailConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		uid = uint32(jail.NodeUID)
	}
	for _, rel := range rels {
		full := filepath.Join(dir, rel)
		b, err := os.ReadFile(full)
		if err != nil {
			t.Fatal(err)
		}
		fs.files[full] = b
		fs.metas[full] = fileMeta{Exists: true, IsReg: true, Mode: 0600, UID: uid, Nlink: 1, Size: int64(len(b))}
	}
}

func newFakeHostEnv(t *testing.T, initDir string, uid int) (hostEnv, *fakeHostFS) {
	t.Helper()
	fs := &fakeHostFS{
		files:      map[string][]byte{},
		metas:      map[string]fileMeta{},
		mountFlags: map[string]int64{},
	}
	loadHostInputs(t, fs, initDir, []string{"config/sandboxd.json", "config/vmm-helper.json", "config/cellglen-local.service"})
	fs.files["/proc/meminfo"] = []byte("MemTotal: 8388608 kB\nSwapTotal: 4194304 kB\n")
	for _, key := range []string{hardlinksSysctl, ipForwardSysctl, neighbor1Sysctl, neighbor2Sysctl, neighbor3Sysctl, conntrackSysctl, inotifySysctl} {
		fs.files[procSysctl(key)] = []byte("0\n")
	}
	for _, dir := range []string{"/", "/usr", "/usr/local", "/usr/local/bin"} {
		fs.metas[dir] = fileMeta{Exists: true, IsDir: true, Mode: 0755, UID: 0}
	}
	fs.metas["/usr/local/bin/vmm-helper"] = fileMeta{Exists: true, IsReg: true, Mode: 0755, UID: 0}

	env := hostEnv{
		getuid:  func() int { return uid },
		geteuid: func() int { return uid },
		lstat: func(p string) (fileMeta, error) {
			if m, ok := fs.metas[p]; ok {
				return m, nil
			}
			return fileMeta{}, nil
		},
		prepareState: func(p string) (bool, error) {
			st := fs.metas[p]
			if st.Exists && (st.IsLink || !st.IsDir || st.UID != 0 || st.Mode&0022 != 0) {
				return false, errors.New("unsafe VMM state directory")
			}
			const flags = unix.ST_NOSUID | unix.ST_NOEXEC
			changed := fs.mountFlags[p]&flags != flags || st.Mode != 0711
			fs.mountFlags[p] = flags
			fs.metas[p] = fileMeta{Exists: true, IsDir: true, Mode: 0711}
			return changed, nil
		},
		prepareCgroup: func(p string, uid, gid int, c hostboot.Config, _ hostboot.PrepareCgroupOptions) (bool, error) {
			if !fs.policyLocked {
				t.Fatal("live cgroup changed outside the policy lock")
			}
			set := func(name, value string) bool {
				path := p + "/" + name
				changed := string(fs.files[path]) != value
				fs.files[path] = []byte(value)
				return changed
			}
			changed := set("cpu.max", fmt.Sprintf("%d %d\n", c.ParentQuotaUS, c.PeriodUS))
			changed = set("memory.oom.group", "0\n") || changed
			if c.ParentMemoryUnlimited {
				changed = set("memory.max", "max\n") || changed
				changed = set("memory.high", "max\n") || changed
			} else if c.ParentMemoryMaxBytes != 0 {
				changed = set("memory.max", fmt.Sprintf("%d\n", c.ParentMemoryMaxBytes)) || changed
				high := "max\n"
				if c.ParentMemoryHighBytes != 0 {
					high = fmt.Sprintf("%d\n", c.ParentMemoryHighBytes)
				}
				changed = set("memory.high", high) || changed
			}
			fs.metas[p] = fileMeta{Exists: true, IsDir: true, Mode: 0755, UID: uint32(uid), GID: uint32(gid)}
			return changed, nil
		},
		readFile: func(p string) ([]byte, error) {
			if b, ok := fs.files[p]; ok {
				return append([]byte(nil), b...), nil
			}
			return nil, os.ErrNotExist
		},
		writeFile: func(p string, b []byte, mode os.FileMode) error {
			data := append([]byte(nil), b...)
			fs.files[p] = data
			fs.metas[p] = fileMeta{Exists: true, IsReg: true, Mode: mode, UID: uint32(uid), Size: int64(len(data))}
			return nil
		},
		mkdirAll: func(p string, mode os.FileMode) error {
			if _, ok := fs.metas[p]; !ok {
				fs.metas[p] = fileMeta{Exists: true, IsDir: true, Mode: mode, UID: uint32(uid)}
			}
			return nil
		},
		chown: func(p string, owner, _ int) error {
			if m, ok := fs.metas[p]; ok {
				m.UID = uint32(owner)
				fs.metas[p] = m
			}
			return nil
		},
		chmod: func(p string, mode os.FileMode) error {
			if m, ok := fs.metas[p]; ok {
				m.Mode = mode
				fs.metas[p] = m
			}
			return nil
		},
		createTemp: func(dir, pattern string) (string, error) {
			fs.tmpSeq++
			name := filepath.Join(dir, strings.ReplaceAll(pattern, "*", "")+string(rune('a'+fs.tmpSeq)))
			fs.files[name] = nil
			fs.metas[name] = fileMeta{Exists: true, IsReg: true, Mode: 0600, UID: uint32(uid)}
			return name, nil
		},
		rename: func(oldPath, newPath string) error {
			if newPath == hostboot.ConfigPath && !fs.policyLocked {
				t.Fatal("boot settings published outside the policy lock")
			}
			fs.files[newPath] = fs.files[oldPath]
			fs.metas[newPath] = fs.metas[oldPath]
			delete(fs.files, oldPath)
			delete(fs.metas, oldPath)
			return nil
		},
		remove: func(p string) error {
			delete(fs.files, p)
			delete(fs.metas, p)
			return nil
		},
		lookTool:  func(name string) (string, error) { return "/usr/sbin/" + name, nil },
		lookupGID: func(u int) int { return u },
		runCmd: func(_ context.Context, name string, args []string, stdin []byte) ([]byte, []byte, error) {
			fs.cmds = append(fs.cmds, filepath.Base(name)+" "+strings.Join(args, " "))
			switch filepath.Base(name) {
			case "visudo":
				if fs.visudoFail {
					return nil, []byte("syntax error"), errors.New("visudo rejected")
				}
			}
			return nil, nil, nil
		},
		beginPolicyUpdate: func(path string) (hostPolicyUpdate, error) {
			if fs.policyLocked {
				return nil, errors.New("root policy authority busy")
			}
			fs.policyLocked = true
			return fakeHostUpdate{fs, path}, nil
		},
		replacePolicy:   fs.replacePolicy,
		jailConfigPath:  "/etc/cellglen/vmm-helper.json",
		sysctlConfPath:  hostSysctlConfPath,
		kvmHaltPollPath: filepath.Join(initDir, "sys", "halt_poll_ns"),
		kvmModprobePath: filepath.Join(initDir, "modprobe.d", "cellglen-kvm.conf"),
		systemdUnitDst:  "/etc/systemd/system/cellglen-local.service",
	}
	return env, fs
}

func hostStep(t *testing.T, res hostSetupResult, name, status string) hostStepResult {
	t.Helper()
	for _, step := range res.Steps {
		if step.Step == name && step.Status == status {
			return step
		}
	}
	t.Fatalf("missing %s %s: %+v", name, status, res.Steps)
	return hostStepResult{}
}

func TestHostSetupUdevNetRules(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "deploy")
	var diag bytes.Buffer
	if Run(t.Context(), []string{"init", "--dir", dir}, nil, io.Discard, &diag) != 0 {
		t.Fatal(diag.String())
	}
	const path = "/etc/udev/rules.d/99-cellglen-net.rules"
	const reload = "udevadm control --reload-rules"
	const rules = `SUBSYSTEM=="net", ACTION=="add|change|move|remove", KERNEL=="cgv*", ENV{NM_UNMANAGED}="1", ENV{SYSTEMD_READY}="0", OPTIONS+="ignore_device"
SUBSYSTEM=="net", ACTION=="add", KERNEL=="cgv*", RUN{builtin}:="net_id"
`
	opts := hostSetupOptions{dir: dir, skipSudoers: true}
	env, fs := newFakeHostEnv(t, dir, 0)
	apply := func() {
		t.Helper()
		res, code, exit := executeHostSetup(t.Context(), opts, env)
		if code != "" || exit != 0 {
			t.Fatalf("setup: %s (%d): %+v", code, exit, res)
		}
		hostStep(t, res, "udev_net_rules", "applied")
		if m := fs.metas[path]; !m.IsReg || m.UID != 0 || m.Mode != 0644 {
			t.Fatalf("unsafe udev rules: %+v", m)
		}
		if got := string(fs.files[path]); got != rules {
			t.Fatalf("unexpected udev rules: %q", got)
		}
		var cmds []string
		for _, cmd := range fs.cmds {
			if strings.HasPrefix(cmd, "udevadm ") {
				cmds = append(cmds, cmd)
			}
		}
		if !reflect.DeepEqual(cmds, []string{reload}) {
			t.Fatalf("expected a single reload without re-trigger: %v", cmds)
		}
		fs.cmds = nil
	}
	apply()
	fs.files[path] = []byte("# stale\n")
	apply()
	fs.metas[path] = fileMeta{Exists: true, IsReg: true, Mode: 0666, UID: 42}
	apply()

	for _, failure := range []string{"symlink", "directory", "parent-link", "writable-parent", "stat", "write", "rename", "missing-tool", "unsafe-tool", "reload"} {
		t.Run(failure, func(t *testing.T) {
			env, fs := newFakeHostEnv(t, dir, 0)
			want := "udev_install_failed"
			switch failure {
			case "symlink":
				fs.metas[path] = fileMeta{Exists: true, IsLink: true}
			case "directory":
				fs.metas[path] = fileMeta{Exists: true, IsDir: true}
			case "parent-link":
				fs.metas["/etc/udev"] = fileMeta{Exists: true, IsLink: true}
			case "writable-parent":
				fs.metas[filepath.Dir(path)] = fileMeta{Exists: true, IsDir: true, Mode: 0777}
			case "stat":
				env.lstat = func(string) (fileMeta, error) { return fileMeta{}, os.ErrPermission }
			case "write":
				env.writeFile = func(string, []byte, os.FileMode) error { return os.ErrPermission }
			case "rename":
				env.rename = func(string, string) error { return os.ErrPermission }
			case "missing-tool":
				want = "udev_reload_failed"
				env.lookTool = func(string) (string, error) { return "", os.ErrNotExist }
			case "unsafe-tool":
				want = "udev_reload_failed"
				env.lookTool = func(string) (string, error) { return "/tmp/udevadm", nil }
			case "reload":
				want = "udev_reload_failed"
				env.runCmd = func(context.Context, string, []string, []byte) ([]byte, []byte, error) {
					return nil, nil, os.ErrPermission
				}
			}
			var res hostSetupResult
			if code, exit := installUdevNetRules(t.Context(), env, &res); code != want || exit != 1 {
				t.Fatalf("got %q (%d), want %s", code, exit, want)
			}
			hostStep(t, res, "udev_net_rules", "failed")
			for name := range fs.files {
				if filepath.Dir(name) == filepath.Dir(path) && (name != path || want == "udev_install_failed") {
					t.Fatalf("unexpected file after failure: %s", name)
				}
			}
			if len(fs.cmds) != 0 {
				t.Fatalf("ran unsafe command: %v", fs.cmds)
			}
		})
	}
}

func TestHostSetupPreflightRejectsMismatchedAuthorityAndUnsafeConfig(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "deploy")
	var diag bytes.Buffer
	if exit := Run(t.Context(), []string{"init", "--dir", dir}, nil, io.Discard, &diag); exit != 0 {
		t.Fatal(diag.String())
	}
	for _, name := range []string{"home", "firecracker", "kernel", "cgroupRoot", "mode", "owner", "hardlink", "oversized", "oversized read", "exact limit"} {
		t.Run(name, func(t *testing.T) {
			env, fs := newFakeHostEnv(t, dir, 0)
			path := filepath.Join(dir, "config", "sandboxd.json")
			m := fs.metas[path]
			want := "invalid_init_config"
			switch name {
			case "mode":
				m.Mode = 0644
			case "owner":
				m.UID++
			case "hardlink":
				m.Nlink = 2
			case "oversized", "oversized read", "exact limit":
				size := 1 << 20
				if name != "exact limit" {
					size++
				}
				fs.files[path] = append(fs.files[path], bytes.Repeat([]byte(" "), size-len(fs.files[path]))...)
				if name != "oversized read" {
					m.Size = int64(size)
				}
			default:
				want = "config_mismatch"
				helper := filepath.Join(dir, "config", "vmm-helper.json")
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(fs.files[helper], &fields); err != nil {
					t.Fatal(err)
				}
				fields[name] = json.RawMessage(`"/sys/fs/cgroup/other"`)
				raw, err := json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				fs.files[helper] = raw
			}
			fs.metas[path] = m
			res, code, exit := executeHostSetup(t.Context(), hostSetupOptions{dir: dir, dryRun: name == "exact limit", skipSudoers: true}, env)
			if name == "exact limit" {
				if exit != 0 {
					t.Fatalf("rejected a 1 MiB service configuration: %s", code)
				}
				return
			}
			if exit != 2 || code != want || len(fs.cmds) != 0 || len(fs.mountFlags) != 0 || fs.tmpSeq != 0 || len(res.Steps) != 0 {
				t.Fatalf("bad input reached host mutation: %s (%d), steps=%+v commands=%v", code, exit, res.Steps, fs.cmds)
			}
		})
	}
}

func TestHostSetupMemoryOptionsAndPublication(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "memory-host")
	var out, diag bytes.Buffer
	if code := Run(t.Context(), []string{"init", "--dir", dir, "--memory-pool-mb", "122880"}, nil, &out, &diag); code != 0 {
		t.Fatalf("init failed: %s %s", out.String(), diag.String())
	}
	const prefix = "/sys/fs/cgroup/cellglen-workload/"
	for _, tc := range []struct {
		name, meminfo, wantMax, wantHigh string
		args                             []string
		bootMax, bootHigh                uint64
		unlimited, force                 bool
	}{
		{name: "local pool raises high", meminfo: "MemTotal: 134217728 kB\nSwapTotal: 4194304 kB\n", wantMax: "134217728000\n", wantHigh: "128849018880\n", bootMax: 125 << 30, bootHigh: 120 << 30},
		{name: "zero swap clears stale high", meminfo: "MemTotal: 134217728 kB\nSwapTotal: 0 kB\n", wantMax: "134217728000\n", wantHigh: "max\n", bootMax: 125 << 30},
		{name: "absent swap clears stale high", meminfo: "MemTotal: 134217728 kB\n", wantMax: "134217728000\n", wantHigh: "max\n", bootMax: 125 << 30},
		{name: "tiny host leaves prior values untouched", meminfo: "MemTotal: 5242879 kB\n", wantMax: "2147483648\n", wantHigh: "1610612736\n"},
		{name: "explicit max alone bypasses read failure", args: []string{"--parent-memory-max-bytes", "1073741824"}, wantMax: "1073741824\n", wantHigh: "max\n", bootMax: 1 << 30},
		{name: "max alone clears high even with swap", meminfo: "MemTotal: 8388608 kB\nSwapTotal: 4194304 kB\n", args: []string{"--parent-memory-max-bytes", "2147483648"}, wantMax: "2147483648\n", wantHigh: "max\n", bootMax: 2 << 30},
		{name: "explicit high without swap", meminfo: "MemTotal: 8388608 kB\nSwapTotal: 0 kB\n", args: []string{"--parent-memory-max-bytes", "2147483648", "--parent-memory-high-bytes", "536870912"}, wantMax: "2147483648\n", wantHigh: "536870912\n", bootMax: 2 << 30, bootHigh: 512 << 20},
		{name: "explicit max and high can force a reduction", args: []string{"--parent-memory-max-bytes", "1073741824", "--parent-memory-high-bytes", "536870912", "--force-memory-limit"}, wantMax: "1073741824\n", wantHigh: "536870912\n", bootMax: 1 << 30, bootHigh: 512 << 20, force: true},
		{name: "explicit unlimited bypasses read failure", args: []string{"--parent-memory-unlimited"}, wantMax: "max\n", wantHigh: "max\n", unlimited: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, fs := newFakeHostEnv(t, dir, 0)
			if tc.meminfo == "" {
				delete(fs.files, "/proc/meminfo")
			} else {
				fs.files["/proc/meminfo"] = []byte(tc.meminfo)
			}
			fs.files[prefix+"memory.max"] = []byte("2147483648\n")
			fs.files[prefix+"memory.high"] = []byte("1610612736\n")
			actualPrepare := env.prepareCgroup
			env.prepareCgroup = func(path string, uid, gid int, c hostboot.Config, options hostboot.PrepareCgroupOptions) (bool, error) {
				if options.AllowUnsafeLiveReduction != tc.force {
					t.Fatalf("wrong cgroup live reduction option: %+v", options)
				}
				return actualPrepare(path, uid, gid, c, options)
			}
			opts, _, err := parseHostSetupArgs(append([]string{"--dir", dir, "--skip-sudoers"}, tc.args...))
			if err != nil {
				t.Fatal(err)
			}
			if res, code, exit := executeHostSetup(t.Context(), opts, env); exit != 0 {
				t.Fatalf("host setup failed: %s (%d): %+v", code, exit, res)
			}
			if gotMax, gotHigh := string(fs.files[prefix+"memory.max"]), string(fs.files[prefix+"memory.high"]); gotMax != tc.wantMax || gotHigh != tc.wantHigh {
				t.Fatalf("live limits got %q/%q, want %q/%q", gotMax, gotHigh, tc.wantMax, tc.wantHigh)
			}
			var boot hostboot.Config
			if err := json.Unmarshal(fs.files[hostboot.ConfigPath], &boot); err != nil ||
				boot.ParentMemoryMaxBytes != tc.bootMax || boot.ParentMemoryHighBytes != tc.bootHigh || boot.ParentMemoryUnlimited != tc.unlimited {
				t.Fatalf("bad persisted memory settings: %+v (%v)", boot, err)
			}
			if bytes.Contains(fs.files[hostboot.ConfigPath], []byte("force")) {
				t.Fatal("unsafe live reduction permission was persisted")
			}
		})
	}

	t.Run("systemd setup preserves custom boot limits without replace", func(t *testing.T) {
		env, fs := newFakeHostEnv(t, dir, 0)
		opts := hostSetupOptions{dir: dir, skipSudoers: true, installSystemd: true, parentMemoryMaxBytes: 2 << 30, parentMemoryHighBytes: 1 << 30}
		if res, code, exit := executeHostSetup(t.Context(), opts, env); exit != 0 || !bytes.Contains(fs.files[hostboot.ConfigPath], []byte("parentMemoryHighBytes")) {
			t.Fatalf("provision with custom limits: %s (%d): %+v", code, exit, res)
		}
		saved := bytes.Clone(fs.files[hostboot.ConfigPath])
		fs.files["/proc/meminfo"] = []byte("MemTotal: 8388608 kB\nSwapTotal: 0 kB\n")
		opts.parentMemoryMaxBytes, opts.parentMemoryHighBytes = 0, 0
		for _, maxBytes := range []uint64{0, 3 << 30} {
			rerun := opts
			rerun.parentMemoryMaxBytes = maxBytes
			res, code, exit := executeHostSetup(t.Context(), rerun, env)
			detail := hostStep(t, res, "host_boot_config", "failed").Detail
			if exit != 2 || code != "host_boot_config_exists_differs" || !strings.Contains(detail, "--replace") || strings.Contains(detail, "while drained") ||
				!bytes.Equal(fs.files[hostboot.ConfigPath], saved) || string(fs.files[prefix+"memory.high"]) != "1073741824\n" || string(fs.files[prefix+"memory.max"]) != "2147483648\n" {
				t.Fatalf("unguarded boot limit change: %s (%d): %+v", code, exit, res)
			}
		}
		opts.replace = true
		res, code, exit := executeHostSetup(t.Context(), opts, env)
		if exit != 0 || string(fs.files[prefix+"memory.high"]) != "max\n" || bytes.Contains(fs.files[hostboot.ConfigPath], []byte("parentMemoryHighBytes")) {
			t.Fatalf("swap-free upgrade: %s (%d): %+v, boot %s", code, exit, res, fs.files[hostboot.ConfigPath])
		}
		if step := hostStep(t, res, "cgroup_v2", "applied"); !strings.Contains(step.Detail, "memory.max=7516192768, memory.high=max") {
			t.Fatalf("incorrect limit plan: %s", step.Detail)
		}
	})

	localPath := filepath.Join(dir, "config", "sandboxd.json")
	local, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, file, content, code string
	}{
		{"negative memory pool", localPath, strings.Replace(string(local), "128849018880", "-1", 1), "invalid_init_config"},
		{"missing meminfo", "/proc/meminfo", "", "invalid_workload_limits"},
		{"malformed meminfo", "/proc/meminfo", "MemTotal: 8 GB\n", "invalid_workload_limits"},
		{"duplicate zero swap", "/proc/meminfo", "MemTotal: 8388608 kB\nSwapTotal: 0 kB\nSwapTotal: 0 kB\n", "invalid_workload_limits"},
		{"malformed local config", filepath.Join(dir, "config", "sandboxd.json"), "{", "invalid_init_config"},
		{"malformed helper policy", filepath.Join(dir, "config", "vmm-helper.json"), "{", "invalid_helper_config"},
		{"modified bundled systemd unit", filepath.Join(dir, "config", "cellglen-local.service"), "[Service]\nExecStart=/bin/false\n", "invalid_systemd_unit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, fs := newFakeHostEnv(t, dir, 0)
			if tc.content == "" {
				delete(fs.files, tc.file)
			} else {
				// Preserve TOCTOU checks on test inputs that have an inode.
				fs.files[tc.file] = []byte(tc.content)
				if m, ok := fs.metas[tc.file]; ok {
					m.Size = int64(len(tc.content))
					fs.metas[tc.file] = m
				}
			}
			env.prepareCgroup = func(string, int, int, hostboot.Config, hostboot.PrepareCgroupOptions) (bool, error) {
				t.Fatal("invalid input reached cgroup mutation")
				return false, nil
			}
			res, code, exit := executeHostSetup(t.Context(), hostSetupOptions{dir: dir, skipSudoers: true, installSystemd: true}, env)
			if exit != 2 || code != tc.code || len(fs.cmds) != 0 || fs.metas[env.jailConfigPath].Exists || fs.metas[hostboot.ConfigPath].Exists {
				t.Fatalf("invalid preflight result: %s (%d): %+v, commands %v", code, exit, res, fs.cmds)
			}
		})
	}

	t.Run("unsafe explicit settings rejected without mutation", func(t *testing.T) {
		for _, flags := range [][]string{
			{"--parent-memory-max-bytes", "0"},
			{"--parent-memory-high-bytes", "0"},
			{"--parent-memory-high-bytes", "536870912"},
			{"--parent-memory-max-bytes", "1073741824", "--parent-memory-unlimited"},
		} {
			if _, _, err := parseHostSetupArgs(append([]string{"--dir", dir}, flags...)); err == nil {
				t.Errorf("accepted incompatible memory flags %v", flags)
			}
		}
		env, fs := newFakeHostEnv(t, dir, 0)
		res, code, exit := executeHostSetup(t.Context(), hostSetupOptions{dir: dir, parentMemoryMaxBytes: 1<<30 + 1, skipSudoers: true}, env)
		if exit != 2 || code != "invalid_workload_limits" || len(fs.cmds) != 0 || !strings.Contains(hostStep(t, res, "cgroup_v2", "failed").Detail, "aligned") {
			t.Fatalf("unaligned explicit limits reached setup: %s (%d): %+v", code, exit, res)
		}
	})

	t.Run("drain-required replacement cannot change live limits", func(t *testing.T) {
		env, fs := newFakeHostEnv(t, dir, 0)
		jail, err := firecracker.DecodeJailConfig(fs.files[filepath.Join(dir, "config", "vmm-helper.json")])
		if err != nil {
			t.Fatal(err)
		}
		jail.Slots++ // The candidate shrinks the installed slot range.
		old, err := json.Marshal(jail)
		if err != nil {
			t.Fatal(err)
		}
		fs.files[env.jailConfigPath] = old
		fs.metas[env.jailConfigPath] = fileMeta{Exists: true, IsReg: true, Mode: 0644, Nlink: 1}
		fs.files[prefix+"memory.max"] = []byte("2147483648\n")
		fs.assessmentErr = errors.New("helper slot limit decreases; drain the node before retrying: policy replacement requires no helper slot records")
		res, code, exit := executeHostSetup(t.Context(), hostSetupOptions{dir: dir, skipSudoers: true, replace: true, forceMemoryLimit: true, parentMemoryMaxBytes: 1 << 30}, env)
		if exit != 1 || code != "helper_policy_failed" || !strings.Contains(hostStep(t, res, "helper_policy", "failed").Detail, "drain") ||
			string(fs.files[prefix+"memory.max"]) != "2147483648\n" || fs.files[prefix+"cpu.max"] != nil ||
			!bytes.Equal(fs.files[env.jailConfigPath], old) || fs.metas[hostboot.ConfigPath].Exists || fs.policyLocked {
			t.Fatalf("drain rejection changed workload state: %s (%d) %+v", code, exit, res)
		}
	})

	t.Run("policy changed between preflight and lock", func(t *testing.T) {
		env, fs := newFakeHostEnv(t, dir, 0)
		begin := env.beginPolicyUpdate
		env.beginPolicyUpdate = func(path string) (hostPolicyUpdate, error) {
			fs.files[path] = []byte("concurrent publication")
			fs.metas[path] = fileMeta{Exists: true, IsReg: true, Mode: 0644, Nlink: 1}
			return begin(path)
		}
		_, code, exit := executeHostSetup(t.Context(), hostSetupOptions{dir: dir, skipSudoers: true}, env)
		if exit != 2 || code != "helper_policy_exists_differs" || fs.files[prefix+"memory.max"] != nil ||
			string(fs.files[env.jailConfigPath]) != "concurrent publication" || fs.metas[hostboot.ConfigPath].Exists || fs.policyLocked {
			t.Fatalf("setup used an unlocked bootstrap decision: %s (%d)", code, exit)
		}
	})

	t.Run("cgroup rejection does not publish reboot configuration", func(t *testing.T) {
		env, fs := newFakeHostEnv(t, dir, 0)
		env.prepareCgroup = func(string, int, int, hostboot.Config, hostboot.PrepareCgroupOptions) (bool, error) {
			return false, errors.New("drain the node or pass --force-memory-limit")
		}
		res, code, exit := executeHostSetup(t.Context(), hostSetupOptions{dir: dir, skipSudoers: true}, env)
		detail := hostStep(t, res, "cgroup_v2", "failed").Detail
		if exit != 1 || code != "cgroup_setup_failed" || !strings.Contains(detail, "--force-memory-limit") ||
			fs.metas[env.jailConfigPath].Exists || fs.metas[hostboot.ConfigPath].Exists {
			t.Fatalf("setup hid rejection or published config: %s (%d): %+v", code, exit, res)
		}
	})

	for _, fail := range []string{"helper_policy", "host_boot_config"} {
		t.Run("partial publication: "+fail, func(t *testing.T) {
			env, fs := newFakeHostEnv(t, dir, 0)
			const previous = "{\"version\":1,\"parentQuotaUS\":1000000,\"periodUS\":100000}\n"
			fs.files[hostboot.ConfigPath] = []byte(previous)
			fs.metas[hostboot.ConfigPath] = fileMeta{Exists: true, IsReg: true, Mode: 0644, UID: 0}
			want := hostboot.ConfigPath + " was not updated"
			if fail == "helper_policy" {
				fs.publicationErr = errors.New("injected policy publication error")
			} else {
				rename := env.rename
				env.rename = func(src, dst string) error {
					if dst == hostboot.ConfigPath {
						return errors.New("injected boot publication error")
					}
					return rename(src, dst)
				}
				want = env.jailConfigPath + " was already published"
			}
			res, code, exit := executeHostSetup(t.Context(), hostSetupOptions{dir: dir, skipSudoers: true, replace: true}, env)
			detail := hostStep(t, res, fail, "failed").Detail
			if exit != 1 || code != fail+"_failed" || !strings.Contains(detail, want) ||
				!strings.Contains(detail, "live cgroup changes were not rolled back") ||
				string(fs.files[hostboot.ConfigPath]) != previous || len(fs.files[prefix+"memory.max"]) == 0 ||
				fs.metas[env.jailConfigPath].Exists != (fail == "host_boot_config") {
				t.Fatalf("incorrect partial publication report: %s (%d): %+v", code, exit, res)
			}
		})
	}
}

// Historical bundles must not drift with the production renderer. The
// description deliberately ends with a directive that must not be rewritten.
func bundledUnitFixture(role string, gen int, path string, uid int) []byte {
	const (
		wants    = "Wants=network-online.target cellglen-vmm-helper.service\n"
		requires = "Wants=network-online.target\nRequires=cellglen-vmm-helper.service\n"
		limited  = "StartLimitIntervalSec=300s\nStartLimitBurst=3\n"
		retry    = "Restart=on-failure\nRestartSec=2s\n"
		oom      = "OOMScoreAdjust=-900\n"
	)
	policy := [...]struct {
		limit, restart, score, helperDependency string
		preflight                               bool
	}{
		{"StartLimitIntervalSec=infinity\nStartLimitBurst=3\n", retry, "", wants, false},
		{limited, retry, "", requires, true},
		{limited, retry, oom, requires, true},
		{"StartLimitIntervalSec=0\n", "Restart=always\nRestartSec=5s\n", oom, wants, true},
	}[gen-1]

	deps := "Wants=network-online.target\nAfter=network-online.target\n"
	privileges := "NoNewPrivileges=yes\nCapabilityBoundingSet=\n"
	pre, sub, killMode := "", "controller", "process"
	if role == "local" || role == "node-agent" {
		deps = policy.helperDependency + "After=network-online.target cellglen-vmm-helper.service\n"
		privileges = "NoNewPrivileges=no\nCapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SYS_ADMIN CAP_NET_ADMIN CAP_SYS_RESOURCE CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_KILL CAP_AUDIT_WRITE\n"
		if role == "node-agent" {
			sub = "node-agent"
		}
		if policy.preflight {
			pre = fmt.Sprintf("ExecStartPre=:\"/usr/local/bin/cellglen\" \"host\" \"boot-verify\" \"-config\" %q\n", path)
		}
	} else if role == "data-gateway" {
		sub, killMode = "gateway", "mixed"
	}
	return []byte("[Unit]\nDescription=StartLimitIntervalSec=0\n" + deps + policy.limit + "CollectMode=inactive\n\n" +
		fmt.Sprintf("[Service]\nType=exec\nUser=%d\nUMask=0077\n", uid) +
		"LimitCORE=0\nLimitNOFILE=1048576\nTasksMax=infinity\n" + privileges + "AmbientCapabilities=\n" + pre +
		fmt.Sprintf("ExecStart=:\"/usr/local/bin/cellglen\" \"serve\" %q \"-config\" %q\n", sub, path) +
		"ExecReload=/bin/kill -HUP $MAINPID\n" + policy.restart + "TimeoutStopSec=120s\n" +
		"KillSignal=SIGTERM\nSendSIGKILL=yes\nKillMode=" + killMode + "\nOOMPolicy=continue\n" + policy.score +
		"StandardOutput=journal\nStandardError=journal\nSyslogIdentifier=cellglen-" + role + "\n\n" +
		"[Install]\nWantedBy=multi-user.target\n")
}

func TestBundledSystemdUnitUpgradeCompatibility(t *testing.T) {
	const path, moved, uid = "/srv/cellglen/config/role.json", "/srv/joined/config/role.json", 2050
	for _, role := range []string{"local", "node-agent", "controller", "data-gateway"} {
		t.Run(role, func(t *testing.T) {
			for gen := 1; gen <= 4; gen++ {
				t.Run(fmt.Sprintf("Gen%d", gen), func(t *testing.T) {
					raw := bundledUnitFixture(role, gen, path, uid)
					original := bytes.Clone(raw)
					for _, dst := range []string{path, moved} {
						got, err := validateAndRenderBundledSystemdUnit(raw, role, path, dst, uid)
						if err != nil || !bytes.Equal(got, bundledUnitFixture(role, 4, dst, uid)) || !bytes.Equal(raw, original) {
							t.Fatalf("upgrade to %s: %v\n%s", dst, err, got)
						}
					}
					edited := bytes.Replace(raw, []byte("KillSignal=SIGTERM\n"), []byte("KillSignal=SIGKILL\n"), 1)
					if _, err := validateAndRenderBundledSystemdUnit(edited, role, path, moved, uid); err == nil {
						t.Fatal("edited unit was accepted")
					}
				})
			}

			current := bundledUnitFixture(role, 4, path, uid)
			rejectChange := func(old, replacement string) {
				t.Helper()
				mixed := bytes.Replace(current, []byte("\n"+old+"\n"), []byte("\n"+replacement+"\n"), 1)
				if _, err := validateAndRenderBundledSystemdUnit(mixed, role, path, path, uid); err == nil {
					t.Fatalf("accepted mixed generation: %s -> %s", old, replacement)
				}
			}
			rejectChange("StartLimitIntervalSec=0", "StartLimitIntervalSec=300s\nStartLimitBurst=3")
			rejectChange("Restart=always\nRestartSec=5s", "Restart=on-failure\nRestartSec=2s")
			rejectChange("OOMScoreAdjust=-900", "OOMScoreAdjust=0")
			if role == "local" || role == "node-agent" {
				rejectChange("Wants=network-online.target cellglen-vmm-helper.service", "Wants=network-online.target\nRequires=cellglen-vmm-helper.service")
				pre := fmt.Sprintf("ExecStartPre=:\"/usr/local/bin/cellglen\" \"host\" \"boot-verify\" \"-config\" %q\n", path)
				withoutPre := bytes.Replace(current, []byte(pre), nil, 1)
				if _, err := validateAndRenderBundledSystemdUnit(withoutPre, role, path, path, uid); err == nil {
					t.Fatal("Gen 4 without a boot preflight was accepted")
				}
			}
		})
	}
}

func TestHostKVMHaltPoll(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "deploy")
	var diag bytes.Buffer
	if code := Run(t.Context(), []string{"init", "--dir", dir}, nil, io.Discard, &diag); code != 0 {
		t.Fatalf("init: %s", &diag)
	}

	for _, tc := range []struct {
		name, live, wantLive, status, code string
		dry, unsafeConfig                  bool
		readErr, writeErr                  error
	}{
		{name: "present", live: "200000\n", wantLive: "0\n", status: "applied"},
		{name: "missing", status: "applied"},
		{name: "dry run", dry: true, live: "200000\n", wantLive: "200000\n", status: "planned"},
		{name: "unsafe persistent target", live: "200000\n", wantLive: "200000\n", unsafeConfig: true, status: "failed", code: "kvm_modprobe_install_failed"},
		{name: "live read denied", readErr: os.ErrPermission, status: "failed", code: "kvm_halt_poll_apply_failed"},
		{name: "live write denied", live: "200000\n", wantLive: "200000\n", writeErr: os.ErrPermission, status: "failed", code: "kvm_halt_poll_apply_failed"},
		{name: "module unloads before write", live: "200000\n", writeErr: os.ErrNotExist, status: "applied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, fs := newFakeHostEnv(t, dir, 0)
			if tc.live != "" {
				fs.files[env.kvmHaltPollPath] = []byte(tc.live)
			}
			if tc.unsafeConfig {
				fs.metas[env.kvmModprobePath] = fileMeta{Exists: true, IsLink: true}
			}
			readFile := env.readFile
			env.readFile = func(path string) ([]byte, error) {
				if path == env.kvmHaltPollPath {
					if tc.dry {
						t.Fatal("dry run accessed live KVM state")
					}
					if tc.readErr != nil {
						return nil, tc.readErr
					}
				}
				return readFile(path)
			}
			writeFile := env.writeFile
			env.writeFile = func(path string, data []byte, mode os.FileMode) error {
				if tc.dry {
					t.Fatal("dry run attempted a write")
				}
				if path == env.kvmHaltPollPath && tc.writeErr != nil {
					if errors.Is(tc.writeErr, os.ErrNotExist) {
						delete(fs.files, path)
					}
					return tc.writeErr
				}
				return writeFile(path, data, mode)
			}

			var res hostSetupResult
			code, exit := installHostKVMHaltPoll(env, tc.dry, &res)
			if code != tc.code || (exit != 0) != (tc.code != "") {
				t.Fatalf("KVM tuning: code=%q exit=%d steps=%+v", code, exit, res.Steps)
			}
			hostStep(t, res, "kvm_halt_poll", tc.status)
			if got := string(fs.files[env.kvmHaltPollPath]); got != tc.wantLive {
				t.Errorf("live halt_poll_ns = %q, want %q", got, tc.wantLive)
			}
			if tc.dry || tc.unsafeConfig {
				if _, exists := fs.files[env.kvmModprobePath]; exists {
					t.Fatal("unexpected modprobe config")
				}
				return
			}
			if got := string(fs.files[env.kvmModprobePath]); got != "options kvm halt_poll_ns=0\n" {
				t.Errorf("modprobe config = %q", got)
			}
			if m := fs.metas[env.kvmModprobePath]; !m.IsReg || m.UID != 0 || m.GID != 0 || m.Mode != 0644 {
				t.Errorf("unsafe modprobe config: %+v", m)
			}
		})
	}
}

func TestHostSetupDryRunNonRootExecutionIdempotencyAndSecurity(t *testing.T) {
	parent := t.TempDir()
	_ = os.Chmod(parent, 0700)
	initDir := filepath.Join(parent, "deploy")
	var out, diag bytes.Buffer
	if code := Run(context.Background(), []string{"init", "--dir", initDir}, bytes.NewReader(nil), &out, &diag); code != 0 {
		t.Fatalf("init failed: %s %s", out.String(), diag.String())
	}

	// 1. --dry-run works as non-root without mutating anything.
	nonRootEnv, nonRootFS := newFakeHostEnv(t, initDir, 1000)
	dryRes, code, exit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:            initDir,
		dryRun:         true,
		installSystemd: true,
		sudoersFile:    "/etc/sudoers.d/cellglen",
	}, nonRootEnv)
	if exit != 0 || code != "" || len(nonRootFS.cmds) != 0 || nonRootFS.metas[udevNetRulesPath].Exists {
		t.Fatalf("dry-run unexpected: exit=%d code=%s steps=%d cmds=%v", exit, code, len(dryRes.Steps), nonRootFS.cmds)
	}
	hostStep(t, dryRes, "helper_systemd_unit", "planned")
	hostStep(t, dryRes, "systemd_unit", "planned")
	hostStep(t, dryRes, "sysctl", "planned")
	hostStep(t, dryRes, "kvm_halt_poll", "planned")
	hostStep(t, dryRes, "host_boot_config", "planned")
	if step := hostStep(t, dryRes, "udev_net_rules", "planned"); !strings.Contains(step.Command, udevNetRulesPath) || !strings.Contains(step.Command, "udevadm control --reload-rules") {
		t.Fatalf("incomplete udev plan: %+v", step)
	}

	// 2. Without --dry-run, non-root is immediately refused with root_required exit 3.
	_, code, exit = executeHostSetup(context.Background(), hostSetupOptions{
		dir:         initDir,
		sudoersFile: "/etc/sudoers.d/cellglen",
	}, nonRootEnv)
	if exit != 3 || code != "root_required" {
		t.Fatalf("non-root host setup not refused: exit=%d code=%s", exit, code)
	}

	// 3. Full root execution validates sudoers NEVER includes cellglen or vmm-helper-admin!
	rootEnv, rootFS := newFakeHostEnv(t, initDir, 0)
	// Upgrading an existing deployment must not require rerunning init.
	unitSrc := filepath.Join(initDir, "config", "cellglen-local.service")
	m := rootFS.metas[unitSrc]
	rootFS.files[unitSrc] = bundledUnitFixture("local", 1, filepath.Join(initDir, "config", "sandboxd.json"), int(m.UID))
	m.Size = int64(len(rootFS.files[unitSrc]))
	rootFS.metas[unitSrc] = m
	rootFS.files["/etc/sudo.conf"] = []byte("# default ubuntu sudo.conf\n#Set probe_interfaces false\nPath askpass /usr/bin/ssh-askpass\n")
	rootFS.metas["/etc/sudo.conf"] = fileMeta{Exists: true, IsReg: true, Mode: 0644, UID: 0}
	res, code, exit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:            initDir,
		installSystemd: true,
		sudoersFile:    "/etc/sudoers.d/cellglen",
	}, rootEnv)
	if exit != 0 || code != "" || len(res.Steps) != len(dryRes.Steps) {
		t.Fatalf("root host setup failed: exit=%d code=%s res=%+v", exit, code, res)
	}
	hostStep(t, res, "kvm_halt_poll", "applied")
	sudoersContent := string(rootFS.files["/etc/sudoers.d/cellglen"])
	if !strings.Contains(sudoersContent, "NOPASSWD: NOSETENV: /usr/local/bin/vmm-helper, !/usr/local/bin/vmm-helper boot-prepare, !/usr/local/bin/vmm-helper boot-prepare *\n") || !strings.Contains(sudoersContent, "!fqdn, !syslog, !pam_session, !use_pty") {
		t.Fatalf("sudoers does not restrict the helper to non-boot preparation or lacks !fqdn/!use_pty: %q", sudoersContent)
	}
	sudoConfContent := string(rootFS.files["/etc/sudo.conf"])
	if !sudoConfDisablesProbeInterfaces([]byte(sudoConfContent)) || !strings.Contains(sudoConfContent, "Path askpass /usr/bin/ssh-askpass") {
		t.Fatalf("sudo.conf missing probe_interfaces=false or dropped existing lines: %q", sudoConfContent)
	}
	if rootFS.metas["/etc/sudo.conf"].Mode != 0644 {
		t.Fatalf("sudo.conf mode wrong: %04o", rootFS.metas["/etc/sudo.conf"].Mode)
	}
	for _, line := range strings.Split(sudoersContent, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(line, "NOPASSWD:") && !strings.HasPrefix(strings.TrimSpace(line), "# Managed") {
			if strings.Contains(line, "vmm-helper-admin") || strings.Contains(line, "/cellglen") {
				t.Fatalf("sudoers rule dangerously grants non-helper binary: %q", line)
			}
		}
	}
	if rootFS.metas["/etc/sudoers.d/cellglen"].Mode != 0440 {
		t.Fatalf("sudoers mode wrong: %04o", rootFS.metas["/etc/sudoers.d/cellglen"].Mode)
	}
	if strings.TrimSpace(string(rootFS.files["/sys/fs/cgroup/cellglen-workload/cpu.max"])) != "800000 100000" {
		t.Fatalf("cpu.max wrong: %q", string(rootFS.files["/sys/fs/cgroup/cellglen-workload/cpu.max"]))
	}
	if m := rootFS.metas[hostboot.ConfigPath]; !m.IsReg || m.UID != 0 || m.GID != 0 || m.Mode != 0644 {
		t.Fatalf("unsafe host boot config: %+v", m)
	}
	const workload = "/sys/fs/cgroup/cellglen-workload"
	page := uint64(os.Getpagesize())
	const wantMax = uint64(7 << 30)
	wantHigh := (wantMax * 95 / 100) / page * page
	wantBoot := fmt.Sprintf("{\"version\":1,\"parentQuotaUS\":800000,\"periodUS\":100000,\"parentMemoryMaxBytes\":%d,\"parentMemoryHighBytes\":%d}\n", wantMax, wantHigh)
	if got := string(rootFS.files[hostboot.ConfigPath]); got != wantBoot ||
		string(rootFS.files[workload+"/memory.max"]) != fmt.Sprintln(wantMax) ||
		string(rootFS.files[workload+"/memory.high"]) != fmt.Sprintln(wantHigh) {
		t.Fatalf("expected reboot limits to match live limits; boot %q, live max=%q/high=%q", got, rootFS.files[workload+"/memory.max"], rootFS.files[workload+"/memory.high"])
	}
	if !bytes.Equal(rootFS.files["/etc/cellglen/vmm-helper.json"], rootFS.files[filepath.Join(initDir, "config", "vmm-helper.json")]) {
		t.Fatal("vmm-helper.json not published identically")
	}
	if rootFS.metas["/etc/systemd/system/cellglen-local.service"].Mode != 0644 {
		t.Fatalf("systemd unit mode wrong: %04o", rootFS.metas["/etc/systemd/system/cellglen-local.service"].Mode)
	}
	helperUnitPath := "/etc/systemd/system/cellglen-vmm-helper.service"
	if m := rootFS.metas[helperUnitPath]; !m.Exists || !m.IsReg || m.UID != 0 || m.Mode != 0644 {
		t.Fatalf("cellglen-vmm-helper.service meta wrong: %+v", m)
	}
	helperUnitStr := string(rootFS.files[helperUnitPath])
	if strings.Contains(helperUnitStr, "StartLimitBurst=") {
		t.Fatalf("helper still has a finite start budget:\n%s", helperUnitStr)
	}
	for _, want := range []string{
		"Description=CellGlen privileged VMM helper daemon\n",
		"After=local-fs.target\n",
		"StartLimitIntervalSec=0\n",
		"CollectMode=inactive\n",
		"Type=exec\n",
		"User=root\n",
		"UMask=0077\n",
		"RuntimeDirectory=cellglen\n",
		"RuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\n",
		"LimitCORE=0\n",
		"LimitNOFILE=1048576\n",
		"TasksMax=infinity\n",
		"NoNewPrivileges=no\n",
		"CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SYS_ADMIN CAP_NET_ADMIN CAP_SYS_RESOURCE CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_KILL CAP_AUDIT_WRITE\n",
		`ExecStartPre=:"/usr/local/bin/vmm-helper" "boot-prepare" "--policy" "/etc/cellglen/vmm-helper.json"` + "\n",
		`ExecStart=:"/usr/local/bin/vmm-helper" "daemon" "--socket" "/run/cellglen/vmm-helper.sock"` + "\n",
		"ExecReload=/bin/kill -HUP $MAINPID\n",
		"Restart=always\n",
		"RestartSec=2s\n",
		"TimeoutStopSec=15s\n",
		"KillSignal=SIGTERM\n",
		"SendSIGKILL=yes\n",
		"KillMode=process\n",
		"OOMPolicy=continue\n",
		"OOMScoreAdjust=-900\n",
		"StandardOutput=journal\n",
		"StandardError=journal\n",
		"SyslogIdentifier=cellglen-vmm-helper\n",
		"WantedBy=multi-user.target\n",
	} {
		if !strings.Contains(helperUnitStr, want) {
			t.Fatalf("cellglen-vmm-helper.service missing %q:\n%s", want, helperUnitStr)
		}
	}
	localUnitStr := string(rootFS.files["/etc/systemd/system/cellglen-local.service"])
	for _, want := range []string{
		"OOMScoreAdjust=-900\n",
		"StartLimitIntervalSec=0\n",
		"Restart=always\nRestartSec=5s\n",
		"Wants=network-online.target cellglen-vmm-helper.service\n",
		"After=network-online.target cellglen-vmm-helper.service\n",
		`ExecStartPre=:"/usr/local/bin/cellglen" "host" "boot-verify" "-config" ` + quoteSystemdArg(filepath.Join(initDir, "config", "sandboxd.json")) + "\n",
	} {
		if !strings.Contains(localUnitStr, want) {
			t.Fatalf("cellglen-local.service missing %q:\n%s", want, localUnitStr)
		}
	}
	reloadCount := 0
	for _, cmd := range rootFS.cmds {
		if cmd == "systemctl daemon-reload" {
			reloadCount++
		}
	}
	if reloadCount != 1 {
		t.Fatalf("expected exactly 1 systemctl daemon-reload on initial install, got %d (%v)", reloadCount, rootFS.cmds)
	}

	// 4. Re-running host setup is idempotent: all steps skipped, zero commands executed.
	rootFS.cmds = nil
	res2, code, exit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:            initDir,
		installSystemd: true,
		sudoersFile:    "/etc/sudoers.d/cellglen",
	}, rootEnv)
	if exit != 0 || code != "" || len(res2.Steps) != len(res.Steps) {
		t.Fatalf("idempotent re-run failed: exit=%d code=%s res=%+v", exit, code, res2)
	}
	if len(rootFS.cmds) != 0 {
		t.Fatalf("idempotent re-run unexpectedly ran commands: %v", rootFS.cmds)
	}
	for _, s := range res2.Steps {
		if s.Status != "skipped" {
			t.Fatalf("idempotent re-run expected all steps skipped, got %+v", s)
		}
	}

	// 4-helper-drift. Modifying ONLY cellglen-vmm-helper.service triggers rewrite + single daemon-reload while skipping role unit.
	rootFS.files[helperUnitPath] = []byte("# stale unit\n")
	rootFS.cmds = nil
	resDrift, code, exit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:            initDir,
		installSystemd: true,
		sudoersFile:    "/etc/sudoers.d/cellglen",
	}, rootEnv)
	if exit != 0 || code != "" || len(resDrift.Steps) != len(res.Steps) {
		t.Fatalf("helper unit drift re-run failed: exit=%d code=%s res=%+v", exit, code, resDrift)
	}
	hostStep(t, resDrift, "helper_systemd_unit", "applied")
	hostStep(t, resDrift, "systemd_unit", "skipped")
	hostStep(t, resDrift, "udev_net_rules", "skipped")
	if len(rootFS.cmds) != 1 || rootFS.cmds[0] != "systemctl daemon-reload" {
		t.Fatalf("expected single systemctl daemon-reload on helper unit drift, got %v", rootFS.cmds)
	}

	// 4a. Symlinked /etc/sudo.conf is refused cleanly and explicit 'Set probe_interfaces true' is rewritten to false.
	symConfEnv, symConfFS := newFakeHostEnv(t, initDir, 0)
	symConfFS.metas["/etc/sudo.conf"] = fileMeta{Exists: true, IsLink: true, Mode: 0777}
	if _, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:         initDir,
		sudoersFile: "/etc/sudoers.d/cellglen",
	}, symConfEnv); gotExit != 1 || gotCode != "sudo_conf_write_failed" {
		t.Fatalf("symlink /etc/sudo.conf was not refused: exit=%d code=%s", gotExit, gotCode)
	}
	rewriteConfEnv, rewriteConfFS := newFakeHostEnv(t, initDir, 0)
	rewriteConfFS.files["/etc/sudo.conf"] = []byte("  Set probe_interfaces true # keep-comment\r\nPath askpass /bin/true")
	rewriteConfFS.metas["/etc/sudo.conf"] = fileMeta{Exists: true, IsReg: true, Mode: 0644, UID: 0}
	if _, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:         initDir,
		sudoersFile: "/etc/sudoers.d/cellglen",
	}, rewriteConfEnv); gotExit != 0 || gotCode != "" {
		t.Fatalf("rewrite /etc/sudo.conf failed: exit=%d code=%s", gotExit, gotCode)
	}
	if got := string(rewriteConfFS.files["/etc/sudo.conf"]); !sudoConfDisablesProbeInterfaces([]byte(got)) || strings.Contains(got, "probe_interfaces true") || !strings.Contains(got, "  Set probe_interfaces false # keep-comment\r\n") || !strings.HasSuffix(got, "Path askpass /bin/true\r\n") {
		t.Fatalf("unexpected rewritten /etc/sudo.conf: %q", got)
	}
	// Missing /etc/sudo.conf is created cleanly when sudoers is enabled.
	createConfEnv, createConfFS := newFakeHostEnv(t, initDir, 0)
	if _, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:         initDir,
		sudoersFile: "/etc/sudoers.d/cellglen",
	}, createConfEnv); gotExit != 0 || gotCode != "" {
		t.Fatalf("missing /etc/sudo.conf creation failed: exit=%d code=%s", gotExit, gotCode)
	}
	if got := string(createConfFS.files["/etc/sudo.conf"]); !sudoConfDisablesProbeInterfaces([]byte(got)) || createConfFS.metas["/etc/sudo.conf"].Mode != 0644 {
		t.Fatalf("missing /etc/sudo.conf not created properly: mode=%04o content=%q", createConfFS.metas["/etc/sudo.conf"].Mode, got)
	}
	// A failure on /etc is caught by policy preflight, before sysctl writes.
	// Errors specific to the other protected targets still abort their steps.
	for errPath, wantCode := range map[string]string{
		"/etc": "helper_policy_failed", "/etc/sysctl.d": "sysctl_install_failed", "/etc/sudo.conf": "sudo_conf_write_failed",
	} {
		errConfEnv, _ := newFakeHostEnv(t, initDir, 0)
		origLstat := errConfEnv.lstat
		errConfEnv.lstat = func(p string) (fileMeta, error) {
			if p == errPath {
				return fileMeta{}, os.ErrPermission
			}
			return origLstat(p)
		}
		if _, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{
			dir:         initDir,
			sudoersFile: "/etc/sudoers.d/cellglen",
		}, errConfEnv); gotExit != 1 || gotCode != wantCode {
			t.Fatalf("lstat error on %s was not propagated: exit=%d code=%s", errPath, gotExit, gotCode)
		}
	}
	// --skip-sudoers skips both sudoers and sudo_conf without creating /etc/sudo.conf.
	skipEnv, skipFS := newFakeHostEnv(t, initDir, 0)
	skipRes, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:         initDir,
		skipSudoers: true,
	}, skipEnv)
	if gotExit != 0 || gotCode != "" {
		t.Fatalf("--skip-sudoers failed: exit=%d code=%s", gotExit, gotCode)
	}
	if _, exists := skipFS.files["/etc/sudo.conf"]; exists {
		t.Fatalf("--skip-sudoers unexpectedly wrote /etc/sudo.conf")
	}
	foundSkippedSudoConf := false
	for _, s := range skipRes.Steps {
		if s.Step == "sudo_conf" && s.Status == "skipped" {
			foundSkippedSudoConf = true
		}
	}
	if !foundSkippedSudoConf {
		t.Fatalf("--skip-sudoers missing skipped sudo_conf step: %+v", skipRes.Steps)
	}

	// 4c. --replace on a fresh host with absent /etc/cellglen/vmm-helper.json STILL passes --initial!
	freshReplaceEnv, freshReplaceFS := newFakeHostEnv(t, initDir, 0)
	if _, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:         initDir,
		sudoersFile: "/etc/sudoers.d/cellglen",
		replace:     true,
	}, freshReplaceEnv); gotExit != 0 || gotCode != "" {
		t.Fatalf("--replace on absent policy failed: exit=%d code=%s", gotExit, gotCode)
	}
	sawInitial := false
	for _, cmd := range freshReplaceFS.cmds {
		if cmd == "policy-replace --initial" {
			sawInitial = true
		}
	}
	if !sawInitial {
		t.Fatalf("--replace on absent policy did not pass --initial: %v", freshReplaceFS.cmds)
	}

	// 4d. Symlink at /etc/cellglen/vmm-helper.json is refused cleanly!
	symPolicyEnv, symPolicyFS := newFakeHostEnv(t, initDir, 0)
	symPolicyFS.metas["/etc/cellglen/vmm-helper.json"] = fileMeta{Exists: true, IsLink: true, Mode: 0777}
	if _, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:         initDir,
		sudoersFile: "/etc/sudoers.d/cellglen",
		replace:     true,
	}, symPolicyEnv); gotExit != 1 || gotCode != "helper_policy_failed" {
		t.Fatalf("symlink policy target was not refused: exit=%d code=%s", gotExit, gotCode)
	}

	// 4e. Symlinked sudoersDir and unitDir are refused cleanly!
	symSudoDirEnv, symSudoDirFS := newFakeHostEnv(t, initDir, 0)
	symSudoDirFS.metas["/etc/sudoers.d"] = fileMeta{Exists: true, IsLink: true, Mode: 0777}
	if _, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:         initDir,
		sudoersFile: "/etc/sudoers.d/cellglen",
	}, symSudoDirEnv); gotExit != 1 || gotCode != "sudoers_write_failed" {
		t.Fatalf("symlink sudoersDir was not refused: exit=%d code=%s", gotExit, gotCode)
	}
	symUnitDirEnv, symUnitDirFS := newFakeHostEnv(t, initDir, 0)
	symUnitDirFS.metas["/etc/systemd/system"] = fileMeta{Exists: true, IsLink: true, Mode: 0777}
	if _, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:            initDir,
		installSystemd: true,
		sudoersFile:    "/etc/sudoers.d/cellglen",
	}, symUnitDirEnv); gotExit != 1 || gotCode != "systemd_install_failed" {
		t.Fatalf("symlink unitDir was not refused: exit=%d code=%s", gotExit, gotCode)
	}

	// 4f. worker.helper pointing at anything other than vmm-helper (cellglen, vmm-helper-admin, /bin/sh) is hard-refused!
	sbPath := filepath.Join(initDir, "config", "sandboxd.json")
	for _, badHelper := range []string{"/usr/local/bin/cellglen", "/usr/local/bin/vmm-helper-admin", "/bin/sh"} {
		adminHelperEnv, adminHelperFS := newFakeHostEnv(t, initDir, 0)
		adminHelperFS.files[sbPath] = bytes.ReplaceAll(adminHelperFS.files[sbPath], []byte(`"/usr/local/bin/vmm-helper"`), []byte(`"`+badHelper+`"`))
		if _, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{dir: initDir, dryRun: true, sudoersFile: "/etc/sudoers.d/cellglen"}, adminHelperEnv); gotExit != 2 || gotCode != "unsafe_helper_path" {
			t.Fatalf("%s as worker.helper was not refused: exit=%d code=%s", badHelper, gotExit, gotCode)
		}
	}

	// 4g. Symlinked stateDir is refused before mount/chown.
	symEnv, symFS := newFakeHostEnv(t, initDir, 0)
	symFS.metas["/var/lib/cellglen-vmm"] = fileMeta{Exists: true, IsLink: true, Mode: 0777}
	if _, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{dir: initDir, sudoersFile: "/etc/sudoers.d/cellglen"}, symEnv); gotExit != 1 || gotCode != "state_dir_setup_failed" {
		t.Fatalf("symlinked stateDir was not refused: exit=%d code=%s", gotExit, gotCode)
	}

	// 4h. Non-root-owned or group-writable vmm-helper binary is hard-refused before writing sudoers!
	for _, tc := range []struct {
		name    string
		breakFn func(*fakeHostFS)
	}{
		{"non-root-helper", func(f *fakeHostFS) {
			m := f.metas["/usr/local/bin/vmm-helper"]
			m.UID = 1000
			f.metas["/usr/local/bin/vmm-helper"] = m
		}},
		{"group-writable-helper", func(f *fakeHostFS) {
			m := f.metas["/usr/local/bin/vmm-helper"]
			m.Mode = 0775
			f.metas["/usr/local/bin/vmm-helper"] = m
		}},
		{"world-writable-parent", func(f *fakeHostFS) {
			m := f.metas["/usr/local/bin"]
			m.Mode = 0777
			f.metas["/usr/local/bin"] = m
		}},
	} {
		badBinEnv, badBinFS := newFakeHostEnv(t, initDir, 0)
		tc.breakFn(badBinFS)
		if _, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{dir: initDir, sudoersFile: "/etc/sudoers.d/cellglen"}, badBinEnv); gotExit != 2 || gotCode != "unsafe_helper_binary" {
			t.Fatalf("%s: expected unsafe_helper_binary exit 2, got exit=%d code=%s", tc.name, gotExit, gotCode)
		}
		if _, written := badBinFS.files["/etc/sudoers.d/cellglen"]; written {
			t.Fatalf("%s: sudoers file was written despite untrusted helper binary", tc.name)
		}

		// Even with --skip-sudoers, --install-systemd MUST refuse untrusted vmm-helper before writing cellglen-vmm-helper.service!
		skipBadEnv, skipBadFS := newFakeHostEnv(t, initDir, 0)
		tc.breakFn(skipBadFS)
		if _, gotCode, gotExit := executeHostSetup(context.Background(), hostSetupOptions{
			dir:            initDir,
			skipSudoers:    true,
			installSystemd: true,
		}, skipBadEnv); gotExit != 2 || gotCode != "unsafe_helper_binary" {
			t.Fatalf("%s (--skip-sudoers --install-systemd): expected unsafe_helper_binary exit 2, got exit=%d code=%s", tc.name, gotExit, gotCode)
		}
		if _, written := skipBadFS.files["/etc/systemd/system/cellglen-vmm-helper.service"]; written {
			t.Fatalf("%s: cellglen-vmm-helper.service was written despite untrusted helper binary", tc.name)
		}
		if _, written := skipBadFS.files["/etc/systemd/system/cellglen-local.service"]; written {
			t.Fatalf("%s: cellglen-local.service was written despite untrusted helper binary", tc.name)
		}
	}

	// 5. visudo -cf rejection deletes temp file and NEVER writes target sudoers!
	failEnv, failFS := newFakeHostEnv(t, initDir, 0)
	failFS.visudoFail = true
	_, code, exit = executeHostSetup(context.Background(), hostSetupOptions{
		dir:         initDir,
		sudoersFile: "/etc/sudoers.d/cellglen",
	}, failEnv)
	if exit != 1 || code != "sudoers_validation_failed" {
		t.Fatalf("visudo failure did not abort: exit=%d code=%s", exit, code)
	}
	if _, exists := failFS.files["/etc/sudoers.d/cellglen"]; exists {
		t.Fatal("visudo-rejected sudoers file was installed")
	}

	// 6. Existing DIFFERENT /etc/cellglen/vmm-helper.json requires --replace!
	rootFS.files["/etc/cellglen/vmm-helper.json"] = []byte(`{"different":true}`)
	_, code, exit = executeHostSetup(context.Background(), hostSetupOptions{
		dir:         initDir,
		sudoersFile: "/etc/sudoers.d/cellglen",
	}, rootEnv)
	if exit != 2 || code != "helper_policy_exists_differs" {
		t.Fatalf("existing differing policy should refuse without --replace: exit=%d code=%s", exit, code)
	}
	rootFS.cmds = nil
	_, code, exit = executeHostSetup(context.Background(), hostSetupOptions{
		dir:         initDir,
		sudoersFile: "/etc/sudoers.d/cellglen",
		replace:     true,
	}, rootEnv)
	if exit != 0 || code != "" || len(rootFS.cmds) != 1 || rootFS.cmds[0] != "policy-replace" {
		t.Fatalf("--replace failed: exit=%d code=%s cmds=%v", exit, code, rootFS.cmds)
	}

	// 7. host policy-apply rejects non-root apply and publishes in-process as root.
	policyFile := filepath.Join(initDir, "config", "vmm-helper.json")
	_, code, exit = executeHostPolicyApply(context.Background(), hostPolicyApplyOptions{
		file: policyFile,
	}, nonRootEnv)
	if exit != 3 || code != "root_required" {
		t.Fatalf("non-root policy-apply not refused: exit=%d code=%s", exit, code)
	}
	rootFS.cmds = nil
	applyRes, code, exit := executeHostPolicyApply(context.Background(), hostPolicyApplyOptions{
		file:    policyFile,
		initial: true,
	}, rootEnv)
	if exit != 0 || code != "" || applyRes.Action != "applied" || len(rootFS.cmds) != 1 || rootFS.cmds[0] != "policy-replace --initial" {
		t.Fatalf("root policy-apply failed: exit=%d code=%s cmds=%v", exit, code, rootFS.cmds)
	}

	// Symlinked policyDir in host policy-apply is refused BEFORE chown/chmod/replacePolicy!
	symPolicyDirEnv, symPolicyDirFS := newFakeHostEnv(t, initDir, 0)
	symPolicyDirFS.metas["/etc/cellglen"] = fileMeta{Exists: true, IsLink: true, Mode: 0777, UID: 1000}
	mutated := false
	origChown := symPolicyDirEnv.chown
	symPolicyDirEnv.chown = func(p string, uid, gid int) error {
		mutated = true
		return origChown(p, uid, gid)
	}
	origChmod := symPolicyDirEnv.chmod
	symPolicyDirEnv.chmod = func(p string, mode os.FileMode) error {
		mutated = true
		return origChmod(p, mode)
	}
	if _, gotCode, gotExit := executeHostPolicyApply(context.Background(), hostPolicyApplyOptions{
		file:    policyFile,
		initial: true,
	}, symPolicyDirEnv); gotExit != 1 || gotCode != "helper_policy_failed" || mutated || len(symPolicyDirFS.cmds) != 0 {
		t.Fatalf("symlink policyDir in policy-apply was not safely refused: exit=%d code=%s mutated=%v cmds=%v", gotExit, gotCode, mutated, symPolicyDirFS.cmds)
	}

	// Bad jail JSON rejected locally even in --dry-run!
	badPolicy := filepath.Join(initDir, "config", "bad-helper.json")
	nonRootFS.files[badPolicy] = []byte(`{"uidBase":1}`)
	nonRootFS.metas[badPolicy] = fileMeta{Exists: true, IsReg: true, Mode: 0600, Size: 13}
	_, code, exit = executeHostPolicyApply(context.Background(), hostPolicyApplyOptions{
		file:   badPolicy,
		dryRun: true,
	}, nonRootEnv)
	if exit != 2 || code != "invalid_helper_config" {
		t.Fatalf("invalid helper JSON not rejected: exit=%d code=%s", exit, code)
	}

	// 8. Underlying helperpolicy.Replace errors are surfaced in BOTH host setup --replace and host policy-apply!
	const legacyErr = "current policy invalid; drained bootstrap requires --initial"
	replaceErrEnv, replaceErrFS := newFakeHostEnv(t, initDir, 0)
	replaceErrFS.files["/etc/cellglen/vmm-helper.json"] = []byte(`{"legacy":true}`)
	replaceErrFS.metas["/etc/cellglen/vmm-helper.json"] = fileMeta{Exists: true, IsReg: true, UID: 0, Mode: 0644, Size: 15}
	replaceErrFS.assessmentErr = errors.New(legacyErr)
	replaceErrFS.publicationErr = errors.New(legacyErr)
	setupRes, code, exit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:         initDir,
		sudoersFile: "/etc/sudoers.d/cellglen",
		replace:     true,
	}, replaceErrEnv)
	if exit != 1 || code != "helper_policy_failed" {
		t.Fatalf("expected helper_policy_failed on replacePolicy error, got exit=%d code=%s", exit, code)
	}
	lastStep := setupRes.Steps[len(setupRes.Steps)-1]
	if lastStep.Step != "helper_policy" || !strings.Contains(lastStep.Detail, legacyErr) {
		t.Fatalf("host setup hid replacePolicy error detail: %+v", lastStep)
	}
	applyErrRes, code, exit := executeHostPolicyApply(context.Background(), hostPolicyApplyOptions{
		file: policyFile,
	}, replaceErrEnv)
	if exit != 1 || code != "helper_policy_failed" || !strings.Contains(applyErrRes.Detail, legacyErr) {
		t.Fatalf("host policy-apply hid replacePolicy error detail: exit=%d code=%s res=%+v", exit, code, applyErrRes)
	}
}

func TestHostPolicyApplyDryRunReportsTransition(t *testing.T) {
	root := t.TempDir()
	env := defaultHostEnv()
	env.jailConfigPath = filepath.Join(root, "etc", "vmm-helper.json")
	env.replacePolicy = func(string, io.Reader, bool) error {
		t.Fatal("dry-run tried to publish the policy")
		return nil
	}
	file := filepath.Join(root, "candidate.json")
	proposedState := filepath.Join(root, "state")
	candidate := func(slots int) []byte {
		return fmt.Appendf(nil, `{"uidBase":2000000,"slots":%d,"nodeUID":1000,"home":"/srv/cellglen/home","firecracker":"/opt/cellglen/firecracker","kernel":"/opt/cellglen/vmlinux","cgroupRoot":"/sys/fs/cgroup/cellglen-workload","stateDir":%q,"maxCaptureMiB":1024,"controlAddresses":["127.0.0.1"]}`, slots, proposedState)
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(file, tier, reason, code string, wantExit int, extra ...string) {
		t.Helper()
		for _, mode := range []string{"table", "json"} {
			var out, diag bytes.Buffer
			args := append([]string{"policy-apply", "--dry-run", "--file", file}, extra...)
			exit := runHostWithEnv(context.Background(), args, mode, &out, &diag, env)
			if exit != wantExit {
				t.Fatalf("%s exit=%d, want %d: %s %s", mode, exit, wantExit, out.String(), diag.String())
			}
			if mode == "table" {
				if !strings.Contains(out.String(), tier+" — ") || !strings.Contains(out.String(), reason) || !strings.Contains(diag.String(), code) {
					t.Fatalf("table lost tier %q, reason %q or code %q: %s %s", tier, reason, code, out.String(), diag.String())
				}
				continue
			}
			var result struct {
				Data  hostPolicyApplyResult `json:"data"`
				Error *safeError            `json:"error"`
			}
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Data.Action != tier || !strings.Contains(result.Data.Detail, reason) ||
				(code != "" && (result.Error == nil || result.Error.Code != code)) || (code == "" && result.Error != nil) {
				t.Fatalf("JSON lost tier %q, reason %q or code %q: %s", tier, reason, code, out.String())
			}
		}
	}

	check(file, "rejected", "no such file or directory", "invalid_helper_config", 2)
	write(file, []byte(`{"uidBase":1}`))
	check(file, "rejected", "nonempty control inventory required", "invalid_helper_config", 2)
	write(file, candidate(16))
	check(file, "rejected", "current policy missing", "helper_policy_failed", 1)
	check(file, "drain-required", "--initial requires drained helper state", "", 0, "--initial")
	if _, err := os.Lstat(filepath.Dir(env.jailConfigPath)); !os.IsNotExist(err) {
		t.Fatalf("bootstrap preview created policy directory: %v", err)
	}

	if os.Getuid() == 0 && os.Geteuid() == 0 {
		if err := os.Mkdir(filepath.Dir(env.jailConfigPath), 0755); err != nil {
			t.Fatal(err)
		}
		current := candidate(16)
		write(env.jailConfigPath, current)
		slots := filepath.Join(proposedState, "slots")
		if err := os.MkdirAll(slots, 0700); err != nil {
			t.Fatal(err)
		}
		record := filepath.Join(slots, "3.json")
		write(record, []byte("{}"))

		write(file, candidate(17))
		check(file, "live", "preserves helper slot authority", "", 0)
		write(file, candidate(15))
		check(file, "drain-required", "helper slot limit decreases: proposed helper state: policy replacement requires no helper slot records", "helper_policy_failed", 1)

		observed, err := os.ReadFile(env.jailConfigPath)
		if err != nil || !bytes.Equal(observed, current) {
			t.Fatalf("dry-run changed installed policy: %s %v", observed, err)
		}
		for _, suffix := range []string{".lock", ".previous"} {
			if _, err := os.Lstat(env.jailConfigPath + suffix); !os.IsNotExist(err) {
				t.Fatalf("dry-run wrote %s: %v", suffix, err)
			}
		}
	}
}

func TestAdministratorRequiresRealAndEffectiveRoot(t *testing.T) {
	for _, ids := range [][2]int{{1004, 1004}, {0, 1004}, {1004, 0}} {
		if err := requireAdministratorRoot(ids[0], ids[1]); err == nil {
			t.Fatalf("accepted non-root credentials %v", ids)
		}
	}
	t.Setenv("SUDO_UID", "1004")
	if err := requireAdministratorRoot(0, 0); err != nil {
		t.Fatalf("administrator authority depends on sudo environment: %v", err)
	}
}

func TestAdministratorRefusesNonRootPolicyReplace(t *testing.T) {
	if os.Getuid() == 0 && os.Geteuid() == 0 {
		t.Skip("non-root entrypoint test")
	}
	env := defaultHostEnv()
	if err := env.replacePolicy("/etc/cellglen/vmm-helper.json", strings.NewReader("{}"), true); err == nil || !strings.Contains(err.Error(), "real UID and effective UID 0") {
		t.Fatalf("non-root administration accepted: %v", err)
	}
}

// Pad with JSON whitespace so only the file size changes.
func (fs *fakeHostFS) padConfig(path string, size int) {
	data := fs.files[path]
	padded := bytes.Repeat([]byte(" "), size)
	copy(padded, data)
	fs.files[path] = padded
	meta := fs.metas[path]
	meta.Size = int64(size)
	fs.metas[path] = meta
}

func TestMultiRoleHostSetupAndDoctor(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	ctrlDir := filepath.Join(root, "controller")
	pgDir := filepath.Join(root, "pg-private")
	if err := os.Mkdir(pgDir, 0700); err != nil {
		t.Fatal(err)
	}
	pgDSN := filepath.Join(pgDir, "pg.dsn")
	if err := os.WriteFile(pgDSN, []byte("postgres://cellglen@127.0.0.1:5432/cellglen?sslmode=disable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	if exit := runCluster(context.Background(), []string{"init", "--dir", ctrlDir, "--advertise", "127.0.0.1:8443", "--postgres-dsn-file", pgDSN}, "json", &out, &diag); exit != 0 {
		t.Fatalf("cluster init failed: %s", out.String())
	}
	nodeBundle := filepath.Join(root, "w1.tar.gz")
	out.Reset()
	if exit := runCluster(context.Background(), []string{"node-bundle", "--cluster-dir", ctrlDir, "--node-id", "w1", "--advertise", "127.0.0.1:9443", "--out", nodeBundle, "--memory-pool-mb", "122880"}, "json", &out, &diag); exit != 0 {
		t.Fatalf("node-bundle failed: %s", out.String())
	}
	gwBundle := filepath.Join(root, "gw.tar.gz")
	out.Reset()
	// Exercise the static directory's pending-incarnation warning explicitly.
	if exit := runCluster(context.Background(), []string{"gateway-bundle", "--cluster-dir", ctrlDir, "--advertise", "127.0.0.1:8444", "--node-incarnation", "w1=pending-w1", "--out", gwBundle}, "json", &out, &diag); exit != 0 {
		t.Fatalf("gateway-bundle failed: %s", out.String())
	}
	nodeDir := filepath.Join(root, "worker-1")
	gwDir := filepath.Join(root, "gateway")
	out.Reset()
	if exit := runCluster(context.Background(), []string{"join", "--bundle", nodeBundle, "--dir", nodeDir}, "json", &out, &diag); exit != 0 {
		t.Fatalf("join node failed: %s", out.String())
	}
	out.Reset()
	if exit := runCluster(context.Background(), []string{"join", "--bundle", gwBundle, "--dir", gwDir}, "json", &out, &diag); exit != 0 {
		t.Fatalf("join gateway failed: %s", out.String())
	}

	// Helper to load real files from a directory into a fakeHostEnv.
	loadRoleFakeHost := func(dir string, rels []string, uid int) (hostEnv, *fakeHostFS) {
		t.Helper()
		dummyInit := filepath.Join(root, "dummy-init-"+filepath.Base(dir))
		if _, err := os.Stat(dummyInit); os.IsNotExist(err) {
			var o, d bytes.Buffer
			if code := Run(context.Background(), []string{"init", "--dir", dummyInit}, bytes.NewReader(nil), &o, &d); code != 0 {
				t.Fatalf("dummy init failed: %s %s", o.String(), d.String())
			}
		}
		env, fs := newFakeHostEnv(t, dummyInit, uid)
		loadHostInputs(t, fs, dir, rels)
		return env, fs
	}

	// 1. The node-agent needs all KVM steps, including udev and both services.
	nodeHostEnv, nodeFS := loadRoleFakeHost(nodeDir, []string{"config/node-agent.json", "config/vmm-helper.json", "config/cellglen-node-agent.service"}, 0)
	nodeFS.files["/proc/meminfo"] = []byte("MemTotal: 134217728 kB\nSwapTotal: 4194304 kB\n")
	nodeFS.padConfig(filepath.Join(nodeDir, "config", "node-agent.json"), 1536<<10)
	nodeRes, code, exit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:            nodeDir,
		installSystemd: true,
		sudoersFile:    "/etc/sudoers.d/cellglen",
	}, nodeHostEnv)
	if exit != 0 || code != "" || nodeRes.Role != "node-agent" || !nodeFS.metas[udevNetRulesPath].Exists {
		t.Fatalf("node-agent host setup failed: exit=%d code=%s res=%+v", exit, code, nodeRes)
	}
	hostStep(t, nodeRes, "kvm_halt_poll", "applied")
	if !nodeFS.metas["/etc/systemd/system/cellglen-vmm-helper.service"].Exists {
		t.Fatal("cellglen-vmm-helper.service not installed on node-agent")
	}
	if !nodeFS.metas["/etc/systemd/system/cellglen-node-agent.service"].Exists {
		t.Fatal("cellglen-node-agent.service not installed")
	}
	var nodeBootCfg hostboot.Config
	if err := json.Unmarshal(nodeFS.files[hostboot.ConfigPath], &nodeBootCfg); err != nil ||
		nodeBootCfg.ParentMemoryMaxBytes != 125<<30 || nodeBootCfg.ParentMemoryHighBytes != 120<<30 {
		t.Fatalf("node pool should raise the automatic high threshold: %+v (%v)", nodeBootCfg, err)
	}
	nodeUnitStr := string(nodeFS.files["/etc/systemd/system/cellglen-node-agent.service"])
	for _, want := range []string{
		"OOMScoreAdjust=-900\n",
		"StartLimitIntervalSec=0\n",
		"Restart=always\nRestartSec=5s\n",
		"Wants=network-online.target cellglen-vmm-helper.service\n",
		"After=network-online.target cellglen-vmm-helper.service\n",
		` "host" "boot-verify" "-config" ` + quoteSystemdArg(filepath.Join(nodeDir, "config", "node-agent.json")) + "\n",
	} {
		if !strings.Contains(nodeUnitStr, want) {
			t.Fatalf("cellglen-node-agent.service missing %q:\n%s", want, nodeUnitStr)
		}
	}

	// 2. host setup on controller dir skips KVM steps and installs ONLY cellglen-controller.service!
	ctrlHostEnv, ctrlFS := loadRoleFakeHost(ctrlDir, []string{"config/controller.json", "config/cellglen-controller.service"}, 0)
	ctrlFS.files[ctrlHostEnv.kvmHaltPollPath] = []byte("200000\n")
	ctrlRes, code, exit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:            ctrlDir,
		installSystemd: true,
		sudoersFile:    "/etc/sudoers.d/cellglen",
	}, ctrlHostEnv)
	if exit != 0 || code != "" || ctrlRes.Role != "controller" || len(ctrlRes.Steps) != 1 || ctrlRes.Steps[0].Step != "systemd_unit" || ctrlRes.Steps[0].Status != "applied" {
		t.Fatalf("controller host setup failed: exit=%d code=%s res=%+v", exit, code, ctrlRes)
	}
	if ctrlFS.metas[udevNetRulesPath].Exists || !ctrlFS.metas["/etc/systemd/system/cellglen-controller.service"].Exists || ctrlFS.metas["/etc/sudoers.d/cellglen"].Exists || ctrlFS.metas["/etc/systemd/system/cellglen-vmm-helper.service"].Exists {
		t.Fatal("controller host setup should install controller unit and skip sudoers/KVM/helper-daemon unit")
	}
	if string(ctrlFS.files[ctrlHostEnv.kvmHaltPollPath]) != "200000\n" || ctrlFS.metas[ctrlHostEnv.kvmModprobePath].Exists {
		t.Fatal("controller host setup must not tune KVM halt polling")
	}
	if strings.Contains(string(ctrlFS.files["/etc/systemd/system/cellglen-controller.service"]), "cellglen-vmm-helper.service") {
		t.Fatal("controller unit must not depend on cellglen-vmm-helper.service")
	}

	// 3. host setup on data-gateway dir skips KVM steps and installs ONLY cellglen-data-gateway.service!
	gwHostEnv, gwFS := loadRoleFakeHost(gwDir, []string{"config/data-gateway.json", "config/cellglen-data-gateway.service"}, 0)
	gwFS.files[gwHostEnv.kvmHaltPollPath] = []byte("200000\n")
	gwFS.padConfig(filepath.Join(gwDir, "config", "data-gateway.json"), 1536<<10)
	gwRes, code, exit := executeHostSetup(context.Background(), hostSetupOptions{
		dir:            gwDir,
		installSystemd: true,
		sudoersFile:    "/etc/sudoers.d/cellglen",
	}, gwHostEnv)
	if exit != 0 || code != "" || gwRes.Role != "data-gateway" || len(gwRes.Steps) != 1 || gwRes.Steps[0].Step != "systemd_unit" || gwRes.Steps[0].Status != "applied" {
		t.Fatalf("gateway host setup failed: exit=%d code=%s res=%+v", exit, code, gwRes)
	}
	if gwFS.metas[udevNetRulesPath].Exists || !gwFS.metas["/etc/systemd/system/cellglen-data-gateway.service"].Exists || gwFS.metas["/etc/sudoers.d/cellglen"].Exists || gwFS.metas["/etc/systemd/system/cellglen-vmm-helper.service"].Exists {
		t.Fatal("gateway host setup should install data-gateway unit and skip sudoers/KVM/helper-daemon unit")
	}
	if string(gwFS.files[gwHostEnv.kvmHaltPollPath]) != "200000\n" || gwFS.metas[gwHostEnv.kvmModprobePath].Exists {
		t.Fatal("gateway host setup must not tune KVM halt polling")
	}
	if strings.Contains(string(gwFS.files["/etc/systemd/system/cellglen-data-gateway.service"]), "cellglen-vmm-helper.service") {
		t.Fatal("data-gateway unit must not depend on cellglen-vmm-helper.service")
	}

	// Local sandboxd's 1 MiB boundary is covered by the preflight test.
	for _, tc := range []struct {
		role, dir string
		env       hostEnv
		fs        *fakeHostFS
		limit     int
	}{
		{"controller", ctrlDir, ctrlHostEnv, ctrlFS, 1 << 20},
		{"node-agent", nodeDir, nodeHostEnv, nodeFS, 2 << 20},
		{"data-gateway", gwDir, gwHostEnv, gwFS, 2 << 20},
	} {
		t.Run(tc.role+" config size", func(t *testing.T) {
			path := filepath.Join(tc.dir, "config", tc.role+".json")
			opts := hostSetupOptions{dir: tc.dir, dryRun: true, skipSudoers: true}
			for _, size := range []int{tc.limit, tc.limit + 1} {
				tc.fs.padConfig(path, size)
				_, code, exit := executeHostSetup(t.Context(), opts, tc.env)
				if size == tc.limit && exit != 0 || size > tc.limit && (exit != 2 || code != "invalid_init_config") {
					t.Fatalf("setup with %d bytes: exit=%d code=%s", size, exit, code)
				}
			}
		})
	}
	t.Run("node-agent boot-verify config size", func(t *testing.T) {
		testNodeBootConfigSize(t, nodeDir, nodeHostEnv, nodeFS)
	})

	// 4. Ambiguous directory with two role configs refused cleanly.
	ctrlFS.metas[filepath.Join(ctrlDir, "config", "sandboxd.json")] = fileMeta{Exists: true, IsReg: true, Mode: 0600}
	if _, code, exit := executeHostSetup(context.Background(), hostSetupOptions{dir: ctrlDir, dryRun: true}, ctrlHostEnv); exit != 2 || code != "ambiguous_role" {
		t.Fatalf("expected ambiguous_role exit 2, got exit=%d code=%s", exit, code)
	}

	// 5. doctor --dir on controller skips KVM checks and validates controller.json + TLS + PG DSN.
	ctrlDocEnv := defaultDoctorEnv()
	ctrlDocEnv.lookTool = func(string) (string, error) { return "", errors.New("not found") }
	ctrlDoc := executeDoctor(doctorOptions{dir: ctrlDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, ctrlDocEnv)
	if !ctrlDoc.OK || ctrlDoc.Role != "controller" || ctrlDoc.Failed != 0 {
		t.Fatalf("controller doctor failed: %+v", ctrlDoc)
	}
	for _, c := range ctrlDoc.Checks {
		if c.Name == "kvm" || c.Name == "nested_kvm_density" || c.Name == "reflink" || c.Name == "vmm_helper_config" || c.Name == "vmm_helper_daemon" {
			t.Fatalf("controller doctor unexpectedly ran KVM check %q", c.Name)
		}
	}

	// sslmode=require fails controller doctor via store.ReadPostgresConfig (matching sandboxd startup!).
	if err := os.WriteFile(pgDSN, []byte("postgres://cellglen@127.0.0.1:5432/cellglen?sslmode=require\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctrlDocSSL := executeDoctor(doctorOptions{dir: ctrlDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, ctrlDocEnv)
	if ctrlDocSSL.OK || ctrlDocSSL.Failed == 0 {
		t.Fatalf("controller doctor falsely passed sslmode=require: %+v", ctrlDocSSL)
	}
	sawPGFail := false
	for _, c := range ctrlDocSSL.Checks {
		if c.Name == "postgres_dsn_file" && c.Status == "fail" && strings.Contains(c.Detail, "sslmode=verify-full") && !strings.Contains(c.Detail, "postgres://") {
			sawPGFail = true
		}
	}
	if !sawPGFail {
		t.Fatalf("expected secret-free sslmode=verify-full failure in postgres_dsn_file check, got %+v", ctrlDocSSL.Checks)
	}

	// Non-private parent directory (0755) for PG DSN fails controller doctor via store.ReadPostgresConfig.
	if err := os.WriteFile(pgDSN, []byte("postgres://cellglen@127.0.0.1:5432/cellglen?sslmode=disable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pgDir, 0755); err != nil {
		t.Fatal(err)
	}
	ctrlDocPerm := executeDoctor(doctorOptions{dir: ctrlDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, ctrlDocEnv)
	if ctrlDocPerm.OK || ctrlDocPerm.Failed == 0 {
		t.Fatalf("controller doctor falsely passed 0755 PG DSN parent dir: %+v", ctrlDocPerm)
	}
	_ = os.Chmod(pgDir, 0700)

	// Missing PG DSN file fails controller doctor cleanly.
	_ = os.Remove(pgDSN)
	ctrlDocFail := executeDoctor(doctorOptions{dir: ctrlDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, ctrlDocEnv)
	if ctrlDocFail.OK || ctrlDocFail.Failed == 0 {
		t.Fatalf("controller doctor did not fail on missing PG DSN: %+v", ctrlDocFail)
	}

	// Ambiguous deployment directory with >1 role config fails doctor explicitly (never silently falls back to local).
	ambigDir := filepath.Join(root, "ambiguous-doctor")
	_ = os.MkdirAll(filepath.Join(ambigDir, "config"), 0700)
	_ = os.WriteFile(filepath.Join(ambigDir, "config", "controller.json"), []byte("{}"), 0600)
	_ = os.WriteFile(filepath.Join(ambigDir, "config", "sandboxd.json"), []byte("{}"), 0600)
	ambigDoc := executeDoctor(doctorOptions{dir: ambigDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, ctrlDocEnv)
	if ambigDoc.OK || ambigDoc.Failed != 1 || len(ambigDoc.Checks) != 1 || ambigDoc.Checks[0].Name != "deployment_role" || !strings.Contains(ambigDoc.Checks[0].Detail, "ambiguous") {
		t.Fatalf("doctor did not explicitly fail on ambiguous multi-role dir: %+v", ambigDoc)
	}

	// 6. doctor --dir on data-gateway skips KVM checks, validates TLS, and warns on pending incarnation.
	gwDoc := executeDoctor(doctorOptions{dir: gwDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, ctrlDocEnv)
	if !gwDoc.OK || gwDoc.Role != "data-gateway" || gwDoc.Failed != 0 || gwDoc.Warned == 0 {
		t.Fatalf("gateway doctor unexpected: %+v", gwDoc)
	}
	sawPendingWarn := false
	for _, c := range gwDoc.Checks {
		if c.Name == "kvm" || c.Name == "nested_kvm_density" || c.Name == "reflink" || c.Name == "vmm_helper_daemon" {
			t.Fatalf("gateway doctor unexpectedly ran KVM check %q", c.Name)
		}
		if c.Name == "gateway_nodes" && c.Status == "warn" {
			sawPendingWarn = true
		}
	}
	if !sawPendingWarn {
		t.Fatalf("gateway doctor did not warn on pending incarnation: %+v", gwDoc.Checks)
	}

	// 7. doctor --dir on node-agent runs KVM checks + node-agent.json validation!
	nodeDocEnv, nodeMetas, nodeFiles, _ := healthyDoctorEnv(t, filepath.Join(root, "dummy-init-worker-1"))
	nodeFiles["/proc/meminfo"] = nodeFS.files["/proc/meminfo"]
	nodeFiles["/sys/fs/cgroup/cellglen-workload/memory.max"] = nodeFS.files["/sys/fs/cgroup/cellglen-workload/memory.max"]
	nodeCfgBytes, _ := os.ReadFile(filepath.Join(nodeDir, "config", "node-agent.json"))
	nodeHelperBytes, _ := os.ReadFile(filepath.Join(nodeDir, "config", "vmm-helper.json"))
	nodeFiles[filepath.Join(nodeDir, "config", "node-agent.json")] = nodeCfgBytes
	nodeFiles[filepath.Join(nodeDir, "config", "vmm-helper.json")] = nodeHelperBytes
	nodeFiles["/etc/cellglen/vmm-helper.json"] = nodeHelperBytes
	nodeMetas[filepath.Join(nodeDir, "config", "node-agent.json")] = fileMeta{Exists: true, IsReg: true, Mode: 0600}
	for _, tf := range []struct {
		rel  string
		mode os.FileMode
	}{
		{"tls/node.crt", 0644},
		{"tls/node.key", 0600},
		{"tls/cluster-ca.crt", 0644},
	} {
		p := filepath.Join(nodeDir, filepath.FromSlash(tf.rel))
		raw, _ := os.ReadFile(p)
		nodeFiles[p] = raw
		nodeMetas[p] = fileMeta{Exists: true, IsReg: true, Mode: tf.mode}
	}
	cg := nodeMetas["/sys/fs/cgroup/cellglen-workload"]
	cg.UID = 1000
	nodeMetas["/sys/fs/cgroup/cellglen-workload"] = cg
	nodeDoc := executeDoctor(doctorOptions{dir: nodeDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, nodeDocEnv)
	if !nodeDoc.OK || nodeDoc.Role != "node-agent" || nodeDoc.Passed != len(nodeDoc.Checks) || !hasPassingDensityCheck(nodeDoc) {
		t.Fatalf("node-agent doctor failed: %+v", nodeDoc)
	}
}

func TestDoctorEgressBrokerSecretFilePermissionsCheck(t *testing.T) {
	parent := t.TempDir()
	_ = os.Chmod(parent, 0700)
	initDir := filepath.Join(parent, "local-broker-doc")
	var out, diag bytes.Buffer
	if code := Run(context.Background(), []string{"init", "--dir", initDir}, bytes.NewReader(nil), &out, &diag); code != 0 {
		t.Fatalf("init failed: %s %s", out.String(), diag.String())
	}

	// Inject egressBroker into sandboxd.json on disk.
	cfgPath := filepath.Join(initDir, "config", "sandboxd.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfgMap map[string]any
	if err := json.Unmarshal(raw, &cfgMap); err != nil {
		t.Fatal(err)
	}
	secretPath := "/etc/cellglen/secrets/openai.secret"
	caPath := "/etc/cellglen/secrets/internal-ca.pem"
	cfgMap["egressBroker"] = map[string]any{
		"routes": []map[string]any{{
			"name":       "openai",
			"origin":     "https://api.openai.com",
			"headerName": "Authorization",
			"secretFile": secretPath,
			"caFile":     caPath,
			"envVar":     "OPENAI_API_KEY",
		}},
	}
	updated, err := json.MarshalIndent(cfgMap, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, updated, 0600); err != nil {
		t.Fatal(err)
	}

	// Helper helperCfg updater so we can test with and without egress.credentialRoutes in vmm-helper.json.
	setHelperRoutes := func(files map[string][]byte, routes []string) {
		var hm map[string]any
		if err := json.Unmarshal(files["/etc/cellglen/vmm-helper.json"], &hm); err != nil {
			t.Fatal(err)
		}
		eg := hm["egress"].(map[string]any)
		if len(routes) > 0 {
			eg["credentialRoutes"] = routes
		} else {
			delete(eg, "credentialRoutes")
		}
		b, err := json.Marshal(hm)
		if err != nil {
			t.Fatal(err)
		}
		files["/etc/cellglen/vmm-helper.json"] = b
	}

	// 1. Healthy 0600 secretFile owned by node UID + 0644 caFile + matching jail ceiling passes.
	env, metas, files, _ := healthyDoctorEnv(t, initDir)
	setHelperRoutes(files, []string{"openai"})
	metas[secretPath] = fileMeta{Exists: true, IsReg: true, Mode: 0600, UID: uint32(os.Geteuid())}
	metas[caPath] = fileMeta{Exists: true, IsReg: true, Mode: 0644, UID: 0}
	res := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, env)
	if !res.OK || res.Passed != len(res.Checks) {
		t.Fatalf("expected all checks including egress_broker to pass, got %+v", res)
	}
	foundPass := false
	for _, c := range res.Checks {
		if c.Name == "egress_broker" && c.Status == "pass" {
			foundPass = true
		}
	}
	if !foundPass {
		t.Fatalf("missing passing egress_broker check: %+v", res.Checks)
	}

	// 2. Permissive 0644 secretFile fails egress_broker check cleanly with chmod 0600 fix.
	envBad, metasBad, filesBad, _ := healthyDoctorEnv(t, initDir)
	setHelperRoutes(filesBad, []string{"openai"})
	metasBad[secretPath] = fileMeta{Exists: true, IsReg: true, Mode: 0644, UID: uint32(os.Geteuid())}
	metasBad[caPath] = fileMeta{Exists: true, IsReg: true, Mode: 0644, UID: 0}
	resBad := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, envBad)
	if resBad.OK || resBad.Failed == 0 {
		t.Fatalf("expected 0644 broker secretFile to fail doctor: %+v", resBad)
	}
	foundFail := false
	for _, c := range resBad.Checks {
		if c.Name == "egress_broker" && c.Status == "fail" && strings.Contains(c.Fix, "chmod 0600") {
			foundFail = true
		}
	}
	if !foundFail {
		t.Fatalf("expected failing egress_broker check with chmod 0600 fix: %+v", resBad.Checks)
	}

	// 3. Wrong owner UID on secretFile fails egress_broker check cleanly with chown fix.
	envUID, metasUID, filesUID, _ := healthyDoctorEnv(t, initDir)
	setHelperRoutes(filesUID, []string{"openai"})
	metasUID[secretPath] = fileMeta{Exists: true, IsReg: true, Mode: 0600, UID: uint32(os.Geteuid()) + 99}
	metasUID[caPath] = fileMeta{Exists: true, IsReg: true, Mode: 0644, UID: 0}
	resUID := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, envUID)
	if resUID.OK || resUID.Failed == 0 {
		t.Fatalf("expected mismatched UID secretFile to fail doctor: %+v", resUID)
	}
	foundUIDFail := false
	for _, c := range resUID.Checks {
		if c.Name == "egress_broker" && c.Status == "fail" && strings.Contains(c.Fix, "chown") {
			foundUIDFail = true
		}
	}
	if !foundUIDFail {
		t.Fatalf("expected failing egress_broker UID check with chown fix: %+v", resUID.Checks)
	}

	// Default helper policy does not pin route names; explicit opt-out still does.
	envMissingRoute, metasMissing, filesMissing, _ := healthyDoctorEnv(t, initDir)
	setHelperRoutes(filesMissing, nil)
	metasMissing[secretPath] = fileMeta{Exists: true, IsReg: true, Mode: 0600, UID: uint32(os.Geteuid())}
	metasMissing[caPath] = fileMeta{Exists: true, IsReg: true, Mode: 0644, UID: 0}
	const helperConfig = "/etc/cellglen/vmm-helper.json"
	if result := executeDoctor(doctorOptions{dir: initDir, helperConfig: helperConfig}, envMissingRoute); !result.OK {
		t.Fatalf("unexpected helper slug dependency: %+v", result)
	}
	var helper map[string]any
	if err := json.Unmarshal(filesMissing[helperConfig], &helper); err != nil {
		t.Fatal(err)
	}
	helper["allowCredentialBroker"] = false
	filesMissing[helperConfig], err = json.Marshal(helper)
	if err != nil {
		t.Fatal(err)
	}
	resMissing := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, envMissingRoute)
	if resMissing.OK || resMissing.Failed == 0 {
		t.Fatalf("expected route missing from vmm-helper.json ceiling to fail doctor: %+v", resMissing)
	}
	foundCeilingFail := false
	for _, c := range resMissing.Checks {
		if c.Name == "egress_broker" && c.Status == "fail" && strings.Contains(c.Detail, "egress.credentialRoutes") {
			foundCeilingFail = true
		}
	}
	if !foundCeilingFail {
		t.Fatalf("expected failing egress_broker ceiling check: %+v", resMissing.Checks)
	}
}

func TestDoctorVMMHelperDaemonAndServiceAlias(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	initDir := filepath.Join(parent, "local-daemon-doc")
	var out, diag bytes.Buffer
	if code := Run(context.Background(), []string{"init", "--dir", initDir}, bytes.NewReader(nil), &out, &diag); code != 0 {
		t.Fatalf("init failed: %s %s", out.String(), diag.String())
	}

	// 1. Pass case: root-owned 0660 Unix domain socket passes (non-required).
	envPass, _, _, _ := healthyDoctorEnv(t, initDir)
	resPass := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, envPass)
	if !resPass.OK || resPass.Warned != 0 || resPass.Failed != 0 {
		t.Fatalf("expected healthy doctor pass, got %+v", resPass)
	}
	foundDaemonPass := false
	for _, c := range resPass.Checks {
		if c.Name == "vmm_helper_daemon" && c.Status == "pass" && !c.Required {
			foundDaemonPass = true
		}
	}
	if !foundDaemonPass {
		t.Fatalf("missing passing non-required vmm_helper_daemon check: %+v", resPass.Checks)
	}

	// 2. Warn cases: absent, non-root owner, world-accessible mode, symlink, regular file, lstat error.
	for _, tc := range []struct {
		name       string
		mutate     func(*doctorEnv, map[string]fileMeta)
		wantDetail string
		wantFix    string
	}{
		{
			name: "absent",
			mutate: func(_ *doctorEnv, m map[string]fileMeta) {
				delete(m, firecracker.DefaultHelperDaemonSocket)
			},
			wantDetail: "resident vmm-helper daemon socket absent; falling back to sudo per call",
			wantFix:    "sudo systemctl enable --now cellglen-vmm-helper.service",
		},
		{
			name: "wrong-owner",
			mutate: func(_ *doctorEnv, m map[string]fileMeta) {
				m[firecracker.DefaultHelperDaemonSocket] = fileMeta{Exists: true, IsSock: true, Mode: 0660, UID: 1000}
			},
			wantDetail: "must be root-owned",
			wantFix:    "cellglen-vmm-helper.service",
		},
		{
			name: "world-accessible-mode",
			mutate: func(_ *doctorEnv, m map[string]fileMeta) {
				m[firecracker.DefaultHelperDaemonSocket] = fileMeta{Exists: true, IsSock: true, Mode: 0666, UID: 0}
			},
			wantDetail: "no world access",
			wantFix:    "cellglen-vmm-helper.service",
		},
		{
			name: "mode-0600-no-group-access",
			mutate: func(_ *doctorEnv, m map[string]fileMeta) {
				m[firecracker.DefaultHelperDaemonSocket] = fileMeta{Exists: true, IsSock: true, Mode: 0600, UID: 0}
			},
			wantDetail: "group rw",
			wantFix:    "cellglen-vmm-helper.service",
		},
		{
			name: "symlink",
			mutate: func(_ *doctorEnv, m map[string]fileMeta) {
				m[firecracker.DefaultHelperDaemonSocket] = fileMeta{Exists: true, IsLink: true, IsSock: true, Mode: 0777, UID: 0}
			},
			wantDetail: "not a Unix domain socket",
			wantFix:    "cellglen-vmm-helper.service",
		},
		{
			name: "regular-file",
			mutate: func(_ *doctorEnv, m map[string]fileMeta) {
				m[firecracker.DefaultHelperDaemonSocket] = fileMeta{Exists: true, IsReg: true, Mode: 0660, UID: 0}
			},
			wantDetail: "not a Unix domain socket",
			wantFix:    "cellglen-vmm-helper.service",
		},
		{
			name: "lstat-error",
			mutate: func(e *doctorEnv, _ map[string]fileMeta) {
				orig := e.lstat
				e.lstat = func(p string) (fileMeta, error) {
					if p == firecracker.DefaultHelperDaemonSocket {
						return fileMeta{}, os.ErrPermission
					}
					return orig(p)
				}
			},
			wantDetail: "unable to inspect",
			wantFix:    "sudo systemctl enable --now cellglen-vmm-helper.service",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, m, _, _ := healthyDoctorEnv(t, initDir)
			tc.mutate(&e, m)
			r := executeDoctor(doctorOptions{dir: initDir, helperConfig: "/etc/cellglen/vmm-helper.json"}, e)
			if !r.OK || r.Failed != 0 || r.Warned != 1 {
				t.Fatalf("%s: expected non-fatal OK=true with 1 warn, got %+v", tc.name, r)
			}
			found := false
			for _, c := range r.Checks {
				if c.Name == "vmm_helper_daemon" && c.Status == "warn" && !c.Required &&
					strings.Contains(c.Detail, tc.wantDetail) && strings.Contains(c.Fix, tc.wantFix) {
					if tc.name == "lstat-error" && strings.Contains(c.Detail, "falling back to sudo") {
						t.Fatalf("lstat-error must not claim sudo fallback (EACCES fails closed): %+v", c)
					}
					found = true
				}
			}
			if !found {
				t.Fatalf("%s: expected vmm_helper_daemon warn matching detail=%q fix=%q, got %+v", tc.name, tc.wantDetail, tc.wantFix, r.Checks)
			}
		})
	}

	// 3. Real osLstatMeta detects Unix domain sockets via IsSock.
	// Use a short /tmp dir so sun_path stays well under Linux's 107-byte limit even with long CI TMPDIR.
	sockDir, err := os.MkdirTemp("/tmp", "cg-doc-sock-*")
	if err != nil {
		t.Fatalf("mkdir temp sock dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "vmm-helper.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()
	sm, err := osLstatMeta(sockPath)
	if err != nil || !sm.Exists || !sm.IsSock || sm.IsLink || sm.IsReg || sm.IsDir {
		t.Fatalf("osLstatMeta on real unix socket wrong: meta=%+v err=%v", sm, err)
	}

	// 4. Service short alias "vmm-helper" works explicitly, and coexisting cellglen-vmm-helper.service
	// does NOT make auto-detection ambiguous when cellglen-local.service is also installed.
	r := &fakeServiceRunner{
		units: map[string]bool{
			"/etc/systemd/system/cellglen-local.service":      true,
			"/etc/systemd/system/cellglen-vmm-helper.service": true,
		},
		euid:       1000,
		showOutput: activeShowOutput,
	}
	out.Reset()
	diag.Reset()
	if exit := runServiceWithEnv(context.Background(), []string{"status"}, "json", &out, &diag, newFakeServiceEnv(r)); exit != 0 || !strings.Contains(out.String(), `"cellglen-local.service"`) {
		t.Fatalf("service auto-detect became ambiguous with vmm-helper unit present: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
	r.showOutput = strings.ReplaceAll(activeShowOutput, "cellglen-local.service", "cellglen-vmm-helper.service")
	out.Reset()
	diag.Reset()
	if exit := runServiceWithEnv(context.Background(), []string{"status", "--name", "vmm-helper"}, "json", &out, &diag, newFakeServiceEnv(r)); exit != 0 || !strings.Contains(out.String(), `"cellglen-vmm-helper.service"`) {
		t.Fatalf("service --name vmm-helper failed: exit=%d out=%s diag=%s", exit, out.String(), diag.String())
	}
}
