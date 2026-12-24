package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/testuserns"
)

func writeSecretSyncRevision(t *testing.T, source, revision string, entries map[string]string) string {
	t.Helper()
	dir := filepath.Join(source, revision)
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for name, content := range entries {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0444); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func switchSecretSyncRevision(t *testing.T, source, revision string) {
	t.Helper()
	pending := filepath.Join(source, "..data_tmp")
	if err := os.Symlink(revision, pending); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pending, filepath.Join(source, "..data")); err != nil {
		t.Fatal(err)
	}
}

func secretSyncTestArgs(source, destination string, args ...string) []string {
	return append([]string{"secret-sync", "--source", source, "--destination", destination}, args...)
}

func readSecretSyncTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := core.ReadPrivateReloadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func assertSecretSyncPrivateDir(t *testing.T, path string) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != os.ModeDir|0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		t.Fatalf("unexpected directory owner or mode at %s: %s", path, info.Mode())
	}
}

func TestSecretSyncRotatesProjectedCredentials(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source, destination := t.TempDir(), t.TempDir()
		digest := func(key string) string {
			hash := sha256.Sum256([]byte(key))
			return hex.EncodeToString(hash[:])
		}
		// The projected pair must take precedence even over a stale ConfigMap.
		config := `{"previousApiKeySha256":"` + digest("old") + `","listen":"127.0.0.1:0","clusterId":"test","controllerIdentity":"controller","templateId":"test","maxInstances":1,"managementBodyTimeoutSeconds":2,"portMin":12000,"portMax":12001,"defaultTimeoutSeconds":10,"maxTimeoutSeconds":30,"worker":{"cpuCount":1,"memoryMB":128,"diskSizeMB":256,"operationTimeoutSeconds":5}}`
		publish := func(revision, current, previous, leaf string, includeTLS bool) {
			t.Helper()
			entries := map[string]string{
				"config/controller.json":   config,
				"api-key-sha256":           current,
				"private/postgres.dsn":     "private-dsn",
				"private/tls/tls.crt":      leaf,
				"private/tls/tls.key":      "test-key-" + leaf,
				"private/other/credential": "other-credential",
			}
			if previous != "" {
				entries["previous-api-key-sha256"] = previous
			}
			if !includeTLS {
				delete(entries, "private/tls/tls.crt")
			}
			writeSecretSyncRevision(t, source, revision, entries)
			switchSecretSyncRevision(t, source, revision)
		}
		publish("..2026_01", " \n"+digest("old")+"\t", "\n", "first-cert", true)
		// Kubernetes' user-visible paths are irrelevant, even when they disagree with ..data.
		if err := os.Symlink("missing", filepath.Join(source, "private")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("..data/config", filepath.Join(source, "config")); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		var out, diag bytes.Buffer
		var exit int
		go func() {
			defer close(done)
			exit = Run(ctx, secretSyncTestArgs(source, destination), nil, &out, &diag)
		}()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		configPath := filepath.Join(destination, "config/controller.json")
		cfg, err := server.Load(configPath)
		if err != nil {
			t.Fatal(err)
		}
		hot, err := server.NewServerHotReloader(configPath, &cfg)
		if err != nil {
			t.Fatal(err)
		}
		assertAuth := func(old, current bool) {
			t.Helper()
			if hot.ValidAPIKey([]string{"old"}) != old || hot.ValidAPIKey([]string{"new"}) != current {
				t.Fatal("unexpected current or previous key authorization")
			}
		}
		assertAuth(true, false)
		assertSecretSyncPrivateDir(t, filepath.Join(destination, "config"))
		assertSecretSyncPrivateDir(t, filepath.Join(destination, "private"))
		assertSecretSyncPrivateDir(t, filepath.Join(destination, "private/tls"))
		leafPath := filepath.Join(destination, "private/tls/tls.crt")
		if readSecretSyncTestFile(t, leafPath) != "first-cert" {
			t.Fatal("first TLS generation was not materialized")
		}
		first, err := os.Stat(leafPath)
		if err != nil {
			t.Fatal(err)
		}
		tick := func() { time.Sleep(11 * time.Second); synctest.Wait() }
		tick()
		if unchanged, err := os.Stat(leafPath); err != nil || !os.SameFile(first, unchanged) {
			t.Fatal("an unchanged projection replaced the destination inode")
		}

		const invalidSecret = "plaintext-that-must-not-be-logged"
		publish("..2026_02", invalidSecret, digest("old"), "rejected-cert", true)
		if err := os.RemoveAll(filepath.Join(source, "..2026_01")); err != nil {
			t.Fatal(err)
		}
		tick()
		if err := hot.Reload(); err != nil {
			t.Fatal(err)
		}
		assertAuth(true, false)
		if readSecretSyncTestFile(t, leafPath) != "first-cert" || diag.Len() == 0 {
			t.Fatal("a rejected digest changed the serving generation or went unreported")
		}

		publish("..2026_03", digest("new"), digest("old"), "rotated-cert", true)
		tick()
		if err := hot.Reload(); err != nil {
			t.Fatal(err)
		}
		assertAuth(true, true)
		if readSecretSyncTestFile(t, leafPath) != "rotated-cert" || readSecretSyncTestFile(t, filepath.Join(destination, "private/tls/tls.key")) != "test-key-rotated-cert" {
			t.Fatal("strict reload reader did not see the rotated leaf and key")
		}

		// Kubelet omits the optional item entirely when the old key is deleted.
		publish("..2026_04", digest("new"), "", "revoked-cert", true)
		tick()
		if err := hot.Reload(); err != nil {
			t.Fatal(err)
		}
		assertAuth(false, true)
		publish("..2026_05", digest("old"), "", "unused-cert", false)
		tick()
		if err := hot.Reload(); err != nil {
			t.Fatal(err)
		}
		assertAuth(false, true)
		if readSecretSyncTestFile(t, leafPath) != "revoked-cert" {
			t.Fatal("an incomplete revision changed the destination certificate")
		}
		for _, name := range []string{"api-key-sha256", "previous-api-key-sha256"} {
			if _, err := os.Lstat(filepath.Join(destination, name)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a digest was copied outside the controller configuration")
			}
		}
		cancel()
		<-done
		if exit != 0 || out.Len() != 0 || strings.Contains(diag.String(), invalidSecret) || strings.Contains(diag.String(), "private-dsn") {
			t.Fatal("watcher did not cancel cleanly or exposed secret material")
		}
	})
}

func TestSecretSyncServiceTLSRotation(t *testing.T) {
	_, _, issue := gatewayServeFixture(t)
	src, dst := t.TempDir(), t.TempDir()
	keyPath := filepath.Join(dst, "private/tls/tls.key")
	certPath := filepath.Join(dst, "private/tls/tls.crt")
	publish := func(revision string) {
		t.Helper()
		leaf := issue("gateway", x509.ExtKeyUsageClientAuth)
		read := func(path string) string {
			t.Helper()
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		writeSecretSyncRevision(t, src, revision, map[string]string{
			"config/gateway.json": `{}`,
			"private/tls/tls.crt": read(leaf.CertFile),
			"private/tls/tls.key": read(leaf.KeyFile),
		})
		switchSecretSyncRevision(t, src, revision)
		var diag bytes.Buffer
		if Run(t.Context(), secretSyncTestArgs(src, dst, "--once"), nil, io.Discard, &diag) != 0 {
			t.Fatal(diag.String())
		}
	}
	publish("..first")
	live, err := core.NewServiceCertReloader(certPath, keyPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	before, err := live.GetClientCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	publish("..second")
	if err := live.Reload(); err != nil {
		t.Fatal(err)
	}
	after, err := live.GetClientCertificate(nil)
	if err != nil || bytes.Equal(before.Certificate[0], after.Certificate[0]) || after.Leaf.Subject.CommonName != "gateway" {
		t.Fatalf("service did not load the new leaf and private key: %v", err)
	}
}

func TestSecretSyncOnceInitializesNodeAndData(t *testing.T) {
	source, destination, mount := t.TempDir(), t.TempDir(), t.TempDir()
	for _, root := range []string{destination, mount} {
		if err := os.Chmod(root, os.ModeSetgid|0770); err != nil {
			t.Fatal(err)
		}
	}
	dataDir := filepath.Join(mount, "data")
	writeSecretSyncRevision(t, source, "..node", map[string]string{
		"config/node.json":           `{"id":"ordinal-placeholder","identity":{"id":"keep-me"},"counter":9007199254740993,"exponent":1e400}`,
		"private/tcp-tls/client.crt": "private-cert",
	})
	switchSecretSyncRevision(t, source, "..node")
	args := secretSyncTestArgs(source, destination, "--once", "--node-id", "cellglen-node-4", "--data-dir", dataDir)
	for range 2 {
		var diag bytes.Buffer
		if rc := Run(t.Context(), args, nil, io.Discard, &diag); rc != 0 {
			t.Fatalf("init failed: %d (%s)", rc, diag.String())
		}
	}
	actual := readSecretSyncTestFile(t, filepath.Join(destination, "config/node.json"))
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(actual), &fields); err != nil {
		t.Fatal(err)
	}
	if string(fields["id"]) != `"cellglen-node-4"` || string(fields["identity"]) != `{"id":"keep-me"}` || string(fields["counter"]) != "9007199254740993" || string(fields["exponent"]) != "1e400" || len(fields) != 4 {
		t.Fatal("node identity rewrite changed other fields or lost numeric precision")
	}
	assertSecretSyncPrivateDir(t, dataDir)
	assertSecretSyncPrivateDir(t, filepath.Join(destination, "private/tcp-tls"))
	for _, root := range []string{destination, mount} {
		if info, err := os.Stat(root); err != nil || info.Mode() != os.ModeDir|os.ModeSetgid|0770 {
			t.Fatal("a volume mount's permissions changed")
		}
	}
}

func TestSecretSyncOnceInstallsHelperPolicy(t *testing.T) {
	source, destination := t.TempDir(), t.TempDir()
	if err := os.Chmod(destination, os.ModeSetgid|0770); err != nil {
		t.Fatal(err)
	}
	writeSecretSyncRevision(t, source, "..helper", map[string]string{"vmm-helper.json": `{"version":1}`})
	switchSecretSyncRevision(t, source, "..helper")
	if rc := Run(t.Context(), secretSyncTestArgs(source, destination, "--once"), nil, io.Discard, io.Discard); rc != 0 {
		t.Fatalf("helper initialization failed: %d", rc)
	}
	assertSecretSyncPrivateDir(t, destination)
	if readSecretSyncTestFile(t, filepath.Join(destination, "vmm-helper.json")) != `{"version":1}` {
		t.Fatal("helper policy was not copied unchanged")
	}
}

func TestSecretSyncOnceSecuresSeparateHelperSocketMount(t *testing.T) {
	if os.Geteuid() != 0 {
		testuserns.Require(t, "-Ur")
		if out, err := exec.CommandContext(t.Context(), "unshare", "-Ur", os.Args[0], "-test.run=^"+t.Name()+"$").CombinedOutput(); err != nil {
			t.Fatalf("root helper socket initialization: %v\n%s", err, out)
		}
		return
	}
	source, destination, socket := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.Chmod(socket, os.ModeSetgid|0770); err != nil {
		t.Fatal(err)
	}
	writeSecretSyncRevision(t, source, "..helper", map[string]string{"vmm-helper.json": `{}`})
	switchSecretSyncRevision(t, source, "..helper")
	args := secretSyncTestArgs(source, destination, "--once", "--socket-dir", socket)
	if rc := Run(t.Context(), args, nil, io.Discard, io.Discard); rc != 0 {
		t.Fatalf("helper socket initialization failed: %d", rc)
	}
	info, err := os.Stat(socket)
	if err != nil || info.Mode() != os.ModeDir|0755 {
		t.Fatal("socket mount is not protected against non-root writes")
	}
	assertSecretSyncPrivateDir(t, destination)
	link := filepath.Join(t.TempDir(), "socket-link")
	if err := os.Symlink(socket, link); err != nil {
		t.Fatal(err)
	}
	args = secretSyncTestArgs(source, destination, "--once", "--socket-dir", link)
	if rc := Run(t.Context(), args, nil, io.Discard, io.Discard); rc != 1 {
		t.Fatal("helper socket initialization followed a symlink")
	}
}

func TestSecretSyncRejectsUnsafeProjection(t *testing.T) {
	const private = "private-data-that-must-not-appear"
	for _, name := range []string{"traversal", "absolute revision", "symlink revision", "symlink file", "symlink directory", "fifo", "hardlink", "oversized", "multiple configs", "malformed config", "insecure destination", "symlink data dir"} {
		t.Run(name, func(t *testing.T) {
			source, destination := t.TempDir(), t.TempDir()
			entries := map[string]string{"config/gateway.json": `{}`, "private/key": private}
			switch name {
			case "multiple configs":
				entries["config/controller.json"] = `{}`
			case "malformed config":
				entries["config/gateway.json"] = `{"value":` + private
			}
			dir := writeSecretSyncRevision(t, source, "..current", entries)
			var args []string
			var err error
			revision := "..current"
			switch name {
			case "traversal":
				revision = "../" + filepath.Base(source) + "/..current"
			case "absolute revision":
				revision = dir
			case "symlink revision":
				err = os.Symlink("..current", filepath.Join(source, "..alias"))
				revision = "..alias"
			case "symlink file":
				err = os.Symlink("key", filepath.Join(dir, "private", private))
			case "symlink directory":
				err = os.Symlink("../config", filepath.Join(dir, "private", "linked-directory"))
			case "fifo":
				err = syscall.Mkfifo(filepath.Join(dir, "private", "pipe"), 0600)
			case "hardlink":
				err = os.Link(filepath.Join(dir, "private/key"), filepath.Join(dir, "private", "linked-file"))
			case "oversized":
				var file *os.File
				file, err = os.Create(filepath.Join(dir, "private", "large"))
				if err == nil {
					err = file.Truncate((1 << 20) + 1)
					if closeErr := file.Close(); err == nil {
						err = closeErr
					}
				}
			case "insecure destination":
				err = os.Mkdir(filepath.Join(destination, "config"), 0755)
			case "symlink data dir":
				outside, mount := t.TempDir(), t.TempDir()
				dataDir := filepath.Join(mount, "data")
				err = os.Symlink(outside, dataDir)
				args = append(args, "--data-dir", dataDir)
			}
			if err != nil {
				t.Fatal(err)
			}
			switchSecretSyncRevision(t, source, revision)
			var out, diag bytes.Buffer
			if rc := Run(t.Context(), secretSyncTestArgs(source, destination, append(args, "--once")...), nil, &out, &diag); rc != 1 || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), private) {
				t.Fatal("unsafe revision was not rejected with a redacted diagnostic")
			}
			if err := filepath.WalkDir(destination, func(_ string, entry os.DirEntry, err error) error {
				if err == nil && !entry.IsDir() {
					return errors.New("rejected revision left a destination file behind")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSecretSyncOwnsFlagsAndHonorsPreCanceledContext(t *testing.T) {
	source, destination := t.TempDir(), t.TempDir()
	writeSecretSyncRevision(t, source, "..test", map[string]string{"config/gateway.json": `{}`})
	switchSecretSyncRevision(t, source, "..test")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, args := range [][]string{{"--config", "not-a-global-option"}, {"--data-dir", filepath.Join(destination, "data")}, {"--node-id", "host.example"}} {
		if rc := Run(ctx, secretSyncTestArgs(source, destination, args...), nil, io.Discard, io.Discard); rc != 2 {
			t.Fatalf("command-local argument validation returned %d", rc)
		}
	}
	var help bytes.Buffer
	if rc := Run(t.Context(), []string{"secret-sync", "--help"}, nil, &help, io.Discard); rc != 0 || !strings.Contains(help.String(), "--data-dir") {
		t.Fatal("secret-sync help did not describe its options")
	}
	if rc := Run(ctx, secretSyncTestArgs(source, destination), nil, io.Discard, io.Discard); rc != 0 {
		t.Fatalf("canceled command returned %d", rc)
	}
	if entries, err := os.ReadDir(destination); err != nil || len(entries) != 0 {
		t.Fatal("canceled initialization touched the destination")
	}
}
