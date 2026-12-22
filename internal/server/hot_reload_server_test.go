package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/sharedfs"
	"github.com/cwj2001/cellglen/internal/worker"
)

func reloadConfig(t *testing.T, files *nodeagent.TLSFiles) (Config, string) {
	t.Helper()
	cfg := Config{Listen: "127.0.0.1:0", ClusterID: "test", ControllerIdentity: "controller", TLS: files,
		APIKeySHA256: fmtHash("old"), TemplateID: "test", MaxInstances: 1, ManagementBodyTimeoutSeconds: 2,
		PortMin: 12000, PortMax: 12001, DefaultTimeoutSeconds: 10, MaxTimeoutSeconds: 30,
		Worker: worker.Config{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 5}}
	path := filepath.Join(t.TempDir(), "controller.json")
	writeReloadConfig(t, path, cfg)
	return cfg, path
}

func writeReloadConfig(t *testing.T, path string, cfg Config) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestHotReloadServerTLSAndKeys(t *testing.T) {
	ca := newControllerCA(t)
	files := ca.identity(t, "controller")
	cfg, path := reloadConfig(t, &files)
	h, err := NewServerHotReloader(path, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	app := &Server{sandboxGateway: &sandboxGateway{cfg: cfg}}
	listener, err := app.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	client, err := nodeagent.ClientTLS(*cfg.TLS, cfg.ControllerIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if len(listener.Certificates) != 0 || listener.MinVersion != tls.VersionTLS13 || listener.ClientAuth != tls.VerifyClientCertIfGiven || client.MinVersion != tls.VersionTLS13 {
		t.Fatal("hot TLS changed listener policy or pinned a non-SNI leaf")
	}
	check := func(serial int64, old, current bool) {
		t.Helper()
		leaf, err := listener.GetCertificate(nil)
		if err != nil || leaf.Leaf.SerialNumber.Int64() != serial {
			t.Fatalf("wrong server leaf, want serial %d: %v", serial, err)
		}
		outbound, err := client.GetClientCertificate(nil)
		if err != nil || outbound != leaf {
			t.Fatalf("outbound mTLS not using same identity: %v", err)
		}
		if h.ValidAPIKey([]string{"old"}) != old || h.ValidAPIKey([]string{"new"}) != current || h.ValidAPIKey([]string{"old", "new"}) || h.ValidAPIKey(nil) || h.ValidAPIKey([]string{""}) {
			t.Fatalf("wrong keys, want old=%t new=%t", old, current)
		}
	}
	first := ca.serial
	check(first, true, false)
	cfg.APIKeySHA256, cfg.PreviousAPIKeySHA256 = fmtHash("new"), fmtHash("old")
	writeReloadConfig(t, path, cfg)
	for _, bad := range []nodeagent.TLSFiles{ca.identity(t, "other"), newControllerCA(t).identity(t, "controller")} {
		for src, dst := range map[string]string{bad.CertFile: files.CertFile, bad.KeyFile: files.KeyFile} {
			b, err := os.ReadFile(src)
			if err != nil || os.WriteFile(dst, b, 0600) != nil {
				t.Fatal("replace identity")
			}
		}
		if h.Reload() == nil {
			t.Fatal("accepted wrong role or untrusted issuer")
		}
		check(first, true, false)
	}
	ca.identity(t, "controller")
	if err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	rotated := ca.serial
	check(rotated, true, true)
	ca.identity(t, "controller")
	cfg.PreviousAPIKeySHA256 = "invalid"
	writeReloadConfig(t, path, cfg)
	if h.Reload() == nil {
		t.Fatal("invalid previous hash accepted")
	}
	check(rotated, true, true)
	cfg.PreviousAPIKeySHA256 = ""
	writeReloadConfig(t, path, cfg)
	if err := h.Reload(); err != nil {
		t.Fatal(err)
	}
	check(ca.serial, false, true)
}

func TestControllerLiveKeysAndProbes(t *testing.T) {
	cfg := registryControllerConfig(t, newControllerCA(t))
	path := filepath.Join(t.TempDir(), "controller.json")
	writeReloadConfig(t, path, cfg)
	hot, err := NewServerHotReloader(path, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	check := func(key string, want int) {
		t.Helper()
		w := day2Request(app, "GET", "/v2/cluster/events", "", key)
		if w.Code != want || w.Header().Get("traceparent") == "" {
			t.Fatalf("events status=%d, want %d and a server span", w.Code, want)
		}
	}
	check("test-key", 200)
	cfg.PreviousAPIKeySHA256, cfg.APIKeySHA256 = cfg.APIKeySHA256, fmtHash("rotated")
	writeReloadConfig(t, path, cfg)
	if err := hot.Reload(); err != nil {
		t.Fatal(err)
	}
	check("test-key", 200)
	check("rotated", 200)
	cfg.PreviousAPIKeySHA256 = ""
	writeReloadConfig(t, path, cfg)
	if err := hot.Reload(); err != nil {
		t.Fatal(err)
	}
	check("test-key", 401)
	check("rotated", 200)
	for path, want := range map[string]string{"/livez?verbose": `"process":true`, "/readyz?verbose&exclude=pg": `"nodes":false`} {
		if w := day2Request(app, "GET", path, "", ""); !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s: %s", path, w.Body)
		}
	}
}

func TestHotReloadRejectsInvalidConfiguration(t *testing.T) {
	cfg, path := reloadConfig(t, nil)
	h, err := NewServerHotReloader(path, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.APIKeySHA256 = fmtHash("new")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"{", string(data) + " {}", `{"secret-value":1,` + string(data[1:]), string(data) + strings.Repeat(" ", 1<<20)} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if err := h.Reload(); err == nil || strings.Contains(err.Error(), "secret-value") || !h.Keys.Authorize("old") {
			t.Fatalf("invalid config not rejected safely: %v", err)
		}
	}
	writeReloadConfig(t, path, cfg)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if h.Reload() == nil || h.Keys.Authorize("new") || !h.Keys.Authorize("old") {
		t.Fatal("insecure config changed active keys")
	}
}

type controllerReloadEngine struct {
	*controllerStateEngine
	manager *sharedfs.Manager
}

func (e controllerReloadEngine) ReloadSharedFS(cfg sharedfs.Config) error {
	return e.manager.Reload(cfg)
}

func TestControllerReloadUpdatesOnlyColocatedPlacement(t *testing.T) {
	node, state := newJournalHTTPNode(t, "test", 5)
	node.ID, node.PortMin, node.PortMax = "local", 12000, 12001
	m, err := sharedfs.NewManager(sharedfs.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	f := newJournalHTTPFixture(t, node, controllerReloadEngine{state, m}, false, httptest.NewServer)
	cfg, path := reloadConfig(t, nil)
	hot, err := NewServerHotReloader(path, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.app.cfg.hot = hot
	check := func(enabled bool) {
		t.Helper()
		router := f.app.router
		router.mu.RLock()
		defer router.mu.RUnlock()
		exports := router.byID["local"].info.SharedFSExports
		if exports["docs"] != enabled || (!enabled && len(exports) != 0) {
			t.Fatalf("controller cached stale export policy: %v", exports)
		}
	}
	cfg.Worker.SharedFS = &sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("docs", t.TempDir())}}
	writeReloadConfig(t, path, cfg)
	if err := hot.Reload(); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err := f.app.ReloadLocalConfig(); err != nil {
		t.Fatal(err)
	}
	check(true)
	cfg.Worker.SharedFS.Exports[0].HostPath += "/missing"
	writeReloadConfig(t, path, cfg)
	if err := f.app.ReloadLocalConfig(); err == nil {
		t.Fatal("controller accepted unavailable export")
	}
	check(true)
	cfg.Worker.SharedFS = nil
	writeReloadConfig(t, path, cfg)
	if err := f.app.ReloadLocalConfig(); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestHotReloadSignalAndTicker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, path := reloadConfig(t, nil)
		h, err := NewServerHotReloader(path, &cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		hup := make(chan os.Signal, 1)
		done := make(chan struct{})
		var failures int
		go func() {
			defer close(done)
			h.Watch(ctx, time.Minute, hup, func(error) { failures++ })
		}()
		synctest.Wait()
		cfg.APIKeySHA256 = "bad"
		writeReloadConfig(t, path, cfg)
		hup <- syscall.SIGHUP
		synctest.Wait()
		if failures != 1 || !h.Keys.Authorize("old") {
			t.Fatal("invalid reload displaced active key")
		}
		cfg.APIKeySHA256 = fmtHash("new")
		writeReloadConfig(t, path, cfg)
		hup <- syscall.SIGHUP
		synctest.Wait()
		if !h.Keys.Authorize("new") || h.Keys.Authorize("old") {
			t.Fatal("SIGHUP did not rotate keys")
		}
		cfg.APIKeySHA256 = fmtHash("next")
		writeReloadConfig(t, path, cfg)
		time.Sleep(time.Minute)
		synctest.Wait()
		if !h.Keys.Authorize("next") || h.Keys.Authorize("new") || failures != 1 {
			t.Fatal("periodic reload did not rotate keys")
		}
		cancel()
		<-done
	})
}
