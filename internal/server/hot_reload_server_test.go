package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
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

func TestEmbeddedExecutionTuningConfig(t *testing.T) {
	cfg, path := reloadConfig(t, nil)
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	withFields := func(fields string) []byte {
		return append([]byte("{"+fields+","), data[1:]...)
	}
	if err := os.WriteFile(path, withFields(`
		"templateAliases":{"base":"test"},
		"standbyPool":{"enabled":true,"maxTotalStandbys":2,"maxMemoryBytes":1073741824,"idleTTLSeconds":30,"templates":[{"templateId":"test","targetCount":1}]},
		"enableRangeUffdRestore":true,
		"tieredDemotion":{"sweepInterval":"1h","tier1MaxIdleDuration":"30m"},
		"balloonReclaim":{"idleDwellTime":"15s","statsPollingIntervalS":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = NormalizeConfigFields(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TemplateAliases["base"] != "test" {
		t.Fatal("embedded execution tuning lost the configured template alias")
	}
	app := &Server{sandboxGateway: &sandboxGateway{cfg: cfg}}
	node := app.localNodeConfig(core.NodeConfig{ID: "local", TemplateID: "test"})
	wantStandby := &nodeagent.StandbyPoolConfig{
		Enabled: true, MaxTotalStandbys: 2, MaxMemoryBytes: 1 << 30, IdleTTLSeconds: 30,
		Templates: []nodeagent.StandbyTemplateConfig{{TemplateID: "test", TargetCount: 1}},
	}
	wantDemotion := &nodeagent.TieredDemoterConfig{SweepInterval: time.Hour, Tier1MaxIdleDuration: 30 * time.Minute}
	wantBalloon := &nodeagent.BalloonReclaimConfig{IdleDwellTime: 15 * time.Second, StatsPollingIntervalS: 2}
	if !node.EnableRangeUFFDRestore || !reflect.DeepEqual(node.StandbyPool, wantStandby) ||
		!reflect.DeepEqual(node.TieredDemotion, wantDemotion) || !reflect.DeepEqual(node.BalloonReclaim, wantBalloon) {
		t.Fatalf("wrong embedded tuning: range=%t standby=%+v demotion=%+v balloon=%+v",
			node.EnableRangeUFFDRestore, node.StandbyPool, node.TieredDemotion, node.BalloonReclaim)
	}

	for _, tc := range []struct {
		name, fields, want string
	}{
		{"standby bounds", `"standbyPool":{"enabled":true,"maxTotalStandbys":0}`, "standbyPool.maxTotalStandbys"},
		{"standby totals", `"standbyPool":{"enabled":true,"maxTotalStandbys":1,"maxMemoryBytes":1,"idleTTLSeconds":1,"templates":[{"templateId":"test","targetCount":2}]}`, "total targetCount"},
		{"standby typo", `"standbyPool":{"enabled":true,"maxTotalStandby":1}`, "unknown field"},
		{"standby template typo", `"standbyPool":{"templates":[{"targetCounts":1}]}`, "unknown field"},
		{"range type", `"enableRangeUffdRestore":"true"`, "cannot unmarshal"},
		{"demotion threshold", `"tieredDemotion":{"tier1HighRAMPercent":101}`, "tieredDemotion"},
		{"demotion duration", `"tieredDemotion":{"sweepInterval":"-1s"}`, "tieredDemotion"},
		{"demotion typo", `"tieredDemotion":{"sweepIntervals":"1h"}`, "unknown"},
		{"balloon sweep", `"balloonReclaim":{"sweepIntervalSeconds":-1}`, "balloonReclaim"},
		{"balloon ratio", `"balloonReclaim":{"maxReclaimRatio":1}`, "balloonReclaim"},
		{"balloon typo", `"balloonReclaim":{"maxReclaimRato":0.5}`, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeConfig(withFields(tc.fields)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("invalid JSON accepted or wrong error: %v", err)
			}
		})
	}

	for _, value := range []string{"false", "null"} {
		local, err := DecodeConfig(withFields(`"nodes":[],"nodeRegistry":{"enabled":false},
			"standbyPool":null,"tieredDemotion":null,"balloonReclaim":null,"enableRangeUffdRestore":` + value))
		if err != nil || local.StandbyPool != nil || local.TieredDemotion != nil || local.BalloonReclaim != nil || local.EnableRangeUFFDRestore {
			t.Fatalf("local explicit defaults should decode as omitted: %v", err)
		}
	}

	cfg.BalloonReclaim = &nodeagent.BalloonReclaimConfig{PressureLowWatermark: 0.9}
	if _, err := NormalizeConfigFields(cfg); err == nil || !strings.Contains(err.Error(), "balloonReclaim") {
		t.Fatalf("invalid programmatic config: %v", err)
	}
}

func TestRemoteControllersRejectEmbeddedExecutionTuning(t *testing.T) {
	for _, topology := range []string{"static", "registry"} {
		t.Run(topology, func(t *testing.T) {
			files := newControllerCA(t).identity(t, "controller")
			base, path := reloadConfig(t, &files)
			switch topology {
			case "static":
				base.Nodes = []core.NodeConfig{{ID: "node", Address: "https://node.example", TemplateID: "test",
					CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, MaxInstances: 1, PortMin: 12000, PortMax: 12001}}
			case "registry":
				base.NodeRegistry = &NodeRegistryConfig{Enabled: true}
			}
			if _, err := NormalizeConfigFields(base); err != nil {
				t.Fatalf("remote baseline: %v", err)
			}
			writeReloadConfig(t, path, base)
			if _, err := Load(path); err != nil {
				t.Fatalf("remote config without embedded fields: %v", err)
			}
			hot, err := NewServerHotReloader(path, &base)
			if err != nil {
				t.Fatal(err)
			}
			app := &Server{sandboxGateway: &sandboxGateway{cfg: base}}
			base.APIKeySHA256 = fmtHash("new")
			data, err := json.Marshal(base)
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct{ field, value string }{
				{"standbyPool", "null"},
				{"enableRangeUffdRestore", "false"},
				{"enableRangeUffdRestore", "null"},
				{"tieredDemotion", "null"},
				{"balloonReclaim", "null"},
			} {
				t.Run(tc.field+"="+tc.value, func(t *testing.T) {
					raw := append([]byte(`{"`+tc.field+`":`+tc.value+`,`), data[1:]...)
					want := "configure " + tc.field + " on each remote execution node"
					if _, err := DecodeConfig(raw); err == nil || err.Error() != want {
						t.Fatalf("DecodeConfig: got %v, want %q", err, want)
					}
					if err := os.WriteFile(path, raw, 0600); err != nil {
						t.Fatal(err)
					}
					if _, err := Load(path); err == nil || err.Error() != want {
						t.Fatalf("Load: got %v, want %q", err, want)
					}
					if err := app.ReloadLocalConfig(); err == nil || err.Error() != "invalid controller reload configuration" {
						t.Fatalf("SIGHUP: got %v, want invalid controller reload configuration", err)
					}
					if hot.Keys.Authorize("new") || !hot.Keys.Authorize("old") {
						t.Fatal("rejected SIGHUP changed credentials")
					}
				})
			}
			for _, field := range []struct {
				name string
				set  func(*Config)
			}{
				{"standbyPool", func(c *Config) { c.StandbyPool = &nodeagent.StandbyPoolConfig{Enabled: false} }},
				{"enableRangeUffdRestore", func(c *Config) { c.EnableRangeUFFDRestore = true }},
				{"tieredDemotion", func(c *Config) { c.TieredDemotion = &nodeagent.TieredDemoterConfig{} }},
				{"balloonReclaim", func(c *Config) { c.BalloonReclaim = &nodeagent.BalloonReclaimConfig{} }},
			} {
				t.Run(field.name, func(t *testing.T) {
					cfg := base
					field.set(&cfg)
					want := "configure " + field.name + " on each remote execution node"
					if _, err := NormalizeConfigFields(cfg); err == nil || err.Error() != want {
						t.Fatalf("remote config: got %v, want %q", err, want)
					}
					data, err := json.Marshal(cfg)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := DecodeConfig(data); err == nil || err.Error() != want {
						t.Fatalf("remote JSON: got %v, want %q", err, want)
					}
				})
			}
		})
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
	if err := app.ReloadCredentials(); err != nil {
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

func TestPostgresPoolRejectsExplicitNullAndZero(t *testing.T) {
	for _, dsn := range []string{"", "/private/pool.dsn"} {
		cfg, path := reloadConfig(t, nil)
		cfg.PostgresDSNFile = dsn
		h, err := NewServerHotReloader(path, &cfg)
		if err != nil {
			t.Fatal(err)
		}
		writeReloadConfig(t, path, cfg)
		if err := h.Reload(); err != nil {
			t.Fatalf("omitted limits: %v", err)
		}
		cfg.APIKeySHA256 = fmtHash("new")
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"postgresMaxOpenConns", "postgresMaxIdleConns"} {
			for _, value := range []string{"null", "0"} {
				raw := []byte(`{"` + key + `":` + value + `,` + string(data[1:]))
				if _, err := DecodeConfig(raw); err == nil || !strings.Contains(err.Error(), "postgresMax") {
					t.Errorf("postgres=%t: decode %s=%s: %v", dsn != "", key, value, err)
				}
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				if h.Reload() == nil || !h.Keys.Authorize("old") || h.Keys.Authorize("new") {
					t.Fatalf("postgres=%t: invalid reload with %s=%s was not rejected atomically", dsn != "", key, value)
				}
			}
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
	manager    *sharedfs.Manager
	beforeScan func()
}

func (e controllerReloadEngine) ReloadSharedFS(cfg sharedfs.Config) error {
	if e.beforeScan != nil {
		e.beforeScan()
	}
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
	f := newJournalHTTPFixture(t, node, controllerReloadEngine{controllerStateEngine: state, manager: m}, false, httptest.NewServer)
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
	f.app.wakeBaseCtx = nil // Exercise reload without a serving loop.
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

type controllerTuningEngine struct {
	controllerReloadEngine
	polling chan int
}

func (e controllerTuningEngine) ConfigureBalloon(_ context.Context, _ string, cfg worker.FCBalloonConfig) (worker.FCBalloonConfigureResult, error) {
	e.polling <- cfg.StatsPollingIntervalS
	return worker.FCBalloonConfigureResult{}, nil
}

func (controllerTuningEngine) SetBalloonTarget(context.Context, string, int64) error {
	return errors.New("unexpected balloon deflation")
}

func (controllerTuningEngine) GetBalloonStats(context.Context, string) (worker.FCBalloonStats, error) {
	return worker.FCBalloonStats{}, errors.New("unexpected balloon reconciliation")
}

func TestControllerReloadEmbeddedExecutionTuning(t *testing.T) {
	node, state := newJournalHTTPNode(t, "test", 5)
	node.ID, node.PortMin, node.PortMax = "local", 12000, 12001
	m, err := sharedfs.NewManager(sharedfs.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	var scans int
	engine := controllerTuningEngine{
		controllerReloadEngine: controllerReloadEngine{controllerStateEngine: state, manager: m, beforeScan: func() { scans++ }},
		polling:                make(chan int, 3),
	}
	f := newJournalHTTPFixture(t, node, engine, false, httptest.NewServer)
	cfg, path := reloadConfig(t, nil)
	cfg.APIKeySHA256 = fmtHash(f.key)
	writeReloadConfig(t, path, cfg)
	hot, err := NewServerHotReloader(path, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.app.cfg.hot = hot
	a := f.app.router.byID["local"].service.(*nodeagent.Agent)
	reload := func() {
		t.Helper()
		writeReloadConfig(t, path, cfg)
		if err := f.app.ReloadLocalConfig(); err != nil {
			t.Fatal(err)
		}
	}
	checkGuestPolling := func(want int) {
		t.Helper()
		created := f.request(f.public, http.MethodPost, "/v2/sandboxes", `{"templateID":"test","storageMode":"none"}`, nil, http.StatusCreated)
		f.request(f.public, http.MethodDelete, "/sandboxes/"+created["sandboxID"].(string), "", nil, http.StatusNoContent)
		select {
		case got := <-engine.polling:
			if got != want {
				t.Fatalf("new guest balloon polling=%d, want %d", got, want)
			}
		default:
			if want != 0 {
				t.Fatalf("new guest did not enable balloon polling (want %d)", want)
			}
		}
	}
	cfg.EnableRangeUFFDRestore = true                // Startup-only and must not block the live settings.
	cfg.StandbyPool = &nodeagent.StandbyPoolConfig{} // An inactive pool can still be omitted or disabled.
	cfg.TieredDemotion = &nodeagent.TieredDemoterConfig{SweepInterval: time.Hour}
	cfg.BalloonReclaim = &nodeagent.BalloonReclaimConfig{StatsPollingIntervalS: 3, SweepIntervalSeconds: 60}
	writeReloadConfig(t, path, cfg)
	if err := f.app.ReloadCredentials(); err != nil {
		t.Fatal(err)
	}
	if a.TieredDemoter() != nil || scans != 0 {
		t.Fatal("credential rotation applied local runtime policy")
	}
	reload()
	first := a.TieredDemoter()
	if first == nil {
		t.Fatal("SIGHUP did not enable tiered demotion")
	}
	checkGuestPolling(3)

	cfg.StandbyPool = &nodeagent.StandbyPoolConfig{
		Enabled: true, MaxTotalStandbys: 1, MaxMemoryBytes: 1 << 30, IdleTTLSeconds: 30,
		Templates: []nodeagent.StandbyTemplateConfig{{TemplateID: "test", TargetCount: 1}},
	}
	cfg.TieredDemotion = &nodeagent.TieredDemoterConfig{SweepInterval: 2 * time.Hour}
	cfg.BalloonReclaim.StatsPollingIntervalS = 7
	writeReloadConfig(t, path, cfg)
	if err := f.app.ReloadLocalConfig(); !errors.Is(err, ErrStandbyPoolRestart) {
		t.Fatalf("standby enable did not require restart: %v", err)
	}
	if a.TieredDemoter() != first || scans != 1 {
		t.Fatal("rejected standby configuration changed live policy or exports")
	}
	checkGuestPolling(3)

	cfg.StandbyPool = nil
	reload()
	if next := a.TieredDemoter(); next == nil || next == first {
		t.Fatal("demotion tuning did not replace the active generation")
	}
	checkGuestPolling(7)

	cfg.BalloonReclaim, cfg.TieredDemotion = nil, nil
	reload()
	if a.TieredDemoter() != nil {
		t.Fatal("removing live demotion config left the demoter active")
	}
	checkGuestPolling(0)
}

func TestControllerReloadLeavesPolicyWriterFreeDuringSharedFSScan(t *testing.T) {
	node, state := newJournalHTTPNode(t, "test", 5)
	node.ID, node.PortMin, node.PortMax = "local", 12000, 12001
	m, err := sharedfs.NewManager(sharedfs.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	entered, release := make(chan struct{}), make(chan struct{})
	f := newJournalHTTPFixture(t, node, controllerReloadEngine{controllerStateEngine: state, manager: m, beforeScan: func() {
		close(entered)
		<-release
	}}, false, httptest.NewServer)
	cfg, path := reloadConfig(t, nil)
	hot, err := NewServerHotReloader(path, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.app.cfg.hot = hot
	cfg.Worker.SharedFS = &sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("docs", t.TempDir())}}
	writeReloadConfig(t, path, cfg)
	done := make(chan error, 1)
	go func() { done <- f.app.ReloadLocalConfig() }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("reload did not reach scan: %v", err)
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("reload did not reach the SharedFS scan")
	}
	if f.app.policyStream.writer.TryLock() {
		f.app.policyStream.writer.Unlock()
	} else {
		t.Error("SharedFS scan blocked the Stream 2 writer")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestControllerReloadRejectsInfoThatOutlivesBudget(t *testing.T) {
	t.Parallel()
	node, state := newJournalHTTPNode(t, "test", 5)
	node.ID, node.PortMin, node.PortMax = "local", 12000, 12001
	m, err := sharedfs.NewManager(sharedfs.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	f := newJournalHTTPFixture(t, node, controllerReloadEngine{controllerStateEngine: state, manager: m}, false, httptest.NewServer)
	cfg, path := reloadConfig(t, nil)
	hot, err := NewServerHotReloader(path, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.app.cfg.hot = hot
	cfg.Worker.SharedFS = &sharedfs.Config{Enabled: true, Exports: []sharedfs.ExportConfig{sharedfs.DefaultExportConfig("docs", t.TempDir())}}
	writeReloadConfig(t, path, cfg)
	agent := f.app.router.byID["local"].service.(*nodeagent.Agent)
	// The real embedded agent joins a WaitGroup shared with its background
	// workers, so this probe must run on the same clock as the agent.
	agent.SetConditionProbes(func() error {
		time.Sleep(5*time.Second + 50*time.Millisecond)
		return nil
	}, nil)
	defer agent.SetConditionProbes(nil, nil)
	if err := f.app.ReloadLocalConfig(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("late Info result was accepted: %v", err)
	}
	f.app.router.mu.RLock()
	defer f.app.router.mu.RUnlock()
	if f.app.router.byID["local"].info.SharedFSExports["docs"] {
		t.Fatal("late Info updated the controller's export cache")
	}
}

func TestCredentialReloadIdentityBudgetIncludesWriterWait(t *testing.T) {
	for _, stopLifecycle := range []bool{false, true} {
		name := "operation timeout"
		if stopLifecycle {
			name = "server shutdown"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := newControllerCA(t).identity(t, "controller")
			cfg, path := reloadConfig(t, &files)
			cfg.ControlPlaneURLs = []string{"https://controller.example.test"}
			cfg.StreamSigningKeyID = "k1"
			cfg.StreamSigningKeyFile = filepath.Join(t.TempDir(), "signer")
			streamTestKey(t, cfg.StreamSigningKeyFile)
			writeReloadConfig(t, path, cfg)
			if _, err := NewServerHotReloader(path, &cfg); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s := &Server{sandboxGateway: &sandboxGateway{cfg: cfg, wakeBaseCtx: ctx}}
			signer, err := loadStreamSigner(&cfg)
			if err != nil {
				t.Fatal(err)
			}
			s.identityStream.signer = signer
			defer s.identityStream.close()
			s.identityStream.mu.Lock()
			want := context.DeadlineExceeded
			wait := 10*time.Second + 500*time.Millisecond
			if stopLifecycle {
				want, wait = context.Canceled, 50*time.Millisecond
			}
			// Mutex waits do not advance a synctest clock.
			time.AfterFunc(wait, func() {
				if stopLifecycle {
					cancel()
				}
				s.identityStream.mu.Unlock()
			})
			if err := s.ReloadCredentials(); !errors.Is(err, want) {
				t.Fatalf("reload resumed after losing its budget: got %v, want %v", err, want)
			}
		})
	}
}

func TestIdentityTickBudgetIncludesWriterWait(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	failures := make(chan error, 1)
	s := &Server{sandboxGateway: &sandboxGateway{}, directory: &NodeDirectoryWatcher{
		cfg: NodeDirectoryWatcherConfig{OnError: func(err error) { failures <- err }},
	}}
	s.identityStream.mu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.watchIdentity(ctx)
	}()
	time.AfterFunc(11*time.Second, s.identityStream.mu.Unlock)
	select {
	case err := <-failures:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("identity tick returned %v, want deadline exceeded", err)
		}
	case <-time.After(13 * time.Second):
		t.Error("identity tick did not report its expired writer wait")
	}
	cancel()
	<-done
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
