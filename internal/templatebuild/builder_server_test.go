package templatebuild

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/vmm/firecracker"
)

func TestBuilderServerOCIConfigAndStatus(t *testing.T) {
	cfg, _ := builderRecoveryFixture(t)
	registry := &OCIRegistryConfig{CredentialsFile: filepath.Join(cfg.WorkDir, "not-opened.json")}
	cfg.Firecracker.VolumeSlots = 2
	cfg.Firecracker.Balloon = &firecracker.BalloonConfig{AmountMiB: 64}
	cfg.Firecracker.Vsock = true
	for _, tc := range []struct {
		name        string
		runtime     string
		top, nested *OCIRegistryConfig
		native      bool
	}{
		{name: "default native", top: registry, native: true},
		{name: "explicit native", runtime: "oci", nested: registry, native: true},
		{name: "legacy docker", runtime: "docker", nested: registry},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := cfg
			config.Firecracker.ContainerRuntime = tc.runtime
			config.OCI, config.Firecracker.OCI = tc.top, tc.nested
			daemon := startRecoveryBuilder(t, config, FakeBuilder{})
			if got := daemon.limits; got.OCI != nil || got.Firecracker.OCI != registry {
				t.Fatalf("effective daemon OCI config = %+v / %+v", got.OCI, got.Firecracker.OCI)
			}
			req := authorizedBuilderRequest(t.Context(), http.MethodGet, builderStatusPath, nil)
			legacy := httptest.NewRecorder()
			daemon.ServeHTTP(legacy, req)
			var old struct {
				BuilderID                  string
				TotalSlots, AvailableSlots int
				Draining                   bool
			}
			if err := decodeBuilderJSON(legacy.Body, maxBuilderStatus, &old); err != nil || old.BuilderID != cfg.ID {
				t.Fatalf("legacy status decoder: %+v, %v", old, err)
			}
			resp := httptest.NewRecorder()
			req.Header.Set(builderProfileHeader, "1")
			daemon.ServeHTTP(resp, req)
			if resp.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", resp.Code, resp.Body)
			}
			var got BuilderStatusResponse
			if err := json.Unmarshal(resp.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			want := BuilderStatusResponse{
				BuilderID: cfg.ID, TotalSlots: 2, AvailableSlots: 2,
				Arch: runtime.GOARCH, OCINative: tc.native, VolumeSlots: 2, Balloon: true, Vsock: true,
			}
			if got != want {
				t.Fatalf("daemon status = %+v, want %+v", got, want)
			}
		})
	}
	cfg.OCI, cfg.Firecracker.OCI = registry, registry
	if _, err := newBuilderServer(cfg, FakeBuilder{}); err == nil {
		t.Fatal("daemon accepted ambiguous OCI config")
	}
}

func TestBuilderServerCloseClosesIdleRegistryConnection(t *testing.T) {
	cfg, _ := builderRecoveryFixture(t)
	registry, image, idle, closed := builderOCIRegistry(t)
	cfg.Firecracker.OCI = registry
	cfg.Firecracker.SlotMin, cfg.Firecracker.SlotMax = 1, 1
	fc, err := newFirecrackerBuilderInJail(cfg.Firecracker, firecracker.JailConfig{Slots: 1}, buildVMInventory{})
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	daemon := startRecoveryBuilder(t, cfg, fc)
	makeBuilderRegistryConnectionIdle(t, fc, image, idle)
	if err := daemon.Close(); err != nil {
		t.Fatal(err)
	}
	awaitBuilderSignal(t, closed, "daemon registry connection close")
}

func TestBuilderServerCloseCancelsAndJoinsAcceptedBuild(t *testing.T) {
	cfg, _ := builderRecoveryFixture(t)
	started, finished := make(chan struct{}), make(chan struct{})
	daemon := startRecoveryBuilder(t, cfg, lifecycleBuilderFunc(func(ctx context.Context, _ BuildRequest, _ func(string)) (BuildArtifact, error) {
		close(started)
		<-ctx.Done()
		close(finished)
		return BuildArtifact{}, ctx.Err()
	}))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const request = `{"buildID":"job","spec":{"templateID":"app","baseImage":"alpine"}}`
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		daemon.ServeHTTP(httptest.NewRecorder(), authorizedBuilderRequest(ctx, http.MethodPost, builderBuildsPath, strings.NewReader(request)))
	}()
	awaitBuilderSignal(t, started, "daemon build start")
	closed := make(chan struct{})
	var closeErr error
	go func() {
		defer close(closed)
		closeErr = daemon.Close()
	}()
	awaitBuilderSignal(t, closed, "daemon close")
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	select {
	case <-finished:
	default:
		t.Fatal("daemon Close returned before joining its accepted build")
	}
	awaitBuilderSignal(t, handlerDone, "returned build handler")
	resp := httptest.NewRecorder()
	daemon.ServeHTTP(resp, authorizedBuilderRequest(t.Context(), http.MethodPost, builderBuildsPath, strings.NewReader(request)))
	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("build after daemon close = %d: %s", resp.Code, resp.Body)
	}
}

func TestBuilderServerRedactsStreamAndSlog(t *testing.T) {
	cfg, _ := builderRecoveryFixture(t)
	const arg = "sample-argument-long"
	prefix := strings.Repeat(".", maxBuildLogBytes-2)
	daemon := startRecoveryBuilder(t, cfg, lifecycleBuilderFunc(func(_ context.Context, req BuildRequest, logf func(string)) (BuildArtifact, error) {
		if req.Spec.BuildArgs["OPTION"] != arg {
			t.Error("daemon did not give its builder the original argument")
		}
		logf(prefix + arg)
		return BuildArtifact{}, errors.New("cannot build with " + arg)
	}))
	var log bytes.Buffer
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(logger) })
	const request = `{"buildID":"job","spec":{"templateID":"app","baseImage":"alpine","buildArgs":{"OPTION":"sample-argument-long"}}}`
	resp := httptest.NewRecorder()
	daemon.ServeHTTP(resp, authorizedBuilderRequest(t.Context(), http.MethodPost, builderBuildsPath, strings.NewReader(request)))
	dec := json.NewDecoder(resp.Body)
	var heartbeat, line, failure RemoteBuildStreamEvent
	for _, event := range []*RemoteBuildStreamEvent{&heartbeat, &line, &failure} {
		if err := dec.Decode(event); err != nil {
			t.Fatal(err)
		}
	}
	if resp.Code != http.StatusOK || heartbeat.Type != "heartbeat" || line.Type != "log" || line.Line != prefix+"[R" ||
		failure.Type != "error" || failure.Code != "build_failed" || failure.Message != "build template: cannot build with [REDACTED]" {
		t.Fatalf("unexpected NDJSON diagnostics: HTTP %d, line tail %q, failure %+v", resp.Code, strings.TrimLeft(line.Line, "."), failure)
	}
	if got := log.String(); strings.Contains(got, arg) || !strings.Contains(got, failure.Message) {
		t.Fatalf("unsanitized or missing failure log: %q", got)
	}
}

func authorizedBuilderRequest(ctx context.Context, method, path string, body io.Reader) *http.Request {
	req := httptest.NewRequestWithContext(ctx, method, path, body)
	peer := &x509.Certificate{Subject: pkix.Name{CommonName: "controller"}}
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{peer}}, PeerCertificates: []*x509.Certificate{peer}}
	return req
}

func TestBuilderServerRecoversLegacyWorkspaces(t *testing.T) {
	cfg, bases := builderRecoveryFixture(t)
	orphan := filepath.Join(cfg.WorkDir, "build-orphan-42")
	empty := filepath.Join(cfg.WorkDir, "build-empty-43")
	operator := filepath.Join(cfg.WorkDir, "operator-44")
	unmarked := filepath.Join(cfg.WorkDir, "unmarked-45")
	outside := t.TempDir()
	for _, dir := range []string{filepath.Join(orphan, "template-disk-12"), empty, operator, unmarked, filepath.Join(outside, "template")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{filepath.Join(operator, "keep"), filepath.Join(outside, "template", "keep")} {
		if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(cfg.WorkDir, "build-linked-46")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(orphan, "template-disk-12", "link")); err != nil {
		t.Fatal(err)
	}

	orphanBase := recoveryPinBase(t, cfg, bases, "orphan", buildBaseHolder("app", "build-orphan"))
	sharedBase := recoveryPinBase(t, cfg, bases, "shared", buildBaseHolder("app", "build-empty"))
	localHolder := buildBaseHolder("local", "build-local")
	linkedHolder := buildBaseHolder("linked", "build-linked")
	for _, holder := range []string{localHolder, linkedHolder} {
		if err := bases.setPin(sharedBase, templateBuildPinKind, holder, true); err != nil {
			t.Fatal(err)
		}
	}
	templateBase := recoveryPinBase(t, cfg, bases, "installed", buildBaseHolder("app", "build-orphan"))
	if err := bases.PinTemplate(templateBase, "installed"); err != nil {
		t.Fatal(err)
	}
	snapshotBase := recoveryPinBase(t, cfg, bases, "saved", buildBaseHolder("app", "build-empty"))
	if err := bases.PinSnapshot(snapshotBase, "saved"); err != nil {
		t.Fatal(err)
	}
	requireBaseGC(t, bases)

	startRecoveryBuilder(t, cfg, FakeBuilder{})
	for _, path := range []string{orphan, empty} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("abandoned workspace %s still exists: %v", path, err)
		}
	}
	for _, path := range []string{filepath.Join(operator, "keep"), unmarked, link, filepath.Join(outside, "template", "keep")} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("unrelated path %s was removed: %v", path, err)
		}
	}
	requireBaseGC(t, bases, orphanBase)
	if err := bases.UnpinTemplate(templateBase, "installed"); err != nil {
		t.Fatal(err)
	}
	requireBaseGC(t, bases, templateBase)
	if err := bases.UnpinSnapshot(snapshotBase, "saved"); err != nil {
		t.Fatal(err)
	}
	requireBaseGC(t, bases, snapshotBase)
	for _, holder := range []string{localHolder, linkedHolder} {
		if err := bases.requireBuildPin(sharedBase, holder); err != nil {
			t.Fatal(err)
		}
		if err := bases.setPin(sharedBase, templateBuildPinKind, holder, false); err != nil {
			t.Fatal(err)
		}
	}
	requireBaseGC(t, bases, sharedBase)
}

func TestBuilderServerRecoversInterruptedWorkspace(t *testing.T) {
	cfg, bases := builderRecoveryFixture(t)
	var path, baseID string
	builder := lifecycleBuilderFunc(func(ctx context.Context, req BuildRequest, _ func(string)) (BuildArtifact, error) {
		var err error
		path = filepath.Dir(req.OutDir)
		baseID, err = pinRecoveryWorkspace(ctx, cfg, bases, path)
		if err != nil {
			return BuildArtifact{}, err
		}
		return BuildArtifact{}, errBuilderSlotCleanup
	})
	daemon := startRecoveryBuilder(t, cfg, builder)
	if _, err := daemon.build(t.Context(), BuildRequest{BuildID: "build-interrupted"}, nil, nil); !errors.Is(err, errBuilderSlotCleanup) {
		t.Fatalf("build did not leave an interrupted workspace: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	requireBaseGC(t, bases)

	other := cfg
	other.WorkDir = filepath.Join(filepath.Dir(cfg.WorkDir), "other-work")
	startRecoveryBuilder(t, other, FakeBuilder{})
	requireBaseGC(t, bases)

	startRecoveryBuilder(t, cfg, FakeBuilder{})
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("interrupted workspace still exists: %v", err)
	}
	requireBaseGC(t, bases, baseID)
}

func TestBuilderServerRecoversPinAfterWorkspaceLoss(t *testing.T) {
	cfg, bases := builderRecoveryFixture(t)
	other := cfg
	other.ID = "another-builder"
	holder := daemonPinScope(cfg) + "short"
	orphan := recoveryPinBase(t, cfg, bases, "orphan", holder)
	peer := recoveryPinBase(t, cfg, bases, "peer", daemonPinScope(other)+"active")
	// The local manager must not interpret a remote build as a missing
	// managed template, even when the workspace name is a valid build ID.
	manager := Manager{baseStore: bases, metadata: &memoryMetadata{}}
	if err := manager.recoverBasePins(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	requireBaseGC(t, bases)
	startRecoveryBuilder(t, cfg, FakeBuilder{})
	requireBaseGC(t, bases, orphan)
	startRecoveryBuilder(t, other, FakeBuilder{})
	requireBaseGC(t, bases, peer)
}

func TestBuilderServerStartupProtectsLiveBuild(t *testing.T) {
	cfg, bases := builderRecoveryFixture(t)
	type liveJob struct{ path, baseID string }
	started := make(chan liveJob, 1)
	builder := lifecycleBuilderFunc(func(ctx context.Context, req BuildRequest, _ func(string)) (BuildArtifact, error) {
		path := filepath.Dir(req.OutDir)
		baseID, err := pinRecoveryWorkspace(ctx, cfg, bases, path)
		if err != nil {
			return BuildArtifact{}, err
		}
		started <- liveJob{path, baseID}
		<-ctx.Done()
		return BuildArtifact{}, ctx.Err()
	})
	daemon := startRecoveryBuilder(t, cfg, builder)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	done := make(chan struct{})
	defer func() {
		cancel()
		<-done
	}()
	var buildErr error
	go func() {
		defer close(done)
		_, buildErr = daemon.build(ctx, BuildRequest{BuildID: "build-live"}, nil, nil)
	}()
	var job liveJob
	select {
	case job = <-started:
	case <-done:
		t.Fatalf("build did not start: %v", buildErr)
	case <-ctx.Done():
		t.Fatal("timed out waiting for build to start")
	}
	startRecoveryBuilder(t, cfg, FakeBuilder{})
	if _, err := os.Stat(job.path); err != nil {
		t.Fatalf("startup removed live workspace: %v", err)
	}
	requireBaseGC(t, bases)
	cancel()
	select {
	case <-done:
		if !errors.Is(buildErr, context.Canceled) {
			t.Fatalf("build cancellation: %v", buildErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for build cleanup")
	}
	if _, err := os.Lstat(job.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled build left a workspace: %v", err)
	}
	requireBaseGC(t, bases, job.baseID)
}

func startRecoveryBuilder(t *testing.T, cfg BuilderDaemonConfig, builder Builder) *BuilderServer {
	t.Helper()
	daemon, err := newBuilderServer(cfg, builder)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := daemon.Close(); err != nil {
			t.Error(err)
		}
	})
	return daemon
}

func builderRecoveryFixture(t *testing.T) (BuilderDaemonConfig, *BaseStore) {
	t.Helper()
	dir := t.TempDir()
	file := func(name, typ string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if typ != "" {
			data = pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: data})
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "builder"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := file("cert.pem", "CERTIFICATE", der)
	cfg := BuilderDaemonConfig{
		ID: "builder", Listen: "localhost:0", WorkDir: filepath.Join(dir, "work"),
		Store: StoreConfig{LocalDir: filepath.Join(dir, "artifacts")},
		TLS:   RemoteBuilderTLSConfig{CAFile: certPath, CertFile: certPath, KeyFile: file("key.pem", "PRIVATE KEY", keyDER), BuilderIdentity: "builder", ControllerIdentity: "controller"},
		Firecracker: FirecrackerBuildConfig{
			Helper: filepath.Join(dir, "helper"), Envd: filepath.Join(dir, "envd"), Source: filepath.Join(dir, "source"),
			BaseStoreDir: filepath.Join(dir, "bases"), BaseImageDiskPath: file("base.ext4", "", []byte("builder base")),
		},
	}
	bases, err := OpenBaseStore(cfg.Firecracker.BaseStoreDir)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, bases
}

func recoveryPinBase(t *testing.T, cfg BuilderDaemonConfig, bases *BaseStore, name, holder string) string {
	t.Helper()
	source := filepath.Join(filepath.Dir(cfg.WorkDir), name+".ext4")
	if err := os.WriteFile(source, []byte(name), 0600); err != nil {
		t.Fatal(err)
	}
	rec, err := bases.acquireBase(t.Context(), source, templateBuildPinPrefix+holder)
	if err != nil {
		t.Fatal(err)
	}
	return rec.ID
}

func pinRecoveryWorkspace(ctx context.Context, cfg BuilderDaemonConfig, bases *BaseStore, path string) (string, error) {
	holder := daemonPinScope(cfg) + filepath.Base(path)
	rec, err := bases.acquireBase(ctx, cfg.Firecracker.BaseImageDiskPath, templateBuildPinPrefix+holder)
	return rec.ID, err
}
