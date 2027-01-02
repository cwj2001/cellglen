package templatebuild_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/imagespec"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/templatebuild"
	"github.com/cwj2001/cellglen/internal/testpg"
)

const (
	remoteBuildPath  = "/internal/v1/builds"
	remoteStatusPath = "/internal/v1/status"
)

type remoteFixtureBuilder func(context.Context, templatebuild.BuildRequest, func(string)) (templatebuild.BuildArtifact, error)

func (f remoteFixtureBuilder) Build(ctx context.Context, req templatebuild.BuildRequest, logf func(string)) (templatebuild.BuildArtifact, error) {
	return f(ctx, req, logf)
}

func TestRemoteManagerNegotiatesBuilderProfile(t *testing.T) {
	serverTLS, clientTLS := remoteTLSFixture(t)
	artifacts := templatebuild.StoreConfig{LocalDir: t.TempDir()}
	daemon := remoteDaemon(t, "producer", 1, serverTLS, artifacts, templatebuild.FakeBuilder{})
	endpoint := remoteWrappedDaemon(t, daemon, daemon)
	m, err := templatebuild.NewManager(remoteManagerConfig(artifacts, clientTLS, endpoint.URL), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	p, err := m.BuilderProfile(t.Context())
	if err != nil || p.Arch != runtime.GOARCH || !p.OCINative {
		t.Fatalf("remote image profile: %+v, %v", p, err)
	}
}

func TestRemoteInterpreterUsesCompatibleBuilderAndPublishesLaunchPlan(t *testing.T) {
	serverTLS, clientTLS := remoteTLSFixture(t)
	artifacts := templatebuild.StoreConfig{LocalDir: t.TempDir()}
	dir := t.TempDir()
	isolated, err := templatebuild.NewTestBuilderServer(templatebuild.BuilderDaemonConfig{
		ID: "vsock", Listen: "localhost:0", WorkDir: dir, Store: artifacts, TLS: serverTLS, MaxConcurrentBuilds: 2,
		Firecracker: templatebuild.FirecrackerBuildConfig{
			Vsock: true, Helper: filepath.Join(dir, "helper"), Envd: filepath.Join(dir, "envd"), Source: filepath.Join(dir, "source"),
		},
	}, templatebuild.FakeBuilder{})
	if err != nil {
		t.Fatal(err)
	}
	var incompatibleDispatches atomic.Int32
	first := remoteWrappedDaemon(t, isolated, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == remoteBuildPath {
			incompatibleDispatches.Add(1)
		}
		isolated.ServeHTTP(w, r)
	}))
	daemon := remoteDaemon(t, "interpreter", 1, serverTLS, artifacts, templatebuild.FakeBuilder{})
	second := remoteWrappedDaemon(t, daemon, daemon)
	m, err := templatebuild.NewManager(remoteManagerConfig(artifacts, clientTLS, first.URL, second.URL), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	build, err := m.StartBuild(t.Context(), templatebuild.BuildSpec{TemplateID: "notebook", Preset: "code-interpreter", DiskSizeMB: 1})
	if err != nil {
		t.Fatal(err)
	}
	waitRemoteFixture(t, m, build, templatebuild.StatusReady)
	if incompatibleDispatches.Load() != 0 {
		t.Fatal("interpreter request sent to a vsock builder")
	}
	artifactStore, err := templatebuild.OpenStore(artifacts)
	if err != nil {
		t.Fatal(err)
	}
	bundle, manifest, err := artifactStore.OpenBundle(t.Context(), build.Spec.TemplateID, build.BuildID)
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()
	dest := t.TempDir()
	if _, err := templatebuild.UnpackBundle(t.Context(), bundle, manifest, dest); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dest, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var app imagespec.Manifest
	if err := json.Unmarshal(data, &app); err != nil {
		t.Fatal(err)
	}
	if p := app.Launch; p == nil || p.Mode != imagespec.ApplicationMode || p.User != "user" ||
		!slices.Equal(p.Command, []string{"/bin/sh", "-c", "/usr/local/bin/cellglen-code-interpreter"}) ||
		p.Readiness == nil || p.Readiness.Kind != "http" || p.Readiness.Port != 49999 || p.Readiness.Path != "/health" {
		t.Fatalf("remote bundle launch plan: %+v", p)
	}
}

func TestRemoteBuilderPoolFailoverAndLeaseCancellation(t *testing.T) {
	t.Run("failover-and-publication", func(t *testing.T) {
		serverTLS, clientTLS := remoteTLSFixture(t)
		artifacts := templatebuild.StoreConfig{LocalDir: t.TempDir()}
		var startsOne, startsTwo, synced atomic.Int32
		counted := func(counter *atomic.Int32, line string) remoteFixtureBuilder {
			return func(ctx context.Context, req templatebuild.BuildRequest, logf func(string)) (templatebuild.BuildArtifact, error) {
				counter.Add(1)
				logf(line)
				return (templatebuild.FakeBuilder{}).Build(ctx, req, logf)
			}
		}
		one := remoteDaemon(t, "first", 2, serverTLS, artifacts, counted(&startsOne, "first accepted build"))
		two := remoteDaemon(t, "second", 1, serverTLS, artifacts, counted(&startsTwo, "second accepted build"))
		const (
			normal = iota
			slotRefusal
			badResult
			lostStream
		)
		var behavior atomic.Int32
		firstProbe, secondProbe := make(chan struct{}, 1), make(chan struct{}, 1)
		var probeBarrier atomic.Bool
		probeBarrier.Store(true)
		first := remoteWrappedDaemon(t, one, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == remoteStatusPath && probeBarrier.Load() {
				firstProbe <- struct{}{}
				select {
				case <-secondProbe:
				case <-r.Context().Done():
					return
				}
			}
			if r.URL.Path == remoteBuildPath {
				switch behavior.Load() {
				case slotRefusal:
					http.Error(w, "slot no longer free", http.StatusServiceUnavailable)
					return
				case badResult:
					// Builder still publishes its true manifest. Only the wire
					// acknowledgement is altered, so syntax checks alone pass.
					record := httptest.NewRecorder()
					one.ServeHTTP(record, r)
					w.Header().Set("Content-Type", record.Header().Get("Content-Type"))
					w.WriteHeader(record.Code)
					for line := range bytes.Lines(record.Body.Bytes()) {
						var event templatebuild.RemoteBuildStreamEvent
						if json.Unmarshal(line, &event) != nil {
							return
						}
						if event.Type == "result" {
							event.Manifest.BundleBytes++
						}
						_ = json.NewEncoder(w).Encode(event)
					}
					return
				case lostStream:
					// A 200 stream may already have started a job. It is
					// never safe to replay just because the result was lost.
					w.Header().Set("Content-Type", "application/x-ndjson")
					_, _ = w.Write([]byte("{\"type\":\"heartbeat\"}\n"))
					_ = http.NewResponseController(w).Flush()
					return
				}
			}
			one.ServeHTTP(w, r)
		}))
		second := remoteWrappedDaemon(t, two, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == remoteStatusPath && probeBarrier.Load() {
				select {
				case <-firstProbe:
					secondProbe <- struct{}{}
				case <-r.Context().Done():
					return
				}
			}
			two.ServeHTTP(w, r)
		}))
		wrongIdentity := clientTLS
		wrongIdentity.BuilderIdentity = "different-builder"
		if res, err := remoteStatusClient(t, wrongIdentity).Get(first.URL + remoteStatusPath); err == nil {
			res.Body.Close()
			t.Fatal("accepted a builder with the wrong certificate identity")
		}
		withoutCert := remoteStatusClient(t, clientTLS)
		withoutCert.Transport.(*http.Transport).TLSClientConfig.Certificates = nil
		if res, err := withoutCert.Get(first.URL + remoteStatusPath); err == nil {
			res.Body.Close()
			t.Fatal("builder accepted a client without a certificate")
		}
		cfg := remoteManagerConfig(artifacts, clientTLS, first.URL, second.URL)
		m, err := templatebuild.NewManager(cfg, nil, func(context.Context, templatebuild.BuildRecord) ([]string, map[string]string, error) {
			synced.Add(1)
			return nil, nil, nil
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		artifactStore, err := templatebuild.OpenStore(artifacts)
		if err != nil {
			t.Fatal(err)
		}
		success := func(id, log string) {
			t.Helper()
			started := startRemoteFixture(t, m, id)
			got := waitRemoteFixture(t, m, started, templatebuild.StatusReady)
			stored, err := artifactStore.GetManifest(t.Context(), id, started.BuildID)
			if err != nil || !slices.Contains(got.Logs, log) || stored.ManifestSHA256 != got.ManifestSHA256 ||
				stored.BundleSHA256 != got.BundleSHA256 || stored.BundleBytes != got.BundleBytes {
				t.Fatalf("build log or published metadata mismatch: %+v, store error = %v", got, err)
			}
		}
		success("preferred", "first accepted build")
		probeBarrier.Store(false)
		behavior.Store(slotRefusal)
		success("refused-slot", "second accepted build")
		behavior.Store(badResult)
		mismatch := startRemoteFixture(t, m, "mismatch")
		got := waitRemoteFixture(t, m, mismatch, templatebuild.StatusError)
		stored, err := artifactStore.GetManifest(t.Context(), mismatch.Spec.TemplateID, mismatch.BuildID)
		if err != nil || stored.BundleBytes == 0 || got.ManifestSHA256 != "" || !strings.Contains(got.Error, "does not match the builder result") {
			t.Fatalf("unverified acknowledgement authorized publication: %+v, store error = %v", got, err)
		}
		behavior.Store(lostStream)
		lost := startRemoteFixture(t, m, "lost-stream")
		got = waitRemoteFixture(t, m, lost, templatebuild.StatusError)
		if !strings.Contains(got.Error, "ended without a result") || startsTwo.Load() != 1 || synced.Load() != 2 {
			t.Fatalf("ambiguous dispatch retried or failed publication synced: %+v, backup starts=%d, syncs=%d", got, startsTwo.Load(), synced.Load())
		}
		waitRemoteCondition(t, "failed build marker", func() bool {
			_, err := artifactStore.GetManifest(t.Context(), lost.Spec.TemplateID, lost.BuildID)
			return errors.Is(err, templatebuild.ErrBuildFailed) && errors.Is(err, templatebuild.ErrNotFound)
		})
		if err := m.DeleteTemplate(t.Context(), lost.Spec.TemplateID); err != nil {
			t.Fatal(err)
		}
		if _, err := artifactStore.GetManifest(t.Context(), lost.Spec.TemplateID, lost.BuildID); !errors.Is(err, templatebuild.ErrNotFound) || errors.Is(err, templatebuild.ErrBuildFailed) {
			t.Fatalf("deleted build failure marker still visible: %v", err)
		}
		behavior.Store(normal)
		one.Drain()
		success("draining", "second accepted build")
		first.Close()
		success("offline", "second accepted build")
		if startsOne.Load() != 2 || startsTwo.Load() != 3 {
			t.Fatalf("unexpected builder dispatches: first=%d second=%d", startsOne.Load(), startsTwo.Load())
		}
	})
	t.Run("postgresql-lease-and-shutdown", func(t *testing.T) {
		pg := testpg.New(t)
		open := func(dir string) *store.Store {
			t.Helper()
			db, err := store.Open(t.Context(), store.Config{DataDir: dir, DSNFile: pg.DSNFile, Schema: pg.Schema})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			return db
		}
		peerDir := t.TempDir()
		if err := os.Chmod(peerDir, 0700); err != nil {
			t.Fatal(err)
		}
		controller, peer := open(pg.DataDir), open(peerDir)
		serverTLS, clientTLS := remoteTLSFixture(t)
		artifacts := templatebuild.StoreConfig{LocalDir: t.TempDir()}
		started, cancelled := make(chan templatebuild.BuildRequest, 1), make(chan error, 1)
		allowReap, reaped := make(chan struct{}, 1), make(chan error, 1)
		fixtureVMRoot := t.TempDir()
		builder := remoteFixtureBuilder(func(ctx context.Context, req templatebuild.BuildRequest, logf func(string)) (templatebuild.BuildArtifact, error) {
			vmState := filepath.Join(fixtureVMRoot, req.BuildID)
			if err := os.Mkdir(vmState, 0700); err != nil {
				return templatebuild.BuildArtifact{}, err
			}
			logf("slot VM started")
			started <- req
			<-ctx.Done()
			cancelled <- ctx.Err()
			<-allowReap
			reaped <- os.Remove(vmState)
			return templatebuild.BuildArtifact{}, ctx.Err()
		})
		daemon := remoteDaemon(t, "lease-builder", 1, serverTLS, artifacts, builder)
		endpoint, stopDaemon := remoteServeDaemon(t, daemon)
		cfg := remoteManagerConfig(artifacts, clientTLS, endpoint)
		cfg.HeartbeatInterval = 20 * time.Millisecond
		// Keep the owner at a fixed logical time. The peer can observe two
		// minutes' staleness via a real SQL CAS without a slow wall clock test.
		now := time.Now().UTC()
		cfg.Clock = func() time.Time { return now }
		m, err := templatebuild.NewManager(cfg, controller, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			select {
			case allowReap <- struct{}{}:
			default:
			}
			_ = m.Close()
		})
		statusClient := remoteStatusClient(t, clientTLS)
		old := startRemoteFixture(t, m, "lease-loss")
		request := receiveRemoteFixture(t, started, "accepted job")
		if request.BuildID != old.BuildID {
			t.Fatalf("incorrect remote build: %s", request.BuildID)
		}
		waitRemoteCondition(t, "streamed log before completion", func() bool {
			got, err := m.GetBuild(t.Context(), old.Spec.TemplateID, old.BuildID, 0)
			return err == nil && slices.Contains(got.Logs, "slot VM started")
		})
		cutoff := now.Add(time.Second)
		if changed, err := peer.FailStaleTemplateBuild(t.Context(), old.Spec.TemplateID, old.BuildID, cutoff, cutoff.Add(templatebuild.DefaultTemplateLeaseStaleTTL)); err != nil || !changed {
			t.Fatalf("PostgreSQL lease takeover failed: changed=%t error=%v", changed, err)
		}
		if err := receiveRemoteFixture(t, cancelled, "remote lease cancellation"); !errors.Is(err, context.Canceled) {
			t.Fatalf("lease did not cancel server work: %v", err)
		}
		if got := remoteSlots(t, statusClient, endpoint); got != 0 {
			t.Fatalf("slot returned before VM reap: %d", got)
		}
		allowReap <- struct{}{}
		if err := receiveRemoteFixture(t, reaped, "remote VM cleanup"); err != nil {
			t.Fatal(err)
		}
		waitRemoteCondition(t, "slot and workspace cleanup", func() bool { return remoteSlots(t, statusClient, endpoint) == 1 })
		if _, err := os.Stat(filepath.Dir(request.OutDir)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("remote workspace leaked: %v", err)
		}
		got, err := peer.LookupTemplate(t.Context(), old.Spec.TemplateID)
		if err != nil || got.Status != templatebuild.StatusError || !strings.Contains(got.Error, "abandoned") {
			t.Fatalf("lease loser overwrote the peer's transition: %+v, %v", got, err)
		}
		artifactStore, err := templatebuild.OpenStore(artifacts)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := artifactStore.GetManifest(t.Context(), old.Spec.TemplateID, old.BuildID); !errors.Is(err, templatebuild.ErrNotFound) || errors.Is(err, templatebuild.ErrBuildFailed) {
			t.Fatalf("lease loser published a manifest or failure marker: %v", err)
		}
		_ = startRemoteFixture(t, m, "shutting-down")
		request = receiveRemoteFixture(t, started, "second accepted job")
		stopDaemon()
		if err := receiveRemoteFixture(t, cancelled, "daemon shutdown cancellation"); !errors.Is(err, context.Canceled) {
			t.Fatalf("daemon shutdown did not cancel server work: %v", err)
		}
		allowReap <- struct{}{}
		if err := receiveRemoteFixture(t, reaped, "shutdown VM cleanup"); err != nil {
			t.Fatal(err)
		}
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		waitRemoteCondition(t, "shutdown workspace cleanup", func() bool {
			_, err := os.Stat(filepath.Dir(request.OutDir))
			return errors.Is(err, os.ErrNotExist)
		})
	})
}

func remoteManagerConfig(st templatebuild.StoreConfig, tlsConfig templatebuild.RemoteBuilderTLSConfig, endpoints ...string) templatebuild.Config {
	return templatebuild.Config{Enabled: true, Backend: "remote", Store: st, Remote: &templatebuild.RemoteBuilderPoolConfig{Endpoints: endpoints, TLS: tlsConfig}}
}

func remoteDaemon(t *testing.T, id string, slots int, tlsConfig templatebuild.RemoteBuilderTLSConfig, st templatebuild.StoreConfig, builder templatebuild.Builder) *templatebuild.BuilderServer {
	t.Helper()
	dir := t.TempDir()
	daemon, err := templatebuild.NewTestBuilderServer(templatebuild.BuilderDaemonConfig{
		ID: id, Listen: "localhost:0", WorkDir: dir, Store: st, TLS: tlsConfig, MaxConcurrentBuilds: slots,
		Firecracker: templatebuild.FirecrackerBuildConfig{Helper: filepath.Join(dir, "helper"), Envd: filepath.Join(dir, "envd"), Source: filepath.Join(dir, "source")},
	}, builder)
	if err != nil {
		t.Fatal(err)
	}
	return daemon
}

func remoteWrappedDaemon(t *testing.T, daemon *templatebuild.BuilderServer, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.TLS = templatebuild.BuilderServerTestTLS(daemon)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func remoteServeDaemon(t *testing.T, daemon *templatebuild.BuilderServer) (string, context.CancelFunc) {
	t.Helper()
	listener, err := net.Listen("tcp4", net.JoinHostPort(net.IPv4(127, 0, 0, 1).String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- daemon.Serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		if err := receiveRemoteFixture(t, done, "daemon shutdown"); err != nil {
			t.Error(err)
		}
	})
	return "https://" + listener.Addr().String(), cancel
}

func remoteStatusClient(t *testing.T, cfg templatebuild.RemoteBuilderTLSConfig) *http.Client {
	t.Helper()
	tlsConfig, err := templatebuild.BuilderClientTestTLS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig, ForceAttemptHTTP2: true}, Timeout: time.Second}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func remoteSlots(t *testing.T, client *http.Client, endpoint string) int {
	t.Helper()
	res, err := client.Get(endpoint + remoteStatusPath)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var status templatebuild.BuilderStatusResponse
	if err := json.NewDecoder(res.Body).Decode(&status); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("invalid builder status (HTTP %d): %v", res.StatusCode, err)
	}
	return status.AvailableSlots
}

func startRemoteFixture(t *testing.T, m *templatebuild.Manager, id string) templatebuild.BuildRecord {
	t.Helper()
	rec, err := m.StartBuild(t.Context(), templatebuild.BuildSpec{TemplateID: id, BaseImage: "alpine:3", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 1})
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func waitRemoteFixture(t *testing.T, m *templatebuild.Manager, rec templatebuild.BuildRecord, want string) templatebuild.BuildRecord {
	t.Helper()
	var result templatebuild.BuildRecord
	waitRemoteCondition(t, "terminal build status", func() bool {
		var err error
		result, err = m.GetBuild(t.Context(), rec.Spec.TemplateID, rec.BuildID, 0)
		if err != nil {
			t.Fatal(err)
		}
		return result.Status != templatebuild.StatusBuilding
	})
	if result.Status != want {
		t.Fatalf("expected %s, got %+v", want, result)
	}
	return result
}

func waitRemoteCondition(t *testing.T, what string, condition func() bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for !condition() {
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", what)
		case <-tick.C:
		}
	}
}

func receiveRemoteFixture[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case value := <-ch:
		return value
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", what)
	}
	var zero T
	return zero
}

func remoteTLSFixture(t *testing.T) (server, client templatebuild.RemoteBuilderTLSConfig) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, typ string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "builder fixture CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	cfg := templatebuild.RemoteBuilderTLSConfig{CAFile: write("ca.pem", "CERTIFICATE", root), ControllerIdentity: "controller", BuilderIdentity: "builder"}
	issue := func(identity string, serial int64, usage x509.ExtKeyUsage) templatebuild.RemoteBuilderTLSConfig {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: identity},
			NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		}
		cert, err := x509.CreateCertificate(rand.Reader, leaf, ca, public, caPrivate)
		if err != nil {
			t.Fatal(err)
		}
		key, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		local := cfg
		local.CertFile = write(identity+".pem", "CERTIFICATE", cert)
		local.KeyFile = write(identity+".key", "PRIVATE KEY", key)
		return local
	}
	return issue(cfg.BuilderIdentity, 2, x509.ExtKeyUsageServerAuth), issue(cfg.ControllerIdentity, 3, x509.ExtKeyUsageClientAuth)
}
