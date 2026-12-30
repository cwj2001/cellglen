package nodeagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/worker"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type testCA struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	pem    []byte
	dir    string
	serial int64
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return &testCA{cert: c, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), dir: t.TempDir(), serial: 1}
}
func (ca *testCA) identity(t *testing.T, cn string, hosts ...string) TLSFiles {
	t.Helper()
	ca.serial++
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(ca.serial), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"}}
	if len(hosts) > 0 {
		c.IPAddresses = nil
		c.DNSNames = hosts
	}
	der, e := x509.CreateCertificate(rand.Reader, c, ca.cert, &key.PublicKey, ca.key)
	if e != nil {
		t.Fatal(e)
	}
	kd, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	prefix := filepath.Join(ca.dir, fmt.Sprint(ca.serial))
	files := TLSFiles{CertFile: prefix + ".crt", KeyFile: prefix + ".key", CAFile: prefix + ".ca"}
	for path, data := range map[string][]byte{files.CertFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), files.KeyFile: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), files.CAFile: ca.pem} {
		if os.WriteFile(path, data, 0600) != nil {
			t.Fatal("write TLS fixture")
		}
	}
	return files
}

func TestTransportTLSRotationRequiresExplicitReload(t *testing.T) {
	ca := newCA(t)
	files := ca.identity(t, "controller")
	live, err := NewReloaderTLS(&files, "controller")
	mustOK(t, err)
	first, err := live.GetCertificate(nil)
	mustOK(t, err)
	next := ca.identity(t, "controller")
	mustOK(t, os.Rename(next.CertFile, files.CertFile))
	if _, err := transport(files, "controller", "node"); err == nil {
		t.Fatal("accepted mismatched on-disk key")
	}
	mustOK(t, os.Rename(next.KeyFile, files.KeyFile))
	tr, err := transport(files, "controller", "node")
	mustOK(t, err)
	defer tr.CloseIdleConnections()
	check := func(serial int64) {
		t.Helper()
		server, err := live.GetCertificate(nil)
		mustOK(t, err)
		client, err := tr.TLSClientConfig.GetClientCertificate(nil)
		mustOK(t, err)
		if server != client || server.Leaf.SerialNumber.Int64() != serial {
			t.Fatalf("server/client serials %v/%v, want %d", server.Leaf.SerialNumber, client.Leaf.SerialNumber, serial)
		}
	}
	check(first.Leaf.SerialNumber.Int64())
	mustOK(t, live.Reload())
	check(ca.serial)
}

func TestAgentHTTPDrainTimeout(t *testing.T) {
	for _, tc := range []struct{ operation, want int }{{0, 30}, {1, 5}, {45, 45}, {3600, 90}} {
		if got := agentHTTPDrainTimeout(tc.operation); got != time.Duration(tc.want)*time.Second {
			t.Errorf("operation timeout %ds: drain %s, want %ds", tc.operation, got, tc.want)
		}
	}
}

func TestAgentHTTPShutdownDrainsActiveRequest(t *testing.T) {
	started, draining := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-draining:
			io.WriteString(w, "finished")
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	server.Config.RegisterOnShutdown(func() { close(draining) })
	done := make(chan string, 1)
	go func() {
		resp, err := server.Client().Get(server.URL)
		if err != nil {
			done <- err.Error()
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		done <- string(body)
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatal(err)
	}
	shutdownAgentHTTP(server.Config, 0)
	if got := <-done; got != "finished" {
		t.Fatalf("in-flight request interrupted: %q", got)
	}
}

func TestInternalHTTPIdlePools(t *testing.T) {
	identity := newCA(t).identity(t, "node-a")
	a := &Agent{cfg: Config{ID: "node-a", TLS: identity}}
	server, err := a.newHTTPServer()
	if err != nil {
		t.Fatal(err)
	}
	if server.IdleTimeout != 90*time.Second {
		t.Fatalf("server idle timeout = %v, want 90s", server.IdleTimeout)
	}
	client, err := transport(identity, "node-a", "controller")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		tr    *http.Transport
		total int
	}{
		{"mTLS", client, 128},
		{"forwarding", newGuestTransport(0).Transport, 1024},
	} {
		if idle := tc.tr.IdleConnTimeout; idle != 30*time.Second || idle >= server.IdleTimeout {
			t.Errorf("%s idle timeout = %v, want 30s below server timeout %v", tc.name, idle, server.IdleTimeout)
		}
		if tc.tr.MaxIdleConns != tc.total || tc.tr.MaxIdleConnsPerHost != 64 {
			t.Errorf("%s idle pool = %d total, %d per host; want %d and 64", tc.name, tc.tr.MaxIdleConns, tc.tr.MaxIdleConnsPerHost, tc.total)
		}
	}
}

type disposition struct{}

func (disposition) Error() string         { return "private native details must never cross transport" }
func (disposition) CleanupComplete() bool { return false }
func (disposition) NativeStarted() bool   { return true }

// stateEngine models state transitions, not an echo: restore requires a captured
// artifact, current credentials and a fresh token; removal changes observations.
type stateEngine struct {
	mu             sync.Mutex
	cfg            worker.Config
	storage        core.Storage
	live           map[string]core.Instance
	artifacts      map[string]core.Instance
	starts         int
	captures       int
	entered        chan struct{}
	release        chan struct{}
	removeErr      bool
	version        string
	restoreVersion string
}

func (e *stateEngine) Config() worker.Config { return e.cfg }
func (e *stateEngine) Provision(ctx context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	e.mu.Lock()
	e.starts++
	blocked := e.release
	e.mu.Unlock()
	if blocked != nil {
		select {
		case e.entered <- struct{}{}:
		default:
		}
		select {
		case <-blocked:
		case <-ctx.Done():
			return core.LifecycleResult{}, disposition{}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	expected := e.storage
	if i.StorageMode == "none" {
		expected = core.Storage{}
	}
	if !storageSelectionMatches(i, storage, expected) || i.EnvVars["PRIVATE_VALUE"] != "restored-value" || testEnvdPort(i) < 1024 || len(i.AccessToken) < 32 {
		return core.LifecycleResult{}, errors.New("private input lost")
	}
	if _, ok := e.live[i.ID]; ok {
		return core.LifecycleResult{}, errors.New("duplicate native provision")
	}
	e.live[i.ID] = i
	return core.LifecycleResult{EnvdVersion: e.version}, nil
}
func (e *stateEngine) Restore(ctx context.Context, i core.Instance, storage core.Storage, s core.Snapshot) (core.LifecycleResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	source, ok := e.artifacts[s.EngineRef]
	expected := e.storage
	if i.StorageMode == "none" {
		expected = core.Storage{}
	}
	if !ok || s.AccessToken != source.AccessToken || i.AccessToken == s.AccessToken || s.SourceID != source.ID || s.Owner.NodeID != source.Owner.NodeID || s.Owner.Incarnation != source.Owner.Incarnation || s.StorageBindingID != source.StorageBindingID || i.StorageBindingID != s.StorageBindingID || s.StorageMode != source.StorageMode || i.StorageMode != s.StorageMode || s.Endpoint != expected.Endpoint || s.Bucket != expected.Bucket || !storageSelectionMatches(i, storage, expected) || i.EnvVars["PRIVATE_VALUE"] != "restored-value" {
		return core.LifecycleResult{}, errors.New("snapshot identity or local storage lost")
	}
	e.live[i.ID] = i
	return core.LifecycleResult{EnvdVersion: e.restoreVersion}, nil
}

func storageSelectionMatches(i core.Instance, actual, expected core.Storage) bool {
	if core.ValidateStorageMode(i.StorageMode, i.StorageBindingID) != nil {
		return false
	}
	if i.StorageMode == "none" {
		return actual.Empty()
	}
	return actual.CredentialsFile == expected.CredentialsFile
}
func (e *stateEngine) Capture(ctx context.Context, i core.Instance, id string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.captures++
	source, ok := e.live[i.ID]
	if !ok || source.AccessToken != i.AccessToken {
		return "", errors.New("source unavailable")
	}
	ref := "platform-" + id + ":capture"
	e.artifacts[ref] = source
	return ref, nil
}
func (e *stateEngine) Unfreeze(ctx context.Context, i core.Instance) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.live[i.ID]; !ok {
		return errors.New("absent")
	}
	return nil
}
func (e *stateEngine) Remove(ctx context.Context, i core.Instance) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.removeErr {
		return errors.New("private native removal failed")
	}
	delete(e.live, i.ID)
	return nil
}
func (e *stateEngine) RemoveSnapshot(ctx context.Context, s core.Snapshot) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.artifacts, s.EngineRef)
	return nil
}
func (e *stateEngine) IsRunning(ctx context.Context, i core.Instance) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.live[i.ID]
	return ok, nil
}
func (e *stateEngine) RunningIDs(ctx context.Context) (map[string]bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ids := map[string]bool{}
	for id := range e.live {
		ids[id] = true
	}
	return ids, nil
}
func (e *stateEngine) SyncCredentials(ctx context.Context, i core.Instance, storage core.Storage) error {
	if storage.CredentialsFile != e.storage.CredentialsFile {
		return errors.New("wrong local credentials")
	}
	return nil
}

func (e *stateEngine) SnapshotRefs(ctx context.Context) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	refs := make([]string, 0, len(e.artifacts))
	for ref := range e.artifacts {
		refs = append(refs, ref)
	}
	return refs, nil
}

type harness struct {
	t          *testing.T
	cfg        Config
	engine     *stateEngine
	resources  *worker.NodeResources
	agent      *Agent
	server     *httptest.Server
	client     *Client
	controller TLSFiles
	ca         *testCA
}

// Publish an immutable instant. Readers include GC and DNS, not just callers
// holding the admission mutex.
func setWallTime(a *Agent, now time.Time) {
	clock := func() time.Time { return now }
	a.wallNow.Store(&clock)
}

// A WAL reader can see the committed phase before the executor reacquires mu
// to retire its reservations. Wait for both before inspecting in-memory state.
func waitIdlePhase(t *testing.T, a *Agent, id, want string, deadline time.Time) core.Instance {
	t.Helper()
	for {
		a.mu.Lock()
		i, phase, err := a.journal.instance(id)
		active := a.active[id]
		a.mu.Unlock()
		mustOK(t, err)
		if phase == want && !active {
			return i
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiting for %s: phase=%s active=%t", want, phase, active)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newHarness(t *testing.T, r *worker.NodeResources) *harness {
	return newHarnessPorts(t, r, 1024, 65535)
}
func newHarnessPorts(t *testing.T, r *worker.NodeResources, min, max int) *harness {
	t.Helper()
	h := newHarnessConfig(t, r, min, max)
	h.start()
	return h
}

// Build all identity/profile choices before any journal or TLS listener exists.
func newHarnessConfig(t *testing.T, r *worker.NodeResources, min, max int) *harness {
	t.Helper()
	ca := newCA(t)
	node, controller := ca.identity(t, "node-a"), ca.identity(t, "controller")
	storage := core.Storage{Endpoint: "https://storage.example.test", Bucket: "storage-data", Region: "us-east-1", Addresses: []string{"192.0.2.1"}, CredentialsFile: filepath.Join(t.TempDir(), "node-only.json"), ReadinessSHA256: strings.Repeat("a", 64)}
	home := t.TempDir()
	mustOK(t, os.Chmod(home, 0700))
	cfg := Config{ManagementBodyTimeoutSeconds: 2, ID: "node-a", ClusterID: "cluster-a", ControllerIdentity: "controller", StateDir: filepath.Join(t.TempDir(), "journal"), Listen: "127.0.0.1:0", ControlPlaneURL: "https://127.0.0.1:1", TemplateID: "fixed-template", TLS: node, Worker: worker.Config{Home: home, CPUCount: 1, MemoryMB: 64, DiskSizeMB: 256, OperationTimeoutSeconds: 3}, PortMin: min, PortMax: max, StorageBindings: []core.StorageBinding{{ID: "dataset-a", Storage: storage}}}
	e := &stateEngine{cfg: cfg.Worker, storage: storage, live: map[string]core.Instance{}, artifacts: map[string]core.Instance{}}
	h := &harness{t: t, cfg: cfg, engine: e, resources: r, controller: controller, ca: ca}
	t.Cleanup(func() { h.stop() })
	return h
}
func (h *harness) start() {
	h.t.Helper()
	var err error
	h.agent, err = New(h.cfg, h.engine, h.resources)
	if err != nil {
		h.t.Fatal(err)
	}
	server, err := h.agent.newHTTPServer()
	if err != nil {
		h.t.Fatal(err)
	}
	h.server = httptest.NewUnstartedServer(server.Handler)
	h.server.Config.ConnContext = server.ConnContext
	h.server.TLS = server.TLSConfig
	h.server.StartTLS()
	h.client, err = NewClient(ClientConfig{Address: h.server.URL, TLS: h.controller, NodeID: h.cfg.ID, Incarnation: h.agent.Incarnation(), ControllerIdentity: h.cfg.ControllerIdentity, ClusterID: h.cfg.ClusterID, Worker: h.cfg.Worker})
	if err != nil {
		h.t.Fatal(err)
	}
}
func (h *harness) stop() {
	if h.server != nil {
		h.server.Close()
		h.server = nil
	}
	if h.agent != nil {
		h.agent.Close()
		h.agent = nil
	}
	if h.client != nil {
		h.client.Close()
	}
}
func (h *harness) request() CreateRequest {
	id, e := h.agent.newID(false)
	mustOK(h.t, e)
	return CreateRequest{ID: id, TemplateID: h.cfg.TemplateID, StorageBindingID: "dataset-a", TimeoutSeconds: 3600, EnvVars: map[string]string{"PRIVATE_VALUE": "restored-value"}, Metadata: map[string]string{"source": "captured"}}
}

type startupBuilderEngine struct {
	*stateEngine
	orphan string
	err    error
}

func (e *startupBuilderEngine) ReapOrphanedBuildVMs(ctx context.Context) error {
	if e.err != nil {
		return e.err
	}
	return e.Remove(ctx, core.Instance{ID: e.orphan})
}

func TestStartupOwnershipReapsBuildersBeforeInventory(t *testing.T) {
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	h := newHarnessConfig(t, r, 43000, 43010)
	engine := &startupBuilderEngine{stateEngine: h.engine, orphan: "template-builder-orphan", err: errors.New("slot cleanup failed")}
	engine.live[engine.orphan] = core.Instance{ID: engine.orphan}
	if _, err := NewLocal(h.cfg, engine, r); !errors.Is(err, engine.err) {
		t.Fatalf("startup ignored failed cleanup: %v", err)
	}
	engine.err = nil
	for _, id := range []string{"template-builder-misplaced", "foreign"} {
		engine.live[id] = core.Instance{ID: id}
		if _, err := NewLocal(h.cfg, engine, r); err == nil || err.Error() != "untracked native execution requires controlled import" {
			t.Fatalf("untracked %q did not fence startup: %v", id, err)
		}
		delete(engine.live, id)
	}
	engine.live[engine.orphan] = core.Instance{ID: engine.orphan}
	service, err := NewLocal(h.cfg, engine, r)
	mustOK(t, err)
	mustOK(t, service.Close())
	if len(engine.live) != 0 {
		t.Fatalf("unreaped native execution: %v", engine.live)
	}
}

func testServices(t *testing.T, run func(*testing.T, *harness, Service)) {
	t.Helper()
	for _, mode := range []string{"remote", "local"} {
		t.Run(mode, func(t *testing.T) {
			r, e := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 20})
			mustOK(t, e)
			t.Cleanup(func() { r.Close() })
			h := newHarness(t, r)
			var service Service = h.client
			if mode == "local" {
				h.stop()
				s, e := NewLocal(h.cfg, h.engine, r)
				mustOK(t, e)
				h.agent = s.(*Agent)
				service = s
			}
			run(t, h, service)
		})
	}
}
func mustOK(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func requirePending(t *testing.T, e error) {
	t.Helper()
	var out *Error
	if !errors.As(e, &out) || !out.Pending || out.CleanupComplete() {
		t.Fatalf("expected retained uncertainty, got %v", e)
	}
}

func TestAgentHTTPSBehavior(t *testing.T) {
	testServices(t, func(t *testing.T, h *harness, s Service) {
		ctx := context.Background()
		q := h.request()
		i, e := s.Create(ctx, q)
		mustOK(t, e)
		replayed, e := s.Create(ctx, q)
		mustOK(t, e)
		if i.ID != replayed.ID || i.AccessToken != replayed.AccessToken || !sameTestPorts(i, replayed) || i.CreatedAt.IsZero() || !i.ExpiresAt.Equal(i.CreatedAt.Add(time.Hour)) {
			t.Fatal("durable node result or ready lifetime changed")
		}
		page, e := s.Instances(ctx, CatalogRequest{Limit: 1})
		mustOK(t, e)
		if len(page.Items) != 1 || page.Items[0].AccessToken != "" || page.Items[0].EnvVars != nil || page.Running != 1 || !page.Complete {
			t.Fatal("catalog disclosure or running count")
		}
		artifact, e := s.Capture(ctx, i.ID, "logical-capture")
		mustOK(t, e)
		again, e := s.Capture(ctx, i.ID, "logical-capture")
		mustOK(t, e)
		if artifact.ID != again.ID {
			t.Fatal("capture replay changed identity")
		}
		_, e = s.RefreshStorage(ctx, i.ID, "refresh-1")
		mustOK(t, e)
		mustOK(t, s.Remove(ctx, i.ID))
		restored, e := s.RestoreSandbox(ctx, artifact.ID, h.request())
		mustOK(t, e)
		if restored.AccessToken == i.AccessToken || restored.EnvVars["PRIVATE_VALUE"] != "restored-value" {
			t.Fatal("fork lost captured identity or specification")
		}
		mustOK(t, s.Remove(ctx, restored.ID))
		mustOK(t, s.RemoveSnapshot(ctx, artifact.ID))
		if _, e = s.Instance(ctx, i.ID); !errors.Is(e, ErrNotFound) {
			t.Fatal("removed instance remained visible")
		}
		proof, e := ProveQuiescent(ctx, s)
		mustOK(t, e)
		if proof.Owner != i.Owner {
			t.Fatal("proof owner changed")
		}
	})
}

func TestLoadRejectsUnknownAndPublicConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	mustOK(t, os.WriteFile(path, []byte(`{"simulation":true}`), 0600))
	if _, e := Load(path); e == nil {
		t.Fatal("unknown config accepted")
	}
	mustOK(t, os.Chmod(path, 0644))
	if _, e := Load(path); e == nil {
		t.Fatal("public config accepted")
	}
}
func TestTransportNeverReturnsRawFailureBody(t *testing.T) {
	ca := newCA(t)
	node, controller := ca.identity(t, "node-a"), ca.identity(t, "controller")
	tc, e := tlsMaterial(node, "node-a")
	mustOK(t, e)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(502)
		io.WriteString(w, "PRIVATE_RUNTIME_DIAGNOSTICS")
	}))
	server.TLS = tc
	server.StartTLS()
	defer server.Close()
	c, e := NewClient(ClientConfig{Address: server.URL, TLS: controller, NodeID: "node-a", Incarnation: "known", ControllerIdentity: "controller", ClusterID: "cluster", Worker: worker.Config{CPUCount: 1, MemoryMB: 64, DiskSizeMB: 256, OperationTimeoutSeconds: 1}})
	mustOK(t, e)
	defer c.Close()
	_, e = c.Info(context.Background())
	requirePending(t, e)
	if strings.Contains(e.Error(), "PRIVATE") {
		t.Fatal("raw failure leaked")
	}
}

func (e *stateEngine) ProveInstance(ctx context.Context, i core.Instance, storage core.Storage) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	actual, ok := e.live[i.ID]
	if !ok || actual.Owner != i.Owner || !sameTestPorts(actual, i) || actual.AccessToken != i.AccessToken || actual.StorageMode != i.StorageMode || actual.StorageBindingID != i.StorageBindingID || actual.CPUCount != i.CPUCount || actual.MemoryMB != i.MemoryMB || actual.DiskSizeMB != i.DiskSizeMB || !storageSelectionMatches(i, storage, e.storage) {
		return errors.New("fixture native identity mismatch")
	}
	return nil
}

func (e *stateEngine) ProveSnapshot(ctx context.Context, s core.Snapshot) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	source, ok := e.artifacts[s.EngineRef]
	if !ok || source.ID != s.SourceID || source.AccessToken != s.AccessToken || source.StorageMode != s.StorageMode || source.StorageBindingID != s.StorageBindingID {
		return errors.New("fixture artifact identity mismatch")
	}
	return nil
}

func sameInstanceCustody(a, b *core.Instance) bool {
	left, right := *a, *b
	left.EnvdObservation, right.EnvdObservation = core.EnvdObservation{}, core.EnvdObservation{}
	return sameInstanceIdentity(left, right)
}
