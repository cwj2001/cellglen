package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/worker"
)

// This adapter exercises node-owned lifecycle state and real HTTPS/relay behavior.
// It does not qualify native VM execution or physical-node resource admission.
type controllerStateEngine struct {
	mu                sync.Mutex
	cfg               worker.Config
	storage           map[string]core.Storage
	live              map[string]core.Instance
	snapshots         map[string]core.Instance
	files             map[string]string
	refreshErr        error
	suspensionFreeze  map[string]string
	suspensionRunning map[string]worker.SuspensionIntent
	version           string
	allowEmptyEnv     bool
}

func (e *controllerStateEngine) Config() worker.Config { return e.cfg }
func (e *controllerStateEngine) Provision(_ context.Context, i core.Instance, storage core.Storage) (core.LifecycleResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if core.ValidateStorageMode(i.StorageMode, i.StorageBindingID) != nil || i.StorageMode == "none" && !storage.Empty() {
		return core.LifecycleResult{}, errors.New("contradictory storage selection")
	}
	envdPort, reserved := i.HostPort(core.EnvdPort)
	if storage.CredentialsFile != e.storage[i.StorageBindingID].CredentialsFile || (!e.allowEmptyEnv && i.EnvVars["PRIVATE"] != "retained") || i.AccessToken == "" || reserved && envdPort < 1024 || core.ValidateGuestPortMappings(i.Ports) != nil {
		return core.LifecycleResult{}, errors.New("private execution inputs missing")
	}
	if _, ok := e.live[i.ID]; ok {
		return core.LifecycleResult{}, errors.New("duplicate live execution")
	}
	e.live[i.ID] = i
	return core.LifecycleResult{EnvdVersion: e.version}, nil
}
func (e *controllerStateEngine) Restore(_ context.Context, i core.Instance, storage core.Storage, s core.Snapshot) (core.LifecycleResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	source, ok := e.snapshots[s.EngineRef]
	if !ok || source.Owner != s.Owner || source.StorageBindingID != s.StorageBindingID || i.StorageBindingID != s.StorageBindingID || source.StorageMode != s.StorageMode || i.StorageMode != s.StorageMode || source.AccessToken != s.AccessToken || source.ID != s.SourceID || i.AccessToken == s.AccessToken || (!e.allowEmptyEnv && i.EnvVars["PRIVATE"] != "retained") || storage.CredentialsFile != e.storage[i.StorageBindingID].CredentialsFile || i.StorageMode == "none" && !storage.Empty() {
		return core.LifecycleResult{}, errors.New("snapshot identity or storage lost")
	}
	e.live[i.ID] = i
	return core.LifecycleResult{EnvdVersion: e.version}, nil
}
func (e *controllerStateEngine) Capture(_ context.Context, i core.Instance, id string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	source, ok := e.live[i.ID]
	if !ok {
		return "", errors.New("absent source")
	}
	ref := "platform-" + id + ":capture"
	e.snapshots[ref] = source
	return ref, nil
}
func (e *controllerStateEngine) Unfreeze(_ context.Context, i core.Instance) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.live[i.ID]; !ok {
		return errors.New("absent execution")
	}
	return nil
}
func (e *controllerStateEngine) Remove(_ context.Context, i core.Instance) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.live, i.ID)
	return nil
}
func (e *controllerStateEngine) RemoveSnapshot(_ context.Context, s core.Snapshot) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.snapshots, s.EngineRef)
	return nil
}
func (e *controllerStateEngine) IsRunning(_ context.Context, i core.Instance) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.live[i.ID]
	return ok, nil
}
func (e *controllerStateEngine) RunningIDs(context.Context) (map[string]bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]bool)
	for id := range e.live {
		out[id] = true
	}
	return out, nil
}
func (e *controllerStateEngine) SyncCredentials(_ context.Context, i core.Instance, storage core.Storage) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.live[i.ID]; !ok || storage.CredentialsFile != e.storage[i.StorageBindingID].CredentialsFile {
		return errors.New("wrong execution storage")
	}
	return e.refreshErr
}
func (e *controllerStateEngine) guest(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	authorized := false
	for _, i := range e.live {
		if r.Header.Get("X-Access-Token") == i.AccessToken {
			authorized = true
		}
	}
	if !authorized {
		http.Error(w, "token rejected", 401)
		return
	}
	for _, h := range []string{nodeagent.HeaderNodeID, nodeagent.HeaderIncarnation, nodeagent.HeaderGeneration, nodeagent.HeaderClusterID, "X-API-KEY"} {
		if r.Header.Get(h) != "" {
			http.Error(w, "private header leaked", 400)
			return
		}
	}
	if r.Method == http.MethodPost {
		b, err := io.ReadAll(io.LimitReader(r.Body, 1024))
		if err != nil {
			http.Error(w, "body unavailable", 400)
			return
		}
		e.files[r.URL.Query().Get("path")] = string(b)
		w.WriteHeader(204)
		return
	}
	value, ok := e.files[r.URL.Query().Get("path")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	io.WriteString(w, value)
}

type controllerCA struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	dir    string
	serial int64
	root   []byte
}

func newControllerCA(t *testing.T) *controllerCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "controller test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &controllerCA{cert: cert, key: key, dir: t.TempDir(), serial: 1, root: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}
func (c *controllerCA) identity(t *testing.T, name string) nodeagent.TLSFiles {
	t.Helper()
	return c.issueIdentity(t, name, nil)
}

func (c *controllerCA) issueIdentity(t *testing.T, name string, uris []*url.URL) nodeagent.TLSFiles {
	t.Helper()
	c.serial++
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(c.serial), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	cert.URIs = uris
	der, err := x509.CreateCertificate(rand.Reader, cert, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	files := nodeagent.TLSFiles{CertFile: filepath.Join(c.dir, name+".pem"), KeyFile: filepath.Join(c.dir, name+".key"), CAFile: filepath.Join(c.dir, "ca.pem")}
	for path, data := range map[string][]byte{files.CertFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), files.KeyFile: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private}), files.CAFile: c.root} {
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return files
}
func controllerHTTPClient(t *testing.T, files nodeagent.TLSFiles, identity string) *http.Client {
	t.Helper()
	tc, err := nodeagent.ClientTLS(files, identity)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: tc, Proxy: nil}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

type controllerHTTPFixture struct {
	t             *testing.T
	app           *Server
	server        *httptest.Server
	public, admin *http.Client
	nodes         []*httptest.Server
	nodeClients   []*http.Client
	heartbeats    []core.NodeHeartbeat
	engines       []*controllerStateEngine
	resources     *worker.NodeResources
	key           string
}

func newControllerHTTPFixture(t *testing.T) *controllerHTTPFixture {
	t.Helper()
	return newControllerHTTPFixtureWithHandler(t, nil)
}

func newControllerHTTPFixtureWithHandler(t *testing.T, wrap func(int, http.Handler) http.Handler) *controllerHTTPFixture {
	t.Helper()
	return newControllerHTTPFixtureWithCapacity(t, wrap, 2, 1)
}

func newControllerHTTPFixtureWithCapacity(t *testing.T, wrap func(int, http.Handler) http.Handler, nodeCount, capacity int) *controllerHTTPFixture {
	t.Helper()
	return newControllerHTTPFixtureConfigured(t, wrap, nodeCount, capacity, nil)
}

// Settle the sampler's complete-input prerequisite before the asserted request.
// HTTP state fixtures use numeric raw observations with production calculation
// and ledger; callers never retry a request or rewrite an acceptance verdict.
func requireControllerResourceReady(t *testing.T, resources *worker.NodeResources, profile worker.Config) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	admission := resources.Admission(resources.StartupCPUDemand(profile.CPUCount), int64(profile.MemoryMB)<<20)
	if !admission.Accepting {
		t.Logf("waiting for fixture resource observation: %+v", admission)
	}
	for !admission.Accepting {
		if time.Now().After(deadline) {
			t.Fatalf("controller fixture resource prerequisite unavailable: %+v", admission)
		}
		time.Sleep(10 * time.Millisecond)
		admission = resources.Admission(resources.StartupCPUDemand(profile.CPUCount), int64(profile.MemoryMB)<<20)
	}
}

func newControllerHTTPFixtureConfigured(t *testing.T, wrap func(int, http.Handler) http.Handler, nodeCount, capacity int, configure func(*Config)) *controllerHTTPFixture {
	return newControllerHTTPFixtureWithNodeConfiguration(t, wrap, nodeCount, capacity, configure, nil)
}

func newControllerHTTPFixtureWithNodeConfiguration(t *testing.T, wrap func(int, http.Handler) http.Handler, nodeCount, capacity int, configure func(*Config), configureNode func(int, *nodeagent.Config)) *controllerHTTPFixture {
	return newControllerHTTPFixtureWithEngine(t, wrap, nodeCount, capacity, configure, configureNode, nil)
}

// Native capability fixtures still use real node journals and HTTPS clients;
// only the engine boundary is substituted, never the node Service contract.
func newControllerHTTPFixtureWithEngine(t *testing.T, wrap func(int, http.Handler) http.Handler, nodeCount, capacity int, configure func(*Config), configureNode func(int, *nodeagent.Config), engineFor func(*controllerStateEngine, *worker.NodeResources) worker.Engine) *controllerHTTPFixture {
	t.Helper()
	ctx := context.Background()
	ca := newControllerCA(t)
	controller := ca.identity(t, "controller")
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "shared-pool"), MemoryPoolBytes: 1 << 30}, newControllerResourceObservations())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	profile := worker.Config{Home: t.TempDir(), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 2}
	if err := os.Chmod(profile.Home, 0700); err != nil {
		t.Fatal("cannot protect fixture native home")
	}
	storage := core.Storage{Endpoint: "https://storage.example.test", Bucket: "dataset-a", Region: "us-east-1", Addresses: []string{"192.0.2.1"}, CredentialsFile: filepath.Join(t.TempDir(), "node-only-a.json"), ReadinessSHA256: strings.Repeat("a", 64)}
	otherStorage := storage
	otherStorage.Bucket = "dataset-b"
	otherStorage.CredentialsFile = filepath.Join(t.TempDir(), "node-only-b.json")
	bindings := []core.StorageBinding{{ID: "dataset-a", Storage: storage}, {ID: "dataset-b", Storage: otherStorage}}
	f := &controllerHTTPFixture{t: t, key: "test-api-key", resources: resources}
	var nodes []core.NodeConfig
	for index := range nodeCount {
		id := "node-" + string(rune('a'+index))
		files := ca.identity(t, id)
		engine := &controllerStateEngine{version: "0.11.7-fixture.node", cfg: profile, storage: map[string]core.Storage{"dataset-a": storage, "dataset-b": otherStorage}, live: make(map[string]core.Instance), snapshots: make(map[string]core.Instance), files: make(map[string]string)}
		guest := httptest.NewServer(http.HandlerFunc(engine.guest))
		t.Cleanup(guest.Close)
		_, portText, _ := net.SplitHostPort(guest.Listener.Addr().String())
		port, _ := strconv.Atoi(portText)
		if capacity > 1 {
			port = 40000 + index*capacity
		}
		nodeConfig := nodeagent.Config{ManagementBodyTimeoutSeconds: 2, ID: id, ClusterID: "controller-test", ControllerIdentity: "controller", StateDir: filepath.Join(t.TempDir(), "journal"), Listen: "127.0.0.1:0", ControlPlaneURL: "https://127.0.0.1:1", TemplateID: "test", TLS: files, Worker: profile, StorageBindings: bindings, PortMin: port, PortMax: port + capacity - 1, MaxInstances: capacity, MaxSnapshots: 32}
		if configureNode != nil {
			configureNode(index, &nodeConfig)
			engine.cfg = nodeConfig.Worker
		}
		var execution worker.Engine = engine
		if engineFor != nil {
			execution = engineFor(engine, resources)
		}
		agent, err := nodeagent.New(nodeConfig, execution, resources)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { agent.Close() })
		tc, err := nodeagent.ServerTLS(files)
		if err != nil {
			t.Fatal(err)
		}
		handler := agent.Handler()
		if wrap != nil {
			handler = wrap(len(f.nodes), handler)
		}
		server := httptest.NewUnstartedServer(handler)
		server.TLS = tc
		server.StartTLS()
		t.Cleanup(server.Close)
		f.nodes = append(f.nodes, server)
		f.nodeClients = append(f.nodeClients, controllerHTTPClient(t, files, id))
		f.engines = append(f.engines, engine)
		nodes = append(nodes, core.NodeConfig{ID: id, Address: server.URL, TemplateID: nodeConfig.TemplateID, MaxInstances: nodeConfig.MaxInstances, PortMin: nodeConfig.PortMin, PortMax: nodeConfig.PortMax, CPUCount: nodeConfig.Worker.CPUCount, MemoryMB: nodeConfig.Worker.MemoryMB, DiskSizeMB: nodeConfig.Worker.DiskSizeMB})
		f.heartbeats = append(f.heartbeats, core.NodeHeartbeat{ID: id, Incarnation: agent.Incarnation(), TemplateID: nodeConfig.TemplateID, CPUCount: nodeConfig.Worker.CPUCount, MemoryMB: nodeConfig.Worker.MemoryMB, DiskSizeMB: nodeConfig.Worker.DiskSizeMB, Accepting: true})
	}
	controllerBindings := make([]core.StorageBinding, len(bindings))
	copy(controllerBindings, bindings)
	for index := range controllerBindings {
		controllerBindings[index].Storage.CredentialsFile = filepath.Join(t.TempDir(), "must-not-cross-wire.json")
	}
	pg := testpg.New(t)
	cfg := Config{ManagementBodyTimeoutSeconds: 2, Listen: "127.0.0.1:0", DataDir: pg.DataDir, PostgresDSNFile: pg.DSNFile, PostgresSchema: pg.Schema, TemplateID: "test", DefaultTimeoutSeconds: 300, MaxTimeoutSeconds: 600, MaxInstances: nodeCount * capacity, Worker: profile, Nodes: nodes, TLS: &controller, ControllerIdentity: "controller", ClusterID: "controller-test", APIKeySHA256: fmtHash(f.key), DefaultStorageBindingID: "dataset-a", StorageBindings: controllerBindings}
	if configure != nil {
		configure(&cfg)
	}
	if _, err := PublishConfiguration(ctx, cfg, 0); err != nil {
		t.Fatal(err)
	}
	f.app, err = New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.app.Close() })
	tc, err := f.app.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	f.server = httptest.NewUnstartedServer(f.app)
	f.server.TLS = tc
	if len(tc.Certificates) == 0 {
		// StartTLS inserts a test certificate into an empty Certificates list.
		// Use the live config unchanged so IP clients without SNI still call
		// the controller's GetCertificate and verify the fixture's own CA.
		f.server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return tc, nil
		}}
	}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	f.admin = controllerHTTPClient(t, controller, "controller")
	publicTLS := tc.Clone()
	publicTLS.Certificates = nil
	publicTLS.ClientAuth = 0
	publicTLS.RootCAs = tc.ClientCAs
	transport := &http.Transport{TLSClientConfig: publicTLS, Proxy: nil}
	t.Cleanup(transport.CloseIdleConnections)
	f.public = &http.Client{Transport: transport, Timeout: 5 * time.Second}
	requireControllerResourceReady(t, resources, profile)
	for index := range f.heartbeats {
		f.heartbeat(index)
	}
	return f
}
func (f *controllerHTTPFixture) heartbeat(index int) {
	h := f.heartbeats[index]
	data, _ := json.Marshal(h)
	request, _ := http.NewRequest(http.MethodPost, f.server.URL+"/internal/nodes/heartbeat", bytes.NewReader(data))
	request.Header.Set(nodeagent.HeaderClusterID, "controller-test")
	request.Header.Set(nodeagent.HeaderNodeID, h.ID)
	request.Header.Set(nodeagent.HeaderIncarnation, h.Incarnation)
	request.Header.Set(nodeagent.HeaderGeneration, "0")
	response, err := f.nodeClients[index].Do(request)
	if err != nil {
		f.t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		f.t.Fatalf("heartbeat status %d", response.StatusCode)
	}
}
func (f *controllerHTTPFixture) request(client *http.Client, method, path, body string, headers map[string]string, want int) map[string]any {
	f.t.Helper()
	request, err := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	request.Header.Set("X-API-KEY", f.key)
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response, err := client.Do(request)
	if err != nil {
		f.t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	if response.StatusCode != want {
		f.t.Fatalf("%s %s status=%d want=%d body=%s resources=%+v", method, path, response.StatusCode, want, data, f.resources.Admission(1000, 128<<20))
	}
	var result map[string]any
	_ = json.Unmarshal(data, &result)
	return result
}
func (f *controllerHTTPFixture) create(want int) map[string]any {
	return f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","envVars":{"PRIVATE":"retained"}}`, nil, want)
}
func (f *controllerHTTPFixture) state(index int, state string) {
	f.t.Helper()
	h := f.heartbeats[index]
	path := "/internal/nodes/" + h.ID
	request, err := http.NewRequest(http.MethodGet, f.server.URL+path+"/policy", nil)
	if err != nil {
		f.t.Fatal(err)
	}
	response, err := f.admin.Do(request)
	if err != nil {
		f.t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		f.t.Fatalf("policy read status=%d", response.StatusCode)
	}
	var observed desiredPolicy
	if err := json.NewDecoder(response.Body).Decode(&observed); err != nil {
		f.t.Fatal(err)
	}
	if observed.Incarnation != h.Incarnation || observed.Revision == 0 {
		f.t.Fatal("policy read changed the fixture's registered owner")
	}
	f.request(f.admin, http.MethodPost, path+"/"+state, nodePolicyRequestBody(observed), nil, http.StatusNoContent)
}

func (f *controllerHTTPFixture) ownerAndOtherNode(owner core.ExecutionOwner) (int, int) {
	f.t.Helper()
	ownerIndex, otherIndex := -1, -1
	for index, heartbeat := range f.heartbeats {
		if heartbeat.ID == owner.NodeID && heartbeat.Incarnation == owner.Incarnation {
			ownerIndex = index
		} else if heartbeat.ID != owner.NodeID {
			otherIndex = index
		}
	}
	if ownerIndex < 0 || otherIndex < 0 {
		f.t.Fatal("persisted owner does not match the configured two-node fixture")
	}
	return ownerIndex, otherIndex
}

func TestControllerHTTPSOwnerLifecycle(t *testing.T) {
	f := newControllerHTTPFixture(t)
	f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test"}`, map[string]string{"X-API-KEY": "wrong-service-key"}, 401)
	f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","storageBindingID":"missing"}`, nil, 400)
	f.request(f.public, "GET", "/internal/nodes", "", nil, 403)
	heartbeatBody, _ := json.Marshal(f.heartbeats[0])
	heartbeatHeaders := map[string]string{nodeagent.HeaderNodeID: "node-a", nodeagent.HeaderIncarnation: f.heartbeats[0].Incarnation, nodeagent.HeaderClusterID: "controller-test", nodeagent.HeaderGeneration: "0"}
	f.request(f.nodeClients[1], "POST", "/internal/nodes/heartbeat", string(heartbeatBody), heartbeatHeaders, 403)
	f.request(f.public, "POST", "/internal/nodes/heartbeat", string(heartbeatBody), heartbeatHeaders, 403)
	desired := f.request(f.admin, http.MethodGet, "/internal/nodes/node-a/policy", "", nil, http.StatusOK)
	drainBody, _ := json.Marshal(map[string]any{"actionId": nextNodePolicyTestActionID(), "incarnation": f.heartbeats[0].Incarnation, "expectedRevision": desired["revision"], "maxInstances": desired["maxInstances"], "maxSnapshots": desired["maxSnapshots"]})
	f.request(f.nodeClients[0], "POST", "/internal/nodes/node-a/drain", string(drainBody), nil, 403)
	a := f.create(201)
	id := a["sandboxID"].(string)
	token := a["envdAccessToken"].(string)
	if a["clientID"] != "controller-test" {
		t.Fatal("E2B clientID is not the deployment identity")
	}
	ia, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	ownerIndex, otherIndex := f.ownerAndOtherNode(ia.Owner)
	f.state(ownerIndex, "drain")
	f.heartbeat(ownerIndex) // A node heartbeat must not undo operator drain.
	b := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","storageBindingID":"dataset-b","envVars":{"PRIVATE":"retained"}}`, nil, 201)
	bid := b["sandboxID"].(string)
	ib, err := f.app.owned(context.Background(), bid)
	if err != nil {
		t.Fatal(err)
	}
	otherNode := f.heartbeats[otherIndex]
	if ib.Owner.NodeID != otherNode.ID || ib.Owner.Incarnation != otherNode.Incarnation {
		t.Fatalf("placement did not use the other configured node after owner drain: %s %s", ia.Owner.NodeID, ib.Owner.NodeID)
	}
	if ia.StorageBindingID != "dataset-a" || ib.StorageBindingID != "dataset-b" {
		t.Fatal("management storage binding selection was lost")
	}
	f.request(f.public, "GET", "/sandboxes/"+bid, "", nil, 200)
	listRequest, _ := http.NewRequest("GET", f.server.URL+"/v2/sandboxes", nil)
	listRequest.Header.Set("X-API-KEY", f.key)
	listResponse, err := f.public.Do(listRequest)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	decodeErr := json.NewDecoder(listResponse.Body).Decode(&rows)
	listResponse.Body.Close()
	if listResponse.StatusCode != 200 || decodeErr != nil || len(rows) != 2 {
		t.Fatalf("global management list unavailable: status=%d count=%d err=%v", listResponse.StatusCode, len(rows), decodeErr)
	}
	listed := map[string]bool{}
	for _, row := range rows {
		listed[row["sandboxID"].(string)] = true
		if _, leaked := row["envdAccessToken"]; leaked {
			t.Fatal("list leaked sandbox token")
		}
		if row["clientID"] != "controller-test" {
			t.Fatal("list clientID is not deployment-scoped")
		}
	}
	if !listed[id] || !listed[bid] {
		t.Fatal("management list filtered by storage binding")
	}
	wrongToken := map[string]string{"E2b-Sandbox-Id": id, "E2b-Sandbox-Port": "49983", "X-Access-Token": b["envdAccessToken"].(string)}
	f.request(f.public, "GET", "/files?path=proof", "", wrongToken, 401)
	f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200)
	f.request(f.public, "POST", "/v2/sandboxes/"+id+"/connect", `{}`, nil, 200)
	headers := map[string]string{"E2b-Sandbox-Id": id, "E2b-Sandbox-Port": "49983", "X-Access-Token": token, nodeagent.HeaderNodeID: "attacker", nodeagent.HeaderIncarnation: "attacker", nodeagent.HeaderGeneration: "999", nodeagent.HeaderClusterID: "attacker"}
	f.request(f.public, "POST", "/files?path=proof", "owner-retained", headers, 204)
	request, _ := http.NewRequest("GET", f.server.URL+"/files?path=proof", nil)
	for k, v := range headers {
		request.Header.Set(k, v)
	}
	response, err := f.public.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || string(data) != "owner-retained" {
		t.Fatalf("relay did not retain file state: %d %q", response.StatusCode, data)
	}
	f.request(f.public, "POST", "/v1/sandboxes/"+id+"/storage/refresh", `{}`, nil, 204)
	snapshot := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/snapshots", `{}`, nil, 201)
	sid := snapshot["id"].(string)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	f.request(f.public, "POST", "/v1/snapshots/"+sid+"/restore", `{}`, nil, 503) // No cross-node fallback while artifact owner drains.
	f.state(ownerIndex, "ready")
	restored := f.request(f.public, "POST", "/v1/snapshots/"+sid+"/restore", `{}`, nil, 201)
	rid := restored["sandboxID"].(string)
	ri, err := f.app.owned(context.Background(), rid)
	if err != nil {
		t.Fatal(err)
	}
	if ri.Owner != ia.Owner || ri.StorageBindingID != ia.StorageBindingID || rid == id || restored["envdAccessToken"] == token {
		t.Fatal("retained artifact lost owner, mount binding or token rotation")
	}
	f.request(f.public, "GET", "/files?path=proof", "", headers, 502)
	f.request(f.public, "DELETE", "/v1/snapshots/"+sid, "", nil, 204)
	f.request(f.public, "DELETE", "/sandboxes/"+rid, "", nil, 204)
	f.request(f.public, "DELETE", "/sandboxes/"+bid, "", nil, 204)
	active, err := f.app.router.catalog(context.Background(), false)
	if err != nil || len(active) != 0 {
		t.Fatalf("owned cleanup retained running instances: %d %v", len(active), err)
	}
}

func TestControllerExplicitNoneAndLegacyDefaults(t *testing.T) {
	f := newControllerHTTPFixture(t)
	for _, body := range []string{
		`{"templateID":"test","storageMode":"future"}`,
		`{"templateID":"test","storageMode":"none","storageBindingID":"dataset-a"}`,
		`{"templateID":"test","storageMode":"binding"}`,
		`{"templateID":"test","storageMode":"none","endpoint":"https://untrusted.example"}`,
	} {
		f.request(f.public, "POST", "/v2/sandboxes", body, nil, 400)
	}
	legacy := f.create(201)
	li, err := f.app.owned(context.Background(), legacy["sandboxID"].(string))
	if err != nil || li.StorageMode != "binding" || li.StorageBindingID != "dataset-a" {
		t.Fatalf("omission changed the canonical default binding: %+v %v", li, err)
	}
	none := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, 201)
	id, token := none["sandboxID"].(string), none["envdAccessToken"].(string)
	i, err := f.app.owned(context.Background(), id)
	if err != nil || i.StorageMode != "none" || i.StorageBindingID != "" {
		t.Fatalf("explicit none selected the configured default: %+v %v", i, err)
	}
	headers := map[string]string{"E2b-Sandbox-Id": id, "E2b-Sandbox-Port": "49983", "X-Access-Token": token}
	f.request(f.public, "POST", "/files?path=none-proof", "private-disk-state", headers, 204)
	f.request(f.public, "POST", "/v1/sandboxes/"+id+"/storage/refresh", `{}`, nil, 409)
	snapshot := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/snapshots", `{}`, nil, 201)
	sid := snapshot["id"].(string)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	restored := f.request(f.public, "POST", "/v1/snapshots/"+sid+"/restore", `{}`, nil, 201)
	rid := restored["sandboxID"].(string)
	ri, err := f.app.owned(context.Background(), rid)
	if err != nil || ri.StorageMode != "none" || ri.StorageBindingID != "" || ri.Owner != i.Owner || restored["envdAccessToken"] == token || rid == id {
		t.Fatalf("source-deleted restore lost captured none contract: %+v %v", ri, err)
	}
	headers["E2b-Sandbox-Id"] = rid
	f.request(f.public, "GET", "/files?path=none-proof", "", headers, 401)
	f.request(f.public, "DELETE", "/sandboxes/"+rid, "", nil, 204)
	f.request(f.public, "DELETE", "/v1/snapshots/"+sid, "", nil, 204)
	f.request(f.public, "DELETE", "/sandboxes/"+li.ID, "", nil, 204)
	explicit := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","storageMode":"binding","storageBindingID":"dataset-b","envVars":{"PRIVATE":"retained"}}`, nil, 201)
	bound, err := f.app.owned(context.Background(), explicit["sandboxID"].(string))
	if err != nil || bound.StorageMode != "binding" || bound.StorageBindingID != "dataset-b" {
		t.Fatal("explicit binding lost its canonical mode")
	}
	f.request(f.public, "DELETE", "/sandboxes/"+bound.ID, "", nil, 204)
}

func TestControllerZeroBusinessBindingsRequiresExplicitNone(t *testing.T) {
	f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(c *Config) {
		c.StorageBindings = nil
		c.DefaultStorageBindingID = ""
	})
	f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","envVars":{"PRIVATE":"retained"}}`, nil, 400)
	f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","storageMode":"binding","storageBindingID":"dataset-a","envVars":{"PRIVATE":"retained"}}`, nil, 400)
	created := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","storageMode":"none","envVars":{"PRIVATE":"retained"}}`, nil, 201)
	id := created["sandboxID"].(string)
	i, err := f.app.owned(context.Background(), id)
	if err != nil || i.StorageMode != "none" || i.StorageBindingID != "" {
		t.Fatal("zero-binding deployment changed explicit selection")
	}
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
}

func TestControllerDefaultStorageModeNone(t *testing.T) {
	t.Run("zero bindings with defaultStorageMode none accepts stock E2B create", func(t *testing.T) {
		f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(c *Config) {
			c.StorageBindings = nil
			c.DefaultStorageBindingID = ""
			c.DefaultStorageMode = "none"
		})
		// Minimal official E2B SDK payload (templateID only, zero storageMode/envVars).
		for _, eng := range f.engines {
			eng.mu.Lock()
			eng.allowEmptyEnv = true
			eng.mu.Unlock()
		}
		minimal := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test"}`, nil, 201)
		minID := minimal["sandboxID"].(string)
		mi, err := f.app.owned(context.Background(), minID)
		if err != nil || mi.StorageMode != "none" || mi.StorageBindingID != "" {
			t.Fatalf("minimal E2B create did not select storageMode none: %+v err=%v", mi, err)
		}
		f.request(f.public, "DELETE", "/sandboxes/"+minID, "", nil, 204)
		for _, eng := range f.engines {
			eng.mu.Lock()
			eng.allowEmptyEnv = false
			eng.mu.Unlock()
		}

		// Stock official E2B SDK POST /v2/sandboxes omits storageMode and storageBindingID.
		created := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","envVars":{"PRIVATE":"retained"}}`, nil, 201)
		id := created["sandboxID"].(string)
		i, err := f.app.owned(context.Background(), id)
		if err != nil || i.StorageMode != "none" || i.StorageBindingID != "" {
			t.Fatalf("defaultStorageMode=none did not propagate storageMode none end-to-end: %+v err=%v", i, err)
		}
		f.request(f.public, "POST", "/v1/sandboxes/"+id+"/storage/refresh", `{}`, nil, 409)
		snapshot := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/snapshots", `{}`, nil, 201)
		sid := snapshot["id"].(string)
		f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
		restored := f.request(f.public, "POST", "/v1/snapshots/"+sid+"/restore", `{}`, nil, 201)
		rid := restored["sandboxID"].(string)
		ri, err := f.app.owned(context.Background(), rid)
		if err != nil || ri.StorageMode != "none" || ri.StorageBindingID != "" {
			t.Fatalf("restored sandbox lost storageMode none: %+v err=%v", ri, err)
		}
		f.request(f.public, "DELETE", "/sandboxes/"+rid, "", nil, 204)
		f.request(f.public, "DELETE", "/v1/snapshots/"+sid, "", nil, 204)
		// Explicit binding still fails cleanly with 400 when no bindings exist.
		f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","storageMode":"binding","storageBindingID":"dataset-a"}`, nil, 400)
	})

	t.Run("configured storageBindings without default still rejects omitted storageMode", func(t *testing.T) {
		f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(c *Config) {
			c.DefaultStorageBindingID = ""
			c.DefaultStorageMode = ""
		})
		f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","envVars":{"PRIVATE":"retained"}}`, nil, 400)
		// Explicit binding still succeeds.
		explicit := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","storageMode":"binding","storageBindingID":"dataset-a","envVars":{"PRIVATE":"retained"}}`, nil, 201)
		id := explicit["sandboxID"].(string)
		f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	})

	t.Run("configured storageBindings with defaultStorageMode none defaults to none while allowing explicit binding", func(t *testing.T) {
		f := newControllerHTTPFixtureConfigured(t, nil, 1, 1, func(c *Config) {
			c.DefaultStorageBindingID = ""
			c.DefaultStorageMode = "none"
		})
		def := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","envVars":{"PRIVATE":"retained"}}`, nil, 201)
		defID := def["sandboxID"].(string)
		di, err := f.app.owned(context.Background(), defID)
		if err != nil || di.StorageMode != "none" || di.StorageBindingID != "" {
			t.Fatalf("omitted storageMode did not select default none: %+v err=%v", di, err)
		}
		f.request(f.public, "DELETE", "/sandboxes/"+defID, "", nil, 204)

		bound := f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","storageMode":"binding","storageBindingID":"dataset-a","envVars":{"PRIVATE":"retained"}}`, nil, 201)
		boundID := bound["sandboxID"].(string)
		bi, err := f.app.owned(context.Background(), boundID)
		if err != nil || bi.StorageMode != "binding" || bi.StorageBindingID != "dataset-a" {
			t.Fatalf("explicit binding failed under defaultStorageMode=none: %+v err=%v", bi, err)
		}
		f.request(f.public, "DELETE", "/sandboxes/"+boundID, "", nil, 204)
	})

	t.Run("config validation rejects invalid or conflicting defaultStorageMode", func(t *testing.T) {
		base := Config{
			Listen:                       "127.0.0.1:8443",
			TemplateID:                   "base",
			ManagementBodyTimeoutSeconds: 2,
			DefaultTimeoutSeconds:        60,
			MaxTimeoutSeconds:            600,
			MaxInstances:                 1,
			MaxSnapshots:                 1,
			PortMin:                      40000,
			PortMax:                      40010,
			Worker:                       worker.Config{CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 30},
			APIKeySHA256:                 fmtHash("test-key"),
			StorageBindings: []core.StorageBinding{{
				ID: "dataset-a",
				Storage: core.Storage{
					Endpoint:        "https://storage.example.internal",
					Bucket:          "bucket",
					Region:          "us-east-1",
					Addresses:       []string{"127.0.0.1"},
					CredentialsFile: "/tmp/creds.json",
					CAFile:          "/tmp/ca.pem",
					ReadinessSHA256: strings.Repeat("a", 64),
				},
			}},
		}
		invalid := base
		invalid.DefaultStorageMode = "binding"
		if _, err := NormalizeConfigFields(invalid); err == nil {
			t.Fatal("accepted invalid defaultStorageMode=binding")
		}
		conflict := base
		conflict.DefaultStorageMode = "none"
		conflict.DefaultStorageBindingID = "dataset-a"
		if _, err := NormalizeConfigFields(conflict); err == nil {
			t.Fatal("accepted conflicting defaultStorageMode=none with defaultStorageBindingID")
		}
		valid := base
		valid.DefaultStorageMode = "none"
		if _, err := NormalizeConfigFields(valid); err != nil {
			t.Fatalf("rejected valid defaultStorageMode=none: %v", err)
		}
	})
}

func TestLocalGatewayDefaultStorageModeNone(t *testing.T) {
	profile := worker.Config{Home: t.TempDir(), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 2}
	if err := os.Chmod(profile.Home, 0700); err != nil {
		t.Fatal(err)
	}
	engine := &controllerStateEngine{
		version:       "0.11.7-fixture.node",
		cfg:           profile,
		storage:       map[string]core.Storage{},
		live:          make(map[string]core.Instance),
		snapshots:     make(map[string]core.Instance),
		files:         make(map[string]string),
		allowEmptyEnv: true,
	}
	guest := httptest.NewServer(http.HandlerFunc(engine.guest))
	t.Cleanup(guest.Close)
	_, portText, _ := net.SplitHostPort(guest.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30}, newControllerResourceObservations())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	service, err := nodeagent.NewLocal(nodeagent.Config{ManagementBodyTimeoutSeconds: 2, ID: "local", StateDir: filepath.Join(t.TempDir(), "journal"), ClusterID: "local-test", TemplateID: "base", Worker: profile, PortMin: port, PortMax: port, MaxInstances: 1, MaxSnapshots: 4}, engine, resources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	if err = service.ApplyPolicy(context.Background(), nodeagent.NodePolicy{Version: 1, MaxInstances: 1, MaxSnapshots: 4}); err != nil {
		t.Fatal(err)
	}
	info, err := service.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for !info.Heartbeat.Accepting {
		select {
		case <-deadline.C:
			t.Fatal("local node did not become accepting")
		case <-tick.C:
		}
		if info, err = service.Info(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	gateway := &sandboxGateway{
		cfg: Config{
			ManagementBodyTimeoutSeconds: 2,
			ClusterID:                    "local-test",
			TemplateID:                   "base",
			DefaultTimeoutSeconds:        300,
			MaxTimeoutSeconds:            600,
			DefaultStorageMode:           "none",
		},
		router:   newExecutionRouter(time.Minute),
		bindings: map[string]core.Storage{},
	}
	if err = gateway.router.install(&executionNode{config: core.NodeConfig{ID: "local", TemplateID: "base", CPUCount: profile.CPUCount, MemoryMB: profile.MemoryMB, DiskSizeMB: profile.DiskSizeMB, PortMin: port, PortMax: port, MaxInstances: 1}, info: info, service: service, heartbeat: info.Heartbeat, seen: time.Now(), policyVersion: 1, maxSnapshots: 4, capabilityObserved: true}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(gateway.managementInput(gateway.create))
	t.Cleanup(srv.Close)
	postCreate := func(body string) (int, []byte) {
		t.Helper()
		resp, err := srv.Client().Post(srv.URL+"/v2/sandboxes", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, raw
	}

	// Stock official E2B SDK payload (no storageMode, no envVars) returns 201 with storageMode=none.
	code, raw := postCreate(`{"templateID":"base"}`)
	if code != http.StatusCreated {
		t.Fatalf("expected 201 for stock E2B create with defaultStorageMode=none, got %d: %s", code, raw)
	}
	var desc map[string]any
	if err := json.Unmarshal(raw, &desc); err != nil {
		t.Fatal(err)
	}
	id := desc["sandboxID"].(string)
	inst, err := gateway.owned(context.Background(), id)
	if err != nil || inst.StorageMode != "none" || inst.StorageBindingID != "" {
		t.Fatalf("local gateway did not persist storageMode=none: %+v err=%v", inst, err)
	}
	if err := service.Remove(context.Background(), id); err != nil {
		t.Fatal(err)
	}

	// Without defaultStorageMode and with no defaultStorageBindingID, omitted storageMode still fails 400.
	gateway.cfg.DefaultStorageMode = ""
	code, raw = postCreate(`{"templateID":"base"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 when defaultStorageMode is empty and no default binding is configured, got %d: %s", code, raw)
	}
}

func TestControllerRequestedBindingFailureNeverDowngradesToNone(t *testing.T) {
	f := newControllerHTTPFixture(t)
	for _, engine := range f.engines {
		engine.mu.Lock()
		binding := engine.storage["dataset-a"]
		binding.CredentialsFile = "/unavailable-business-credentials"
		engine.storage["dataset-a"] = binding
		engine.mu.Unlock()
	}
	f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","storageMode":"binding","storageBindingID":"dataset-a","envVars":{"PRIVATE":"retained"}}`, nil, 502)
	for _, engine := range f.engines {
		engine.mu.Lock()
		count := len(engine.live)
		engine.mu.Unlock()
		if count != 0 {
			t.Fatal("failed requested binding became successful private-disk execution")
		}
	}
}

func fmtHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func TestLocalGatewayUsesNodeAuthorityForLifecycleAndData(t *testing.T) {
	profile := worker.Config{Home: t.TempDir(), CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256, OperationTimeoutSeconds: 2}
	if err := os.Chmod(profile.Home, 0700); err != nil {
		t.Fatal("cannot protect fixture native home")
	}
	storage := core.Storage{Endpoint: "https://storage.example.test", Bucket: "dataset-a", Region: "us-east-1", Addresses: []string{"192.0.2.1"}, CredentialsFile: filepath.Join(t.TempDir(), "node-only.json"), ReadinessSHA256: strings.Repeat("a", 64)}
	engine := &controllerStateEngine{version: "0.11.7-fixture.node", cfg: profile, storage: map[string]core.Storage{"dataset-a": storage}, live: make(map[string]core.Instance), snapshots: make(map[string]core.Instance), files: make(map[string]string)}
	guest := httptest.NewServer(http.HandlerFunc(engine.guest))
	t.Cleanup(guest.Close)
	_, portText, _ := net.SplitHostPort(guest.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30}, newControllerResourceObservations())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resources.Close() })
	service, err := nodeagent.NewLocal(nodeagent.Config{ManagementBodyTimeoutSeconds: 2, ID: "local", StateDir: filepath.Join(t.TempDir(), "journal"), ClusterID: "local-test", TemplateID: "test", Worker: profile, StorageBindings: []core.StorageBinding{{ID: "dataset-a", Storage: storage}}, PortMin: port, PortMax: port, MaxInstances: 1, MaxSnapshots: 4}, engine, resources)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	if err = service.ApplyPolicy(context.Background(), nodeagent.NodePolicy{Version: 1, MaxInstances: 1, MaxSnapshots: 4}); err != nil {
		t.Fatal(err)
	}
	info, err := service.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	admissionDeadline := time.NewTimer(2 * time.Second)
	defer admissionDeadline.Stop()
	admissionTick := time.NewTicker(10 * time.Millisecond)
	defer admissionTick.Stop()
	for !info.Heartbeat.Accepting {
		select {
		case <-admissionDeadline.C:
			raw, _ := json.Marshal(info)
			t.Fatalf("local node did not obtain a valid admission observation: %s", raw)
		case <-admissionTick.C:
		}
		info, err = service.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
	}
	gateway := &sandboxGateway{cfg: Config{ManagementBodyTimeoutSeconds: 2, ClusterID: "local-test", TemplateID: "test", DefaultTimeoutSeconds: 300, MaxTimeoutSeconds: 600, DefaultStorageBindingID: "dataset-a"}, router: newExecutionRouter(time.Minute), bindings: map[string]core.Storage{"dataset-a": storage}}
	if err = gateway.router.install(&executionNode{config: core.NodeConfig{ID: "local", TemplateID: "test", CPUCount: profile.CPUCount, MemoryMB: profile.MemoryMB, DiskSizeMB: profile.DiskSizeMB, PortMin: port, PortMax: port, MaxInstances: 1}, info: info, service: service, heartbeat: info.Heartbeat, seen: time.Now(), policyVersion: 1, maxSnapshots: 4, capabilityObserved: true}); err != nil {
		t.Fatal(err)
	}
	call := func(handler http.HandlerFunc, id, body string, want int) map[string]any {
		t.Helper()
		server := httptest.NewServer(gateway.managementInput(func(w http.ResponseWriter, request *http.Request) {
			request.SetPathValue("id", id)
			handler(w, request)
		}))
		defer server.Close()
		response, err := server.Client().Post(server.URL, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != want {
			t.Fatalf("local authority HTTP status=%d want=%d", response.StatusCode, want)
		}
		var result map[string]any
		_ = json.NewDecoder(response.Body).Decode(&result)
		return result
	}
	created := call(gateway.create, "", `{"templateID":"test","envVars":{"PRIVATE":"retained"}}`, 201)
	id := created["sandboxID"].(string)
	token := created["envdAccessToken"].(string)
	dataServer := httptest.NewServer(http.HandlerFunc(gateway.proxy))
	defer dataServer.Close()
	request, err := http.NewRequest(http.MethodPost, dataServer.URL+"/files?path=local-proof", strings.NewReader("same-authority"))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("E2b-Sandbox-Id", id)
	request.Header.Set("E2b-Sandbox-Port", "49983")
	request.Header.Set("X-Access-Token", token)
	response, err := dataServer.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := io.Copy(io.Discard, response.Body)
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("local data response cleanup: read=%v close=%v", readErr, closeErr)
	}
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("local data gate status=%d", response.StatusCode)
	}
	engine.mu.Lock()
	engine.refreshErr = worker.ErrStorageBusy
	engine.mu.Unlock()
	call(gateway.refreshStorage, id, `{}`, 409)
	engine.mu.Lock()
	engine.refreshErr = nil
	engine.mu.Unlock()
	call(gateway.refreshStorage, id, `{}`, 204)
	snapshot := call(gateway.capture, id, `{}`, 201)
	sid := snapshot["id"].(string)
	call(gateway.kill, id, "", 204)
	restored := call(gateway.restore, sid, `{}`, 201)
	if restored["sandboxID"] == id || restored["envdAccessToken"] == token {
		t.Fatal("local restore reused source identity")
	}
	if _, _, err = service.DataTarget(context.Background(), id, token, core.EnvdPort); err == nil {
		t.Fatal("local gate retained deleted positive authorization")
	}
	call(gateway.kill, restored["sandboxID"].(string), "", 204)
	call(gateway.deleteSnapshot, sid, "", 204)
}

func (e *controllerStateEngine) ProveInstance(_ context.Context, i core.Instance, storage core.Storage) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	actual, ok := e.live[i.ID]
	configured, bound := e.storage[i.StorageBindingID]
	if i.StorageMode == "none" {
		bound = i.StorageBindingID == "" && storage.Empty()
	}
	if !ok || !bound || actual.State == "paused" || e.suspensionFreeze[i.ID] != "" || actual.Owner != i.Owner || !slices.Equal(actual.Ports, i.Ports) || actual.AccessToken != i.AccessToken || actual.StorageBindingID != i.StorageBindingID || actual.StorageMode != i.StorageMode || actual.TemplateID != i.TemplateID || actual.CPUCount != i.CPUCount || actual.MemoryMB != i.MemoryMB || actual.DiskSizeMB != i.DiskSizeMB || configured.CredentialsFile != storage.CredentialsFile {
		return errors.New("execution readiness identity not proven")
	}
	return nil
}
func (e *controllerStateEngine) ProveSnapshot(_ context.Context, s core.Snapshot) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	actual, ok := e.snapshots[s.EngineRef]
	if !ok || actual.ID != s.SourceID || actual.Owner != s.Owner || actual.AccessToken != s.AccessToken || actual.StorageBindingID != s.StorageBindingID || actual.StorageMode != s.StorageMode {
		return errors.New("snapshot artifact identity not proven")
	}
	return nil
}
func (e *controllerStateEngine) SnapshotRefs(context.Context) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	refs := make([]string, 0, len(e.snapshots))
	for ref := range e.snapshots {
		refs = append(refs, ref)
	}
	return refs, nil
}

func TestObservedVersionFlowsThroughOrdinaryHTTPDescriptorsAndRestore(t *testing.T) {
	f := newControllerHTTPFixture(t)
	// The ordinary descriptor hot path must not acquire a new policy dependency.
	if err := f.app.policy.Close(); err != nil {
		t.Fatal(err)
	}
	created := f.create(http.StatusCreated)
	id := created["sandboxID"].(string)
	if created["envdVersion"] != "0.11.7-fixture.node" {
		t.Fatalf("create did not report the execution observation: %+v", created)
	}
	for _, result := range []map[string]any{
		f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 200),
		f.request(f.public, "POST", "/v2/sandboxes/"+id+"/connect", `{}`, nil, 200),
	} {
		if result["envdVersion"] != created["envdVersion"] {
			t.Fatal("read-only descriptor changed the observed version")
		}
	}
	listRequest, _ := http.NewRequest("GET", f.server.URL+"/v2/sandboxes?limit=1", nil)
	listRequest.Header.Set("X-API-KEY", f.key)
	listResponse, listErr := f.public.Do(listRequest)
	if listErr != nil {
		t.Fatal(listErr)
	}
	var rows []map[string]any
	listErr = json.NewDecoder(listResponse.Body).Decode(&rows)
	listResponse.Body.Close()
	if listErr != nil || listResponse.StatusCode != 200 || len(rows) != 1 || rows[0]["envdVersion"] != created["envdVersion"] || rows[0]["envdAccessToken"] != nil {
		t.Fatal("list did not preserve the execution observation without a token")
	}
	before, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := f.request(f.public, "POST", "/v1/sandboxes/"+id+"/snapshots", `{}`, nil, 201)
	f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	for _, engine := range f.engines {
		engine.mu.Lock()
		engine.version = "0.13.2-fixture.restored"
		engine.mu.Unlock()
	}
	restored := f.request(f.public, "POST", "/v1/snapshots/"+snapshot["id"].(string)+"/restore", `{}`, nil, 201)
	if restored["envdVersion"] != "0.13.2-fixture.restored" || restored["envdAccessToken"] == before.AccessToken {
		t.Fatal("restore did not use its own readiness observation and token")
	}
}

func TestMissingVersionHTTPRefusesWithoutMutationOrCredentialDisclosure(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 1)
	engine := f.engines[0]
	engine.mu.Lock()
	engine.version = ""
	engine.mu.Unlock()
	refusal := f.create(http.StatusConflict)
	engine.mu.Lock()
	var accepted core.Instance
	for _, instance := range engine.live {
		accepted = instance
	}
	count := len(engine.live)
	engine.mu.Unlock()
	if count != 1 {
		t.Fatal("descriptor refusal changed native execution custody")
	}
	message, _ := refusal["message"].(string)
	for _, identity := range []string{"runtime_version_unavailable", accepted.ID, accepted.Owner.NodeID, accepted.Owner.Incarnation, "create:" + accepted.ID} {
		if !strings.Contains(message, identity) {
			t.Fatalf("refusal lost original correlation %q", identity)
		}
	}
	if refusal["code"] != float64(409) || strings.Contains(message, accepted.AccessToken) || refusal["envdAccessToken"] != nil {
		t.Fatal("descriptor refusal leaked a credential or mismatched its HTTP code")
	}
	before, err := f.app.owned(context.Background(), accepted.ID)
	if err != nil || before.State != "running" {
		t.Fatalf("native success became unavailable: %v", err)
	}
	for _, endpoint := range []struct{ method, path, body string }{
		{"GET", "/sandboxes/" + accepted.ID, ""},
		{"POST", "/v2/sandboxes/" + accepted.ID + "/connect", `{}`},
	} {
		denied := f.request(f.public, endpoint.method, endpoint.path, endpoint.body, map[string]string{"X-API-KEY": "wrong"}, 401)
		if strings.Contains(fmt.Sprint(denied), accepted.ID) {
			t.Fatal("unauthorized response disclosed execution identity")
		}
		result := f.request(f.public, endpoint.method, endpoint.path, endpoint.body, nil, 409)
		text, _ := result["message"].(string)
		if !strings.Contains(text, "runtime_version_unavailable") || strings.Contains(text, "operationKey=") || strings.Contains(text, before.AccessToken) {
			t.Fatal("legacy inspection fabricated an operation key or disclosed a credential")
		}
	}
	after, err := f.app.owned(context.Background(), accepted.ID)
	if err != nil || after.AccessToken != before.AccessToken || !after.ExpiresAt.Equal(before.ExpiresAt) || after.Owner != before.Owner {
		t.Fatal("descriptor refusal renewed, rebound, or rotated the execution")
	}
	f.request(f.public, "DELETE", "/sandboxes/"+accepted.ID, "", nil, 204)
	f.request(f.public, "GET", "/sandboxes/"+accepted.ID, "", nil, 404)
}

func TestMissingVersionListRefusesBeforePaginationOrPartialOutput(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 2)
	f.create(201)
	f.engines[0].mu.Lock()
	f.engines[0].version = ""
	f.engines[0].mu.Unlock()
	f.create(409)
	request, _ := http.NewRequest("GET", f.server.URL+"/v2/sandboxes?limit=1&order=asc", nil)
	request.Header.Set("X-API-KEY", f.key)
	response, err := f.public.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var result map[string]any
	if err = json.NewDecoder(response.Body).Decode(&result); err != nil || response.StatusCode != 409 || result["code"] != float64(409) || response.Header.Get("X-Next-Token") != "" || response.Header.Get("X-Total-Running") != "" {
		t.Fatalf("list emitted a partial descriptor page: status=%d result=%+v err=%v", response.StatusCode, result, err)
	}
}

func TestMissingVersionDoesNotOverrideHTTPExpiry(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 1)
	f.engines[0].mu.Lock()
	f.engines[0].version = ""
	f.engines[0].mu.Unlock()
	f.request(f.public, "POST", "/v2/sandboxes", `{"templateID":"test","timeout":1,"envVars":{"PRIVATE":"retained"}}`, nil, 409)
	f.engines[0].mu.Lock()
	var id string
	for key := range f.engines[0].live {
		id = key
	}
	f.engines[0].mu.Unlock()
	instance, err := f.app.owned(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if delay := time.Until(instance.ExpiresAt); delay > 0 {
		time.Sleep(delay + 10*time.Millisecond)
	}
	for _, result := range []map[string]any{
		f.request(f.public, "GET", "/sandboxes/"+id, "", nil, 404),
		f.request(f.public, "POST", "/v2/sandboxes/"+id+"/connect", `{}`, nil, 404),
	} {
		if strings.Contains(fmt.Sprint(result), "runtime_version_unavailable") {
			t.Fatal("version availability overrode expiry")
		}
	}
}

func TestMissingRestoreVersionRefusesDescriptorWithoutUndoingNativeSuccess(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 1)
	source := f.create(201)
	sourceID := source["sandboxID"].(string)
	snapshot := f.request(f.public, "POST", "/v1/sandboxes/"+sourceID+"/snapshots", `{}`, nil, 201)
	f.request(f.public, "DELETE", "/sandboxes/"+sourceID, "", nil, 204)
	f.engines[0].mu.Lock()
	f.engines[0].version = ""
	f.engines[0].mu.Unlock()
	refusal := f.request(f.public, "POST", "/v1/snapshots/"+snapshot["id"].(string)+"/restore", `{}`, nil, 409)
	f.engines[0].mu.Lock()
	var restored core.Instance
	for _, instance := range f.engines[0].live {
		restored = instance
	}
	count := len(f.engines[0].live)
	f.engines[0].mu.Unlock()
	message, _ := refusal["message"].(string)
	if count != 1 || restored.ID == sourceID || restored.AccessToken == source["envdAccessToken"] || !strings.Contains(message, restored.ID) || !strings.Contains(message, "restore:"+restored.ID) || refusal["code"] != float64(409) || strings.Contains(message, restored.AccessToken) {
		t.Fatal("restore descriptor refusal lost original native success or leaked its token")
	}
	current, err := f.app.owned(context.Background(), restored.ID)
	if err != nil || current.State != "running" {
		t.Fatalf("missing restore observation undid native readiness: %v", err)
	}
}

func TestAutoResumeUnsupported(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"", false},
		{"null", false},
		{"false", false},
		{`{"enabled":false}`, false},
		{` { "enabled" : false } `, false},
		{"true", true},
		{`{"enabled":true}`, true},
		{`{"ENABLED":false}`, true},
		{`{"enabled":true,"enabled":false}`, true},
		{`{"enabled":null}`, true},
		{`{"enabled":false,"extra":1}`, true},
		{`{}`, true},
		{`"false"`, true},
		{`{"enabled":false}{}`, true},
	} {
		if got := autoResumeUnsupported(json.RawMessage(tc.raw)); got != tc.want {
			t.Fatalf("autoResumeUnsupported(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
	var req createRequest
	if err := json.Unmarshal([]byte(`{"templateID":"base","timeout":60,"autoPause":false,"autoResume":{"enabled":false}}`), &req); err != nil {
		t.Fatalf("createRequest unmarshal failed: %v", err)
	}
	if (req.AutoPause != nil && *req.AutoPause) || autoResumeUnsupported(req.AutoResume) {
		t.Fatalf("expected no-op autoPause/autoResume false to be accepted")
	}

	// Postgres-free HTTP handler verification against POST /v2/sandboxes.
	node, _ := startLocalMultiTemplateNode(t, "local", "local-autoresume", "base", []worker.TemplateConfig{
		{ID: "base", CPUCount: 1, MemoryMB: 128, DiskSizeMB: 256},
	}, 43200, 4)
	router := newExecutionRouter(time.Minute)
	router.cluster = "local-autoresume"
	if err := router.install(node); err != nil {
		t.Fatal(err)
	}
	start, ok := router.beginObservation(node)
	if !ok || !router.recordObservation(node, node.info, router.cluster, start) {
		t.Fatal("failed to record local node observation")
	}
	gateway := &sandboxGateway{
		cfg: Config{
			ManagementBodyTimeoutSeconds: 2,
			ClusterID:                    "local-autoresume",
			TemplateID:                   "base",
			DefaultStorageMode:           "none",
			DefaultTimeoutSeconds:        300,
			MaxTimeoutSeconds:            600,
		},
		router:   router,
		bindings: map[string]core.Storage{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/sandboxes", gateway.managementInput(gateway.create))
	mux.HandleFunc("DELETE /sandboxes/{id}", gateway.kill)
	for _, body := range []string{
		`{"templateID":"base","timeout":60,"envVars":{"PRIVATE":"retained"},"autoPause":false,"autoResume":{"enabled":false}}`,
		`{"templateID":"base","timeout":60,"envVars":{"PRIVATE":"retained"},"autoResume":false}`,
		`{"templateID":"base","timeout":60,"envVars":{"PRIVATE":"retained"},"autoResume":null}`,
	} {
		created := gatewayRequestJSON(t, mux, http.MethodPost, "/v2/sandboxes", body, http.StatusCreated)
		id, _ := created["sandboxID"].(string)
		if id == "" {
			t.Fatalf("expected sandboxID for %s, got %v", body, created)
		}
		gatewayRequestJSON(t, mux, http.MethodDelete, "/sandboxes/"+id, "", http.StatusNoContent)
	}
	for _, body := range []string{
		`{"templateID":"base","timeout":60,"autoResume":{"enabled":true}}`,
		`{"templateID":"base","timeout":60,"autoResume":true}`,
		`{"templateID":"base","timeout":60,"autoResume":{"ENABLED":false}}`,
		`{"templateID":"base","timeout":60,"autoResume":{"enabled":true,"enabled":false}}`,
		`{"templateID":"base","timeout":60,"autoResume":{"enabled":null}}`,
		`{"templateID":"base","timeout":60,"autoResume":{"enabled":false,"extra":1}}`,
		`{"templateID":"base","timeout":60,"autoResume":{}}`,
		`{"templateID":"base","timeout":60,"autoResume":"false"}`,
	} {
		gatewayRequestJSON(t, mux, http.MethodPost, "/v2/sandboxes", body, http.StatusBadRequest)
	}
}

func TestCreateAcceptsNoOpAutoResumeFalseAndRejectsEnabled(t *testing.T) {
	f := newControllerHTTPFixtureWithCapacity(t, nil, 1, 2)
	for _, body := range []string{
		`{"templateID":"test","timeout":60,"envVars":{"PRIVATE":"retained"},"autoPause":false,"autoResume":{"enabled":false}}`,
		`{"templateID":"test","timeout":60,"envVars":{"PRIVATE":"retained"},"autoResume":false}`,
		`{"templateID":"test","timeout":60,"envVars":{"PRIVATE":"retained"},"autoResume":null}`,
	} {
		created := f.request(f.public, "POST", "/v2/sandboxes", body, nil, 201)
		id, _ := created["sandboxID"].(string)
		if id == "" {
			t.Fatalf("expected sandboxID for %s, got %v", body, created)
		}
		f.request(f.public, "DELETE", "/sandboxes/"+id, "", nil, 204)
	}
	for _, body := range []string{
		`{"templateID":"test","timeout":60,"autoResume":{"enabled":true}}`,
		`{"templateID":"test","timeout":60,"autoResume":true}`,
		`{"templateID":"test","timeout":60,"autoResume":{"ENABLED":false}}`,
		`{"templateID":"test","timeout":60,"autoResume":{"enabled":true,"enabled":false}}`,
		`{"templateID":"test","timeout":60,"autoResume":{"enabled":null}}`,
		`{"templateID":"test","timeout":60,"autoResume":{"enabled":false,"extra":1}}`,
		`{"templateID":"test","timeout":60,"autoResume":{}}`,
		`{"templateID":"test","timeout":60,"autoResume":"false"}`,
	} {
		f.request(f.public, "POST", "/v2/sandboxes", body, nil, 400)
	}
}
