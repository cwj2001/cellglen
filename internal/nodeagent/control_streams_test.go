package nodeagent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/worker"
)

func streamHarness(t *testing.T) *harness {
	t.Helper()
	r, err := worker.NewNodeResources(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "resources"), MemoryPoolBytes: 1 << 30})
	mustOK(t, err)
	t.Cleanup(func() { r.Close() })
	return newHarnessConfig(t, r, 12000, 12003)
}

func TestPolicyPushRejectsWithoutChangingLKGAndRestoresOffline(t *testing.T) {
	h := streamHarness(t)
	pub, key, err := ed25519.GenerateKey(nil)
	mustOK(t, err)
	h.cfg.StreamVerifyKeys = map[string]string{"primary": base64.StdEncoding.EncodeToString(pub)}
	h.start()
	p := controlstreams.PolicyBundle{SchemaVersion: 1, ClusterID: h.cfg.ClusterID, Revision: 1, IssuedAt: time.Now().UTC(), Scope: controlstreams.PolicyScope{Kind: controlstreams.ScopeNode, NodeID: h.cfg.ID}, EgressBrokerRoutes: []controlstreams.DynamicEgressBrokerRoute{{Name: "internal", Origin: "https://git.example.org", Secretless: true, AllowedMethods: []string{"GET"}, AllowedPathPrefixes: []string{"/repo"}}}}
	mustOK(t, h.client.ApplyStreamPolicy(t.Context(), p))
	file := filepath.Join(h.cfg.StateDir, "lkg", policyFile)
	good, err := os.ReadFile(file)
	mustOK(t, err)
	if !h.agent.hasBrokerRoutes([]string{"internal"}) {
		t.Fatal("new grant missing after push")
	}
	for _, raw := range []string{`{"maxConcurrentCreates":-1}`, `{"writeGuard":{"maxConcurrentWrites":-1}}`, `{"burstPressure":{"maxPenaltyBps":10001}}`} {
		bad := p
		bad.Revision = 2
		bad.EgressBrokerRoutes = nil
		mustOK(t, json.Unmarshal([]byte(raw), &bad.Governance))
		if h.client.ApplyStreamPolicy(t.Context(), bad) == nil {
			t.Fatalf("accepted invalid governance %s", raw)
		}
	}
	bad := p
	bad.Revision = 2
	bad.EgressBrokerRoutes = []controlstreams.DynamicEgressBrokerRoute{{Name: "other", Origin: "https://bad.example.org", Secretless: true, CAPEM: "not PEM"}}
	if h.client.ApplyStreamPolicy(t.Context(), bad) == nil {
		t.Fatal("accepted invalid CA")
	}
	if status := h.agent.streams.ack.Load(); status.Status != "rejected_lkg" || status.AppliedRevision != 1 || status.Revision != 2 {
		t.Fatalf("wrong rejection %#v", status)
	}
	check, err := os.ReadFile(file)
	mustOK(t, err)
	if !bytes.Equal(check, good) || !h.agent.hasBrokerRoutes([]string{"internal"}) {
		t.Fatal("rejection replaced LKG")
	}
	identity := controlstreams.IdentityTopologySnapshot{SchemaVersion: 1, ClusterID: h.cfg.ClusterID, Revision: 4, IssuedAt: time.Now().UTC(), ControlPlaneURLs: []string{h.cfg.ControlPlaneURL}, ControllerIdentities: []controlstreams.RoleIdentity{{CommonName: "controller"}, {CommonName: "controller-next"}}, DataGatewayIdentities: []controlstreams.RoleIdentity{{CommonName: "edge"}}, MetricsIdentity: &controlstreams.RoleIdentity{CommonName: "scrape"}, SignerKeyID: "primary"}
	mustOK(t, identity.Sign(key))
	mustOK(t, h.agent.installIdentity(t.Context(), identity, true))
	h.stop()
	h.start()
	if !h.agent.hasBrokerRoutes([]string{"internal"}) || h.agent.streams.ack.Load().Status != "disconnected_lkg" {
		t.Fatal("did not restore offline grants")
	}
	cert := func(cn string) *x509.Certificate { return &x509.Certificate{Subject: pkix.Name{CommonName: cn}} }
	if !h.agent.peerMatchesRole(cert("controller-next"), roleController) || !h.agent.peerMatchesRole(cert("edge"), roleDataGateway) || !h.agent.peerMatchesRole(cert("scrape"), roleMetrics) || h.agent.peerMatchesRole(cert("edge"), roleController) {
		t.Fatal("offline roles not restored or not isolated")
	}
	identity.Revision = 3
	identity.ControllerIdentities = []controlstreams.RoleIdentity{{CommonName: "revoked"}}
	mustOK(t, identity.Sign(key))
	if h.agent.installIdentity(t.Context(), identity, true) == nil || h.agent.peerMatchesRole(cert("revoked"), roleController) {
		t.Fatal("identity rollback")
	}
	if h.agent.applyStreamPolicy(p) == nil {
		t.Fatal("accepted replay")
	}
	p.Revision = 3
	p.EgressBrokerRoutes = []controlstreams.DynamicEgressBrokerRoute{}
	mustOK(t, h.client.ApplyStreamPolicy(t.Context(), p))
	if h.agent.hasBrokerRoutes([]string{"internal"}) {
		t.Fatal("retired grant still usable")
	}
}

func TestControllerRotationRequiresExplicitCustodyBridge(t *testing.T) {
	h := streamHarness(t)
	h.start()
	first := h.agent.Incarnation()
	h.stop()
	h.cfg.ControllerIdentity = "next"
	if a, err := New(h.cfg, h.engine, h.resources); err == nil {
		a.Close()
		t.Fatal("arbitrary controller change")
	}
	h.cfg.ControllerIdentities = []controlstreams.RoleIdentity{{CommonName: "controller"}, {CommonName: "next"}}
	h.controller = h.ca.identity(t, "next")
	h.start()
	if h.agent.Incarnation() != first {
		t.Fatal("rotation replaced journal")
	}
	_, err := h.client.Info(t.Context())
	mustOK(t, err)
	bad := h.cfg
	bad.ControlPlaneURLs = []string{"https://other.example"}
	if _, err := NormalizeConfigFields(bad, false); err == nil {
		t.Fatal("conflicting legacy URL accepted")
	}
	bad = h.cfg
	bad.DataGatewayIdentities = []string{"controller"}
	if _, err := NormalizeConfigFields(bad, false); err == nil {
		t.Fatal("overlapping roles accepted")
	}
}

func TestHeartbeatFailoverPreservesBootGateAndLeaseAuthority(t *testing.T) {
	h, engine := fenceTestHarness(t)
	var status atomic.Int32
	var leaseCalls atomic.Int32
	serve := func(fn http.HandlerFunc) string {
		t.Helper()
		srv := httptest.NewUnstartedServer(fn)
		var err error
		srv.TLS, err = tlsMaterial(h.controller, h.cfg.ControllerIdentity)
		mustOK(t, err)
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv.URL
	}
	primary := serve(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/nodes/heartbeat" {
			t.Error("lease sent to failed origin")
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	secondary := serve(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/volumes/can-attach" {
			leaseCalls.Add(1)
			_ = json.NewEncoder(w).Encode(VolumeLeaseResponse{CanAttach: new(true)})
			return
		}
		var hb HeartbeatPayload
		if json.NewDecoder(r.Body).Decode(&hb) != nil || hb.StreamPolicy == nil || hb.StreamPolicy.AppliedRevision != 1 {
			t.Error("failed-over heartbeat lost policy acknowledgement")
		}
		if status.Load() == http.StatusConflict {
			sendFenceHeartbeat(w, one(r, HeaderNodeID), one(r, HeaderIncarnation))
			return
		}
		w.WriteHeader(int(status.Load()))
	})
	h.cfg.ControlPlaneURL = primary
	h.cfg.ControlPlaneURLs = []string{primary, secondary}
	startRemoteSuspensionHarness(t, h, engine, false)
	a := h.agent
	waitBalloonCapacity(t, a)
	a.mu.Lock()
	a.bootFencePending = true
	a.publishPlacementGateLocked()
	a.mu.Unlock()
	p := runtimeRevision(a, 1)
	p.Governance = &controlstreams.GovernancePolicy{MaxInstances: new(3)}
	mustOK(t, a.applyStreamPolicy(p))
	assertFenceAdmission(t, h, AdmissionFenceBootVerify)
	status.Store(http.StatusOK)
	a.heartbeat(t.Context())
	assertFenceAdmission(t, h, "")
	catalog, err := newControllerVolumeStore(a)
	mustOK(t, err)
	allowed, err := catalog.CanAttach(t.Context(), "work", "guest", false)
	if err != nil || !allowed || leaseCalls.Load() != 1 {
		t.Fatalf("catalog did not use verified controller: %v", err)
	}
	i, err := a.Create(t.Context(), h.request())
	mustOK(t, err)
	status.Store(http.StatusConflict)
	a.streams.nextURL.Store(0)
	a.heartbeat(t.Context())
	assertFenceAdmission(t, h, AdmissionFenceNodeFenced)
	if live, err := engine.IsRunning(t.Context(), i); err != nil || live {
		t.Fatalf("fenced guest survived: %v", err)
	}
	p.Revision++
	mustOK(t, a.applyStreamPolicy(p))
	assertFenceAdmission(t, h, AdmissionFenceNodeFenced)
}

func TestHeartbeatTransportFailoverAndExplicitFence(t *testing.T) {
	h := streamHarness(t)
	var status, requests atomic.Int32
	start := func(handler http.HandlerFunc) *httptest.Server {
		srv := httptest.NewUnstartedServer(handler)
		var err error
		srv.TLS, err = tlsMaterial(h.controller, h.cfg.ControllerIdentity)
		mustOK(t, err)
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}
	first := start(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(int(status.Load())) })
	second := start(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if status.Load() == 409 {
			http.Error(w, "Fenced", 409)
			return
		}
		w.WriteHeader(204)
	})
	h.cfg.ControlPlaneURL = ""
	h.cfg.ControlPlaneURLs = []string{first.URL, second.URL}
	h.start()
	for _, code := range []int32{502, 503, 504} {
		status.Store(code)
		h.agent.streams.nextURL.Store(0)
		h.agent.heartbeat(t.Context())
	}
	if requests.Load() != 3 {
		t.Fatal("did not fail over on gateway errors")
	}
	status.Store(409)
	h.agent.streams.nextURL.Store(0)
	h.agent.heartbeat(t.Context())
	if requests.Load() != 3 || h.agent.selfFenced.Load() {
		t.Fatal("ordinary conflict was retried or fenced")
	}
	h.agent.heartbeat(t.Context())
	if !h.agent.selfFenced.Load() {
		t.Fatal("explicit fence ignored")
	}
}
