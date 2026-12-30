package nodeagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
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

type policyWatchTransport func(*http.Request) (*http.Response, error)

func (f policyWatchTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPolicyWatchRecoversOnlyOnValidResponse(t *testing.T) {
	const revision = 7
	disconnected := controlstreams.PolicyACK{Revision: revision, AppliedRevision: revision, Status: "disconnected_lkg"}
	applied := controlstreams.PolicyACK{Revision: revision, AppliedRevision: revision, Status: "applied"}
	rejected := controlstreams.PolicyACK{Revision: 8, AppliedRevision: revision, Status: "rejected_lkg", Reason: "invalid_policy"}

	for _, tc := range []struct {
		name       string
		status     int
		body       io.Reader
		rejectsLKG bool
	}{
		{name: "unexpected_status", status: http.StatusForbidden},
		{name: "oversized_body", status: http.StatusOK, body: strings.NewReader(strings.Repeat("x", controlstreams.MaxBytes+1))},
		{name: "read_error", status: http.StatusOK, body: iotest.ErrReader(errors.New("read failed"))},
		{name: "stale_policy", status: http.StatusOK, body: strings.NewReader(`{"revision":7}`)},
		{name: "rejected_policy", status: http.StatusOK, body: strings.NewReader(`{"revision":8}`), rejectsLKG: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				cfg := Config{ID: "node", ClusterID: "cluster", ControllerIdentity: "controller", ControlPlaneURLs: []string{"replica://first", "replica://second"}}
				s := newAgentStreams(cfg)
				s.policy.Store(&controlstreams.PolicyBundle{Revision: revision})
				s.ack.Store(&disconnected)
				tlsState := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: cfg.ControllerIdentity}}}}
				afterFailure, afterSuccess, afterOutage := disconnected, applied, disconnected
				if tc.rejectsLKG {
					afterFailure, afterSuccess, afterOutage = rejected, rejected, rejected
				}
				steps := []struct {
					host   string
					ack    controlstreams.PolicyACK
					status int
					body   io.Reader
				}{
					{"first", disconnected, tc.status, tc.body},
					// The first replica has failed; the second has not replied yet.
					{"second", afterFailure, http.StatusNotModified, nil},
					{"second", afterSuccess, http.StatusServiceUnavailable, nil},
					{"first", afterSuccess, http.StatusServiceUnavailable, nil},
					{"first", afterOutage, http.StatusNotModified, nil},
					{"first", afterSuccess, 0, nil},
				}
				attempts := 0
				transport := &http.Transport{}
				transport.RegisterProtocol("replica", policyWatchTransport(func(r *http.Request) (*http.Response, error) {
					if attempts >= len(steps) {
						t.Error("unexpected extra policy watch request")
						cancel()
						return nil, ctx.Err()
					}
					want := steps[attempts]
					attempts++
					if r.URL.Host != want.host || r.URL.Query().Get("since") != "7" {
						t.Errorf("poll %d = %s, want host %s and unchanged LKG cursor", attempts, r.URL, want.host)
					}
					if got := s.ack.Load(); got == nil || *got != want.ack {
						t.Errorf("ACK before poll %d (%s) = %+v, want %+v", attempts, r.URL.Host, got, want.ack)
					}
					if want.status == 0 {
						cancel()
						return nil, ctx.Err()
					}
					res := &http.Response{StatusCode: want.status, Body: http.NoBody, TLS: tlsState}
					if want.body != nil {
						res.Body = io.NopCloser(want.body)
					}
					return res, nil
				}))
				a := &Agent{cfg: cfg, streams: s, heartbeatTransport: transport}
				a.watchStreams(ctx)
				a.wg.Wait()
				if attempts != len(steps) {
					t.Fatalf("got %d policy polls, want %d", attempts, len(steps))
				}
			})
		})
	}
}

func TestNodeStreamVerifyKeysRotateAtRuntime(t *testing.T) {
	h := streamHarness(t)
	oldPublic, oldKey, err := ed25519.GenerateKey(nil)
	mustOK(t, err)
	newPublic, newKey, err := ed25519.GenerateKey(nil)
	mustOK(t, err)
	oldValue, newValue := base64.StdEncoding.EncodeToString(oldPublic), base64.StdEncoding.EncodeToString(newPublic)
	h.cfg.StreamVerifyKeys = map[string]string{"primary": oldValue}
	h.start()
	// Mutating the caller's startup map cannot change the running verifier.
	clear(h.cfg.StreamVerifyKeys)
	a := h.agent
	snapshot := func(revision uint64, id string, key ed25519.PrivateKey) controlstreams.IdentityTopologySnapshot {
		t.Helper()
		s := controlstreams.IdentityTopologySnapshot{
			SchemaVersion: 1, ClusterID: h.cfg.ClusterID, Revision: revision, IssuedAt: time.Now(),
			ControlPlaneURLs: []string{h.cfg.ControlPlaneURL}, ControllerIdentities: []controlstreams.RoleIdentity{{CommonName: h.cfg.ControllerIdentity}},
			SignerKeyID: id,
		}
		mustOK(t, s.Sign(key))
		return s
	}
	ctx := t.Context()
	mustOK(t, a.installIdentity(ctx, snapshot(1, "primary", oldKey), true))
	if a.installIdentity(ctx, snapshot(2, "next", newKey), true) == nil {
		t.Fatal("trusted an unconfigured signer")
	}

	dual := h.cfg
	dual.StreamVerifyKeys = map[string]string{"primary": oldValue, "next": newValue}
	mustOK(t, a.ReloadLocalPolicy(dual))
	dual.StreamVerifyKeys["next"] = "invalid"
	mustOK(t, a.installIdentity(ctx, snapshot(2, "primary", oldKey), true))
	mustOK(t, a.installIdentity(ctx, snapshot(3, "next", newKey), true))

	onlyNew := h.cfg
	onlyNew.StreamVerifyKeys = map[string]string{"next": newValue}
	for _, change := range []func(*Config){
		func(c *Config) { c.StreamVerifyKeys = nil },
		func(c *Config) { c.StreamVerifyKeys = map[string]string{"next": "invalid"} },
		func(c *Config) { c.ID = "wrong-node" },
		func(c *Config) { c.ClusterID = "wrong-cluster" },
	} {
		bad := onlyNew
		change(&bad)
		if a.ReloadLocalPolicy(bad) == nil {
			t.Fatal("accepted an invalid trust reload")
		}
	}
	mustOK(t, a.installIdentity(ctx, snapshot(4, "primary", oldKey), true))
	mustOK(t, a.installIdentity(ctx, snapshot(5, "next", newKey), true))

	// Exercise verification/installation while the local trust is replaced.
	dual.StreamVerifyKeys["next"] = newValue
	var pending []controlstreams.IdentityTopologySnapshot
	for revision := uint64(6); revision < 30; revision++ {
		pending = append(pending, snapshot(revision, "primary", oldKey))
	}
	start := make(chan struct{})
	var concurrent sync.WaitGroup
	concurrent.Go(func() {
		<-start
		for _, s := range pending {
			_ = a.installIdentity(ctx, s, false)
		}
	})
	close(start)
	defer concurrent.Wait()
	for range pending {
		mustOK(t, a.ReloadStreamVerifyKeys(onlyNew))
		mustOK(t, a.ReloadStreamVerifyKeys(dual))
	}
	mustOK(t, a.ReloadLocalPolicy(onlyNew))
	concurrent.Wait()
	if a.installIdentity(ctx, snapshot(30, "primary", oldKey), true) == nil {
		t.Fatal("accepted a fresh snapshot from the retired signer")
	}
	mustOK(t, a.installIdentity(ctx, snapshot(31, "next", newKey), true))
	var persisted controlstreams.IdentityTopologySnapshot
	mustOK(t, controlstreams.LoadLKG(filepath.Join(h.cfg.StateDir, "lkg"), identityFile, &persisted))
	if persisted.Revision != 31 || persisted.SignerKeyID != "next" {
		t.Fatalf("unexpected last-known-good snapshot: revision %d, signer %s", persisted.Revision, persisted.SignerKeyID)
	}
}

func TestNodeIdentityWatchDoesNotImportTrust(t *testing.T) {
	h := streamHarness(t)
	trustedPublic, trustedKey, err := ed25519.GenerateKey(nil)
	mustOK(t, err)
	unknownPublic, unknownKey, err := ed25519.GenerateKey(nil)
	mustOK(t, err)
	h.cfg.StreamVerifyKeys = map[string]string{"primary": base64.StdEncoding.EncodeToString(trustedPublic)}
	type poll struct {
		since string
		reply chan any
	}
	polls := make(chan poll)
	controller := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/streams/identity/watch" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		p := poll{since: r.URL.Query().Get("since"), reply: make(chan any, 1)}
		select {
		case polls <- p:
		case <-r.Context().Done():
			return
		}
		select {
		case v := <-p.reply:
			_ = json.NewEncoder(w).Encode(v)
		case <-r.Context().Done():
		}
	}))
	controller.TLS, err = tlsMaterial(h.controller, h.cfg.ControllerIdentity)
	mustOK(t, err)
	controller.StartTLS()
	t.Cleanup(controller.Close)
	h.cfg.ControlPlaneURL = controller.URL
	h.start()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h.agent.watchStreams(ctx)
	await := func(want string) poll {
		t.Helper()
		select {
		case p := <-polls:
			if p.since != want {
				t.Fatalf("identity cursor %q, want %q", p.since, want)
			}
			return p
		case <-time.After(4 * time.Second):
			t.Fatalf("no identity poll with cursor %q", want)
			return poll{}
		}
	}
	trusted := controlstreams.IdentityTopologySnapshot{
		SchemaVersion: 1, ClusterID: h.cfg.ClusterID, Revision: 1, IssuedAt: time.Now(),
		ControlPlaneURLs: []string{controller.URL}, ControllerIdentities: []controlstreams.RoleIdentity{{CommonName: h.cfg.ControllerIdentity}},
		SignerKeyID: "primary",
	}
	mustOK(t, trusted.Sign(trustedKey))
	await("0").reply <- struct {
		controlstreams.IdentityTopologySnapshot
		StreamVerifyKeys map[string]string `json:"streamVerifyKeys"`
	}{trusted, map[string]string{"unknown": base64.StdEncoding.EncodeToString(unknownPublic)}}
	unknown := trusted
	unknown.Revision, unknown.SignerKeyID = 2, "unknown"
	mustOK(t, unknown.Sign(unknownKey))
	await("1").reply <- unknown
	for _, tc := range []struct {
		issuedAt  time.Time
		expiresAt *time.Time
	}{
		{issuedAt: time.Now().Add(-10 * time.Minute)},
		{issuedAt: time.Now().Add(2 * controlstreams.MaxClockSkew)},
		{issuedAt: time.Now().Add(-10 * time.Minute), expiresAt: new(time.Now().Add(-9 * time.Minute))},
	} {
		stale := trusted
		stale.Revision, stale.IssuedAt, stale.ExpiresAt = 2, tc.issuedAt, tc.expiresAt
		stale.FencedIncarnations = map[string]string{h.cfg.ID: h.agent.Incarnation()}
		mustOK(t, stale.Sign(trustedKey))
		await("1").reply <- stale
	}
	fresh := trusted
	fresh.Revision, fresh.ExpiresAt = 2, new(trusted.IssuedAt.Add(controlstreams.IdentitySnapshotTTL))
	mustOK(t, fresh.Sign(trustedKey))
	await("1").reply <- fresh
	await("2")
	if h.agent.selfFenced.Load() {
		t.Fatal("a stale or future wire snapshot fenced the current incarnation")
	}
}

func TestNodeHonorsExpiredSignedLKGFenceAtBoot(t *testing.T) {
	h := streamHarness(t)
	pub, key, err := ed25519.GenerateKey(nil)
	mustOK(t, err)
	h.cfg.StreamVerifyKeys = map[string]string{"primary": base64.StdEncoding.EncodeToString(pub)}
	h.start()
	waitBalloonCapacity(t, h.agent)
	i, err := h.agent.Create(t.Context(), h.request())
	mustOK(t, err)
	snapshot := controlstreams.IdentityTopologySnapshot{
		SchemaVersion: 1, ClusterID: h.cfg.ClusterID, Revision: 1,
		IssuedAt: time.Now().Add(-10 * time.Minute), ExpiresAt: new(time.Now().Add(-9 * time.Minute)),
		ControlPlaneURLs:     []string{h.cfg.ControlPlaneURL},
		ControllerIdentities: []controlstreams.RoleIdentity{{CommonName: h.cfg.ControllerIdentity}},
		FencedIncarnations:   map[string]string{h.cfg.ID: h.agent.Incarnation()},
		SignerKeyID:          "primary",
	}
	mustOK(t, snapshot.Sign(key))
	lkg := h.agent.cfg.LKGDir
	h.stop()
	mustOK(t, controlstreams.SaveLKG(lkg, identityFile, snapshot))

	reopened, err := New(h.cfg, h.engine, h.resources)
	if reopened != nil {
		reopened.Close()
	}
	if !errors.Is(err, errControllerNodeFenced) {
		t.Fatalf("expected durable fence from expired authenticated LKG, got %v", err)
	}
	if alive, err := h.engine.IsRunning(t.Context(), i); alive || err != nil {
		t.Fatalf("expired authenticated LKG fence retained its VM: alive=%v err=%v", alive, err)
	}
}

func TestNodeStreamVerifyKeysCannotEnableOnReload(t *testing.T) {
	h := streamHarness(t)
	h.start()
	pub, _, err := ed25519.GenerateKey(nil)
	mustOK(t, err)
	next := h.cfg
	next.StreamVerifyKeys = map[string]string{"next": base64.StdEncoding.EncodeToString(pub)}
	if h.agent.ReloadLocalPolicy(next) == nil || h.agent.ReloadStreamVerifyKeys(next) == nil {
		t.Fatal("enabled the signed stream without a restart")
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
	checkBootVerify := func(r *http.Request) {
		t.Helper()
		want := ""
		if status.Load() == http.StatusOK {
			want = "1"
		}
		if got := r.Header.Get("X-CellGlen-Boot-Verify"); got != want {
			t.Errorf("boot verification header = %q, want %q", got, want)
		}
	}
	primary := serve(func(w http.ResponseWriter, r *http.Request) {
		checkBootVerify(r)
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
		checkBootVerify(r)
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
