package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/testpg"
)

func TestPolicyRollbackReplaysDurableEffectiveState(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			cfg := Config{ClusterID: "test", DataDir: t.TempDir(), DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 100,
				DataGatewayIdentities: []controlstreams.RoleIdentity{{CommonName: "edge"}}}
			if backend == "postgres" {
				pg := testpg.New(t)
				cfg.DataDir, cfg.PostgresDSNFile, cfg.PostgresSchema = pg.DataDir, pg.DSNFile, pg.Schema
			}
			if err := os.Chmod(cfg.DataDir, 0700); err != nil {
				t.Fatal(err)
			}
			// SQLite has one exclusive journal. Exercise two independent
			// stream cursors on it; PG replicas also own separate local dirs.
			open := func(c Config) *clusterPolicy {
				t.Helper()
				policy, err := openClusterPolicy(t.Context(), c)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { policy.Close() })
				return policy
			}
			start := func(policy *clusterPolicy, beta bool) *Server {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				router := newExecutionRouter(time.Minute)
				router.byID["worker"] = &executionNode{config: core.NodeConfig{ID: "worker", Address: "https://worker.example.test"}}
				s := &Server{sandboxGateway: &sandboxGateway{cfg: cfg, router: router}, policy: policy}
				setPolicyWorkerLabels(s, beta)
				if err := s.initPolicyStream(ctx); err != nil {
					t.Fatal(err)
				}
				return s
			}
			sync := func(s *Server) {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				if err := s.syncPolicyStream(ctx); err != nil {
					t.Fatal(err)
				}
			}
			post := func(s *Server, path string, handler http.HandlerFunc, body string, status int, revision uint64) {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				r := httptest.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(body))
				w := httptest.NewRecorder()
				s.managementInput(handler)(day2Recorder{w}, r)
				if w.Code != status {
					t.Fatalf("POST %s %s: got %d, want %d: %s", path, body, w.Code, status, w.Body)
				}
				if status == http.StatusCreated {
					var reply struct {
						Revision uint64 `json:"revision"`
					}
					if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || reply.Revision != revision {
						t.Fatalf("publication: %s, want revision %d (%v)", w.Body, revision, err)
					}
				}
			}
			publish := func(s *Server, revision uint64, declaration string) {
				t.Helper()
				post(s, "/internal/admin/policy", s.publishPolicy, `{"schemaVersion":1,"clusterId":"test",`+declaration+`}`, http.StatusCreated, revision)
			}
			rollback := func(s *Server, revision, target uint64) {
				t.Helper()
				post(s, "/internal/admin/policy/rollback", s.rollbackPolicy, fmt.Sprintf(`{"targetRevision":%d}`, target), http.StatusCreated, revision)
			}
			check := func(s *Server, revision, parent uint64, clusterTimeout, workerTimeout, guestLimit int, clusterPorts, workerPorts []int) {
				t.Helper()
				var publication controlstreams.PolicyLogEntry
				if err := s.policy.db.VisitPolicies(t.Context(), cfg.ClusterID, revision-1, func(entry controlstreams.PolicyLogEntry) error {
					publication = entry
					return nil
				}); err != nil || publication.Revision != revision {
					t.Fatalf("could not read publication %d: %+v, %v", revision, publication, err)
				}
				for _, id := range []string{"edge", "worker"} {
					status, raw := readPolicyForPeer(t, s, id, id, revision-1)
					var p controlstreams.PolicyBundle
					if status != http.StatusOK || json.Unmarshal(raw, &p) != nil || p.Revision != revision || p.ParentRevision != parent ||
						p.SchemaVersion != 1 || p.ClusterID != "test" || !p.IssuedAt.Equal(publication.IssuedAt) || p.Scope.NodeID != id ||
						bytes.Contains(raw, []byte(`"rollbackToRevision"`)) || bytes.Contains(raw, []byte(`"refreshOnly"`)) {
						t.Fatalf("bad effective envelope for %s: status %d, body %s", id, status, raw)
					}
					wantTimeout, wantLimit, wantPorts := workerTimeout, guestLimit, workerPorts
					if id == "edge" {
						wantTimeout, wantLimit, wantPorts = clusterTimeout, 0, clusterPorts
					}
					if p.Governance == nil || p.Governance.DefaultTimeoutSeconds == nil || *p.Governance.DefaultTimeoutSeconds != wantTimeout ||
						(p.Governance.MaxConcurrentGuestRequests != nil) != (wantLimit != 0) ||
						wantLimit != 0 && *p.Governance.MaxConcurrentGuestRequests != wantLimit ||
						p.DataPlane == nil || p.DataPlane.PublicAppPorts == nil || !slices.Equal(p.DataPlane.PublicAppPorts, wantPorts) ||
						p.DataPlane.StorageBindings != nil || p.EgressBrokerRoutes == nil || (len(p.EgressBrokerRoutes) == 0) != (len(wantPorts) == 0) {
						t.Fatalf("wrong effective values for %s: %s", id, raw)
					}
					if status, _ := readPolicyForPeer(t, s, id, id, revision); status != http.StatusNotModified {
						t.Fatalf("policy cursor %d: got %d", revision, status)
					}
				}
				global := s.liveConfig().DefaultTimeoutSeconds
				worker := s.router.scope(s.router.byID["worker"])
				if timeout, ok := worker.timeout(nil, global); !ok || global != clusterTimeout || timeout != workerTimeout {
					t.Fatalf("controller did not install effective admission: cluster=%d worker=%d allowed=%v", global, timeout, ok)
				}
			}

			a := start(open(cfg), true)
			for _, metadata := range []string{`"rollbackToRevision":1`, `"refreshOnly":true`} {
				post(a, "/internal/admin/policy", a.publishPolicy, `{"schemaVersion":1,"clusterId":"test","scope":{"kind":"cluster"},`+metadata+`}`, http.StatusBadRequest, 0)
			}
			const route = `"egressBrokerRoutes":[{"name":"demo","origin":"https://api.example.test","secretless":true,"allowedMethods":["GET"]}]`
			publish(a, 1, `"scope":{"kind":"cluster"},"governance":{"defaultTimeoutSeconds":25},"dataPlane":{"publicAppPorts":[8080]},`+route)
			second := a.policy
			if backend == "postgres" {
				second = open(privatePublicationConfig(t, cfg))
			}
			b := start(second, true) // Deliberately stays on revision 1 until the rollback.
			publish(a, 2, `"scope":{"kind":"canary","selector":{"zone":"west"}},"governance":{"defaultTimeoutSeconds":35},"dataPlane":{"publicAppPorts":[]},"egressBrokerRoutes":[]`)
			publish(a, 3, `"scope":{"kind":"canary","selector":{"track":"beta"}},"governance":{"defaultTimeoutSeconds":45,"maxConcurrentGuestRequests":7}`)
			publish(a, 4, `"scope":{"kind":"node","nodeId":"worker"},"governance":{"defaultTimeoutSeconds":55,"maxConcurrentGuestRequests":9}`)
			publish(a, 5, `"scope":{"kind":"canary","selector":{"zone":"west"}},"governance":{"defaultTimeoutSeconds":65}`)
			// A pre-upgrade ParentRevision-only row must remain a declaration.
			legacy, err := controlstreams.DecodePolicy([]byte(`{"schemaVersion":1,"clusterId":"test","revision":6,"parentRevision":1,"issuedAt":"2025-01-01T00:00:00Z","scope":{"kind":"cluster"},"governance":{"defaultTimeoutSeconds":70},"dataPlane":{"publicAppPorts":[9090]},`+route+`}`), true)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.policy.db.AppendPolicy(t.Context(), controlstreams.PolicyLogEntry{PolicyBundle: legacy}); err != nil {
				t.Fatal(err)
			}
			sync(a)
			legacyPorts, basePorts := []int{9090}, []int{8080}
			clearPorts := []int{}
			check(a, 6, 1, 70, 55, 9, legacyPorts, legacyPorts)

			rollback(b, 7, 3)
			check(b, 7, 3, 25, 45, 7, basePorts, clearPorts)
			sync(a)
			check(a, 7, 3, 25, 45, 7, basePorts, clearPorts)

			setPolicyWorkerLabels(a, false)
			setPolicyWorkerLabels(b, false)
			if err := b.refreshCanaries(t.Context()); err != nil {
				t.Fatal(err)
			}
			check(b, 8, 0, 25, 35, 0, basePorts, clearPorts)
			sync(a)
			if err := a.refreshCanaries(t.Context()); err != nil {
				t.Fatal(err)
			}
			check(a, 8, 0, 25, 35, 0, basePorts, clearPorts)

			w := httptest.NewRecorder()
			a.listPolicyRevisions(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/internal/admin/policy/revisions", nil))
			var history struct {
				Revisions []map[string]any `json:"revisions"`
			}
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &history) != nil || len(history.Revisions) != 8 {
				t.Fatalf("invalid policy history: %d %s", w.Code, w.Body)
			}
			declaration, rollbackEntry, refresh := history.Revisions[5], history.Revisions[6], history.Revisions[7]
			if declaration["parentRevision"] != float64(1) || declaration["rollbackToRevision"] != nil || declaration["refreshOnly"] != nil ||
				rollbackEntry["rollbackToRevision"] != float64(3) || rollbackEntry["refreshOnly"] != nil ||
				refresh["refreshOnly"] != true || refresh["rollbackToRevision"] != nil {
				t.Fatalf("history lost the publication kind: %s", w.Body)
			}

			// If refresh had republished the west declaration itself, it would
			// now outrank the historically newer beta declaration.
			setPolicyWorkerLabels(a, true)
			status, raw := readPolicyForPeer(t, a, "worker", "worker", 7)
			var overlap controlstreams.PolicyBundle
			if status != http.StatusOK || json.Unmarshal(raw, &overlap) != nil || overlap.Revision != 8 ||
				overlap.Governance == nil || overlap.Governance.DefaultTimeoutSeconds == nil || *overlap.Governance.DefaultTimeoutSeconds != 45 {
				t.Fatalf("refresh reordered matching canaries: %d %s", status, raw)
			}
			setPolicyWorkerLabels(a, false)
			publish(b, 9, `"scope":{"kind":"node","nodeId":"worker"},"governance":{"defaultTimeoutSeconds":90}`)
			sync(a)
			check(a, 9, 0, 25, 90, 0, basePorts, clearPorts)
			rollback(a, 10, 8) // Roll back to a publication-only refresh.
			check(a, 10, 8, 25, 35, 0, basePorts, clearPorts)
			sync(b)
			check(b, 10, 8, 25, 35, 0, basePorts, clearPorts)
			if err := a.policy.Close(); err != nil {
				t.Fatal(err)
			}
			restarted := start(open(cfg), false)
			if backend == "sqlite" {
				b.policy = restarted.policy
			}
			check(restarted, 10, 8, 25, 35, 0, basePorts, clearPorts)
			for _, target := range []uint64{0, 11} {
				post(restarted, "/internal/admin/policy/rollback", restarted.rollbackPolicy, fmt.Sprintf(`{"targetRevision":%d}`, target), http.StatusBadRequest, 0)
			}
			rollback(restarted, 11, 6) // Return to a previously discarded branch.
			check(restarted, 11, 6, 70, 55, 9, legacyPorts, legacyPorts)
			rollback(restarted, 12, 7) // Roll back to another rollback record.
			check(restarted, 12, 7, 25, 35, 0, basePorts, clearPorts)
			sync(b)
			check(b, 12, 7, 25, 35, 0, basePorts, clearPorts)
			rollback(b, 13, 12) // Republishing the current state is valid too.
			check(b, 13, 12, 25, 35, 0, basePorts, clearPorts)
		})
	}
}

func setPolicyWorkerLabels(s *Server, beta bool) {
	labels := map[string]string{"zone": "west"}
	if beta {
		labels["track"] = "beta"
	}
	s.router.mu.Lock()
	if s.cfg.NodeLabels == nil {
		s.cfg.NodeLabels = make(map[string]map[string]string)
	}
	s.cfg.NodeLabels["worker"] = labels
	s.router.mu.Unlock()
}

func readPolicyForPeer(t *testing.T, s *Server, peer, id string, since uint64) (int, []byte) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("/internal/streams/policy?nodeId=%s&since=%d", id, since), nil)
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: peer}, SerialNumber: big.NewInt(1)}
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
	w := httptest.NewRecorder()
	s.getPolicy(w, r)
	return w.Code, w.Body.Bytes()
}

type policyPushRecorder struct {
	nodeagent.Service
	updates chan<- uint64
}

func (p policyPushRecorder) ApplyStreamPolicy(_ context.Context, bundle controlstreams.PolicyBundle) error {
	p.updates <- bundle.Revision
	return nil
}

func TestPolicyPollAndPushExcludeFencedOwners(t *testing.T) {
	router := newExecutionRouter(time.Minute)
	s := &Server{sandboxGateway: &sandboxGateway{router: router, cfg: Config{ClusterID: "test",
		NodeFailover:          &NodeFailoverConfig{FencedIncarnations: map[string]string{"static-fence": "old"}},
		DataGatewayIdentities: []controlstreams.RoleIdentity{{CommonName: "edge"}}}}}
	s.policyStream.acks = make(map[string]controlstreams.PolicyACK)
	s.policyStream.current.Store(&policySnapshot{revision: 1, issuedAt: time.Unix(1, 0).UTC()})
	for _, id := range []string{"active", "static-fence", "registry-fence"} {
		updates := make(chan uint64, 1)
		n := &executionNode{config: core.NodeConfig{ID: id, Address: "https://worker.example.test"},
			info: nodeagent.NodeInfo{Owner: core.ExecutionOwner{Incarnation: "old"}}, service: policyPushRecorder{updates: updates}}
		if id == "registry-fence" {
			n.registryFencedAt = time.Unix(1, 0)
		}
		router.byID[id] = n
	}
	s.pushPolicies(t.Context())
	for id, n := range router.byID {
		updates := n.service.(policyPushRecorder).updates
		want := http.StatusOK
		if id != "active" {
			want = http.StatusForbidden
		}
		if got, _ := readPolicyForPeer(t, s, id, id, 0); got != want || (len(updates) != 0) != (want == http.StatusOK) {
			t.Fatalf("wrong policy authorization for %s: poll=%d pushes=%d", id, got, len(updates))
		}
	}
	if got, _ := readPolicyForPeer(t, s, "edge", "active", 0); got != http.StatusForbidden {
		t.Fatalf("gateway fetched another peer's policy: %d", got)
	}
}
