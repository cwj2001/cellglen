package server

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/testpg"
)

func TestStreamPeerRolesAndFences(t *testing.T) {
	const worker = "worker"
	n := &executionNode{config: core.NodeConfig{ID: worker, Address: "https://worker.example.test"},
		info: nodeagent.NodeInfo{Owner: core.ExecutionOwner{NodeID: worker, Incarnation: "one"}}}
	cfg := Config{ControllerIdentities: []controlstreams.RoleIdentity{{SPIFFESAN: "spiffe://test/controller"}},
		DataGatewayIdentities: []controlstreams.RoleIdentity{{SPIFFESAN: "spiffe://test/gateway"}},
		MetricsIdentity:       &controlstreams.RoleIdentity{SPIFFESAN: "spiffe://test/metrics"}, RevokedSerials: []string{"17"}}
	s := &Server{sandboxGateway: &sandboxGateway{cfg: cfg, router: &executionRouter{byID: map[string]*executionNode{worker: n}}}}
	peer := func(id, role string, serial int64, allowed ...streamPeerMode) {
		t.Helper()
		leaf := &x509.Certificate{Subject: pkix.Name{CommonName: id}, SerialNumber: big.NewInt(serial)}
		if role != "" {
			leaf.URIs = []*url.URL{{Scheme: "spiffe", Host: "test", Path: "/" + role}}
		}
		r := httptest.NewRequest("GET", "/", nil)
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		for _, mode := range []streamPeerMode{peerFullIdentity, peerSlimDirectory, peerPolicyRead, peerActiveExecutionNode} {
			want := false
			for _, m := range allowed {
				want = want || m == mode
			}
			if got, ok := s.streamPeer(r, mode); ok != want || ok && got != id {
				t.Fatalf("cn=%q role=%q serial=%d mode=%d: got %q,%t want allowed=%t", id, role, serial, mode, got, ok, want)
			}
		}
	}
	peer(worker, "", 1, peerFullIdentity, peerPolicyRead, peerActiveExecutionNode)
	peer("edge", "gateway", 1, peerFullIdentity, peerSlimDirectory, peerPolicyRead)
	peer(worker, "controller", 1)
	peer(worker, "metrics", 1)
	peer(worker, "", 17)
	peer("edge", "gateway", 17)
	peer("stranger", "", 1)
	s.router.byID["local"] = &executionNode{config: core.NodeConfig{ID: "local"}}
	peer("local", "", 1)
	s.cfg.NodeFailover = &NodeFailoverConfig{FencedIncarnations: map[string]string{worker: "one"}}
	peer(worker, "", 1, peerFullIdentity)
	s.cfg.NodeFailover = nil
	delete(s.router.byID, worker)
	s.directory = &NodeDirectoryWatcher{}
	for _, age := range []time.Duration{time.Minute, recentTombstoneWindow + time.Minute} {
		s.directory.current.Store(&NodeDirectorySnapshot{Revision: 2, RecentTombstones: []NodeFenceTombstone{{NodeID: worker, Incarnation: "one", FencedAt: time.Now().Add(-age)}}})
		if age < recentTombstoneWindow {
			peer(worker, "", 1, peerFullIdentity)
		} else {
			peer(worker, "", 1)
		}
	}
}

func TestIdentityDirectoryPreservesStaticFenceForAbsentOwner(t *testing.T) {
	cfg := Config{NodeFailover: &NodeFailoverConfig{FencedIncarnations: map[string]string{"absent": "operator", "active": "previous"}}}
	d := newExecutionRouter(time.Minute)
	d.byID["active"] = &executionNode{
		config:     core.NodeConfig{ID: "active", Address: "https://worker.example.test"},
		info:       nodeagent.NodeInfo{Owner: core.ExecutionOwner{NodeID: "active", Incarnation: "current"}},
		registered: true, registryFencedAt: time.Now(),
	}
	s := &Server{sandboxGateway: &sandboxGateway{cfg: cfg, router: d}}
	directory := &NodeDirectorySnapshot{FencedIncarnations: map[string]string{"absent": "older", "active": "current"}}
	var next controlstreams.IdentityTopologySnapshot
	s.populateIdentityDirectory(&next, directory, 1)
	if next.FencedIncarnations["absent"] != "operator" || next.FencedIncarnations["active"] != "current" || len(next.NodeDirectory) != 0 {
		t.Fatalf("incorrect fence projection: %+v", next)
	}
}

func TestGetIdentityRejectsExpiredLegacyHead(t *testing.T) {
	s := &Server{sandboxGateway: &sandboxGateway{}}
	head := controlstreams.IdentityTopologySnapshot{
		Revision: 1, IssuedAt: time.Now().Add(-controlstreams.IdentitySnapshotTTL - time.Minute),
		DataGatewayIdentities: []controlstreams.RoleIdentity{{CommonName: "edge"}},
	}
	s.identityStream.current.Store(&signedMembership{full: head})
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "edge"}, SerialNumber: big.NewInt(1)}
	for _, path := range []string{"/internal/streams/identity", "/internal/streams/node-directory?since=1"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		w := httptest.NewRecorder()
		s.getIdentity(w, r)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s returned %d for expired legacy head", path, w.Code)
		}
	}
}

// Exercise the actual head CAS with no background ticks. Backdating signed
// records makes both the restart and half-life transitions deterministic.
func TestIdentityStreamRenewalAndReplicaConvergence(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := t.Context()
			cfg := registryControllerConfig(t, newControllerCA(t))
			if backend == "postgres" {
				pg := testpg.New(t)
				cfg.DataDir, cfg.PostgresDSNFile, cfg.PostgresSchema = pg.DataDir, pg.DSNFile, pg.Schema
			}
			cfg.StreamSigningKeyFile, cfg.StreamSigningKeyID = filepath.Join(t.TempDir(), "identity.key"), "current"
			cfg.ControlPlaneURLs = []string{"https://control.example.test"}
			pub, key := streamTestKey(t, cfg.StreamSigningKeyFile)
			keys := map[string]string{cfg.StreamSigningKeyID: pub}
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			boot := func(cfg Config) *Server {
				t.Helper()
				policy, err := openClusterPolicy(ctx, cfg)
				check(err)
				s := &Server{sandboxGateway: &sandboxGateway{cfg: cfg}, policy: policy}
				t.Cleanup(func() { s.identityStream.close(); policy.Close() })
				check(s.configureExecution(ctx))
				check(s.configureNodeRegistry(ctx))
				check(s.refreshIdentity(ctx, &cfg))
				return s
			}
			s := boot(cfg)
			replicas := []*Server{s}
			if backend == "postgres" {
				replicas = append(replicas, boot(privatePublicationConfig(t, cfg)))
			}
			assertFresh := func(s *Server, revision uint64) {
				t.Helper()
				p := s.identityStream.current.Load()
				for _, head := range []controlstreams.IdentityTopologySnapshot{p.full, p.directory} {
					if head.Revision != revision || head.ExpiresAt == nil || head.ExpiresAt.Sub(head.IssuedAt) != controlstreams.IdentitySnapshotTTL {
						t.Fatalf("unexpected publication: revision %d (want %d), expiry %v", head.Revision, revision, head.ExpiresAt)
					}
					check(head.VerifyFresh(keys, cfg.ClusterID, time.Now(), controlstreams.MaxClockSkew, controlstreams.IdentitySnapshotTTL))
				}
			}
			assertFresh(s, 1)
			check(s.refreshIdentity(ctx, nil))
			assertFresh(s, 1)
			old := s.membership()
			old.Revision++
			old.IssuedAt = time.Now().UTC().Add(-4 * time.Minute)
			exp := old.IssuedAt.Add(controlstreams.IdentitySnapshotTTL)
			old.ExpiresAt = &exp
			check(old.Sign(key))
			check(s.policy.db.PutIdentity(ctx, old))
			for _, r := range replicas {
				check(r.syncIdentityHead(ctx))
			}
			stale := time.Now().Add(-time.Hour)
			s.directory.lastSuccess.Store(&stale)
			if s.refreshIdentity(ctx, nil) == nil || s.membership().Revision != old.Revision {
				t.Fatal("renewed during a directory partition")
			}
			_, err := s.directory.PollOnce(ctx)
			check(err)
			var wg sync.WaitGroup
			for _, r := range replicas {
				wg.Go(func() {
					if err := r.refreshIdentity(ctx, nil); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			for _, r := range replicas {
				assertFresh(r, 3)
			}
			// A signed pre-upgrade stored head remains authentic even after a
			// long outage, but is immediately replaced rather than re-served.
			old.Revision, old.ExpiresAt = 4, nil
			old.IssuedAt = time.Now().UTC().Add(-time.Hour)
			check(old.Sign(key))
			check(s.policy.db.PutIdentity(ctx, old))
			s.identityStream.close()
			check(s.policy.Close())
			assertFresh(boot(cfg), 5)
		})
	}
}
