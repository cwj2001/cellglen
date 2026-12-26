package server

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/testpg"
	"github.com/cwj2001/cellglen/internal/worker"
)

// Gate each real mTLS watch request at the controller. The next cursor is an
// acknowledgement that the consumer validated, persisted and applied the head.
// Only the retired-key challenge substitutes a response for the controller's.
type rotationPoll struct {
	peer, since string
	reply       chan *controlstreams.IdentityTopologySnapshot
}

func TestLiveStreamKeyRotation(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ca := newControllerCA(t)
			cfg := registryControllerConfig(t, ca)
			if backend == "postgres" {
				pg := testpg.New(t)
				cfg.DataDir, cfg.PostgresDSNFile, cfg.PostgresSchema = pg.DataDir, pg.DSNFile, pg.Schema
			}
			runStreamRotation(t, ca, cfg)
		})
	}
}

func runStreamRotation(t *testing.T, ca *controllerCA, cfg Config) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewUnstartedServer(nil)
	cfg.ControlPlaneURLs = []string{"https://" + srv.Listener.Addr().String()}
	cfg.DataGatewayIdentities = []controlstreams.RoleIdentity{{CommonName: "edge"}}
	mount := t.TempDir()
	cfg.StreamSigningKeyFile, cfg.StreamSigningKeyID = filepath.Join(mount, "first.key"), "k1"
	k1, old := streamTestKey(t, cfg.StreamSigningKeyFile)
	secondPath := filepath.Join(mount, "second.key")
	k2, _ := streamTestKey(t, secondPath)
	path := filepath.Join(mount, "controller.json")
	writeReloadConfig(t, path, cfg)
	_, err := NewServerHotReloader(path, &cfg)
	must(err)
	app, err := New(t.Context(), cfg)
	must(err)
	defer app.Close()
	polls := make(chan rotationPoll)
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/streams/identity/watch" {
			peer, ok := app.streamPeer(r, peerFullIdentity)
			if !ok {
				t.Error("unauthorized identity watcher")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			p := rotationPoll{peer, r.URL.Query().Get("since"), make(chan *controlstreams.IdentityTopologySnapshot, 1)}
			select {
			case polls <- p:
			case <-r.Context().Done():
				return
			}
			select {
			case replacement := <-p.reply:
				if replacement != nil {
					writeJSON(w, http.StatusOK, replacement)
					return
				}
			case <-r.Context().Done():
				return
			}
		}
		app.ServeHTTP(w, r)
	})
	tc, err := app.TLSConfig()
	must(err)
	// Keep httptest's fallback certificate out of non-SNI handshakes.
	srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return tc, nil }}
	srv.StartTLS()
	defer srv.Close()

	n, engine := newJournalHTTPNode(t, cfg.TemplateID, cfg.Worker.OperationTimeoutSeconds)
	n.Listen, n.PortMin, n.PortMax = cfg.Listen, 42000, 42000
	n.ControllerIdentity, n.ControlPlaneURLs = cfg.ControllerIdentity, cfg.ControlPlaneURLs
	n.TLS, n.StreamVerifyKeys = ca.identity(t, n.ID), map[string]string{"k1": k1}
	n.LKGDir = filepath.Join(n.StateDir, "lkg")
	resources, err := worker.NewNodeResourcesWithObservationSource(worker.NodeResourceConfig{StateDir: filepath.Join(t.TempDir(), "pool"), MemoryPoolBytes: 1 << 30}, newControllerResourceObservations())
	must(err)
	defer resources.Close()
	agent, err := nodeagent.New(n, engine, resources)
	must(err)
	defer agent.Close()
	endpoint := httptest.NewUnstartedServer(agent.Handler())
	endpoint.TLS, err = nodeagent.ServerTLS(n.TLS)
	must(err)
	endpoint.StartTLS()
	defer endpoint.Close()
	_, err = app.directory.cfg.Store.RegisterNode(t.Context(), RegisteredNode{NodeID: n.ID, Identity: n.ID, Address: endpoint.URL, Incarnation: agent.Incarnation()})
	must(err)
	pollDirectory(t, app, 1)
	must(app.refreshIdentity(t.Context(), nil))

	public := ca.identity(t, "public")
	g := datagateway.Config{
		ClusterID: cfg.ClusterID, GatewayIdentity: "edge", Listen: cfg.Listen, TLS: ca.identity(t, "edge"),
		PublicTLS:     datagateway.PublicTLS{CertFile: public.CertFile, KeyFile: public.KeyFile},
		DirectoryMode: "controller", ControlPlaneURLs: cfg.ControlPlaneURLs, StreamVerifyKeys: n.StreamVerifyKeys,
		ControllerIdentities: controlstreams.Controllers(cfg.ControllerIdentity, nil), LKGDir: filepath.Join(t.TempDir(), "lkg"),
	}
	gateway, err := datagateway.New(g)
	must(err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 2)
	go func() { done <- agent.Run(ctx) }()
	go func() { done <- gateway.Serve(ctx) }()
	defer func() {
		cancel()
		for range 2 {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}()

	await := func(revision uint64) func(*controlstreams.IdentityTopologySnapshot) {
		t.Helper()
		waiting := map[string]bool{n.ID: true, g.GatewayIdentity: true}
		var pair [2]rotationPoll
		for i := range pair {
			select {
			case p := <-polls:
				if !waiting[p.peer] || p.since != strconv.FormatUint(revision, 10) {
					t.Fatalf("%s requested since=%s, want %d from %v", p.peer, p.since, revision, waiting)
				}
				delete(waiting, p.peer)
				pair[i] = p
			case <-time.After(5 * time.Second):
				t.Fatalf("no watch at revision %d from %v", revision, waiting)
			}
		}
		return func(reply *controlstreams.IdentityTopologySnapshot) {
			for _, p := range pair {
				p.reply <- reply
			}
		}
	}
	trust := func(keys map[string]string) {
		t.Helper()
		n.StreamVerifyKeys, g.StreamVerifyKeys = keys, keys
		must(agent.ReloadLocalPolicy(n))
		must(gateway.ReloadStreamVerifyKeys(g))
	}
	await(0)(nil)
	first := app.membership()
	release := await(first.Revision)

	// Phase 1: both consumers still apply a fresh k1 snapshot with dual trust.
	trust(map[string]string{"k1": k1, "k2": k2})
	cfg.RevokedSerials = []string{"12345"}
	writeReloadConfig(t, path, cfg)
	must(app.ReloadLocalConfig())
	bridge := app.membership()
	must(bridge.Verify(map[string]string{"k1": k1}, cfg.ClusterID))
	release(nil)
	release = await(first.Revision + 1)

	// Phase 2: only the old public key remains on the controller host. Verify
	// the persisted old head, then issue the next revision using k2.
	must(os.Remove(cfg.StreamSigningKeyFile))
	cfg.StreamSigningKeyFile, cfg.StreamSigningKeyID = secondPath, "k2"
	cfg.PreviousStreamVerifyKeys = map[string]string{"k1": k1}
	writeReloadConfig(t, path, cfg)
	must(app.ReloadLocalConfig())
	rotated, err := app.policy.db.IdentityHead(t.Context(), cfg.ClusterID)
	must(err)
	must(rotated.Verify(map[string]string{"k2": k2}, cfg.ClusterID))
	if rotated.Revision != bridge.Revision+1 || len(rotated.NodeDirectory) != 1 || len(rotated.RevokedSerials) != 1 {
		t.Fatal("signer rollover lost directory or revocation state")
	}
	release(nil)
	release = await(rotated.Revision)

	// Phase 3: even a higher revision signed with k1 must not advance either
	// cursor. Both long-running consumers then advance with k2 alone.
	trust(map[string]string{"k2": k2})
	retired := rotated
	retired.SignerKeyID, retired.Revision = "k1", rotated.Revision+10
	must(retired.Sign(old))
	release(&retired)
	release = await(rotated.Revision)
	cfg.PreviousStreamVerifyKeys = nil
	writeReloadConfig(t, path, cfg)
	must(app.ReloadCredentials())
	release(nil)
	await(rotated.Revision + 1)
	for _, dir := range []string{n.LKGDir, g.LKGDir} {
		var lkg controlstreams.IdentityTopologySnapshot
		must(controlstreams.LoadLKG(dir, "identity-lkg.json", &lkg))
		must(lkg.Verify(map[string]string{"k2": k2}, cfg.ClusterID))
		if lkg.Revision != rotated.Revision+1 {
			t.Fatalf("wrong durable revision after retirement: %d", lkg.Revision)
		}
	}
}
