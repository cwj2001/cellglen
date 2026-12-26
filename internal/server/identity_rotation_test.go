package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/cwj2001/cellglen/internal/controlstreams"
)

func streamTestKey(t *testing.T, path string) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(key) })
	if err := os.WriteFile(path, key.Seed(), 0600); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub), key
}

func TestStreamSignerReloadRetainsLastGoodGeneration(t *testing.T) {
	cfg := registryControllerConfig(t, newControllerCA(t))
	cfg.ControlPlaneURLs = []string{"https://controller.example.test"}
	cfg.StreamSigningKeyFile = filepath.Join(t.TempDir(), "stream-signing.key")
	cfg.StreamSigningKeyID = "k1"
	k1, _ := streamTestKey(t, cfg.StreamSigningKeyFile)
	path := filepath.Join(t.TempDir(), "controller.json")
	writeReloadConfig(t, path, cfg)
	if _, err := NewServerHotReloader(path, &cfg); err != nil {
		t.Fatal(err)
	}
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	check := func(rev uint64, id, public string) {
		t.Helper()
		current := app.identityStream.current.Load()
		for _, snap := range []controlstreams.IdentityTopologySnapshot{current.full, current.directory} {
			if snap.Revision != rev || snap.Verify(map[string]string{id: public}, cfg.ClusterID) != nil {
				t.Fatalf("want valid %s revision %d, got %s revision %d", id, rev, snap.SignerKeyID, snap.Revision)
			}
		}
	}
	check(1, "k1", k1)
	// Test both orders of an in-place replacement. Neither partial generation
	// may leave a head that the final key pair cannot authenticate.
	torn := cfg
	torn.StreamSigningKeyID = "k2"
	torn.PreviousStreamVerifyKeys = map[string]string{"k1": k1}
	writeReloadConfig(t, path, torn)
	if app.ReloadCredentials() == nil {
		t.Fatal("published the old seed under the new signer ID")
	}
	writeReloadConfig(t, path, cfg)
	if err := os.WriteFile(cfg.StreamSigningKeyFile, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if app.ReloadCredentials() == nil {
		t.Fatal("accepted malformed signing seed")
	}
	k2, priv := streamTestKey(t, cfg.StreamSigningKeyFile)
	if app.ReloadCredentials() == nil {
		t.Fatal("reused a signer ID with different key material")
	}
	cfg.StreamSigningKeyID = "k2"
	for _, previous := range []map[string]string{nil, {"other": k1}, {"k1": k2}, {"k1": "bad"}, {"bad id": k1}, {"k2": k1, "k1": k1}} {
		cfg.PreviousStreamVerifyKeys = previous
		writeReloadConfig(t, path, cfg)
		if app.ReloadLocalConfig() == nil {
			t.Fatal("accepted invalid rotation or missing trust bridge")
		}
		check(1, "k1", k1)
	}
	// A directory refresh must still be able to sign while the mount is bad.
	if _, err := app.directory.cfg.Store.RegisterNode(t.Context(), RegisteredNode{
		NodeID: "worker", Identity: "worker", Incarnation: "one", Address: cfg.ControlPlaneURLs[0],
	}); err != nil {
		t.Fatal(err)
	}
	pollDirectory(t, app, 1)
	if err := app.refreshIdentity(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	check(2, "k1", k1)
	cfg.PreviousStreamVerifyKeys = map[string]string{"k1": k1}
	cfg.RevokedSerials = []string{"42"}
	writeReloadConfig(t, path, cfg)
	if err := os.WriteFile(cfg.StreamSigningKeyFile, base64.StdEncoding.AppendEncode(nil, priv.Seed()), 0600); err != nil {
		t.Fatal(err)
	}
	if err := app.ReloadCredentials(); err != nil {
		t.Fatal(err)
	}
	check(3, "k2", k2)
	if len(app.membership().RevokedSerials) != 0 {
		t.Fatal("periodic key rotation also applied a local role change")
	}
	if err := app.ReloadCredentials(); err != nil {
		t.Fatal(err)
	}
	check(3, "k2", k2)
	if err := app.ReloadLocalConfig(); err != nil {
		t.Fatal(err)
	}
	check(4, "k2", k2)
	if !slices.Equal(app.membership().RevokedSerials, cfg.RevokedSerials) {
		t.Fatal("signal did not apply the role change")
	}
}

func TestStreamSignerRestartPreservesLiveTopology(t *testing.T) {
	cfg := registryControllerConfig(t, newControllerCA(t))
	cfg.ControlPlaneURLs = []string{"https://controller.example.test"}
	cfg.StreamSigningKeyFile = filepath.Join(t.TempDir(), "stream-signing.key")
	cfg.StreamSigningKeyID = "k1"
	k1, _ := streamTestKey(t, cfg.StreamSigningKeyFile)
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	// A v0.8 boot marker predates a live change published by another replica.
	legacy, err := bootstrapDigest(&cfg, "k1")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.policy.db.RecordIdentityBootstrap(t.Context(), app.membership(), legacy, false); err != nil {
		t.Fatal(err)
	}
	live := cfg
	live.DataGatewayIdentities = []controlstreams.RoleIdentity{{CommonName: "live-edge"}}
	if err := app.refreshIdentity(t.Context(), &live); err != nil {
		t.Fatal(err)
	}
	app.Close()
	cfg.StreamSigningKeyID = "k2"
	cfg.PreviousStreamVerifyKeys = map[string]string{"k1": k1}
	k2, _ := streamTestKey(t, cfg.StreamSigningKeyFile)
	restarted, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	head := restarted.membership()
	if head.Revision != 3 || !slices.Equal(head.DataGatewayIdentities, live.DataGatewayIdentities) ||
		head.Verify(map[string]string{"k2": k2}, cfg.ClusterID) != nil {
		t.Fatal("signer-only rollout did not re-sign the live topology")
	}
}

func TestStreamSignerRequiresPinnedHeadID(t *testing.T) {
	cfg := registryControllerConfig(t, newControllerCA(t))
	cfg.ControlPlaneURLs = []string{"https://controller.example.test"}
	cfg.StreamSigningKeyFile = filepath.Join(t.TempDir(), "stream-signing.key")
	_, key := streamTestKey(t, cfg.StreamSigningKeyFile)
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	head := app.membership()
	head.Revision++
	head.SignerKeyID = "unlisted"
	if err := head.Sign(key); err != nil {
		t.Fatal(err)
	}
	if err := app.policy.db.PutIdentity(t.Context(), head); err != nil {
		t.Fatal(err)
	}
	if app.syncIdentityHead(t.Context()) == nil || app.membership().Revision != 1 {
		t.Fatal("replica inferred a trust root from an unlisted signer ID")
	}
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() { _ = app.syncIdentityHead(t.Context()) })
	}
	app.Close()
	readers.Wait()
	if restarted, err := New(t.Context(), cfg); err == nil {
		restarted.Close()
		t.Fatal("restart inferred a trust root from an unlisted signer ID")
	}
}
