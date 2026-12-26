package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/testpg"
)

func TestIdentityBootstrapRestart(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv(secretsKeyEnvVar, "")
			cfg := registryControllerConfig(t, newControllerCA(t))
			if backend == "postgres" {
				fixture := testpg.New(t)
				cfg.DataDir, cfg.PostgresDSNFile, cfg.PostgresSchema = fixture.DataDir, fixture.DSNFile, fixture.Schema
			}
			pub, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			cfg.StreamSigningKeyFile = filepath.Join(t.TempDir(), "identity.seed")
			if err := os.WriteFile(cfg.StreamSigningKeyFile, priv.Seed(), 0600); err != nil {
				t.Fatal(err)
			}
			cfg.StreamSigningKeyID = "rollout"
			cfg.ControlPlaneURLs = []string{"https://ctrl.example.test"}
			cfg.ControllerIdentities = []controlstreams.RoleIdentity{{CommonName: "controller"}, {CommonName: "controller-old"}}
			cfg.DataGatewayIdentities = []controlstreams.RoleIdentity{{CommonName: "edge-1"}, {CommonName: "edge-2"}}
			cfg.RevokedSerials = []string{"301", "302"}
			boot := func(c Config, want uint64) *Server {
				t.Helper()
				app, err := New(t.Context(), c)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { app.Close() })
				m := app.membership()
				if m.Revision != want {
					t.Fatalf("restart published revision %d, want %d", m.Revision, want)
				}
				if err := m.Verify(map[string]string{"rollout": base64.StdEncoding.EncodeToString(pub)}, cfg.ClusterID); err != nil {
					t.Fatal(err)
				}
				return app
			}
			app := boot(cfg, 1)
			// A live update is newer than the mounted bootstrap. Restarting
			// this Pod with the same manifest must not reverse that update.
			hot := cfg
			hot.DataGatewayIdentities = []controlstreams.RoleIdentity{{CommonName: "live-edge"}}
			hot.RevokedSerials = []string{"303"}
			if err := app.refreshIdentity(t.Context(), &hot); err != nil {
				t.Fatal(err)
			}
			app.Close()
			reordered := cfg
			reordered.ControllerIdentities = []controlstreams.RoleIdentity{cfg.ControllerIdentities[1], cfg.ControllerIdentities[0]}
			reordered.DataGatewayIdentities = []controlstreams.RoleIdentity{cfg.DataGatewayIdentities[1], cfg.DataGatewayIdentities[0]}
			reordered.RevokedSerials = []string{"302", "301", "301"}
			reordered.MaxTimeoutSeconds++
			app = boot(reordered, 2)
			if !slices.Equal(app.membership().DataGatewayIdentities, hot.DataGatewayIdentities) {
				t.Fatal("unchanged bootstrap rolled back live roles")
			}
			app.Close()
			original := cfg
			cfg.ControllerIdentities = []controlstreams.RoleIdentity{{CommonName: "controller"}, {CommonName: "ctrl-3"}}
			app = boot(cfg, 3)
			if !slices.Equal(app.membership().ControllerIdentities, cfg.ControllerIdentities) {
				t.Fatal("controller role rollout ignored")
			}
			app.Close()
			cfg.DataGatewayIdentities = []controlstreams.RoleIdentity{{CommonName: "edge-3"}}
			app = boot(cfg, 4)
			if !slices.Equal(app.membership().DataGatewayIdentities, cfg.DataGatewayIdentities) {
				t.Fatal("gateway rollout ignored")
			}
			app.Close()
			cfg.ControlPlaneURLs = []string{"https://other.example.test", "https://ctrl.example.test"}
			app = boot(cfg, 5)
			if !slices.Equal(app.membership().ControlPlaneURLs, cfg.ControlPlaneURLs) {
				t.Fatal("origin rollout ignored")
			}
			app.Close()
			cfg.RevokedSerials = []string{"304"}
			app = boot(cfg, 6)
			if !slices.Equal(app.membership().RevokedSerials, []string{"301", "302", "303", "304"}) {
				t.Fatal("rollout lost a revocation")
			}
			app.Close()
			app = boot(cfg, 6)
			app.Close()
			if backend == "postgres" {
				// Another replica's new mount must not be overwritten by
				// the first replica reopening its own unchanged data directory.
				other := privatePublicationConfig(t, original)
				other.DataGatewayIdentities = []controlstreams.RoleIdentity{{CommonName: "replacement-edge"}}
				boot(other, 7).Close()
				app = boot(cfg, 7)
				if !slices.Equal(app.membership().DataGatewayIdentities, other.DataGatewayIdentities) {
					t.Fatal("stale replica regressed newer membership")
				}
				app.Close()
			}
		})
	}
}
