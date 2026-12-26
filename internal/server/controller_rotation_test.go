package server

import (
	"crypto/x509"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cwj2001/cellglen/internal/controlstreams"
	"github.com/cwj2001/cellglen/internal/nodeagent"
)

func TestControllerSIGHUPRoleBridge(t *testing.T) {
	ca := newControllerCA(t)
	cfg := registryControllerConfig(t, ca)
	first := ca.identity(t, "ctrl-1")
	cfg.ControllerIdentity, cfg.TLS = "ctrl-1", &first
	path := filepath.Join(t.TempDir(), "controller.json")
	writeReloadConfig(t, path, cfg)
	h, err := NewServerHotReloader(path, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	listener, err := app.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	client, err := nodeagent.ClientTLS(*cfg.TLS, cfg.ControllerIdentity)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want string) *x509.Certificate {
		t.Helper()
		leaf, err := listener.GetCertificate(nil)
		if err != nil || leaf.Leaf.Subject.CommonName != want {
			t.Fatalf("listener role, want %s: %v", want, err)
		}
		out, err := client.GetClientCertificate(nil)
		if err != nil || out != leaf {
			t.Fatalf("client and listener have different roles: %v", err)
		}
		return leaf.Leaf
	}
	old := check("ctrl-1")
	set := func(names ...string) {
		t.Helper()
		cfg.ControllerIdentity = names[0]
		cfg.ControllerIdentities = nil
		for _, name := range names {
			cfg.ControllerIdentities = append(cfg.ControllerIdentities, controlstreams.RoleIdentity{CommonName: name})
		}
		writeReloadConfig(t, path, cfg)
	}
	replaceLeaf := func(name string) {
		t.Helper()
		files := ca.identity(t, name)
		for src, dst := range map[string]string{files.CertFile: first.CertFile, files.KeyFile: first.KeyFile} {
			if err := os.Rename(src, dst); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The proposed role must be visible to certificate validation on this
	// signal, but not after a failed transition or from a timer alone.
	set("ctrl-1", "ctrl-3")
	replaceLeaf("unlisted")
	if app.ReloadLocalConfig() == nil {
		t.Fatal("accepted an unrelated leaf")
	}
	replaceLeaf("ctrl-3")
	if app.ReloadCredentials() == nil {
		t.Fatal("failed signal or periodic reload widened roles")
	}
	check("ctrl-1")
	set("ctrl-3")
	if app.ReloadLocalConfig() == nil {
		t.Fatal("unbridged rotation accepted")
	}
	set("ctrl-1", "ctrl-3")
	if err := app.ReloadLocalConfig(); err != nil {
		t.Fatal(err)
	}
	next := check("ctrl-3")
	if !app.membership().ControllerMatches(next) || !app.membership().ControllerMatches(old) {
		t.Fatal("bridge omitted a trusted role")
	}
	// A new client transport can validate the pinned leaf concurrently with
	// retirement of ctrl-1; every valid generation still permits ctrl-3.
	var readers sync.WaitGroup
	for range 3 {
		readers.Go(func() {
			for range 10 {
				if err := h.Cert.ValidateFiles(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	set("ctrl-3")
	err = app.ReloadLocalConfig()
	readers.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if app.membership().ControllerMatches(old) || !app.membership().ControllerMatches(next) {
		t.Fatal("retired role still admitted")
	}
	replaceLeaf("ctrl-1")
	if err := app.ReloadCredentials(); err == nil {
		t.Fatal("retired certificate accepted by matcher")
	}
	set("ctrl-1")
	if app.ReloadLocalConfig() == nil {
		t.Fatal("startup identity bypassed latest validated allowlist")
	}
	check("ctrl-3")
}

func TestControllerSPIFFEOnlyIdentity(t *testing.T) {
	ca := newControllerCA(t)
	cfg := registryControllerConfig(t, ca)
	u, err := url.Parse("spiffe://example.test/controllers/primary")
	if err != nil {
		t.Fatal(err)
	}
	files := ca.issueIdentity(t, "", []*url.URL{u})
	cfg.TLS = &files
	cfg.ControllerIdentity = ""
	cfg.ControllerIdentities = []controlstreams.RoleIdentity{{SPIFFESAN: u.String()}}
	normalized, err := NormalizeConfigFields(cfg)
	if err != nil || normalized.ControllerIdentity != u.String() {
		t.Fatalf("SPIFFE primary not derived: %q, %v", normalized.ControllerIdentity, err)
	}
	plain, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	plain.Close()
	path := filepath.Join(t.TempDir(), "controller.json")
	writeReloadConfig(t, path, cfg)
	h, err := NewServerHotReloader(path, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	app, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if err := app.ReloadLocalConfig(); err != nil {
		t.Fatal(err)
	}
	cert, err := h.Cert.GetCertificate(nil)
	if err != nil || cert.Leaf.Subject.CommonName != "" || !app.membership().ControllerMatches(cert.Leaf) {
		t.Fatalf("URI-only leaf lost authority: %v", err)
	}
	wrong, _ := url.Parse("spiffe://example.test/gateways/other")
	ca.issueIdentity(t, "", []*url.URL{wrong})
	if app.ReloadCredentials() == nil {
		t.Fatal("wrong SPIFFE role accepted")
	}
}

func TestControllerReloadPicksUpVaultKeyFile(t *testing.T) {
	t.Setenv(secretsKeyEnvVar, "")
	cfg := registryControllerConfig(t, newControllerCA(t))
	cfg.SecretsKeyFile = filepath.Join(t.TempDir(), "vault.key")
	set := func(id string) {
		t.Helper()
		data := `{"activeKeyId":"` + id + `","keys":{"first":"` + strings.Repeat("01", 32) + `","next":"` + strings.Repeat("02", 32) + `"}}`
		if err := replaceVaultTestKeyFile(cfg.SecretsKeyFile, []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	set("first")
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
	for _, step := range []struct {
		active string
		reload func() error
	}{{"next", app.ReloadCredentials}, {"first", app.ReloadLocalConfig}} {
		set(step.active)
		if err := step.reload(); err != nil {
			t.Fatal(err)
		}
		info, err := app.secrets.Create(t.Context(), step.active, []byte("rotation fixture"), nil)
		if err != nil {
			t.Fatal(err)
		}
		// An independent reader must see a current ciphertext without rewrap.
		reader, err := openSecretVault(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		var blob []byte
		err = reader.db.QueryRowContext(t.Context(), "SELECT ciphertext FROM cluster_secrets WHERE secret_id=?", info.SecretID).Scan(&blob)
		if err != nil {
			reader.Close()
			t.Fatal(err)
		}
		changed, err := reader.rewrapRecord(info.SecretID, info.Name, info.CurrentVersion, blob)
		reader.Close()
		if err != nil || changed != nil {
			t.Fatalf("reload did not switch active key to %s: %v", step.active, err)
		}
	}
}
