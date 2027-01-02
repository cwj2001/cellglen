package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateInputs(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "input")
	if e := os.WriteFile(path, []byte("value"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := privateRead(path); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "symlink")
	if e := os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e := privateRead(link); e == nil {
		t.Fatal("accepted symlink")
	}
	hard := filepath.Join(dir, "hard")
	if e := os.Link(path, hard); e != nil {
		t.Fatal(e)
	}
	if _, e := privateRead(path); e == nil {
		t.Fatal("accepted hardlink")
	}
	if e := os.Remove(hard); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := privateRead(path); e == nil {
		t.Fatal("accepted public input")
	}
	if _, e := trustRead(path); e != nil {
		t.Fatal("public trust bundle refused", e)
	}
	if _, e := trustRead(link); e == nil {
		t.Fatal("trust symlink accepted")
	}
	if e := os.Chmod(path, 0664); e != nil {
		t.Fatal(e)
	}
	if _, e := trustRead(path); e == nil {
		t.Fatal("writable trust bundle accepted")
	}
	if e := os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := privateRead(path); e == nil {
		t.Fatal("accepted public parent")
	}
}
func TestStrictProfileJSON(t *testing.T) {
	for _, s := range []string{`{"version":1,"version":1}`, `{"Version":1}`, `{"version":1,"VERSION":2}`, `{"unknown":true}`, `{"profiles":{"a":{"clusterId":"one","clusterId":"two"}}}`, `{} {}`} {
		var f profileFile
		if strictJSON([]byte(s), &f) == nil {
			t.Fatalf("accepted %s", s)
		}
	}
}

func TestValidOrigin(t *testing.T) {
	for _, origin := range []string{
		"http://localhost", "https://user:secret@host", "https://host/path", "https://host/%2e", "https://host?",
		"https://host?token=secret", "https://host#fragment", "https://host#", "https://[localhost]", "https://2001:db8::1:443",
		"https://api..test", "https://-api.test", "https://127.0.0.1:", "https://[::1]:0", "https://[::1]:65536",
	} {
		if validOrigin(origin) {
			t.Fatalf("accepted origin %s", origin)
		}
	}
	for _, origin := range []string{"https://localhost", "https://api.example.test.:8443/", "https://127.0.0.1:65535", "https://[::1]:8443/"} {
		if !validOrigin(origin) {
			t.Fatalf("rejected origin %s", origin)
		}
	}
}

func TestLoadProfilePragmaticConfigPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cellglen")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	cfgJSON := []byte(`{"version":1,"currentProfile":"dev","profiles":{"dev":{"clusterId":"local","managementOrigin":"https://127.0.0.1:8443","dataOrigin":"https://127.0.0.1:8443","caFile":"/etc/cellglen/ca.crt","managementKeyFile":"/srv/secrets/api-key"}}}`)
	if err := os.WriteFile(cfgPath, cfgJSON, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgPath, 0644); err != nil {
		t.Fatal(err)
	}

	// Non-secret config.json at 0644 in a 0755 dir loads cleanly.
	prof, err := loadProfile(cfgPath, "")
	if err != nil || prof.ClusterID != "local" {
		t.Fatalf("expected 0644 config.json in 0755 dir to load, got prof=%+v err=%v", prof, err)
	}

	// Symlink config.json must still be rejected.
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(cfgPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProfile(linkPath, ""); err == nil {
		t.Fatal("accepted symlink config.json")
	}

	// Hardlinked config.json must still be rejected.
	hardPath := filepath.Join(dir, "hard.json")
	if err := os.Link(cfgPath, hardPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProfile(cfgPath, ""); err == nil {
		t.Fatal("accepted hardlinked config.json")
	}
	if err := os.Remove(hardPath); err != nil {
		t.Fatal(err)
	}

	// Group-writable config.json (0664) must be rejected.
	if err := os.Chmod(cfgPath, 0664); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProfile(cfgPath, ""); err == nil {
		t.Fatal("accepted group-writable config.json")
	}
	if err := os.Chmod(cfgPath, 0644); err != nil {
		t.Fatal(err)
	}

	// Group-writable parent dir (0775) must be rejected.
	if err := os.Chmod(dir, 0775); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProfile(cfgPath, ""); err == nil {
		t.Fatal("accepted config.json in group-writable dir")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}

	// Secret files (api-key, operator.key) remain strictly enforced by privateRead.
	secretPath := filepath.Join(dir, "api-key")
	if err := os.WriteFile(secretPath, []byte("cg_secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := privateRead(secretPath); err == nil {
		t.Fatal("privateRead accepted secret in 0755 dir")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secretPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := privateRead(secretPath); err == nil {
		t.Fatal("privateRead accepted 0644 secret file")
	}
}
