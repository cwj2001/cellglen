package cli

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeOnboardingProfiles(t *testing.T, chosen, other profile) string {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "config.json")
	b, err := json.Marshal(profileFile{Version: 1, Current: "other", Profiles: map[string]profile{"other": other, "chosen": chosen}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, b, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CELLGLEN_PROFILE", "")
	return cfg
}

func runOnboardingCommand(t *testing.T, config string, args ...string) (stdout, stderr string, exit int) {
	t.Helper()
	var out, diag bytes.Buffer
	exit = Run(t.Context(), append([]string{"--config", config}, args...), nil, &out, &diag)
	return out.String(), diag.String(), exit
}

func onboardingKeyDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestEnvProfileAndShellFormats(t *testing.T) {
	dir := onboardingKeyDir(t)
	keyPath := filepath.Join(dir, "key")
	caPath := filepath.Join(dir, "CA 'certs'\n$.pem")
	const key = `-cg_secret' "\$HOME $(exit 97) ${HOME} ; # ‘quote’`
	if err := os.WriteFile(keyPath, []byte(key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	chosen := profile{
		ClusterID: "sdk", ManagementOrigin: "https://api.example.test/", DataOrigin: "https://data.example.test/",
		SandboxDomain: "Apps.Example.Test", ManagementKeyFile: keyPath, CAFile: caPath,
	}
	other := chosen
	other.ManagementOrigin, other.DataOrigin, other.SandboxDomain = "https://other.example.test/", "", ""
	config := writeOnboardingProfiles(t, chosen, other)
	jsonEnv, diag, exit := runOnboardingCommand(t, config, "env", "--profile=chosen", "--shell", "json")
	if exit != 0 || diag != "" {
		t.Fatalf("env json: exit=%d diag=%q", exit, diag)
	}
	want := map[string]string{
		"E2B_API_URL": "https://api.example.test", "E2B_SANDBOX_URL": "https://data.example.test", "E2B_API_KEY": key,
		"E2B_DOMAIN": "apps.example.test", "CELLGLEN_API_URL": "https://api.example.test", "CELLGLEN_API_KEY": key,
		"CELLGLEN_CA_FILE": caPath, "SSL_CERT_FILE": caPath, "REQUESTS_CA_BUNDLE": caPath, "NODE_EXTRA_CA_CERTS": caPath,
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(jsonEnv), &got); err != nil || !maps.Equal(got, want) {
		t.Fatalf("env json did not export the selected profile: %v", err)
	}

	fallback, diag, exit := runOnboardingCommand(t, config, "env", "--shell=json")
	if exit != 0 || diag != "" {
		t.Fatalf("env without profile: exit=%d diag=%q", exit, diag)
	}
	got = nil
	if err := json.Unmarshal([]byte(fallback), &got); err != nil || got["E2B_DOMAIN"] != "" ||
		got["E2B_SANDBOX_URL"] != "https://other.example.test" || strings.Contains(fallback, `"E2B_DOMAIN"`) {
		t.Fatalf("env did not omit the unconfigured domain or fall back to the management origin: %v", err)
	}

	sh, diag, exit := runOnboardingCommand(t, config, "env", "--profile", "chosen")
	if exit != 0 || diag != "" || strings.Contains(sh, "SSL_CERT_DIR") {
		t.Fatalf("env sh: exit=%d diag=%q", exit, diag)
	}
	out, err := exec.CommandContext(t.Context(), "/bin/sh", "-c", sh+`printf '%s\0%s\0%s' "$E2B_API_KEY" "$CELLGLEN_API_KEY" "$SSL_CERT_FILE"`).Output()
	if err != nil || string(out) != key+"\x00"+key+"\x00"+caPath {
		t.Fatalf("sh export did not preserve the literal key/path: %v", err)
	}

	for _, format := range []struct{ shell, keyLine string }{
		{"fish", `set -gx -- E2B_API_KEY '-cg_secret\' "\\$HOME $(exit 97) ${HOME} ; # ‘quote’'`},
		{"powershell", `$env:E2B_API_KEY = '-cg_secret'' "\$HOME $(exit 97) ${HOME} ; # ‘‘quote’’'`},
		{"dotenv", `E2B_API_KEY="-cg_secret' \"\\$HOME $(exit 97) ${HOME} ; # ‘quote’"`},
	} {
		t.Run(format.shell, func(t *testing.T) {
			out, diag, exit := runOnboardingCommand(t, config, "env", "--shell", format.shell, "--profile", "chosen")
			if exit != 0 || diag != "" || !strings.Contains(out, format.keyLine+"\n") || strings.Contains(out, "SSL_CERT_DIR") {
				t.Fatalf("unsafe or incomplete %s output: exit=%d diag=%q", format.shell, exit, diag)
			}
			if format.shell == "dotenv" && !strings.Contains(out, `SSL_CERT_FILE="`+filepath.Dir(caPath)+`/CA 'certs'\n$.pem"`+"\n") {
				t.Fatal("dotenv output did not escape the newline in the CA path")
			}
		})
	}
}

func TestEnvRejectsInvalidOrInsecureKeysBeforeOutput(t *testing.T) {
	keyPath := filepath.Join(onboardingKeyDir(t), "api-key")
	p := profile{ClusterID: "sdk", ManagementOrigin: "https://api.example.test", ManagementKeyFile: keyPath, CAFile: filepath.Join(t.TempDir(), "ca.pem")}
	config := writeOnboardingProfiles(t, p, p)
	for _, tc := range []struct {
		name    string
		content string
		mode    os.FileMode
	}{
		{"multiline", "test-secret\nmore", 0600},
		{"NUL", "test-secret\x00", 0600},
		{"invalid UTF-8", "test-secret\xff", 0600},
		{"empty", " \n", 0600},
		{"world readable", "test-secret", 0644},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(keyPath, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(keyPath, tc.mode); err != nil {
				t.Fatal(err)
			}
			out, diag, exit := runOnboardingCommand(t, config, "env", "--shell", "json")
			if exit != 2 || out != "" || !strings.Contains(diag, "invalid_credentials_or_trust") || strings.Contains(diag, "test-secret") {
				t.Fatalf("insecure export: exit=%d stdout length=%d", exit, len(out))
			}
		})
	}
	if out, diag, exit := runOnboardingCommand(t, config, "env", "--shell=unknown"); exit != 2 || out != "" || !strings.Contains(diag, "--shell must be") {
		t.Fatalf("unsupported format did not fail before key access: exit=%d diag=%q", exit, diag)
	}
}

func TestCAUsesSelectedProfileWithoutReadingManagementKey(t *testing.T) {
	pki, err := generateLocalPKI(initOptions{clusterID: "sdk", controllerIdentity: "controller", certDays: 1})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caPath := filepath.Join(dir, "CA bundle.pem")
	if err := os.WriteFile(caPath, append(bytes.Clone(pki.caKeyPEM), pki.caCertPEM...), 0600); err != nil {
		t.Fatal(err)
	}
	p := profile{ClusterID: "sdk", ManagementOrigin: "https://api.example.test", CAFile: caPath}
	other := p
	other.CAFile = filepath.Join(dir, "invalid.pem")
	if err := os.WriteFile(other.CAFile, pki.caKeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	config := writeOnboardingProfiles(t, p, other)
	for _, tc := range []struct{ command, want string }{{"path", caPath + "\n"}, {"print", string(pki.caCertPEM)}} {
		if out, diag, exit := runOnboardingCommand(t, config, "ca", tc.command, "--profile=chosen"); exit != 0 || out != tc.want || diag != "" {
			t.Fatalf("ca %s returned the wrong data: exit=%d diag=%q", tc.command, exit, diag)
		}
	}
	if out, diag, exit := runOnboardingCommand(t, config, "ca", "print"); exit != 2 || out != "" || !strings.Contains(diag, "no valid PEM certificate") {
		t.Fatalf("non-certificate bundle was not refused: exit=%d diag=%q", exit, diag)
	}
}
