// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestCertPEM(t *testing.T, cn string, isCA bool) (certPEM string, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func generateTestCAPEM(t *testing.T, cn string) (certPEM string, keyPEM string) {
	return generateTestCertPEM(t, cn, true)
}

func TestInitBrokerCAInstallAndRotationAndRemoval(t *testing.T) {
	dir := t.TempDir()
	brokerDir := filepath.Join(dir, "run-broker")
	sysBundle := filepath.Join(dir, "ca-certificates.crt")
	sysPEM, _ := generateTestCAPEM(t, "System Pristine Root CA")
	if err := os.WriteFile(sysBundle, []byte(sysPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	ca1PEM, key1PEM := generateTestCAPEM(t, "Sandbox Ephemeral CA 1")
	ca2PEM, _ := generateTestCAPEM(t, "Sandbox Ephemeral CA 2")
	leafPEM, _ := generateTestCertPEM(t, "Non-CA Leaf Cert", false)

	srv := NewServer(Config{
		IsNotFC:            true,
		BrokerCADir:        brokerDir,
		SystemCABundlePath: sysBundle,
	})
	defer srv.Close()
	h := srv.Handler()

	// Invalid brokerCA (private key / garbage / non-CA leaf cert / multiple blocks / oversized) rejected BEFORE initialization.
	for _, bad := range []string{key1PEM, leafPEM, "not-a-pem", ca1PEM + ca2PEM, strings.Repeat("A", maxBrokerCAPEMBytes+1)} {
		payload, _ := json.Marshal(map[string]any{"accessToken": testTokenA, "brokerCA": bad})
		r := doReq(t, h, http.MethodPost, "/init", "", strings.NewReader(string(payload)), map[string]string{"Content-Type": "application/json"})
		if r.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid brokerCA, got %d body=%s", r.Code, r.Body.String())
		}
	}
	if srv.initialized.Load() {
		t.Fatal("server marked initialized after invalid brokerCA")
	}

	// Valid /init with brokerCA + brokerEnvVars installs files, all 5 CA env vars,
	// authoritatively sets broker placeholders (overriding stale user value), and preserves user env vars.
	openaiPH := "cg_ph_" + strings.Repeat("a", 24)
	githubPH := "cg_ph_" + strings.Repeat("b", 24)
	initBody, _ := json.Marshal(map[string]any{
		"accessToken":   testTokenA,
		"envVars":       map[string]string{"USER_VAR": "keep-me", "OPENAI_API_KEY": "stale-user-override", "SSL_CERT_FILE": "/untrusted/override"},
		"brokerCA":      ca1PEM,
		"brokerEnvVars": map[string]string{"OPENAI_API_KEY": openaiPH},
	})
	r := doReq(t, h, http.MethodPost, "/init", "", strings.NewReader(string(initBody)), map[string]string{"Content-Type": "application/json"})
	if r.Code != http.StatusNoContent {
		t.Fatalf("/init with brokerCA failed: %d %s", r.Code, r.Body.String())
	}

	// Verify /run/cellglen-broker files and permissions.
	caPath := filepath.Join(brokerDir, "ca.pem")
	bundlePath := filepath.Join(brokerDir, "ca-bundle.pem")
	backupPath := filepath.Join(brokerDir, "system-ca.pem")
	for _, p := range []string{caPath, bundlePath, backupPath} {
		st, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("expected broker CA file %s: %v", p, err)
		}
		if st.Mode().Perm() != 0o444 {
			t.Fatalf("expected mode 0444 on %s, got %04o", p, st.Mode().Perm())
		}
	}
	gotCA1, _ := os.ReadFile(caPath)
	if string(gotCA1) != ca1PEM {
		t.Fatal("ca.pem content mismatch")
	}
	gotBundle1, _ := os.ReadFile(bundlePath)
	if !strings.Contains(string(gotBundle1), sysPEM) || !strings.Contains(string(gotBundle1), ca1PEM) {
		t.Fatal("ca-bundle.pem missing system CA or broker CA 1")
	}
	gotSys1, _ := os.ReadFile(sysBundle)
	if string(gotSys1) != string(gotBundle1) {
		t.Fatal("system CA bundle was not updated atomically")
	}

	// Verify /envs exposes all 5 broker CA env vars (overriding untrusted user SSL_CERT_FILE) + OPENAI_API_KEY.
	envResp := doReq(t, h, http.MethodGet, "/envs", testTokenA, nil, nil)
	if envResp.Code != http.StatusOK {
		t.Fatalf("/envs failed: %d", envResp.Code)
	}
	var envs map[string]string
	if err := json.Unmarshal(envResp.Body.Bytes(), &envs); err != nil {
		t.Fatal(err)
	}
	wantEnvs := map[string]string{
		"SSL_CERT_FILE":       bundlePath,
		"REQUESTS_CA_BUNDLE":  bundlePath,
		"CURL_CA_BUNDLE":      bundlePath,
		"NODE_EXTRA_CA_CERTS": caPath,
		"GIT_SSL_CAINFO":      bundlePath,
		"OPENAI_API_KEY":      openaiPH,
		"USER_VAR":            "keep-me",
	}
	for k, want := range wantEnvs {
		if envs[k] != want {
			t.Fatalf("env %s=%q, want %q", k, envs[k], want)
		}
	}

	// POST /broker/ca rejects non-CA leaf cert.
	leafPayload, _ := json.Marshal(map[string]any{"caPem": leafPEM})
	if rr := doReq(t, h, http.MethodPost, "/broker/ca", testTokenA, strings.NewReader(string(leafPayload)), map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Basic cm9vdDo=",
	}); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-CA leaf cert on /broker/ca, got %d", rr.Code)
	}

	// POST /broker/ca auth enforcement: missing token, wrong token, missing Basic root, non-root Basic, GET method, unknown fields.
	// Rotate from OPENAI_API_KEY to a DIFFERENT route env var (GITHUB_TOKEN) to verify stale placeholder removal!
	rotPayload, _ := json.Marshal(map[string]any{"caPem": ca2PEM, "envVars": map[string]string{"GITHUB_TOKEN": githubPH}})
	if rr := doReq(t, h, http.MethodGet, "/broker/ca", testTokenA, nil, map[string]string{"Authorization": "Basic cm9vdDo="}); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /broker/ca, got %d", rr.Code)
	}
	if rr := doReq(t, h, http.MethodPost, "/broker/ca", testTokenA, strings.NewReader(string(rotPayload)), map[string]string{"Content-Type": "application/json"}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Basic root auth, got %d", rr.Code)
	}
	if rr := doReq(t, h, http.MethodPost, "/broker/ca", testTokenA, strings.NewReader(string(rotPayload)), map[string]string{"Content-Type": "application/json", "Authorization": "Basic dXNlcjo="}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-root Basic auth, got %d", rr.Code)
	}
	if rr := doReq(t, h, http.MethodPost, "/broker/ca", testTokenB, strings.NewReader(string(rotPayload)), map[string]string{"Content-Type": "application/json", "Authorization": "Basic cm9vdDo="}); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong X-Access-Token, got %d", rr.Code)
	}
	if rr := doReq(t, h, http.MethodPost, "/broker/ca", testTokenA, strings.NewReader(`{"caPem":"","extra":1}`), map[string]string{"Content-Type": "application/json", "Authorization": "Basic cm9vdDo="}); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field, got %d", rr.Code)
	}

	// Background CA renewal on already-running guests reuses this endpoint,
	// retaining the exact placeholder and unrelated process defaults.
	renewalPayload, _ := json.Marshal(map[string]any{"caPem": ca2PEM, "envVars": map[string]string{"OPENAI_API_KEY": openaiPH}})
	if rr := doReq(t, h, http.MethodPost, "/broker/ca", testTokenA, strings.NewReader(string(renewalPayload)), map[string]string{
		"Content-Type": "application/json", "Authorization": "Basic cm9vdDo=",
	}); rr.Code != http.StatusNoContent {
		t.Fatalf("background CA renewal failed: %d", rr.Code)
	}
	renewed, err := os.ReadFile(caPath)
	if err != nil || string(renewed) != ca2PEM {
		t.Fatal("background renewal did not install the public certificate")
	}
	refreshedEnvs := doReq(t, h, http.MethodGet, "/envs", testTokenA, nil, nil)
	var refreshed map[string]string
	if err := json.Unmarshal(refreshedEnvs.Body.Bytes(), &refreshed); err != nil || refreshed["OPENAI_API_KEY"] != openaiPH || refreshed["USER_VAR"] != "keep-me" {
		t.Fatal("background renewal changed the broker placeholder or unrelated process defaults")
	}

	// An explicit credential-route update still replaces broker placeholders.
	rotResp := doReq(t, h, http.MethodPost, "/broker/ca", testTokenA, strings.NewReader(string(rotPayload)), map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Basic cm9vdDo=",
	})
	if rotResp.Code != http.StatusNoContent {
		t.Fatalf("POST /broker/ca rotate failed: %d %s", rotResp.Code, rotResp.Body.String())
	}
	gotCA2, _ := os.ReadFile(caPath)
	if string(gotCA2) != ca2PEM {
		t.Fatal("ca.pem did not rotate to CA 2")
	}
	gotBundle2, _ := os.ReadFile(bundlePath)
	if !strings.Contains(string(gotBundle2), sysPEM) || !strings.Contains(string(gotBundle2), ca2PEM) || strings.Contains(string(gotBundle2), ca1PEM) {
		t.Fatal("ca-bundle.pem retained stale CA 1 or dropped pristine system CA on rotation")
	}
	gotSys2, _ := os.ReadFile(sysBundle)
	if string(gotSys2) != string(gotBundle2) {
		t.Fatal("system CA bundle mismatch after rotation")
	}
	// Verify rotation deleted stale OPENAI_API_KEY, installed GITHUB_TOKEN, and preserved USER_VAR!
	envRot := doReq(t, h, http.MethodGet, "/envs", testTokenA, nil, nil)
	var envsRot map[string]string
	_ = json.Unmarshal(envRot.Body.Bytes(), &envsRot)
	if _, stale := envsRot["OPENAI_API_KEY"]; stale {
		t.Fatalf("stale OPENAI_API_KEY survived CA rotation: %+v", envsRot)
	}
	if envsRot["GITHUB_TOKEN"] != githubPH || envsRot["USER_VAR"] != "keep-me" {
		t.Fatalf("unexpected envs after rotation: %+v", envsRot)
	}

	// Remove CA via POST /broker/ca {"caPem":""} (simulating snapshot restore without credentials).
	remResp := doReq(t, h, http.MethodPost, "/broker/ca", testTokenA, strings.NewReader(`{"caPem":""}`), map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Basic cm9vdDo=",
	})
	if remResp.Code != http.StatusNoContent {
		t.Fatalf("POST /broker/ca remove failed: %d %s", remResp.Code, remResp.Body.String())
	}
	if _, err := os.Lstat(caPath); !os.IsNotExist(err) {
		t.Fatalf("ca.pem still present after removal: %v", err)
	}
	if _, err := os.Lstat(bundlePath); !os.IsNotExist(err) {
		t.Fatalf("ca-bundle.pem still present after removal: %v", err)
	}
	gotSysRestored, _ := os.ReadFile(sysBundle)
	if string(gotSysRestored) != sysPEM {
		t.Fatal("system CA bundle was not restored to pristine backup on removal")
	}
	envAfter := doReq(t, h, http.MethodGet, "/envs", testTokenA, nil, nil)
	var envsAfter map[string]string
	_ = json.Unmarshal(envAfter.Body.Bytes(), &envsAfter)
	for _, k := range append(append([]string{}, brokerCAEnvKeys...), "OPENAI_API_KEY", "GITHUB_TOKEN") {
		if _, exists := envsAfter[k]; exists {
			t.Fatalf("broker env var %s still present after removal", k)
		}
	}
	if envsAfter["USER_VAR"] != "keep-me" {
		t.Fatalf("user env var lost on broker CA removal: %+v", envsAfter)
	}
}
