package main

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestEntrypoint(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	binary := filepath.Join(dir, "cellglen")
	build := exec.Command("go", "build", "-o", binary, ".")
	build.Env = append(os.Environ(), "GOFLAGS=-buildvcs=false")
	if b, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build: %s %v", b, e)
	}
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	var seen atomic.Int64
	managementKey := rand.Text()
	roleCert, roleKey := roleLeaf(t)
	roleRoots := x509.NewCertPool()
	roleRoots.AppendCertsFromPEM(roleCert)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		role := strings.HasPrefix(r.URL.Path, "/internal/") &&
			r.URL.Path != "/internal/admin/policy" && r.URL.Path != "/internal/admin/secrets/rewrap"
		if role {
			if r.Header.Get("X-API-KEY") != "" || len(r.TLS.VerifiedChains) == 0 {
				t.Error("role credential separation")
			}
		} else {
			if r.Header.Get("X-API-KEY") != managementKey || len(r.TLS.PeerCertificates) != 0 {
				t.Error("public credential separation")
			}
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/internal/admin/policy":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"revision":2,"effectiveDigest":"effective-digest"}`)
			return
		case r.Method == http.MethodGet && r.URL.Path == "/internal/admin/policy/revisions":
			_, _ = io.WriteString(w, `{"revisions":[],"nodes":{}}`)
			return
		case r.Method == http.MethodPost && r.URL.Path == "/internal/admin/secrets/rewrap":
			if r.ContentLength != 0 || r.Header.Get("Content-Type") != "" {
				t.Error("rewrap did not send an empty request")
			}
			_, _ = io.WriteString(w, `{"rewrapped":5}`)
			return
		case r.Method == http.MethodDelete && r.URL.Path == "/v3/templates/tpl-demo":
			w.WriteHeader(http.StatusNoContent)
			return
		}
		switch r.URL.Query().Get("key") {
		case "redirect":
			http.Redirect(w, r, "https://example.invalid", 307)
		case "large":
			_, _ = w.Write([]byte(strings.Repeat("x", (4<<20)+1)))
		case "auth":
			w.WriteHeader(403)
		case "missing":
			w.WriteHeader(404)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"availability":"partial","nextCursor":"retained"}`))
		}
	}))
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roleRoots}
	server.StartTLS()
	defer server.Close()
	cert := server.TLS.Certificates[0]
	ca := write("ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	certPath := write("role-cert", roleCert)
	keyPath := write("role-key", roleKey)
	api := write("management", []byte(managementKey+"\n"))
	dual := map[string]any{"clusterId": "test", "managementOrigin": server.URL, "dataOrigin": "https://data.invalid", "caFile": ca, "managementKeyFile": api, "operatorTLS": map[string]string{"certFile": certPath, "keyFile": keyPath}}
	operator := maps.Clone(dual)
	delete(operator, "managementKeyFile")
	profile := map[string]any{"version": 1, "currentProfile": "test", "profiles": map[string]any{"test": dual, "operator": operator}}
	b, _ := json.Marshal(profile)
	config := write("config", b)
	run := func(want int, args ...string) string {
		t.Helper()
		c := exec.Command(binary, args...)
		c.Env = append(os.Environ(), "HTTPS_PROXY=http://127.0.0.1:1")
		out, e := c.CombinedOutput()
		got := 0
		if e != nil {
			if x, ok := e.(*exec.ExitError); ok {
				got = x.ExitCode()
			} else {
				t.Fatal(e)
			}
		}
		if got != want {
			t.Fatalf("%v: got %d want %d: %s", args, got, want, out)
		}
		if strings.Contains(string(out), managementKey) {
			t.Fatal("credential leaked")
		}
		return string(out)
	}
	run(0, "version")
	run(0, "--help")
	run(0, "service", "--help")
	run(0, "cluster", "--help")
	run(0, "cluster", "init", "--help")
	run(0, "cluster", "controller-bundle", "--help")
	if out := run(0, "--config", filepath.Join(dir, "missing"), "policy", "publish", "--help"); !strings.Contains(out, "--file PATH|-") {
		t.Fatalf("publish help missing usage: %s", out)
	}
	if out := run(0, "--config", filepath.Join(dir, "missing"), "secret", "rewrap", "--help"); !strings.Contains(out, "management API key") {
		t.Fatalf("rewrap help missing credential requirements: %s", out)
	}
	if seen.Load() != 0 {
		t.Fatal("offline command contacted server")
	}
	prefix := []string{"--config", config, "--profile", "test", "-o", "json"}
	call := func(want int, a ...string) string { return run(want, append(append([]string{}, prefix...), a...)...) }
	call(0, "config", "check")
	policy := write("policy.json", []byte(`{"schemaVersion":1,"clusterId":"test","scope":{"kind":"cluster"}}`))
	if out := call(0, "policy", "publish", "--file", policy); !strings.Contains(out, `"data":{"revision":2,"effectiveDigest":"effective-digest"}`) {
		t.Fatalf("publish result missing revision: %s", out)
	}
	if out := call(0, "policy", "revisions", "--profile", "operator"); !strings.Contains(out, `"data":{"revisions":[],"nodes":{}}`) {
		t.Fatalf("operator-only profile lost empty history: %s", out)
	}
	if out := call(0, "secret", "rewrap"); !strings.Contains(out, `"data":{"rewrapped":5}`) {
		t.Fatalf("rewrap result missing count: %s", out)
	}
	beforeRewrap := seen.Load()
	call(2, "secret", "rewrap", "--profile", "operator")
	if seen.Load() != beforeRewrap {
		t.Fatal("operator-only rewrap dispatched")
	}
	call(0, "node", "list")
	call(0, "node", "policy", "get", "node-a")
	call(8, "diagnostics", "node", "node-a")
	for _, tc := range []struct {
		key  string
		exit int
	}{{"redirect", 5}, {"large", 8}, {"auth", 3}, {"missing", 4}} {
		call(tc.exit, "diagnostics", "operation", "--node", "node-a", "--key", tc.key)
	}
	call(0, "template", "list")
	call(2, "template", "delete")
	call(0, "template", "delete", "tpl-demo")
	call(2, "diagnostics", "node", "../escape")
	// Secret-free config.json is accepted at 0644, while group-writable config.json
	// and non-0600 secret key files remain strictly rejected before dispatch.
	if e := os.Chmod(config, 0644); e != nil {
		t.Fatal(e)
	}
	call(0, "config", "check")
	if e := os.Chmod(config, 0664); e != nil {
		t.Fatal(e)
	}
	before := seen.Load()
	call(2, "node", "list")
	if seen.Load() != before {
		t.Fatal("writable profile dispatched")
	}
	if e := os.Chmod(config, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(keyPath, 0644); e != nil {
		t.Fatal(e)
	}
	before = seen.Load()
	call(2, "node", "list")
	call(2, "policy", "revisions", "--profile", "operator")
	if seen.Load() != before {
		t.Fatal("non-private operator key dispatched")
	}
	if e := os.Chmod(api, 0644); e != nil {
		t.Fatal(e)
	}
	call(2, "secret", "rewrap")
	if seen.Load() != before {
		t.Fatal("non-private management key dispatched")
	}
}
