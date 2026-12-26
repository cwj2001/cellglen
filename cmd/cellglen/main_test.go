package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
	roleCert, roleKey := roleLeaf(t)
	roleRoots := x509.NewCertPool()
	roleRoots.AppendCertsFromPEM(roleCert)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		role := strings.HasPrefix(r.URL.Path, "/internal/")
		if role {
			if r.Header.Get("X-API-KEY") != "" || len(r.TLS.PeerCertificates) != 1 {
				t.Error("role credential separation")
			}
		} else {
			if r.Header.Get("X-API-KEY") != "test-management" || len(r.TLS.PeerCertificates) != 0 {
				t.Error("public credential separation")
			}
		}
		switch {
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
	api := write("management", []byte("test-management\n"))
	profile := map[string]any{"version": 1, "currentProfile": "test", "profiles": map[string]any{"test": map[string]any{"clusterId": "test", "managementOrigin": server.URL, "dataOrigin": "https://data.invalid", "caFile": ca, "managementKeyFile": api, "operatorTLS": map[string]string{"certFile": certPath, "keyFile": keyPath}}}}
	b, _ := json.Marshal(profile)
	config := write("config", b)
	run := func(want int, args ...string) {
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
		if strings.Contains(string(out), "test-management") {
			t.Fatal("credential leaked")
		}
	}
	run(0, "version")
	run(0, "--help")
	run(0, "service", "--help")
	run(0, "cluster", "--help")
	run(0, "cluster", "init", "--help")
	run(0, "cluster", "controller-bundle", "--help")
	if seen.Load() != 0 {
		t.Fatal("offline command contacted server")
	}
	prefix := []string{"--config", config, "-o", "json"}
	call := func(want int, a ...string) { run(want, append(append([]string{}, prefix...), a...)...) }
	call(0, "config", "check")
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
	if seen.Load() != before {
		t.Fatal("non-private operator key dispatched")
	}
}
