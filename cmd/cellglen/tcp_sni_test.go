package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/cli"
	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/guestproxy"
)

func TestTCPCommandManagementAndOutput(t *testing.T) {
	type tcpEndpoint struct {
		Host        string    `json:"host"`
		Port        uint16    `json:"port"`
		SandboxPort uint16    `json:"sandboxPort"`
		TLS         bool      `json:"tls"`
		ExpiresAt   time.Time `json:"expiresAt"`
	}
	id, _ := core.ExecutionIDForOperation("abcdefg", false, "cli")
	exp := time.Now().UTC().Truncate(time.Second).Add(time.Minute)
	host, err := guestproxy.MintTCPSNIHost("sandbox-secret", id, 6379, "tcp.example", exp)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Port, TTLSeconds int }
		if r.Method != "POST" || r.URL.Path != "/v2/sandboxes/"+id+"/tcp-endpoint" || r.Header.Get("X-API-KEY") != "management-secret" || r.Header.Get("X-Access-Token") != "" || json.NewDecoder(r.Body).Decode(&req) != nil || req.Port != 6379 || req.TTLSeconds != 60 {
			t.Error("incorrect management request")
			w.WriteHeader(400)
			return
		}
		switch calls.Add(1) {
		case 3:
			http.Redirect(w, r, "/redirect", http.StatusTemporaryRedirect)
			return
		case 4:
			http.Error(w, "management-secret", 403)
			return
		case 5:
			json.NewEncoder(w).Encode(tcpEndpoint{Host: host + "; echo unsafe", Port: 8443, SandboxPort: 6379, TLS: true, ExpiresAt: exp})
			return
		}
		json.NewEncoder(w).Encode(tcpEndpoint{Host: host, Port: 8443, SandboxPort: 6379, TLS: true, ExpiresAt: exp})
	}))
	defer api.Close()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := write("ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}))
	key := write("key", []byte("management-secret\n"))
	cfg, _ := json.Marshal(map[string]any{"version": 1, "currentProfile": "p", "profiles": map[string]any{"p": map[string]any{"clusterId": "test", "managementOrigin": api.URL, "managementKeyFile": key, "caFile": ca}}})
	t.Setenv("CELLGLEN_CONFIG", write("config", cfg))
	t.Setenv("CELLGLEN_PROFILE", "")
	run := func(want int, args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		exit := cli.Run(t.Context(), append([]string{"tcp", "endpoint"}, args...), nil, &out, &diag)
		if exit != want || strings.Contains(out.String()+diag.String(), "secret") || want != 0 && out.Len() != 0 {
			t.Fatalf("exit %d want %d; leaked or unexpected output", exit, want)
		}
		return out.String()
	}
	for _, bad := range []string{"0", "49983", "65536"} {
		run(2, id, "--port", bad)
	}
	run(2, id, "--port", "6379", "--ttl-seconds", "3601")
	args := []string{id, "--port", "6379", "--ttl-seconds", "60"}
	var result tcpEndpoint
	if json.Unmarshal([]byte(run(0, append(args, "-o", "json")...)), &result) != nil || result.Host != host || result.Port != 8443 || !result.TLS {
		t.Fatal("bad JSON connection details")
	}
	s := run(0, args...)
	if !strings.Contains(s, "redis-cli --tls --sni "+host+" -h "+host+" -p 8443") || !strings.Contains(s, `psql "host=`+host+` port=8443 sslmode=require sslnegotiation=direct"`) {
		t.Fatal("bad native client commands")
	}
	run(5, args...)
	run(3, args...)
	run(8, args...)
	if calls.Load() != 5 {
		t.Fatal("followed redirect, retried or dispatched invalid request")
	}
}
