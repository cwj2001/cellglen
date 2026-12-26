package cli

import (
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwj2001/cellglen/internal/core"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/server"
	"github.com/cwj2001/cellglen/internal/store"
	"github.com/cwj2001/cellglen/internal/worker"
)

func TestPublishControllerConfigTransmitsPolicyOnlyAndPinsControllerTLS(t *testing.T) {
	const cluster = "online-publication-test"
	const localSecret = "/node/private-do-not-transmit"
	ca, signer, cert, _, err := generateCA("test-ca", cluster, 1)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(identity string) nodeagent.TLSFiles {
		t.Helper()
		leaf, key, err := issueCert(ca, signer, identity, cluster, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, nil, []net.IP{net.IPv4(127, 0, 0, 1)}, 1)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		write := func(name string, body []byte) string {
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, body, 0600); err != nil {
				t.Fatal(err)
			}
			return path
		}
		return nodeagent.TLSFiles{CertFile: write("leaf.pem", leaf), KeyFile: write("leaf.key", key), CAFile: write("ca.pem", cert)}
	}
	controllerTLS := issue("controller")
	cfg := server.Config{
		ClusterID: cluster, ControllerIdentity: "controller", TLS: &controllerTLS, Listen: "127.0.0.1:8443",
		Nodes:        []core.NodeConfig{{ID: "worker-a", Address: "https://worker-a.example:8443", MaxInstances: 3, CPUCount: 1, MemoryMB: 256, DiskSizeMB: 512, PortMin: 40000, PortMax: 40010}},
		Worker:       worker.Config{CPUCount: 1, MemoryMB: 256, DiskSizeMB: 512, OperationTimeoutSeconds: 5},
		MaxInstances: 3, MaxSnapshots: 7, DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 60, APIKeySHA256: strings.Repeat("a", 64),
		SecretsKeyFile: localSecret, PostgresDSNFile: localSecret,
	}
	serve := func(files nodeagent.TLSFiles, handler http.HandlerFunc) string {
		t.Helper()
		tc, err := nodeagent.ServerTLS(files)
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewUnstartedServer(handler)
		s.TLS = tc
		s.StartTLS()
		t.Cleanup(s.Close)
		return s.URL
	}
	wrong := serve(issue("worker-a"), func(w http.ResponseWriter, r *http.Request) {
		t.Error("publish request reached a trusted CA's non-controller peer")
	})
	if _, err := publishControllerConfig(t.Context(), cfg, wrong, 4); err == nil {
		t.Fatal("wrong peer role passed TLS verification")
	}
	redirect := serve(controllerTLS, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, wrong, http.StatusTemporaryRedirect)
	})
	if _, err := publishControllerConfig(t.Context(), cfg, redirect, 4); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("client did not refuse redirect: %v", err)
	}
	url := serve(controllerTLS, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/admin/publish-config" || r.Method != http.MethodPost || len(r.TLS.VerifiedChains) == 0 ||
			r.TLS.PeerCertificates[0].Subject.CommonName != "controller" || r.Header.Get("X-API-KEY") != "" {
			t.Error("online publication did not use a verified controller-only request")
		}
		data, err := io.ReadAll(r.Body)
		if err != nil || strings.Contains(string(data), localSecret) || strings.Contains(string(data), "worker-a.example") || strings.Contains(string(data), cfg.APIKeySHA256) {
			t.Error("online request carried local-only configuration")
		}
		var req struct {
			ExpectedRevision uint64 `json:"expectedRevision"`
			StaticPolicy     struct {
				MaxInstances map[string]int `json:"maxInstances"`
				MaxSnapshots int            `json:"maxSnapshots"`
			} `json:"staticPolicy"`
		}
		if json.Unmarshal(data, &req) != nil || req.ExpectedRevision != 4 || req.StaticPolicy.MaxInstances["worker-a"] != 3 || req.StaticPolicy.MaxSnapshots != 7 {
			t.Error("online client omitted requested policy or CAS")
		}
		_ = json.NewEncoder(w).Encode(store.ConfigurationPublication{
			ID: "publication", Revision: 5, PreviousRevision: 4,
			Configuration: store.ClusterConfiguration{ClusterID: cluster},
		})
	})
	if receipt, err := publishControllerConfig(t.Context(), cfg, url, 4); err != nil || receipt.Revision != 5 {
		t.Fatalf("valid controller publication did not return receipt: %+v %v", receipt, err)
	}
}
