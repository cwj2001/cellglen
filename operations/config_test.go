package operations_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"github.com/cwj2001/cellglen/internal/datagateway"
	"github.com/cwj2001/cellglen/internal/nodeagent"
	"github.com/cwj2001/cellglen/internal/worker"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGatewayExampleStartsWithDataOnlyRoleAndDependencyIndependentLiveness(t *testing.T) {
	root := t.TempDir()
	public, data := exampleTLS(t, root)
	encoded, err := os.ReadFile("data-gateway.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var example datagateway.Config
	if err = json.Unmarshal(encoded, &example); err != nil {
		t.Fatal(err)
	}
	example.PublicTLS = datagateway.PublicTLS{CertFile: public.CertFile, KeyFile: public.KeyFile}
	example.TLS = data
	// No node listener or PostgreSQL exists. Construction must not need Info.
	example.Nodes[0].URL = "https://node.example.test:1"
	path := writePrivateJSON(t, root, "gateway.json", example)
	cfg, err := datagateway.Load(path)
	if err != nil {
		t.Fatal("private example configuration rejected by real loader")
	}
	gateway, err := datagateway.New(cfg)
	if err != nil {
		t.Fatal("data-only gateway could not start without management credentials")
	}
	defer gateway.Close()
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatal("gateway liveness acquired an execution or policy dependency")
	}
	response = httptest.NewRecorder()
	gateway.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/internal/nodes", nil))
	if response.Code >= 200 && response.Code < 300 {
		t.Fatal("data gateway exposed controller node management")
	}

	conflicting := cfg
	conflicting.Nodes = append(append([]datagateway.Node(nil), cfg.Nodes...), datagateway.Node{ID: "another-node", Incarnation: "another-incarnation", Identity: "another-node", URL: cfg.Nodes[0].URL})
	if unexpected, err := datagateway.New(conflicting); err == nil {
		unexpected.Close()
		t.Fatal("immutable directory accepted two owners for one origin")
	}
	var forbidden map[string]any
	if err = json.Unmarshal(encoded, &forbidden); err != nil {
		t.Fatal(err)
	}
	forbidden["controllerIdentity"] = "controller-management"
	if _, err = datagateway.Load(writePrivateJSON(t, root, "management-in-gateway.json", forbidden)); err == nil {
		t.Fatal("gateway schema accepted management-role configuration")
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = datagateway.Load(path); err == nil {
		t.Fatal("gateway loader accepted publicly readable configuration")
	}
}

func TestNodeExampleRequiresRealReadinessEvidenceAndSeparateArtifactStorage(t *testing.T) {
	root := t.TempDir()
	encoded, err := os.ReadFile("node-agent.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var example nodeagent.Config
	if err = json.Unmarshal(encoded, &example); err != nil {
		t.Fatal(err)
	}
	// Replace the documented invalid placeholder with this test's explicit policy.
	example.ManagementBodyTimeoutSeconds = 2
	cfg, err := nodeagent.Load(writePrivateJSON(t, root, "node.json", example))
	if err != nil {
		t.Fatal("node example does not match the real configuration schema")
	}
	storage := cfg.StorageBindings[0].Storage
	if err = worker.ValidateStorage(storage); err == nil {
		t.Fatal("instructional digest placeholder was treated as readiness evidence")
	}
	marker := sha256.Sum256([]byte("operator fixture bounded readiness marker"))
	storage.ReadinessSHA256 = hex.EncodeToString(marker[:])
	if err = worker.ValidateStorage(storage); err != nil {
		t.Fatal("real marker digest and pinned HTTPS storage configuration rejected")
	}
	storage.Endpoint = "https://data.example.test/path-with-private-input"
	if err = worker.ValidateStorage(storage); err == nil {
		t.Fatal("storage accepted a caller-controlled endpoint path")
	}
	if cfg.CheckpointStore == nil || cfg.CheckpointStore.CredentialsFile == cfg.StorageBindings[0].Storage.CredentialsFile || cfg.CheckpointStore.Bucket == cfg.StorageBindings[0].Storage.Bucket {
		t.Fatal("example collapsed host artifact access into guest dataset access")
	}
}

func writePrivateJSON(t *testing.T, root, name string, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, name)
	if err = os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func exampleTLS(t *testing.T, root string) (nodeagent.TLSFiles, nodeagent.TLSFiles) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "operator-fixture-ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(root, "ca.crt")
	if err = os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	issue := func(name string, serial int64) nodeagent.TLSFiles {
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{"gateway.example.test"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
		encoded, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		private, err := x509.MarshalECPrivateKey(leafKey)
		if err != nil {
			t.Fatal(err)
		}
		files := nodeagent.TLSFiles{CertFile: filepath.Join(root, name+".crt"), KeyFile: filepath.Join(root, name+".key"), CAFile: caPath}
		for path, data := range map[string][]byte{files.CertFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: encoded}), files.KeyFile: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private})} {
			if err = os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		return files
	}
	return issue("gateway-public", 2), issue("gateway-data", 3)
}
