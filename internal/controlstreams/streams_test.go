package controlstreams

import (
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSignedIdentityRotationAndIsolation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{"k": base64.StdEncoding.EncodeToString(pub)}
	s := IdentityTopologySnapshot{SchemaVersion: 1, ClusterID: "a", Revision: 5, IssuedAt: time.Now().UTC(), SignerKeyID: "k", ControlPlaneURLs: []string{"https://controller.local"}, ControllerIdentities: []RoleIdentity{{CommonName: "previous"}, {SPIFFESAN: "spiffe://a/role/controller"}}, DataGatewayIdentities: []RoleIdentity{{CommonName: "edge"}}, RevokedSerials: []string{"7"}, NodeDirectory: []NodeDirectoryRow{{NodeID: "node", Identity: "node", Incarnation: "i1", URL: "https://node.local"}}}
	if err := s.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(keys, "a"); err != nil {
		t.Fatal(err)
	}
	if s.Verify(keys, "b") == nil || s.Verify(map[string]string{"k": "AA=="}, "a") == nil {
		t.Fatal("accepted wrong cluster/key")
	}
	u, _ := url.Parse("spiffe://a/role/controller")
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "next"}, URIs: []*url.URL{u}, SerialNumber: big.NewInt(6)}
	if !s.ControllerMatches(cert) {
		t.Fatal("SPIFFE controller rejected")
	}
	for _, cn := range []string{"edge", "node"} {
		cert.Subject.CommonName = cn
		if s.ControllerMatches(cert) {
			t.Fatal("cross-role certificate accepted")
		}
	}
	cert.Subject.CommonName = "previous"
	cert.URIs = nil
	if !s.ControllerMatches(cert) {
		t.Fatal("bridge controller rejected")
	}
	cert.SerialNumber = big.NewInt(7)
	if s.ControllerMatches(cert) {
		t.Fatal("revoked controller accepted")
	}
	s.RevokedSerials = nil
	if s.Verify(keys, "a") == nil {
		t.Fatal("revocations were not covered by signature")
	}
	s.FencedIncarnations = map[string]string{"node": "i1"}
	if s.Sign(priv) == nil {
		t.Fatal("published active fenced incarnation")
	}
}

func TestVerifyFreshIdentityExpiry(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{"k": base64.StdEncoding.EncodeToString(pub)}
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	expires := issued.Add(MaxIdentitySnapshotTTL)
	s := IdentityTopologySnapshot{SchemaVersion: 1, ClusterID: "c", Revision: 7, IssuedAt: issued, ExpiresAt: &expires, SignerKeyID: "k"}
	if err := s.Sign(priv); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		now  time.Time
		want error
	}{
		{"future beyond skew", issued.Add(-MaxClockSkew - time.Nanosecond), ErrIdentitySnapshotNotYetValid},
		{"future at skew bound", issued.Add(-MaxClockSkew), nil},
		{"just before expiry", expires.Add(-time.Nanosecond), nil},
		{"at expiry", expires, ErrIdentitySnapshotExpired},
		{"within skew after expiry", expires.Add(time.Nanosecond), ErrIdentitySnapshotExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.VerifyFresh(keys, "c", tc.now, MaxClockSkew, IdentitySnapshotTTL); !errors.Is(err, tc.want) {
				t.Fatalf("VerifyFresh: got %v, want %v", err, tc.want)
			}
		})
	}
	for _, badExpiry := range []time.Time{issued.Add(-time.Nanosecond), issued, expires.Add(time.Nanosecond)} {
		bad := s
		bad.ExpiresAt = &badExpiry
		if err := bad.Sign(priv); err == nil {
			t.Errorf("signed invalid expiry %s", badExpiry)
		}
		// Even an authenticated publisher cannot bypass the structure checks.
		bad.Signature = nil
		wire, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		bad.Signature = ed25519.Sign(priv, wire)
		if err := bad.Verify(keys, "c"); err == nil {
			t.Errorf("verified invalid expiry %s", badExpiry)
		}
	}
	for _, tamperedExpiry := range []*time.Time{nil, new(expires.Add(-time.Second))} {
		tampered := s
		tampered.ExpiresAt = tamperedExpiry
		if err := tampered.VerifyFresh(keys, "c", issued, MaxClockSkew, IdentitySnapshotTTL); err == nil {
			t.Error("expiry was removed or changed without invalidating the signature")
		}
	}
}

func TestLegacySignedIdentityWireAndFreshness(t *testing.T) {
	const legacy = `{"directoryRevision":3,"schemaVersion":1,"clusterId":"c","revision":8,"issuedAt":"2026-01-01T00:00:00Z","controlPlaneUrls":["https://controller.example"],"controllerIdentities":[{"commonName":"controller"}],"nodeDirectory":null,"fencedIncarnations":{"worker":"old-inc"},"revokedSerials":["7"],"signerKeyId":"k"}`
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var s IdentityTopologySnapshot
	if err := json.Unmarshal([]byte(legacy), &s); err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(s)
	if err != nil || string(wire) != legacy {
		t.Fatalf("legacy bytes changed: %s (%v)", wire, err)
	}
	s.Signature = ed25519.Sign(priv, []byte(legacy))
	keys := map[string]string{"k": base64.StdEncoding.EncodeToString(pub)}
	if err := s.Verify(keys, "c"); err != nil {
		t.Fatalf("legacy signed LKG is unreadable: %v", err)
	}
	bound := s.IssuedAt.Add(IdentitySnapshotTTL)
	if err := s.VerifyFresh(keys, "c", bound.Add(-time.Nanosecond), MaxClockSkew, IdentitySnapshotTTL); err != nil {
		t.Fatalf("legacy snapshot within its TTL rejected: %v", err)
	}
	if err := s.VerifyFresh(keys, "c", bound, MaxClockSkew, IdentitySnapshotTTL); !errors.Is(err, ErrIdentitySnapshotExpired) {
		t.Fatalf("legacy replay at TTL accepted: %v", err)
	}
}

func TestPolicyOverlayClearsListsAndRetainsBounds(t *testing.T) {
	h := Heads{}
	for i, raw := range []string{`{"scope":{"kind":"cluster"},"dataPlane":{"publicAppPorts":[8080]},"governance":{"maxInstances":100,"maxTimeoutSeconds":900}}`, `{"scope":{"kind":"canary","selector":{"zone":"west"}},"dataPlane":{"publicAppPorts":[]},"governance":{"maxInstances":4}}`, `{"scope":{"kind":"node","nodeId":"a"},"governance":{"maxInstances":2}}`} {
		p, err := DecodePolicy([]byte(raw), true)
		if err != nil {
			t.Fatal(err)
		}
		p.SchemaVersion, p.ClusterID, p.Revision = 1, "c", uint64(i+1)
		h.Put(p)
	}
	west := map[string]string{"zone": "west"}
	for _, tc := range []struct {
		id     string
		labels map[string]string
		want   int
		public bool
	}{{"a", west, 2, false}, {"b", west, 4, false}, {"c", nil, 100, true}} {
		p := h.Effective(tc.id, tc.labels)
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var got PolicyBundle
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got.Revision != 3 || *got.Governance.MaxInstances != tc.want || *got.Governance.MaxTimeoutSeconds != 900 || (len(got.DataPlane.PublicAppPorts) != 0) != tc.public || got.DataPlane.PublicAppPorts == nil {
			t.Fatalf("incorrect effective policy %s", b)
		}
	}
}

func TestPolicyWireExtensionsCannotSmuggleHostPaths(t *testing.T) {
	if _, err := DecodePolicy([]byte(`{"futureDiagnostic":true}`), false); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodePolicy([]byte(`{"futureDiagnostic":true}`), true); err == nil {
		t.Fatal("unknown operator field")
	}
	for _, raw := range []string{`{"egressBrokerRoutes":[{"secretFile":"/host"}]}`, `{"egressBrokerRoutes":[{"CAFile":"/host"}]}`, `{"observability":{"otlp":{"headersFile":"/host"}}}`, `{"observability":{"eventSink":{"jsonlPath":"/host"}}}`, `{"governance":{"psi":{"cgroupRoot":"/host"}}}`, `{"governance":{},"Governance":{}}`} {
		if _, err := DecodePolicy([]byte(raw), false); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestPrivateLKGRejectsSymlinksAndTrailingBytes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "lkg")
	const name = "policy-lkg.json"
	var got map[string]int
	if err := LoadLKG(dir, name, &got); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := SaveLKG(dir, name, map[string]int{"revision": 1}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("permissions: %v %v", st, err)
	}
	if err := LoadLKG(dir, name, &got); err != nil || got["revision"] != 1 {
		t.Fatal(err, got)
	}
	if err := os.WriteFile(path, []byte(`{} {}`), 0600); err != nil {
		t.Fatal(err)
	}
	if LoadLKG(dir, name, &got) == nil {
		t.Fatal("accepted second value")
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".old", path); err != nil {
		t.Fatal(err)
	}
	if LoadLKG(dir, name, &got) == nil || SaveLKG(dir, name, got) == nil {
		t.Fatal("followed LKG symlink")
	}
}
