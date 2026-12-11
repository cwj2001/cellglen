package egressbroker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestGenerateEphemeralCAAndMintLeafCert(t *testing.T) {
	if _, err := GenerateEphemeralCA(""); err == nil {
		t.Fatal("accepted empty sandboxID")
	}
	if _, err := GenerateEphemeralCA("bad\nsid"); err == nil {
		t.Fatal("accepted control character in sandboxID")
	}

	ca, err := GenerateEphemeralCA("sbx-ephemeral-1")
	if err != nil {
		t.Fatalf("GenerateEphemeralCA failed: %v", err)
	}
	defer ca.Close()

	pemBytes := ca.CertPEM()
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatalf("invalid CA PEM output: block=%v rest=%d", block, len(rest))
	}
	if strings.Contains(string(pemBytes), "PRIVATE KEY") {
		t.Fatal("CertPEM must NEVER contain private key material")
	}
	rootCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate failed: %v", err)
	}
	if !rootCert.IsCA || !rootCert.BasicConstraintsValid {
		t.Fatal("root cert is not marked as CA")
	}
	pub, ok := rootCert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatalf("expected ECDSA P-256 CA key, got %T", rootCert.PublicKey)
	}

	// Mint leaf certificate and verify full chain + hostname matching.
	leaf1, err := ca.MintLeafCert("API.OpenAI.com.")
	if err != nil {
		t.Fatalf("MintLeafCert failed: %v", err)
	}
	leaf2, err := ca.MintLeafCert("api.openai.com")
	if err != nil {
		t.Fatalf("second MintLeafCert failed: %v", err)
	}
	if leaf1 != leaf2 {
		t.Fatal("expected cached leaf certificate pointer for canonical hostname")
	}
	if leaf1.Leaf == nil || len(leaf1.Leaf.DNSNames) != 1 || leaf1.Leaf.DNSNames[0] != "api.openai.com" {
		t.Fatalf("unexpected leaf SAN DNSNames: %+v", leaf1.Leaf)
	}
	if leaf1.Leaf.IsCA {
		t.Fatal("leaf cert must not be a CA")
	}
	leafPub, ok := leaf1.Leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || leafPub.Curve != elliptic.P256() {
		t.Fatalf("expected ECDSA P-256 leaf key, got %T", leaf1.Leaf.PublicKey)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("failed appending CA PEM to pool")
	}
	if _, err := leaf1.Leaf.Verify(x509.VerifyOptions{
		DNSName:     "api.openai.com",
		Roots:       pool,
		CurrentTime: time.Now().UTC(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("leaf verification against ephemeral CA failed: %v", err)
	}
	if _, err := leaf1.Leaf.Verify(x509.VerifyOptions{
		DNSName:     "api.github.com",
		Roots:       pool,
		CurrentTime: time.Now().UTC(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		t.Fatal("leaf verified for wrong hostname")
	}

	// Reject invalid/IP/wildcard hostnames.
	for _, bad := range []string{"", "127.0.0.1", "*.openai.com", "localhost", "bad host.com"} {
		if _, err := ca.MintLeafCert(bad); err == nil {
			t.Fatalf("accepted invalid leaf host %q", bad)
		}
	}

	// Independent CAs cannot verify each other's leaf certs.
	otherCA, err := GenerateEphemeralCA("sbx-ephemeral-2")
	if err != nil {
		t.Fatal(err)
	}
	defer otherCA.Close()
	otherPool := x509.NewCertPool()
	otherPool.AppendCertsFromPEM(otherCA.CertPEM())
	if _, err := leaf1.Leaf.Verify(x509.VerifyOptions{
		DNSName:     "api.openai.com",
		Roots:       otherPool,
		CurrentTime: time.Now().UTC(),
	}); err == nil {
		t.Fatal("leaf cert verified against a different sandbox's ephemeral CA")
	}
}

func TestEphemeralCACloseWipesKeyAndEnforcesCacheBound(t *testing.T) {
	ca, err := GenerateEphemeralCA("sbx-bound")
	if err != nil {
		t.Fatal(err)
	}
	ca.maxLeaves = 3
	for i := range 3 {
		if _, err := ca.MintLeafCert(fmt.Sprintf("svc%d.example.com", i)); err != nil {
			t.Fatalf("mint %d failed: %v", i, err)
		}
	}
	// Minting past maxLeaves evicts the oldest entry while keeping cache size bounded.
	if _, err := ca.MintLeafCert("svc3.example.com"); err != nil {
		t.Fatalf("expected bounded eviction on 4th mint, got error: %v", err)
	}
	if got := len(ca.leaves); got != 3 {
		t.Fatalf("expected leaf cache bound 3 after eviction, got %d", got)
	}
	if _, stillPresent := ca.leaves["svc0.example.com"]; stillPresent {
		t.Fatal("expected oldest leaf svc0.example.com to be evicted")
	}

	keyRef := ca.key
	ca.Close()
	if keyRef.D.Sign() != 0 {
		t.Fatal("expected CA private scalar D to be zeroed on Close")
	}
	if len(ca.CertPEM()) != 0 {
		t.Fatal("expected CertPEM to be cleared after Close")
	}
	if _, err := ca.MintLeafCert("svc0.example.com"); !errors.Is(err, ErrEphemeralCAClosed) {
		t.Fatalf("expected ErrEphemeralCAClosed after Close, got %v", err)
	}
}
