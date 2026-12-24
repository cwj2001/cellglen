package egressbroker

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwj2001/cellglen/internal/core"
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

func newRenewalTestCA(t *testing.T) *EphemeralCA {
	t.Helper()
	ca, err := GenerateEphemeralCA("sbx-renewal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.Close)
	return ca
}

func mintTestLeaf(t *testing.T, ca *EphemeralCA, host string) *tls.Certificate {
	t.Helper()
	leaf, err := ca.MintLeafCert(host)
	if err != nil {
		t.Fatalf("minting %s: %v", host, err)
	}
	return leaf
}

func TestEphemeralCALeafRenewal(t *testing.T) {
	ca := newRenewalTestCA(t)
	start := ca.Certificate().NotBefore.Add(ephemeralCAClockSkew)
	now := start
	ca.now = func() time.Time { return now }
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("invalid initial CA PEM")
	}

	const api, other = "api.example.com", "other.example.com"
	first := mintTestLeaf(t, ca, api)
	second := mintTestLeaf(t, ca, other)
	firstKey := first.PrivateKey.(*ecdsa.PrivateKey)
	secondKey := second.PrivateKey.(*ecdsa.PrivateKey)
	if !first.Leaf.NotAfter.Equal(start.Add(48 * time.Hour)) {
		t.Fatalf("unexpected initial leaf expiry: %v", first.Leaf.NotAfter)
	}
	now = start.Add(47*time.Hour - time.Nanosecond)
	if mintTestLeaf(t, ca, api) != first {
		t.Fatal("replaced leaf before its renewal window")
	}

	now = start.Add(47 * time.Hour)
	refreshed := mintTestLeaf(t, ca, "API.Example.com.")
	if refreshed == first || firstKey.D.Sign() != 0 || first.PrivateKey != nil {
		t.Fatal("expected replacement and key wipe at the one-hour boundary")
	}
	if !slices.Equal(ca.leafOrder, []string{other, api}) {
		t.Fatalf("unexpected cache order after replacement: %v", ca.leafOrder)
	}

	// The second host has not been requested since startup. Its leaf has expired.
	now = start.Add(50 * time.Hour)
	recovered := mintTestLeaf(t, ca, other)
	if recovered == second || secondKey.D.Sign() != 0 || second.PrivateKey != nil {
		t.Fatal("expired leaf was not replaced and wiped")
	}
	if mintTestLeaf(t, ca, api) != refreshed {
		t.Fatal("lost the recently refreshed leaf")
	}
	for host, leaf := range map[string]*tls.Certificate{api: refreshed, other: recovered} {
		if _, err := leaf.Leaf.Verify(x509.VerifyOptions{
			DNSName: host, Roots: roots, CurrentTime: now,
		}); err != nil {
			t.Fatalf("%s did not verify against the original CA at +50h: %v", host, err)
		}
	}
}

func TestEphemeralCALeafCacheRejectsFutureOrMissingLeaf(t *testing.T) {
	ca := newRenewalTestCA(t)
	start := ca.Certificate().NotBefore.Add(ephemeralCAClockSkew)
	now := start.Add(time.Hour)
	ca.now = func() time.Time { return now }
	const host = "api.example.com"
	future := mintTestLeaf(t, ca, host)
	now = start
	current := mintTestLeaf(t, ca, host)
	if current == future || now.Before(current.Leaf.NotBefore) {
		t.Fatal("served a not-yet-valid leaf after clock rollback")
	}
	current.Leaf = nil
	if replacement := mintTestLeaf(t, ca, host); replacement == current || replacement.Leaf == nil {
		t.Fatal("served a cache entry without a parsed leaf")
	}
}

func TestEphemeralCARenew(t *testing.T) {
	ca := newRenewalTestCA(t)
	original := ca.Certificate()
	originalPEM := ca.CertPEM()
	key := ca.key
	now := original.NotAfter.Add(-time.Hour - time.Second)
	ca.now = func() time.Time { return now }
	const host = "api.example.com"
	stale := mintTestLeaf(t, ca, host)
	staleKey := stale.PrivateKey.(*ecdsa.PrivateKey)
	if ca.NeedsRenewal(time.Hour) {
		t.Fatal("CA needs renewal before the margin")
	}
	now = original.NotAfter.Add(-time.Hour)
	if !ca.NeedsRenewal(time.Hour) || ca.NeedsRenewal(0) {
		t.Fatal("incorrect renewal decision at the margin")
	}
	now = original.NotAfter
	if !ca.NeedsRenewal(0) || !ca.NeedsRenewal(-time.Hour) {
		t.Fatal("an expired CA must need renewal even with a negative margin")
	}

	renewedPEM, err := ca.Renew()
	if err != nil {
		t.Fatal(err)
	}
	renewed := ca.Certificate()
	if ca.key != key || !original.PublicKey.(*ecdsa.PublicKey).Equal(renewed.PublicKey) ||
		!bytes.Equal(original.SubjectKeyId, renewed.SubjectKeyId) || !bytes.Equal(original.RawSubject, renewed.RawSubject) {
		t.Fatal("renewal changed CA identity")
	}
	if !renewed.IsCA || !renewed.BasicConstraintsValid || !renewed.MaxPathLenZero || renewed.KeyUsage != original.KeyUsage {
		t.Fatal("renewal changed CA constraints or key usage")
	}
	if original.SerialNumber.Cmp(renewed.SerialNumber) == 0 || !renewed.NotBefore.Equal(now.Add(-ephemeralCAClockSkew)) ||
		!renewed.NotAfter.Equal(now.Add(ephemeralCAValidity)) || ca.NeedsRenewal(time.Hour) {
		t.Fatal("expected a new serial and renewed validity window")
	}
	if bytes.Equal(originalPEM, renewedPEM) || !bytes.Equal(renewedPEM, ca.CertPEM()) {
		t.Fatal("Renew did not return the updated root PEM")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(renewedPEM) {
		t.Fatal("invalid renewed CA PEM")
	}
	renewedPEM[0] ^= 1
	if bytes.Equal(renewedPEM, ca.CertPEM()) {
		t.Fatal("Renew exposed the CA's internal PEM buffer")
	}
	if len(ca.leaves) != 0 || len(ca.leafOrder) != 0 || staleKey.D.Sign() != 0 || stale.PrivateKey != nil {
		t.Fatal("renewal did not clear the leaf cache and wipe its keys")
	}
	now = now.Add(time.Hour)
	fresh := mintTestLeaf(t, ca, host)
	if _, err := fresh.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, CurrentTime: now}); err != nil {
		t.Fatalf("new leaf did not verify against the renewed CA: %v", err)
	}

	ca.Close()
	for _, closed := range []*EphemeralCA{nil, ca} {
		if closed.NeedsRenewal(ephemeralCAValidity) {
			t.Fatal("nil or closed CA reported needing renewal")
		}
		if pem, err := closed.Renew(); pem != nil || !errors.Is(err, ErrEphemeralCAClosed) {
			t.Fatalf("renewing nil or closed CA: %v", err)
		}
		if _, err := closed.MintLeafCert(host); !errors.Is(err, ErrEphemeralCAClosed) {
			t.Fatalf("minting with nil or closed CA: %v", err)
		}
	}
}

func TestEphemeralCARenewDoesNotInterruptSelectedTLSLeaf(t *testing.T) {
	ca := newRenewalTestCA(t)
	now := ca.Certificate().NotAfter.Add(-24 * time.Hour)
	ca.now = func() time.Time { return now }
	const host = "api.example.com"
	selected, err := ca.mintLeafCertAt(host, now, true)
	if err != nil {
		t.Fatal(err)
	}
	signer := &slotLeafSigner{ca: ca, leaf: selected}
	key := selected.PrivateKey.(*ecdsa.PrivateKey)
	if _, err := ca.Renew(); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("TLS handshake transcript"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil || !ecdsa.VerifyASN1(signer.Public().(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatalf("renewal interrupted active TLS handshake signing: %v", err)
	}
	if mintTestLeaf(t, ca, host) == selected {
		t.Fatal("new handshakes still select the retired cached leaf")
	}
	ca.releaseLeaf(selected)
	if key.D.Sign() != 0 || selected.PrivateKey != nil {
		t.Fatal("retired leaf key survived the last handshake")
	}
}

func TestEphemeralCAMintRequiresExplicitRootRenewal(t *testing.T) {
	ca := newRenewalTestCA(t)
	root := ca.Certificate()
	originalPEM := ca.CertPEM()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(originalPEM) {
		t.Fatal("invalid initial CA PEM")
	}
	now := root.NotAfter.Add(-2 * time.Hour)
	ca.now = func() time.Time { return now }
	const host = "api.example.com"
	capped := mintTestLeaf(t, ca, host)
	if !capped.Leaf.NotAfter.Equal(root.NotAfter) {
		t.Fatal("leaf expiry was not capped to root expiry")
	}

	now = root.NotAfter.Add(-30 * time.Minute)
	if mintTestLeaf(t, ca, host) != capped {
		t.Fatal("replaced the capped leaf during the root's final hour")
	}
	if ca.Certificate() != root || !bytes.Equal(ca.CertPEM(), originalPEM) {
		t.Fatal("minting replaced the guest's trusted root")
	}
	if _, err := capped.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, CurrentTime: now}); err != nil {
		t.Fatalf("capped leaf did not verify against the original root: %v", err)
	}

	for _, offset := range []time.Duration{0, time.Hour} {
		now = root.NotAfter.Add(offset)
		if leaf, err := ca.MintLeafCert(host); leaf != nil || !errors.Is(err, ErrEphemeralCAExpired) {
			t.Fatalf("expected no leaf and ErrEphemeralCAExpired at expiry +%v, got leaf=%t err=%v", offset, leaf != nil, err)
		}
		if ca.Certificate() != root || !bytes.Equal(ca.CertPEM(), originalPEM) {
			t.Fatalf("minting replaced the expired root at expiry +%v", offset)
		}
	}

	renewedPEM, err := ca.Renew()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(renewedPEM, originalPEM) || !ca.Certificate().NotAfter.Equal(now.Add(30*24*time.Hour)) {
		t.Fatal("explicit renewal did not issue a new 30-day root")
	}
	roots = x509.NewCertPool()
	if !roots.AppendCertsFromPEM(renewedPEM) {
		t.Fatal("invalid renewed CA PEM")
	}
	fresh := mintTestLeaf(t, ca, host)
	if !fresh.Leaf.NotAfter.Equal(now.Add(48 * time.Hour)) {
		t.Fatal("expected a fresh 48-hour leaf after renewal")
	}
	if _, err := fresh.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, CurrentTime: now}); err != nil {
		t.Fatalf("fresh leaf did not verify against the renewed root: %v", err)
	}
}

func TestBrokerTLSConfigForSlotLeafRenewal(t *testing.T) {
	for _, source := range []string{"broker", "ca"} {
		t.Run(source, func(t *testing.T) {
			ca := newRenewalTestCA(t)
			root := ca.Certificate()
			start := root.NotBefore.Add(ephemeralCAClockSkew)
			now := start
			clock := func() time.Time { return now }
			opts := Options{AllowEmptyRoutes: true, Clock: clock}
			if source == "ca" {
				ca.now = clock
				opts.Clock = func() time.Time { return start }
			}
			broker, err := NewBroker(Config{}, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer broker.Close()
			const host = "api.example.com"
			slot := broker.TLSConfigForSlot(func(context.Context) (AuthGrant, error) {
				return AuthGrant{
					SandboxID:     ca.sandboxID,
					Owner:         core.ExecutionOwner{Generation: 1},
					DynamicRoutes: []DynamicRoute{{Host: host}},
					CA:            ca,
					ExpiresAt:     ca.Certificate().NotAfter,
				}, nil
			})
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(ca.CertPEM()) {
				t.Fatal("invalid guest trust bundle")
			}
			handshake := func(wantErr error) *x509.Certificate {
				t.Helper()
				server, client := net.Pipe()
				defer server.Close()
				defer client.Close()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				serverDone := make(chan error, 1)
				go func() { serverDone <- tls.Server(server, slot).HandshakeContext(ctx) }()
				guest := tls.Client(client, &tls.Config{ServerName: host, RootCAs: roots, Time: clock})
				clientErr := guest.HandshakeContext(ctx)
				serverErr := <-serverDone
				if wantErr != nil {
					if clientErr == nil || !errors.Is(serverErr, wantErr) {
						t.Fatalf("expected handshake denial at +%v: client=%v server=%v", now.Sub(start), clientErr, serverErr)
					}
					return nil
				}
				if clientErr != nil || serverErr != nil {
					t.Fatalf("handshake at +%v: client=%v server=%v", now.Sub(start), clientErr, serverErr)
				}
				return guest.ConnectionState().PeerCertificates[0]
			}

			first := handshake(nil)
			now = start.Add(50 * time.Hour)
			if leaf := handshake(nil); leaf.Equal(first) || !leaf.NotAfter.Equal(now.Add(48*time.Hour)) {
				t.Fatal("broker did not serve a fresh leaf at +50h")
			}
			now = root.NotAfter.Add(-30 * time.Minute)
			if leaf := handshake(nil); !leaf.NotAfter.Equal(root.NotAfter) || ca.Certificate() != root {
				t.Fatal("broker did not serve a leaf capped at the original root's expiry")
			}
			now = root.NotAfter
			handshake(ErrRouteDenied)

			// Renew uses the CA clock even when handshakes use the broker clock.
			previousClock := ca.now
			ca.now = clock
			renewedPEM, err := ca.Renew()
			ca.now = previousClock
			if err != nil {
				t.Fatal(err)
			}
			if !roots.AppendCertsFromPEM(renewedPEM) {
				t.Fatal("invalid renewed guest trust bundle")
			}
			if leaf := handshake(nil); !leaf.NotAfter.Equal(now.Add(48 * time.Hour)) {
				t.Fatal("broker did not serve a fresh 48-hour leaf after explicit renewal")
			}
		})
	}
}
