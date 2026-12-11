package egressbroker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
)

const (
	ephemeralCAValidity    = 48 * time.Hour
	ephemeralCAClockSkew   = 5 * time.Minute
	maxEphemeralCASandboxL = 128
	defaultMaxLeafCerts    = 128
)

var (
	// ErrEphemeralCAClosed indicates the sandbox's ephemeral CA has been closed
	// and its private key wiped from host RAM.
	ErrEphemeralCAClosed = errors.New("ephemeral_ca_closed")
)

// EphemeralCA holds one sandbox's short-lived ECDSA P-256 Root CA strictly in
// host RAM. Private keys are never written to disk, never sent to the guest,
// and are zeroed when Close is called on teardown, capture, or restore.
type EphemeralCA struct {
	mu        sync.RWMutex
	sandboxID string
	cert      *x509.Certificate
	certPEM   []byte
	key       *ecdsa.PrivateKey
	leaves    map[string]*tls.Certificate
	leafOrder []string
	maxLeaves int
	closed    bool
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}

func subjectKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}

// GenerateEphemeralCA mints a fresh in-memory ECDSA P-256 Root CA bound to one
// sandbox lifecycle. Only the public PEM certificate (CertPEM) is ever shared
// with the guest's cellglen-envd trust store.
func GenerateEphemeralCA(sandboxID string) (*EphemeralCA, error) {
	if sandboxID == "" || len(sandboxID) > maxEphemeralCASandboxL || hasASCIIControl(sandboxID) {
		return nil, errors.New("valid sandboxID required for ephemeral CA")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.New("failed generating ephemeral CA key")
	}
	serial, err := randomSerialNumber()
	if err != nil {
		wipeECDSAKey(key)
		return nil, errors.New("failed generating ephemeral CA serial")
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		wipeECDSAKey(key)
		return nil, errors.New("failed computing ephemeral CA key ID")
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "CellGlen Ephemeral CA (" + sandboxID + ")",
			Organization: []string{"CellGlen"},
		},
		NotBefore:             now.Add(-ephemeralCAClockSkew),
		NotAfter:              now.Add(ephemeralCAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		wipeECDSAKey(key)
		return nil, errors.New("failed signing ephemeral CA certificate")
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		wipeECDSAKey(key)
		return nil, errors.New("failed parsing ephemeral CA certificate")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	})
	return &EphemeralCA{
		sandboxID: sandboxID,
		cert:      parsed,
		certPEM:   pemBytes,
		key:       key,
		leaves:    make(map[string]*tls.Certificate),
		maxLeaves: defaultMaxLeafCerts,
	}, nil
}

// CertPEM returns a fresh copy of the public Root CA certificate PEM.
// Returns nil once the CA has been closed.
func (c *EphemeralCA) CertPEM() []byte {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed || len(c.certPEM) == 0 {
		return nil
	}
	out := make([]byte, len(c.certPEM))
	copy(out, c.certPEM)
	return out
}

// CertPEMString returns the public Root CA certificate PEM as a string.
func (c *EphemeralCA) CertPEMString() string {
	return string(c.CertPEM())
}

// Certificate returns the parsed public x509 CA certificate, or nil if closed.
func (c *EphemeralCA) Certificate() *x509.Certificate {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed {
		return nil
	}
	return c.cert
}

// MintLeafCert returns a cached or freshly minted in-memory ECDSA P-256 TLS
// server certificate with DNSNames: [canonicalHost] signed by this sandbox's
// ephemeral CA.
func (c *EphemeralCA) MintLeafCert(host string) (*tls.Certificate, error) {
	if c == nil {
		return nil, ErrEphemeralCAClosed
	}
	canonical, err := egress.CanonicalDomainName(host)
	if err != nil {
		return nil, errors.New("invalid leaf certificate hostname")
	}

	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		return nil, ErrEphemeralCAClosed
	}
	if cached, ok := c.leaves[canonical]; ok {
		c.mu.RUnlock()
		return cached, nil
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.key == nil || c.cert == nil {
		return nil, ErrEphemeralCAClosed
	}
	if cached, ok := c.leaves[canonical]; ok {
		return cached, nil
	}
	if c.maxLeaves <= 0 {
		c.maxLeaves = defaultMaxLeafCerts
	}
	for len(c.leaves) >= c.maxLeaves && len(c.leafOrder) > 0 {
		evict := c.leafOrder[0]
		c.leafOrder = c.leafOrder[1:]
		delete(c.leaves, evict)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.New("failed generating leaf key")
	}
	serial, err := randomSerialNumber()
	if err != nil {
		wipeECDSAKey(leafKey)
		return nil, errors.New("failed generating leaf serial")
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: canonical,
		},
		DNSNames:              []string{canonical},
		NotBefore:             now.Add(-ephemeralCAClockSkew),
		NotAfter:              now.Add(ephemeralCAValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		AuthorityKeyId:        c.cert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &leafKey.PublicKey, c.key)
	if err != nil {
		wipeECDSAKey(leafKey)
		return nil, errors.New("failed signing leaf certificate")
	}
	parsedLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		wipeECDSAKey(leafKey)
		return nil, errors.New("failed parsing leaf certificate")
	}
	cert := &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  leafKey,
		Leaf:        parsedLeaf,
	}
	c.leaves[canonical] = cert
	c.leafOrder = append(c.leafOrder, canonical)
	return cert, nil
}

// Close zeroes the Root CA and all minted leaf private keys in host RAM and
// prevents any further certificate minting.
func (c *EphemeralCA) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	wipeECDSAKey(c.key)
	c.key = nil
	for host, leaf := range c.leaves {
		if leaf != nil {
			if ek, ok := leaf.PrivateKey.(*ecdsa.PrivateKey); ok {
				wipeECDSAKey(ek)
			}
			leaf.PrivateKey = nil
		}
		delete(c.leaves, host)
	}
	c.leaves = nil
	c.leafOrder = nil
	clear(c.certPEM)
	c.certPEM = nil
	c.cert = nil
}

func wipeECDSAKey(k *ecdsa.PrivateKey) {
	if k == nil || k.D == nil {
		return
	}
	bits := k.D.Bits()
	for i := range bits {
		bits[i] = 0
	}
	k.D.SetInt64(0)
}
