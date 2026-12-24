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
	"slices"
	"sync"
	"time"

	"github.com/cwj2001/cellglen/internal/egress"
)

const (
	ephemeralCAValidity        = 30 * 24 * time.Hour
	ephemeralCAClockSkew       = 5 * time.Minute
	ephemeralLeafValidity      = 48 * time.Hour
	ephemeralLeafRenewalMargin = time.Hour
	maxEphemeralCASandboxL     = 128
	defaultMaxLeafCerts        = 128
)

var (
	// ErrEphemeralCAClosed indicates the sandbox's ephemeral CA has been closed
	// and its private key wiped from host RAM.
	ErrEphemeralCAClosed = errors.New("ephemeral_ca_closed")

	// ErrEphemeralCAExpired indicates the root must be renewed and pushed to the guest.
	ErrEphemeralCAExpired = errors.New("ephemeral_ca_expired")
)

// EphemeralCA holds one sandbox's short-lived ECDSA P-256 Root CA strictly in
// host RAM. Private keys are never written to disk, never sent to the guest,
// and are zeroed when Close is called on teardown, capture, or restore.
type EphemeralCA struct {
	mu        sync.RWMutex
	now       func() time.Time // Optional clock, configured before use.
	sandboxID string
	cert      *x509.Certificate
	certPEM   []byte
	key       *ecdsa.PrivateKey
	leaves    map[string]*tls.Certificate
	leafOrder []string
	leafPins  map[*tls.Certificate]leafPin
	maxLeaves int
	closed    bool
}

func (c *EphemeralCA) nowUTC() time.Time {
	if c.now != nil {
		return c.now().UTC()
	}
	return time.Now().UTC()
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
	return GenerateEphemeralCAWithClock(sandboxID, nil)
}

// GenerateEphemeralCAWithClock uses clock for root and leaf lifetimes.
func GenerateEphemeralCAWithClock(sandboxID string, clock func() time.Time) (*EphemeralCA, error) {
	if sandboxID == "" || len(sandboxID) > maxEphemeralCASandboxL || hasASCIIControl(sandboxID) {
		return nil, errors.New("valid sandboxID required for ephemeral CA")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.New("failed generating ephemeral CA key")
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		wipeECDSAKey(key)
		return nil, errors.New("failed computing ephemeral CA key ID")
	}
	ca := &EphemeralCA{
		now:       clock,
		sandboxID: sandboxID,
		key:       key,
		leaves:    make(map[string]*tls.Certificate),
		maxLeaves: defaultMaxLeafCerts,
	}
	tmpl := &x509.Certificate{
		Subject: pkix.Name{
			CommonName:   "CellGlen Ephemeral CA (" + sandboxID + ")",
			Organization: []string{"CellGlen"},
		},
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
	}
	if err := ca.signRoot(tmpl, ca.nowUTC()); err != nil {
		wipeECDSAKey(key)
		return nil, err
	}
	return ca, nil
}

// signRoot publishes the new root only after signing and parsing succeed.
func (c *EphemeralCA) signRoot(tmpl *x509.Certificate, now time.Time) error {
	serial, err := randomSerialNumber()
	if err != nil {
		return errors.New("failed generating ephemeral CA serial")
	}
	tmpl.SerialNumber = serial
	tmpl.NotBefore = now.Add(-ephemeralCAClockSkew)
	tmpl.NotAfter = now.Add(ephemeralCAValidity)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &c.key.PublicKey, c.key)
	if err != nil {
		return errors.New("failed signing ephemeral CA certificate")
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return errors.New("failed parsing ephemeral CA certificate")
	}
	c.cert = parsed
	c.certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return nil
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
	return slices.Clone(c.certPEM)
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

// NeedsRenewal reports whether the root expires within margin or has expired.
func (c *EphemeralCA) NeedsRenewal(margin time.Duration) bool {
	cert := c.Certificate()
	return cert != nil && !c.nowUTC().Add(max(margin, 0)).Before(cert.NotAfter)
}

// Renew reissues the root with the same key and identity, retires all cached
// leaves and returns a copy of the new public PEM for the guest trust store.
func (c *EphemeralCA) Renew() ([]byte, error) {
	if c == nil {
		return nil, ErrEphemeralCAClosed
	}
	now := c.nowUTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.key == nil || c.cert == nil {
		return nil, ErrEphemeralCAClosed
	}
	if err := c.renewLocked(now); err != nil {
		return nil, err
	}
	return slices.Clone(c.certPEM), nil
}

func (c *EphemeralCA) renewLocked(now time.Time) error {
	// Certificate callers may still hold the previous root. Never mutate it.
	tmpl := *c.cert
	if err := c.signRoot(&tmpl, now); err != nil {
		return err
	}
	c.clearLeavesLocked()
	return nil
}

// MintLeafCert returns a cached or freshly minted in-memory ECDSA P-256 TLS
// server certificate with DNSNames: [canonicalHost] signed by this sandbox's
// ephemeral CA.
func (c *EphemeralCA) MintLeafCert(host string) (*tls.Certificate, error) {
	if c == nil {
		return nil, ErrEphemeralCAClosed
	}
	return c.mintLeafCertAt(host, c.nowUTC(), false)
}

func (c *EphemeralCA) mintLeafCertAt(host string, now time.Time, pin bool) (*tls.Certificate, error) {
	canonical, err := egress.CanonicalDomainName(host)
	if err != nil {
		return nil, errors.New("invalid leaf certificate hostname")
	}

	renewBy := now.Add(ephemeralLeafRenewalMargin)
	usable := func(cached *tls.Certificate) bool {
		return c.cert != nil && now.Before(c.cert.NotAfter) &&
			cached != nil && cached.Leaf != nil &&
			now.Before(cached.Leaf.NotAfter) && !now.Before(cached.Leaf.NotBefore) &&
			(renewBy.Before(cached.Leaf.NotAfter) || cached.Leaf.NotAfter.Equal(c.cert.NotAfter))
	}

	if !pin {
		c.mu.RLock()
		if c.closed {
			c.mu.RUnlock()
			return nil, ErrEphemeralCAClosed
		}
		// A leaf capped at root expiry cannot be extended until explicit renewal.
		if cached := c.leaves[canonical]; usable(cached) {
			c.mu.RUnlock()
			return cached, nil
		}
		c.mu.RUnlock()
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.key == nil || c.cert == nil {
		return nil, ErrEphemeralCAClosed
	}
	if !now.Before(c.cert.NotAfter) {
		return nil, ErrEphemeralCAExpired
	}
	if cached := c.leaves[canonical]; cached != nil {
		if usable(cached) {
			if pin {
				c.pinLeafLocked(cached)
			}
			return cached, nil
		}
		c.retireLeafLocked(cached)
		delete(c.leaves, canonical)
		c.leafOrder = slices.DeleteFunc(c.leafOrder, func(host string) bool { return host == canonical })
	}
	if c.maxLeaves <= 0 {
		c.maxLeaves = defaultMaxLeafCerts
	}
	for len(c.leaves) >= c.maxLeaves && len(c.leafOrder) > 0 {
		evict := c.leafOrder[0]
		c.leafOrder = c.leafOrder[1:]
		c.retireLeafLocked(c.leaves[evict])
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
	leafNotAfter := now.Add(ephemeralLeafValidity)
	if leafNotAfter.After(c.cert.NotAfter) {
		leafNotAfter = c.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: canonical,
		},
		DNSNames:              []string{canonical},
		NotBefore:             now.Add(-ephemeralCAClockSkew),
		NotAfter:              leafNotAfter,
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
	if pin {
		c.pinLeafLocked(cert)
	}
	return cert, nil
}

// A TLS handshake that already selected a leaf may still have to sign after
// its cache entry is retired. Keep its key until handshake completion, unless
// the entire CA is being closed.
type leafPin struct {
	users   int
	retired bool
}

func (c *EphemeralCA) pinLeafLocked(leaf *tls.Certificate) {
	if c.leafPins == nil {
		c.leafPins = make(map[*tls.Certificate]leafPin)
	}
	pin := c.leafPins[leaf]
	pin.users++
	c.leafPins[leaf] = pin
}

func (c *EphemeralCA) releaseLeaf(leaf *tls.Certificate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pin, ok := c.leafPins[leaf]
	if !ok {
		return // CA teardown already wiped the key.
	}
	if pin.users == 1 {
		delete(c.leafPins, leaf)
		if pin.retired {
			wipeLeafKey(leaf)
		}
		return
	}
	pin.users--
	c.leafPins[leaf] = pin
}

func (c *EphemeralCA) retireLeafLocked(leaf *tls.Certificate) {
	if pin, ok := c.leafPins[leaf]; ok {
		pin.retired = true
		c.leafPins[leaf] = pin
		return
	}
	wipeLeafKey(leaf)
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
	c.clearLeavesLocked()
	c.leaves = nil
	for leaf := range c.leafPins {
		wipeLeafKey(leaf)
	}
	c.leafPins = nil
	clear(c.certPEM)
	c.certPEM = nil
	c.cert = nil
}

func (c *EphemeralCA) clearLeavesLocked() {
	for _, leaf := range c.leaves {
		c.retireLeafLocked(leaf)
	}
	clear(c.leaves)
	c.leafOrder = nil
}

func wipeLeafKey(leaf *tls.Certificate) {
	if key, ok := leaf.PrivateKey.(*ecdsa.PrivateKey); ok {
		wipeECDSAKey(key)
	}
	leaf.PrivateKey = nil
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
