package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"weak"
)

// CertReloader serves the last valid certificate to TLS clients and servers.
type CertReloader struct {
	certFile    string
	keyFile     string
	caFile      string
	service     bool
	verify      func(*tls.Certificate) error
	verifyTrust func(*tls.Certificate, *x509.CertPool) error
	now         func() time.Time
	mu          sync.Mutex
	active      atomic.Pointer[tlsSnapshot]
	transports  []weak.Pointer[http.Transport]
}

type tlsSnapshot struct {
	cert  *tls.Certificate
	roots *x509.CertPool
}

// NewCertReloader loads and validates the initial certificate and private key.
func NewCertReloader(certFile, keyFile string) (*CertReloader, error) {
	return (&CertReloader{certFile: certFile, keyFile: keyFile}).init()
}

// NewServiceCertReloader requires an owned 0600 key and runs verify, if set,
// before publishing the initial identity or any replacement.
func NewServiceCertReloader(certFile, keyFile string, verify func(*tls.Certificate) error) (*CertReloader, error) {
	return (&CertReloader{certFile: certFile, keyFile: keyFile, service: true, verify: verify}).init()
}

// NewTrustedServiceCertReloader publishes the leaf and trust bundle together,
// after validating the leaf against the candidate roots.
func NewTrustedServiceCertReloader(certFile, keyFile, caFile string, verify func(*tls.Certificate, *x509.CertPool) error) (*CertReloader, error) {
	if caFile == "" || verify == nil {
		return nil, errors.New("TLS trust file and identity verifier required")
	}
	return (&CertReloader{certFile: certFile, keyFile: keyFile, caFile: caFile, service: true, verifyTrust: verify}).init()
}

func (r *CertReloader) init() (*CertReloader, error) {
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload validates and publishes the complete certificate, key and trust snapshot.
func (r *CertReloader) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	next, err := r.loadSnapshot()
	if err != nil {
		return err
	}
	r.publish(next)
	return nil
}

// ValidateFiles runs the same validation as Reload without publishing changes.
func (r *CertReloader) ValidateFiles() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	_, err := r.loadSnapshot()
	return err
}

func (r *CertReloader) loadSnapshot() (*tlsSnapshot, error) {
	cert, err := r.load()
	if err != nil {
		return nil, fmt.Errorf("reload TLS certificate: %w", err)
	}
	roots, err := r.loadRoots(cert)
	if err != nil {
		return nil, err
	}
	return &tlsSnapshot{cert: cert, roots: roots}, nil
}

// ReloadTrustBundle refreshes only the trust bundle, keeping the current leaf.
// It refuses bundles that would invalidate the current local identity.
func (r *CertReloader) ReloadTrustBundle() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.caFile == "" {
		return errors.New("TLS trust reload is not configured")
	}
	cert := r.active.Load().cert
	roots, err := r.loadRoots(cert)
	if err != nil {
		return err
	}
	r.publish(&tlsSnapshot{cert: cert, roots: roots})
	return nil
}

func (r *CertReloader) loadRoots(cert *tls.Certificate) (*x509.CertPool, error) {
	if r.caFile == "" {
		return nil, nil
	}
	raw, err := readReloadFile(r.caFile, false, false)
	if err != nil {
		return nil, errors.New("cannot load TLS trust bundle")
	}
	cas, err := ParseTrustBundle(raw)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	for _, ca := range cas {
		roots.AddCert(ca)
	}
	if err := r.verifyTrust(cert, roots); err != nil {
		return nil, err
	}
	return roots, nil
}

// ParseTrustBundle accepts only a nonempty sequence of CA certificates.
func ParseTrustBundle(raw []byte) ([]*x509.Certificate, error) {
	var cas []*x509.Certificate
	invalid := errors.New("invalid TLS CA bundle")
	for raw = bytes.TrimSpace(raw); len(raw) > 0; raw = bytes.TrimSpace(raw) {
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, invalid
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			bytes.Count(raw[:len(raw)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil, invalid
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, invalid
		}
		cas = append(cas, cert)
		raw = rest
	}
	if len(cas) == 0 {
		return nil, invalid
	}
	return cas, nil
}

func (r *CertReloader) publish(next *tlsSnapshot) {
	old := r.active.Load()
	changed := old == nil || !old.roots.Equal(next.roots) || !slices.EqualFunc(old.cert.Certificate, next.cert.Certificate, bytes.Equal)
	if changed {
		r.active.Store(next)
	}
	r.transports = slices.DeleteFunc(r.transports, func(ref weak.Pointer[http.Transport]) bool {
		tr := ref.Value()
		if changed && tr != nil {
			tr.CloseIdleConnections()
		}
		return tr == nil
	})
}

// TrackTransport retires idle connections after certificate or trust changes.
// Holding a weak reference lets short-lived clients be collected normally.
func (r *CertReloader) TrackTransport(tr *http.Transport) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.transports = append(r.transports, weak.Make(tr))
}

// TLSMaterial returns a coherent immutable snapshot of the local leaf and roots.
func (r *CertReloader) TLSMaterial() (*tls.Certificate, *x509.CertPool) {
	if snapshot := r.active.Load(); snapshot != nil {
		return snapshot.cert, snapshot.roots
	}
	return nil, nil
}

func (r *CertReloader) load() (*tls.Certificate, error) {
	keyPEM, err := readReloadFile(r.keyFile, true, r.service)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	defer clear(keyPEM)
	certPEM, err := readReloadFile(r.certFile, false, false)
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		// Parser errors can quote untrusted PEM block labels.
		return nil, errors.New("invalid or mismatched certificate and private key")
	}
	if cert.Leaf == nil {
		cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, errors.New("invalid leaf certificate")
		}
	}
	now := r.now
	if now == nil {
		now = time.Now
	}
	at := now()
	if at.Before(cert.Leaf.NotBefore) {
		return nil, errors.New("certificate is not yet valid")
	}
	if at.After(cert.Leaf.NotAfter) {
		return nil, errors.New("certificate has expired")
	}
	if r.verify != nil {
		if err := r.verify(&cert); err != nil {
			return nil, err
		}
	}
	return &cert, nil
}

// ReadPrivateReloadFile reads an owned, single-link regular 0600 file of at
// most 1 MiB. Check the descriptor we read, not a path a rename can replace.
func ReadPrivateReloadFile(path string) ([]byte, error) {
	return readReloadFile(path, true, true)
}

func readReloadFile(path string, private, service bool) ([]byte, error) {
	// A FIFO must not block open before we can check the descriptor's type.
	flags := syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	if private {
		flags |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if private {
		st := info.Sys().(*syscall.Stat_t)
		if info.Mode().Perm()&^0o600 != 0 || service && (info.Mode().Perm() != 0o600 || st.Uid != uint32(os.Geteuid())) {
			return nil, errors.New("unsafe private file permissions or owner")
		}
		if st.Nlink != 1 {
			return nil, errors.New("private file must have exactly one link")
		}
	}
	if info.Size() > 1<<20 {
		return nil, errors.New("file exceeds 1 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != info.Size() {
		return nil, errors.New("file size changed while reading")
	}
	return data, nil
}

// GetCertificate returns the current server certificate, which must not be modified.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert, _ := r.TLSMaterial()
	if cert == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return cert, nil
}

// GetClientCertificate returns the same immutable certificate for client authentication.
func (r *CertReloader) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return r.GetCertificate(nil)
}

// LeafNotAfter returns the leaf expiry, or the zero time if no certificate is loaded.
func (r *CertReloader) LeafNotAfter() time.Time {
	if cert, _ := r.TLSMaterial(); cert != nil {
		return cert.Leaf.NotAfter
	}
	return time.Time{}
}

// Watch reloads on hup signals and positive-interval ticks until ctx is canceled.
func (r *CertReloader) Watch(ctx context.Context, interval time.Duration, hup <-chan os.Signal, onError func(error)) {
	WatchReload(ctx, interval, hup, r.Reload, onError)
}

// WatchReload serializes reloads so a single signal refreshes all identities
// of a service, without competing readers on the signal channel.
func WatchReload(ctx context.Context, interval time.Duration, hup <-chan os.Signal, reload func() error, onError func(error)) {
	var ticks <-chan time.Time
	if interval > 0 {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		ticks = ticker.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-hup:
			if !ok {
				hup = nil
				continue
			}
		case <-ticks:
		}
		if err := reload(); err != nil && onError != nil {
			onError(err)
		}
	}
}

type apiKeyHashes struct {
	current     [sha256.Size]byte
	previous    [sha256.Size]byte
	hasPrevious bool
}

// APIKeySet holds an atomic snapshot of API key hashes. Its zero value denies all keys.
type APIKeySet struct {
	hashes atomic.Pointer[apiKeyHashes]
}

// NewAPIKeySet loads the current and optional previous SHA-256 hashes in hex.
func NewAPIKeySet(currentSHA256Hex, previousSHA256Hex string) (*APIKeySet, error) {
	var set APIKeySet
	if err := set.ReloadFromHashes(currentSHA256Hex, previousSHA256Hex); err != nil {
		return nil, err
	}
	return &set, nil
}

// ReloadFromHashes replaces both hashes atomically. An empty previous ends rotation.
func (s *APIKeySet) ReloadFromHashes(current, previous string) error {
	next := &apiKeyHashes{hasPrevious: previous != ""}
	if !decodeAPIKeyHash(&next.current, current) {
		return errors.New("current API key hash must be 64 hexadecimal characters")
	}
	if next.hasPrevious && !decodeAPIKeyHash(&next.previous, previous) {
		return errors.New("previous API key hash must be 64 hexadecimal characters")
	}
	s.hashes.Store(next)
	return nil
}

func decodeAPIKeyHash(dst *[sha256.Size]byte, value string) bool {
	if len(value) != hex.EncodedLen(len(dst)) {
		return false
	}
	_, err := hex.Decode(dst[:], []byte(value))
	return err == nil
}

// Authorize reports whether a nonempty key matches either active hash.
func (s *APIKeySet) Authorize(key string) bool {
	hashes := s.hashes.Load()
	if key == "" || hashes == nil {
		return false
	}
	digest := sha256.Sum256([]byte(key))
	current := subtle.ConstantTimeCompare(digest[:], hashes.current[:])
	previous := subtle.ConstantTimeCompare(digest[:], hashes.previous[:])
	if !hashes.hasPrevious {
		previous = 0
	}
	return current|previous == 1
}
