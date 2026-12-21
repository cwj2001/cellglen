package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

type reloadPair struct {
	cert, key []byte
}

func makeReloadPair(t *testing.T, serial int64) reloadPair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Duration(serial) * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return reloadPair{
		cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		key:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
}

func (p reloadPair) write(t *testing.T, certFile, keyFile string) {
	t.Helper()
	if err := os.WriteFile(certFile, p.cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, p.key, 0o600); err != nil {
		t.Fatal(err)
	}
}

func testCertReloader(t *testing.T, pair reloadPair) *CertReloader {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	pair.write(t, certFile, keyFile)
	r, err := NewCertReloader(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func activeCertificate(t *testing.T, r *CertReloader) *tls.Certificate {
	t.Helper()
	cert, err := r.GetCertificate(nil)
	if err != nil || cert == nil || cert.Leaf == nil {
		t.Fatalf("missing server certificate or leaf: %v", err)
	}
	client, err := r.GetClientCertificate(nil)
	if err != nil || client != cert {
		t.Fatalf("client certificate differs from server certificate: %v", err)
	}
	if !r.LeafNotAfter().Equal(cert.Leaf.NotAfter) {
		t.Fatal("expiry does not match the active leaf")
	}
	return cert
}

func TestCertReloaderLoadAndRotate(t *testing.T) {
	r := testCertReloader(t, makeReloadPair(t, 1))
	first := activeCertificate(t, r)
	if first.Leaf.SerialNumber.Int64() != 1 {
		t.Fatal("wrong initial certificate")
	}
	makeReloadPair(t, 2).write(t, r.certFile, r.keyFile)
	if err := os.Chmod(r.keyFile, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	second := activeCertificate(t, r)
	if second == first || second.Leaf.SerialNumber.Int64() != 2 || first.Leaf.SerialNumber.Int64() != 1 {
		t.Fatal("rotation did not publish a new certificate and preserve the old one")
	}
}

func TestServiceTLSReloadValidatesBeforePublishing(t *testing.T) {
	files := testCertReloader(t, makeReloadPair(t, 1))
	r, err := NewServiceCertReloader(files.certFile, files.keyFile, func(cert *tls.Certificate) error {
		if cert.Leaf.SerialNumber.Int64() == 2 {
			return os.ErrPermission
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	first := activeCertificate(t, r)
	makeReloadPair(t, 2).write(t, r.certFile, r.keyFile)
	if r.Reload() == nil || activeCertificate(t, r) != first {
		t.Fatal("published rejected identity")
	}
	makeReloadPair(t, 3).write(t, r.certFile, r.keyFile)
	if err := os.Chmod(r.keyFile, 0400); err != nil {
		t.Fatal(err)
	}
	if r.Reload() == nil || activeCertificate(t, r) != first {
		t.Fatal("service accepted a non-0600 private key")
	}
	if err := os.Chmod(r.keyFile, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(r.keyFile, r.keyFile+".other"); err != nil {
		t.Fatal(err)
	}
	if r.Reload() == nil || activeCertificate(t, r) != first {
		t.Fatal("service accepted a linked private key")
	}
}

func TestCertReloaderInvalidFiles(t *testing.T) {
	pair, other := makeReloadPair(t, 1), makeReloadPair(t, 2)
	const label = "SENSITIVE PEM LABEL"
	malformed := pem.EncodeToMemory(&pem.Block{Type: label, Bytes: []byte{1, 2, 3}})
	replaceWithFIFO := func(path string) error {
		if err := os.Remove(path); err != nil {
			return err
		}
		return syscall.Mkfifo(path, 0o600)
	}
	for _, tc := range []struct {
		name   string
		change func(*CertReloader) error
	}{
		{"missing certificate", func(r *CertReloader) error { return os.Remove(r.certFile) }},
		{"missing key", func(r *CertReloader) error { return os.Remove(r.keyFile) }},
		{"certificate FIFO", func(r *CertReloader) error { return replaceWithFIFO(r.certFile) }},
		{"key FIFO", func(r *CertReloader) error { return replaceWithFIFO(r.keyFile) }},
		{"truncated certificate", func(r *CertReloader) error { return os.Truncate(r.certFile, int64(len(pair.cert)/2)) }},
		{"truncated key", func(r *CertReloader) error { return os.Truncate(r.keyFile, int64(len(pair.key)/2)) }},
		{"malformed certificate", func(r *CertReloader) error { return os.WriteFile(r.certFile, malformed, 0o600) }},
		{"malformed key", func(r *CertReloader) error { return os.WriteFile(r.keyFile, malformed, 0o600) }},
		{"mismatch", func(r *CertReloader) error { return os.WriteFile(r.certFile, other.cert, 0o600) }},
		{"oversized certificate", func(r *CertReloader) error { return os.Truncate(r.certFile, 1<<20+1) }},
		{"oversized key", func(r *CertReloader) error { return os.Truncate(r.keyFile, 1<<20+1) }},
		{"readable by others", func(r *CertReloader) error { return os.Chmod(r.keyFile, 0o644) }},
		{"executable", func(r *CertReloader) error { return os.Chmod(r.keyFile, 0o700) }},
		{"hard link", func(r *CertReloader) error { return os.Link(r.keyFile, r.keyFile+".link") }},
		{"symlink", func(r *CertReloader) error {
			target := r.keyFile + ".target"
			if err := os.Rename(r.keyFile, target); err != nil {
				return err
			}
			return os.Symlink(target, r.keyFile)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := testCertReloader(t, pair)
			before := activeCertificate(t, r)
			if err := tc.change(r); err != nil {
				t.Fatal(err)
			}
			err := r.Reload()
			if err == nil {
				t.Fatal("invalid files accepted")
			}
			if strings.Contains(err.Error(), label) {
				t.Fatal("reload error disclosed PEM content")
			}
			if activeCertificate(t, r) != before {
				t.Fatal("failed reload replaced the active certificate")
			}
		})
	}
}

func TestCertReloaderValidity(t *testing.T) {
	r := testCertReloader(t, makeReloadPair(t, 1))
	leaf := activeCertificate(t, r).Leaf
	for _, at := range []time.Time{leaf.NotBefore, leaf.NotAfter} {
		r.now = func() time.Time { return at }
		if err := r.Reload(); err != nil {
			t.Fatalf("rejected inclusive validity boundary: %v", err)
		}
	}
	before := activeCertificate(t, r)
	for _, at := range []time.Time{leaf.NotBefore.Add(-time.Nanosecond), leaf.NotAfter.Add(time.Nanosecond)} {
		r.now = func() time.Time { return at }
		if err := r.Reload(); err == nil || activeCertificate(t, r) != before {
			t.Fatalf("did not reject out-of-window certificate at %v and preserve the active one", at)
		}
	}
}

func TestCertReloaderUninitialized(t *testing.T) {
	if r, err := NewCertReloader("", ""); err == nil || r != nil {
		t.Fatal("constructor accepted missing files")
	}
	var r CertReloader
	if cert, err := r.GetCertificate(nil); cert != nil || err == nil {
		t.Fatal("zero value returned a server certificate or no error")
	}
	if cert, err := r.GetClientCertificate(nil); cert != nil || err == nil {
		t.Fatal("zero value returned a client certificate or no error")
	}
	if !r.LeafNotAfter().IsZero() {
		t.Fatal("zero value has an expiry")
	}
}

func TestCertReloaderWatch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		interval time.Duration
		report   bool
	}{
		{"hup", 0, true},
		{"ticker", time.Minute, true},
		{"no error handler", -time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := testCertReloader(t, makeReloadPair(t, 1))
				before := activeCertificate(t, r)
				var hup chan os.Signal
				if tc.interval <= 0 {
					hup = make(chan os.Signal, 1)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan struct{})
				var failures []error
				var onError func(error)
				if tc.report {
					onError = func(err error) { failures = append(failures, err) }
				}
				go func() {
					defer close(done)
					r.Watch(ctx, tc.interval, hup, onError)
				}()
				synctest.Wait()
				trigger := func() {
					if hup != nil {
						hup <- syscall.SIGHUP
					} else {
						time.Sleep(tc.interval)
					}
					synctest.Wait()
				}

				if err := os.Truncate(r.keyFile, 0); err != nil {
					t.Fatal(err)
				}
				trigger()
				if tc.report && (len(failures) != 1 || failures[0] == nil) {
					t.Fatal("watch did not report a failed reload")
				}
				if activeCertificate(t, r) != before {
					t.Fatal("watch replaced the certificate after a failed reload")
				}
				failures = nil
				makeReloadPair(t, 2).write(t, r.certFile, r.keyFile)
				trigger()
				if len(failures) != 0 || activeCertificate(t, r).Leaf.SerialNumber.Int64() != 2 {
					t.Fatal("watch did not pick up the replacement certificate")
				}
				cancel()
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("watch did not exit on cancellation")
				}
			})
		})
	}
}

func startReloadReaders(t *testing.T, valid func() bool) {
	t.Helper()
	ctx := t.Context()
	var started, readers sync.WaitGroup
	t.Cleanup(readers.Wait)
	started.Add(4)
	for range 4 {
		readers.Go(func() {
			started.Done()
			for ctx.Err() == nil {
				if !valid() {
					t.Error("reader observed an inconsistent snapshot")
					return
				}
			}
		})
	}
	started.Wait()
}

func TestCertReloaderConcurrentReload(t *testing.T) {
	first, second := makeReloadPair(t, 1), makeReloadPair(t, 2)
	r := testCertReloader(t, first)
	startReloadReaders(t, func() bool {
		cert, err := r.GetCertificate(nil)
		if err != nil || cert == nil || cert.Leaf == nil {
			return false
		}
		key, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
		return ok && key.PublicKey.Equal(cert.Leaf.PublicKey)
	})
	for range 12 {
		second.write(t, r.certFile, r.keyFile)
		if err := r.Reload(); err != nil {
			t.Fatal(err)
		}
		first, second = second, first
	}
}

func testAPIKeyHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func TestAPIKeySetRotation(t *testing.T) {
	oldHash, newHash := testAPIKeyHash("old"), testAPIKeyHash("new")
	set, err := NewAPIKeySet(oldHash, "")
	if err != nil {
		t.Fatal(err)
	}
	if !set.Authorize("old") || set.Authorize("new") || set.Authorize("") {
		t.Fatal("incorrect initial authorization")
	}
	if err := set.ReloadFromHashes(strings.ToUpper(newHash), strings.ToUpper(oldHash)); err != nil {
		t.Fatal(err)
	}
	if !set.Authorize("new") || !set.Authorize("old") || set.Authorize("wrong") || set.Authorize("") {
		t.Fatal("incorrect authorization during rotation")
	}
	if err := set.ReloadFromHashes(newHash, ""); err != nil {
		t.Fatal(err)
	}
	if !set.Authorize("new") || set.Authorize("old") {
		t.Fatal("clearing the previous hash did not end rotation")
	}
}

func TestAPIKeySetZeroValueAndEmptyKey(t *testing.T) {
	var set APIKeySet
	if set.Authorize("anything") || set.Authorize("") {
		t.Fatal("zero value accepted a key")
	}
	if err := set.ReloadFromHashes(testAPIKeyHash(""), ""); err != nil {
		t.Fatal(err)
	}
	if set.Authorize("") {
		t.Fatal("accepted an empty key matching the configured hash")
	}
}

func TestAPIKeySetInvalidHashes(t *testing.T) {
	set, err := NewAPIKeySet(testAPIKeyHash("current"), testAPIKeyHash("previous"))
	if err != nil {
		t.Fatal(err)
	}
	next := testAPIKeyHash("next")
	invalid := next[:63] + "z"
	for _, tc := range []struct{ name, current, previous string }{
		{"missing current", "", next},
		{"short current", next[:63], ""},
		{"long current", next + "0", ""},
		{"invalid current", invalid, next},
		{"short previous", next, next[:63]},
		{"long previous", next, next + "0"},
		{"invalid previous", next, invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if bad, err := NewAPIKeySet(tc.current, tc.previous); err == nil || bad != nil {
				t.Fatal("constructor accepted invalid hashes")
			}
			err := set.ReloadFromHashes(tc.current, tc.previous)
			if err == nil {
				t.Fatal("reload accepted invalid hashes")
			}
			for _, hash := range []string{tc.current, tc.previous} {
				if hash != "" && strings.Contains(err.Error(), hash) {
					t.Fatal("error disclosed an input hash")
				}
			}
			if !set.Authorize("current") || !set.Authorize("previous") || set.Authorize("next") {
				t.Fatal("invalid reload changed the active hashes")
			}
		})
	}
}

func TestAPIKeySetConcurrentReload(t *testing.T) {
	first, second := testAPIKeyHash("first"), testAPIKeyHash("second")
	set, err := NewAPIKeySet(first, second)
	if err != nil {
		t.Fatal(err)
	}
	startReloadReaders(t, func() bool {
		return set.Authorize("first") && set.Authorize("second") && !set.Authorize("wrong")
	})
	for range 1000 {
		if err := set.ReloadFromHashes(second, first); err != nil {
			t.Fatal(err)
		}
		first, second = second, first
	}
}
