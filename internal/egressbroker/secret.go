package egressbroker

import (
	"bytes"
	"crypto/x509"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// Static sentinel errors: NEVER include file paths, OS error text containing
// paths, or secret bytes.
var (
	ErrSecretUnavailable = errors.New("credential_secret_unavailable")
	ErrSecretPermissions = errors.New("credential_secret_permissions_invalid")
	ErrSecretInvalid     = errors.New("credential_secret_invalid")
	ErrCAUnavailable     = errors.New("credential_ca_unavailable")
	ErrCAInvalid         = errors.New("credential_ca_invalid")
)

// readPrivateFile reads a bounded, single-link 0600 file owned by the effective
// UID without following symlinks. The caller must clear the returned bytes.
func readPrivateFile(path string) ([]byte, error) {
	if !isCanonicalAbsPath(path) {
		return nil, ErrSecretInvalid
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrSecretUnavailable
	}
	defer f.Close()

	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil {
		return nil, ErrSecretUnavailable
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o777 != 0o600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return nil, ErrSecretPermissions
	}
	if st.Size <= 0 || st.Size > MaxSecretBytes {
		return nil, ErrSecretInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxSecretBytes+1))
	if err != nil {
		clear(raw)
		return nil, ErrSecretUnavailable
	}
	if len(raw) == 0 || len(raw) > MaxSecretBytes {
		clear(raw)
		return nil, ErrSecretInvalid
	}
	return raw, nil
}

func readSecretFile(path string) ([]byte, error) {
	raw, err := readPrivateFile(path)
	if err != nil {
		return nil, err
	}
	// Strip at most one trailing newline (\r\n or \n) for standard secret files.
	trimmed := raw
	if bytes.HasSuffix(trimmed, []byte("\r\n")) {
		trimmed = trimmed[:len(trimmed)-2]
	} else if bytes.HasSuffix(trimmed, []byte("\n")) {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) == 0 {
		clear(raw)
		return nil, ErrSecretInvalid
	}
	for _, b := range trimmed {
		if b < 0x20 || b == 0x7f {
			clear(raw)
			return nil, ErrSecretInvalid
		}
	}
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	clear(raw)
	return out, nil
}

// loadCABundle reads a pinned PEM CA bundle for self-hosted/test HTTPS
// upstreams without following symlinks and verifying it is not writable by
// group or other users.
func readCABundlePEM(path string) ([]byte, error) {
	if !isCanonicalAbsPath(path) {
		return nil, ErrCAInvalid
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrCAUnavailable
	}
	defer f.Close()

	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil {
		return nil, ErrCAUnavailable
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o022 != 0 || st.Size <= 0 || st.Size > MaxCABundleBytes {
		return nil, ErrCAInvalid
	}
	pemBytes, err := io.ReadAll(io.LimitReader(f, MaxCABundleBytes+1))
	if err != nil || len(pemBytes) == 0 || len(pemBytes) > MaxCABundleBytes {
		return nil, ErrCAInvalid
	}
	return pemBytes, nil
}

func loadCABundle(path string) (*x509.CertPool, error) {
	pemBytes, err := readCABundlePEM(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, ErrCAInvalid
	}
	return pool, nil
}

func loadCABundlePEM(pem string) (*x509.CertPool, error) {
	if len(pem) > MaxCABundleBytes {
		return nil, ErrCAInvalid
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(pem)) {
		return nil, ErrCAInvalid
	}
	return pool, nil
}

func loadCABundleWithSystem(path string) (*x509.CertPool, error) {
	pemBytes, err := readCABundlePEM(path)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, ErrCAInvalid
	}
	return pool, nil
}
