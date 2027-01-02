// Copyright 2026 CellGlen contributors.
// SPDX-License-Identifier: Apache-2.0

package envd

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/cwj2001/cellglen/internal/oci"
)

const (
	defaultBrokerCADir        = "/run/cellglen-broker"
	defaultSystemCABundlePath = "/etc/ssl/certs/ca-certificates.crt"
	rhelSystemCABundlePath    = "/etc/pki/tls/certs/ca-bundle.crt"
	rhelExtractedCABundlePath = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
	systemCAInstalledName     = "system-ca-broker.pem"
	maxBrokerCAPEMBytes       = 64 << 10 // 64 KiB
	maxBrokerCABodyBytes      = 128 << 10
	maxSystemCABundleBytes    = 16 << 20 // 16 MiB
)

var brokerCAEnvKeys = []string{
	"SSL_CERT_FILE",
	"REQUESTS_CA_BUNDLE",
	"CURL_CA_BUNDLE",
	"NODE_EXTRA_CA_CERTS",
	"GIT_SSL_CAINFO",
	"AWS_CA_BUNDLE",
}

// systemCABundle selects the first distro bundle path that resolves safely
// below root, defaulting to Debian's path if neither store is present.
func systemCABundle(root string) string {
	debian := filepath.Join(root, defaultSystemCABundlePath)
	for _, path := range []string{debian, filepath.Join(root, rhelSystemCABundlePath)} {
		if store := openSystemCAStore(path); store != nil {
			store.cleanup()
			return path
		}
	}
	return debian
}

// validateBrokerCAPEM strictly validates a single PEM-encoded public X.509
// CERTIFICATE block (max 64 KiB) and returns canonical re-encoded PEM bytes.
// Private keys, multiple blocks, and trailing data are rejected.
func validateBrokerCAPEM(raw string) ([]byte, error) {
	if len(raw) == 0 || len(raw) > maxBrokerCAPEMBytes {
		return nil, errors.New("broker CA PEM size invalid")
	}
	block, rest := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("broker CA must be a single PEM CERTIFICATE block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid broker CA X.509 certificate")
	}
	if !cert.IsCA {
		return nil, errors.New("broker CA certificate must have IsCA=true")
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	}), nil
}

func validateBrokerEnvVars(envs map[string]string) error {
	if len(envs) > 64 {
		return errors.New("too many broker envVars")
	}
	for k, v := range envs {
		if k == "" || len(k) > 128 || strings.ContainsAny(k, "=\x00\r\n") || len(v) > 1024 || strings.ContainsAny(v, "\x00\r\n") {
			return errors.New("invalid broker envVar")
		}
	}
	return nil
}

func atomicWriteFile(target string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".cellglen-ca-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readRegularBounded(path string, limit int64) ([]byte, bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, false, err
	}
	data, err := readBoundedRegularFile(f, &st, limit)
	return data, err == nil, err
}

func readBoundedRegularFile(f *os.File, st *unix.Stat_t, limit int64) ([]byte, error) {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.New("not a regular file")
	}
	if st.Size > limit {
		return nil, errors.New("file exceeds bound")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("file exceeds bound")
	}
	return data, nil
}

type systemCAStore struct {
	atomicFile
	linked bool
	custom bool
}

// Allow leaf links in the configured directory and between known distro
// bundle directories. Never follow a parent symlink:
// both the read and the eventual rename must use the same pinned directory.
func openSystemCAStore(configured string) *systemCAStore {
	if configured == "" {
		return nil
	}
	path, err := filepath.Abs(configured)
	if err != nil {
		return nil
	}
	primary := filepath.Dir(path)
	root, distro := strings.CutSuffix(path, defaultSystemCABundlePath)
	if !distro {
		root, distro = strings.CutSuffix(path, rhelSystemCABundlePath)
	}
	for hops := range 41 {
		parent := filepath.Dir(path)
		if parent != primary && (!distro || !isDistroBundleDir(root, parent)) {
			return nil
		}
		dir, err := unix.Openat2(unix.AT_FDCWD, parent, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_NO_SYMLINKS,
		})
		if err != nil {
			return nil
		}
		leaf := filepath.Base(path)
		var st unix.Stat_t
		if err := unix.Fstatat(dir, leaf, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			_ = unix.Close(dir)
			return nil
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFREG:
			if st.Nlink != 1 || st.Size > maxSystemCABundleBytes {
				_ = unix.Close(dir)
				return nil
			}
			return &systemCAStore{
				atomicFile: atomicFile{dir: os.NewFile(uintptr(dir), parent), leaf: leaf, old: st, exists: true},
				linked:     hops != 0,
				custom:     !distro,
			}
		case unix.S_IFLNK:
			var target [unix.PathMax]byte
			n, err := unix.Readlinkat(dir, leaf, target[:])
			_ = unix.Close(dir)
			if err != nil || n == len(target) {
				return nil
			}
			next := strings.TrimPrefix(string(target[:n]), "./")
			// Do not clean away a component that could itself be a symlink.
			// Leading ../ is expected in the RHEL compatibility link.
			if filepath.Clean(next) != next {
				return nil
			}
			if !filepath.IsAbs(next) {
				next = filepath.Join(parent, next)
			}
			path = next
		default:
			_ = unix.Close(dir)
			return nil
		}
	}
	return nil
}

func isDistroBundleDir(root, dir string) bool {
	for _, file := range [...]string{defaultSystemCABundlePath, "/etc/ssl/cert.pem", rhelSystemCABundlePath, rhelExtractedCABundlePath} {
		if filepath.Dir(filepath.Join(root, file)) == dir {
			return true
		}
	}
	return false
}

func (store *systemCAStore) read() ([]byte, error) {
	fd, err := unix.Openat(int(store.dir.Fd()), store.leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), store.leaf)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if !store.matchesTarget(&st) {
		return nil, errInvalidFileTarget
	}
	return readBoundedRegularFile(f, &st, maxSystemCABundleBytes)
}

func (store *systemCAStore) acceptsOriginal(data []byte) bool {
	if !store.linked {
		return true
	}
	public := store.old.Mode&0o004 != 0
	// An explicit override can use an opaque public .crt or .pem bundle in
	// the same directory, but must not redirect to non-bundle files or keys.
	ext := filepath.Ext(store.leaf)
	if store.custom && public && (ext == ".crt" || ext == ".pem") && !bytes.Contains(data, []byte("-----BEGIN ")) {
		return true
	}
	return isPublicCertificateBundle(data, public)
}

func isPublicCertificateBundle(data []byte, allowComments bool) bool {
	begin := []byte("-----BEGIN CERTIFICATE-----")
	end := []byte("-----END CERTIFICATE-----")
	count := 0
	for data = bytes.TrimSpace(data); len(data) != 0; data = bytes.TrimSpace(data) {
		if allowComments && data[0] == '#' {
			_, data, _ = bytes.Cut(data, []byte("\n"))
			continue
		}
		if !bytes.HasPrefix(data, begin) {
			return false
		}
		body, rest, ok := bytes.Cut(data[len(begin):], end)
		if !ok || bytes.Contains(body, begin) {
			return false
		}
		block, trailing := pem.Decode(data[:len(begin)+len(body)+len(end)])
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(trailing) != 0 {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		count++
		data = rest
	}
	return count > 0
}

func (store *systemCAStore) replace(data []byte) error {
	dir := int(store.dir.Fd())
	var current unix.Stat_t
	if err := unix.Fstatat(dir, store.leaf, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !store.matchesTarget(&current) || store.old.Mtim != current.Mtim || store.old.Ctim != current.Ctim {
		return errInvalidFileTarget
	}
	// prepare/publish preserve the regular target's owner, mode and ACL,
	// replacing its contents without writing through any of the aliases.
	if err := store.prepare(false); err != nil {
		return err
	}
	if err := store.stage(); err != nil {
		return err
	}
	if _, err := store.file.Write(data); err != nil {
		return err
	}
	return store.publish(nil)
}

// Match the exact bundle previously written by this installer. If packages
// regenerated the store or an alias now points to different contents, do not
// overwrite it on a rotation or restore.
func matchesInstalledBrokerCA(system, original []byte, caPaths ...string) bool {
	suffix, ok := bytes.CutPrefix(system, original)
	if !ok {
		return false
	}
	if len(original) != 0 && original[len(original)-1] != '\n' {
		suffix, ok = bytes.CutPrefix(suffix, []byte("\n"))
		if !ok {
			return false
		}
	}
	// The on-disk PEM is re-encoded, and line wrapping can make it
	// slightly larger than the raw certificate accepted by the API.
	if len(suffix) == 0 || len(suffix) > maxBrokerCABodyBytes {
		return false
	}
	for _, path := range caPaths {
		ca, exists, err := readRegularBounded(path, maxBrokerCABodyBytes)
		if err == nil && exists && bytes.Equal(ca, suffix) {
			return true
		}
	}
	return false
}

func isBestEffortSystemStoreErr(err error) bool {
	return errors.Is(err, errInvalidFileTarget) ||
		errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, os.ErrPermission) ||
		errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EACCES) ||
		errors.Is(err, unix.EROFS)
}

func (s *Server) ensureBrokerCADir() error {
	if err := os.MkdirAll(s.brokerCADir, 0o755); err != nil {
		return err
	}
	info, err := os.Lstat(s.brokerCADir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("broker CA directory must be a real directory")
	}
	return nil
}

func (s *Server) installBrokerCA(caPEM []byte, extraEnvs map[string]string) error {
	if err := s.ensureBrokerCADir(); err != nil {
		return err
	}
	systemBackupPath := filepath.Join(s.brokerCADir, "system-ca.pem")
	systemInstalledPath := filepath.Join(s.brokerCADir, systemCAInstalledName)
	caPath := filepath.Join(s.brokerCADir, "ca.pem")
	bundlePath := filepath.Join(s.brokerCADir, "ca-bundle.pem")

	// Preserve the pristine system CA bundle once before any mutation so
	// subsequent CA rotations or removals never duplicate certs and can restore
	// the exact original system bundle.
	systemCA, backupExists, err := readRegularBounded(systemBackupPath, maxSystemCABundleBytes)
	if err != nil {
		return err
	}
	store := openSystemCAStore(s.systemCABundlePath)
	updateStore := false
	if store != nil {
		defer store.cleanup()
		if current, err := store.read(); err == nil {
			if backupExists {
				updateStore = bytes.Equal(current, systemCA) || matchesInstalledBrokerCA(current, systemCA, systemInstalledPath, caPath)
			} else if store.acceptsOriginal(current) {
				if err := atomicWriteFile(systemBackupPath, current, 0o444); err != nil {
					return err
				}
				systemCA = current
				updateStore = true
			}
		}
	}

	if err := atomicWriteFile(caPath, caPEM, 0o444); err != nil {
		return err
	}

	var combined bytes.Buffer
	combined.Grow(len(systemCA) + len(caPEM) + 2)
	if len(systemCA) > 0 {
		combined.Write(systemCA)
		if !bytes.HasSuffix(systemCA, []byte("\n")) {
			combined.WriteByte('\n')
		}
	}
	combined.Write(caPEM)
	combinedBytes := combined.Bytes()

	if err := atomicWriteFile(bundlePath, combinedBytes, 0o444); err != nil {
		return err
	}

	// Leave an unavailable or unwritable system store alone. The explicit
	// broker bundle still works, even if updating the store is not possible.
	if updateStore && len(combinedBytes) <= maxSystemCABundleBytes {
		if err := store.replace(combinedBytes); err != nil {
			if !isBestEffortSystemStoreErr(err) {
				return err
			}
		} else {
			// A later rotation might write the broker bundle while the
			// system store is read-only. Keep the CA actually in the store
			// so it can still be removed when the store is writable again.
			if err := atomicWriteFile(systemInstalledPath, caPEM, 0o444); err != nil {
				return err
			}
		}
	}

	s.defaultsMu.Lock()
	for oldKey := range s.brokerEnvKeys {
		delete(s.defEnvs, oldKey)
	}
	s.brokerEnvKeys = make(map[string]struct{}, len(extraEnvs))
	for k, v := range extraEnvs {
		if !oci.IsProtectedEnv(k) {
			s.defEnvs[k] = v
			s.brokerEnvKeys[k] = struct{}{}
		}
	}
	for _, k := range brokerCAEnvKeys {
		if k == "NODE_EXTRA_CA_CERTS" {
			s.defEnvs[k] = caPath
		} else {
			s.defEnvs[k] = bundlePath
		}
	}
	s.defaultsMu.Unlock()
	return nil
}

// copyBrokerEnvs returns only values currently installed by the guest broker,
// excluding image defaults and all other /init configuration.
func (s *Server) copyBrokerEnvs() map[string]string {
	s.defaultsMu.RLock()
	defer s.defaultsMu.RUnlock()
	if s.brokerEnvKeys == nil {
		return nil
	}
	envs := make(map[string]string, len(s.brokerEnvKeys)+len(brokerCAEnvKeys))
	for k := range s.brokerEnvKeys {
		envs[k] = s.defEnvs[k]
	}
	for _, k := range brokerCAEnvKeys {
		envs[k] = s.defEnvs[k]
	}
	return envs
}

func (s *Server) removeBrokerCA() error {
	caPath := filepath.Join(s.brokerCADir, "ca.pem")
	bundlePath := filepath.Join(s.brokerCADir, "ca-bundle.pem")
	systemBackupPath := filepath.Join(s.brokerCADir, "system-ca.pem")
	systemInstalledPath := filepath.Join(s.brokerCADir, systemCAInstalledName)

	if pristine, ok, err := readRegularBounded(systemBackupPath, maxSystemCABundleBytes); err == nil && ok {
		if store := openSystemCAStore(s.systemCABundlePath); store != nil {
			defer store.cleanup()
			if current, err := store.read(); err == nil && matchesInstalledBrokerCA(current, pristine, systemInstalledPath, caPath) {
				if err := store.replace(pristine); err != nil {
					if !isBestEffortSystemStoreErr(err) {
						return err
					}
				} else if err := os.Remove(systemInstalledPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
		}
	}

	if err := os.Remove(caPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(bundlePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	s.defaultsMu.Lock()
	for _, k := range brokerCAEnvKeys {
		if v, ok := s.brokerCAEnvDefaults[k]; ok {
			s.defEnvs[k] = v
		} else {
			delete(s.defEnvs, k)
		}
	}
	for oldKey := range s.brokerEnvKeys {
		delete(s.defEnvs, oldKey)
	}
	s.brokerEnvKeys = nil
	s.defaultsMu.Unlock()
	return nil
}

type brokerCARequest struct {
	CAPem   string            `json:"caPem"`
	EnvVars map[string]string `json:"envVars,omitempty"`
}

func (s *Server) handleBrokerCA(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	w.Header().Set("Cache-Control", "no-store")

	token := r.Header.Get(accessTokenHeader)
	basicUser, basicPass, hasBasic := r.BasicAuth()
	if !s.initialized.Load() || token == "" || !s.tokens.IsSet() || !s.tokens.Equals(token) || !hasBasic || basicUser != "root" || basicPass != "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized broker CA operation")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBrokerCABodyBytes))
	defer wipeBytes(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "broker CA request too large")
		} else {
			writeJSONError(w, http.StatusBadRequest, "invalid broker CA request")
		}
		return
	}

	var req brokerCARequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "malformed broker CA JSON")
		return
	}
	var trailing any
	if dec.Decode(&trailing) != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "malformed broker CA JSON")
		return
	}

	if err := s.initLock.Acquire(r.Context()); err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "broker CA lock unavailable")
		return
	}
	defer s.initLock.Release()

	if !s.initialized.Load() || !s.tokens.IsSet() || !s.tokens.Equals(token) {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized broker CA operation")
		return
	}
	if r.Context().Err() != nil {
		return // An abandoned host update must not alter guest trust.
	}

	if req.CAPem == "" {
		if len(req.EnvVars) > 0 {
			writeJSONError(w, http.StatusBadRequest, "envVars require non-empty caPem")
			return
		}
		if err := s.removeBrokerCA(); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed removing broker CA")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	pemBytes, err := validateBrokerCAPEM(req.CAPem)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid broker CA certificate PEM")
		return
	}
	if err := validateBrokerEnvVars(req.EnvVars); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid broker envVars")
		return
	}

	if err := s.installBrokerCA(pemBytes, req.EnvVars); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed installing broker CA")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
